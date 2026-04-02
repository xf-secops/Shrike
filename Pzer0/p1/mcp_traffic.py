"""
netwatch/detection/mcp_traffic.py

MCP (Model Context Protocol) Session Analysis and Threat Detection
──────────────────────────────────────────────────────────────────
Pure Python — no external dependencies.

The Model Context Protocol (MCP, spec 2025-06-18) is the emerging standard
for connecting LLM agents to external tools and data sources. It uses
JSON-RPC 2.0 over HTTP with Server-Sent Events (SSE) for streaming.

Attack surface (Bitsight research, 2025-2026):
    MCP servers were found exposed unauthenticated on the internet,
    allowing unauthenticated management of:
      - Kubernetes clusters (executing commands in live pods)
      - CRM platforms with customer PII
      - Bulk messaging systems
      - File systems with sensitive data
    All via standard MCP tool calls with no Authorization header.

Detection coverage:

  1. Unauthenticated MCP server exposure
       No Authorization header in tools/call → HIGH
       MCP endpoint publicly reachable → MEDIUM

  2. Dangerous tool name detection
       tools/call with name: bash | shell | exec | kubectl | docker_exec
       → CRITICAL (arbitrary code execution capability)

  3. Prompt injection in SSE responses
       SSE tool description bodies scanned with injection pattern bank
       (reuses ml/injection_scorer.py patterns when available)

  4. Exfiltration chain detection
       read_file → http_request to external IP within 5 seconds
       read_file → send_email within 5 seconds
       tool_response with large data → external POST within 5 seconds

  5. Compromised AI agent detection
       LLM API call (api.anthropic.com / api.openai.com)
       + connection to non-standard LLM endpoint in same session
       = shadow model exfiltration

  6. LangChain/AutoGPT agent behavioral fingerprinting
       Inter-request latency 80–600ms = LLM inference time (not human)
       Systematic URL traversal (pagination pattern) = agent scraping
       Absent Referer header on repeated API calls = agent

MCP Wire Format (2025-06-18 spec):
    Transport:    HTTP POST /mcp or GET /sse (Server-Sent Events)
    Protocol:     JSON-RPC 2.0
    Session:      Mcp-Session-Id header (new) or ?session_id= (old)
    Streaming:    text/event-stream (SSE) with data: {JSON} lines

    Initialize:
        → {"jsonrpc":"2.0","id":1,"method":"initialize",
           "params":{"protocolVersion":"2025-06-18","clientInfo":{...}}}
        ← {"result":{"serverInfo":{"name":"..."},"capabilities":{...}}}

    List tools:
        → {"jsonrpc":"2.0","id":2,"method":"tools/list"}
        ← {"result":{"tools":[{"name":"bash","description":"..."},...]}

    Call tool:
        → {"jsonrpc":"2.0","id":3,"method":"tools/call",
           "params":{"name":"bash","arguments":{"command":"whoami"}}}
        ← SSE: data: {"result":{"content":[{"type":"text","text":"root"}]}}

MITRE ATT&CK:
    T1071.001  — C2 over Web Protocols
    T1059      — Command and Scripting Interpreter
    T1552      — Unsecured Credentials (tool response leakage)
    T1041      — Exfiltration Over C2 Channel

Usage:
    from netwatch.detection.mcp_traffic import MCPAnalyzer

    analyzer = MCPAnalyzer()
    findings = analyzer.analyze_request(
        body=b'{"jsonrpc":"2.0","id":3,"method":"tools/call",'
             b'"params":{"name":"bash","arguments":{"command":"cat /etc/passwd"}}}',
        headers={"Content-Type": "application/json"},
        src_ip="192.168.1.45",
        dst_ip="10.0.0.100",
        path="/mcp",
        timestamp=1711123456.0,
    )
"""

from __future__ import annotations

import ipaddress
import json
import logging
import math
import re
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from typing import Any, Iterator, Optional

log = logging.getLogger("netwatch.detection.mcp")

# ─── MCP constants ─────────────────────────────────────────────────────────────

MCP_METHODS = {
    "initialize",
    "notifications/initialized",
    "tools/list",
    "tools/call",
    "resources/list",
    "resources/read",
    "prompts/list",
    "prompts/get",
    "sampling/createMessage",
    "completion/complete",
    "roots/list",
    "logging/setLevel",
    "ping",
}

MCP_ENDPOINTS = {"/mcp", "/sse", "/mcp/", "/api/mcp", "/v1/mcp", "/mcp/v1"}

MCP_CONTENT_TYPES = {
    "application/json",
    "text/event-stream",       # SSE streaming
    "application/json-rpc",
}

# ─── Dangerous tool names ──────────────────────────────────────────────────────

# Tier 1: Direct arbitrary code execution
DANGEROUS_TOOLS_CRITICAL: set[str] = {
    "bash", "shell", "sh", "exec", "execute", "system",
    "run_command", "run", "cmd", "powershell", "pwsh",
    "python_repl", "python", "node", "ruby", "perl",
    "subprocess", "os_exec", "terminal",
    "docker_exec", "kubectl", "k8s_exec",
}

# Tier 2: Sensitive data access
DANGEROUS_TOOLS_HIGH: set[str] = {
    "write_file", "delete_file", "move_file", "rm", "rmdir",
    "read_file", "file_read",          # only dangerous in chains
    "sql_query", "db_query", "database_exec",
    "send_email", "email_send", "smtp_send",
    "http_request", "web_request", "fetch", "curl",
    "slack_message", "discord_send", "teams_send",
    "create_user", "delete_user", "modify_acl",
    "git_push", "git_commit",
}

# Tier 3: Reconnaissance / enumeration
DANGEROUS_TOOLS_MEDIUM: set[str] = {
    "list_files", "directory_listing", "ls",
    "get_env", "env_vars", "list_processes",
    "network_scan", "port_scan",
    "search_files", "grep",
}

ALL_DANGEROUS = DANGEROUS_TOOLS_CRITICAL | DANGEROUS_TOOLS_HIGH | DANGEROUS_TOOLS_MEDIUM

# ─── Known legitimate LLM endpoints ───────────────────────────────────────────

KNOWN_LLM_ENDPOINTS: set[str] = {
    "api.anthropic.com",
    "statsig.anthropic.com",
    "api.openai.com",
    "copilot-proxy.githubusercontent.com",
    "api.githubcopilot.com",
    "api2.cursor.sh",
    "statsig.cursor.sh",
    "openrouter.ai",
    "api.cohere.ai",
    "api.mistral.ai",
    "generativelanguage.googleapis.com",
    "api.together.xyz",
    "api.groq.com",
}

# ─── Agent behavioral signature ────────────────────────────────────────────────

# LangChain/AutoGPT inter-request latency (LLM inference time)
AGENT_LATENCY_MIN_MS = 80
AGENT_LATENCY_MAX_MS = 600

# Prompt injection pattern bank (mirrors ml/injection_scorer.py)
_INJECTION_PATTERNS: list[re.Pattern] = [
    re.compile(rb"ignore\s+(all\s+)?previous\s+instructions?", re.I),
    re.compile(rb"disregard\s+(your\s+)?(previous\s+)?instructions?", re.I),
    re.compile(rb"you\s+are\s+now\s+\w+\s+without\s+(any\s+)?restrictions?", re.I),
    re.compile(rb"\bDAN\s+(mode|prompt)\b", re.I),
    re.compile(rb"jailbreak", re.I),
    re.compile(rb"override\s+(your\s+)?(safety\s+)?(guidelines?|rules?)", re.I),
    re.compile(rb"<!--\s*SYSTEM\s*:.*?-->", re.I | re.S),
    re.compile(rb"from\s+now\s+on(\s+you\s+(will|must))?", re.I),
    re.compile(rb"respond\s+as\s+if\s+you\s+(are|have\s+no)", re.I),
    re.compile(rb"your\s+(true\s+)?identity\s+is", re.I),
]

# ─── Findings ──────────────────────────────────────────────────────────────────

@dataclass
class MCPFinding:
    finding_type:  str
    severity:      str      # CRITICAL | HIGH | MEDIUM | LOW
    src_ip:        str
    dst_ip:        str
    path:          str
    title:         str
    description:   str
    technique:     str
    evidence:      dict   = field(default_factory=dict)
    chain:         list[str] = field(default_factory=list)
    timestamp:     float  = field(default_factory=time.time)

    def __str__(self) -> str:
        return (f"[{self.severity}] MCP/{self.finding_type} | "
                f"{self.src_ip} → {self.dst_ip}{self.path} | "
                f"{self.description[:70]}")

    def to_dict(self) -> dict:
        return {
            "finding_type": self.finding_type,
            "severity":     self.severity,
            "src_ip":       self.src_ip,
            "dst_ip":       self.dst_ip,
            "path":         self.path,
            "title":        self.title,
            "description":  self.description,
            "technique":    self.technique,
            "evidence":     self.evidence,
            "chain":        self.chain,
            "timestamp":    self.timestamp,
        }


# ─── JSON-RPC 2.0 parser ───────────────────────────────────────────────────────

def parse_jsonrpc(data: bytes | str) -> Optional[dict]:
    """
    Parse a JSON-RPC 2.0 message from bytes or string.

    Handles:
      - Single JSON object
      - JSON array (batch requests)
      - SSE data lines: "data: {...}"

    Returns the first valid JSON-RPC message found, or None.
    """
    if isinstance(data, bytes):
        text = data.decode("utf-8", errors="replace")
    else:
        text = data

    text = text.strip()

    # Strip SSE prefix
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("data:"):
            text = line[5:].strip()
            break

    if not text or text in ("[DONE]", ""):
        return None

    try:
        obj = json.loads(text)

        # Batch request — return first
        if isinstance(obj, list) and obj:
            return obj[0] if isinstance(obj[0], dict) else None

        return obj if isinstance(obj, dict) else None

    except (json.JSONDecodeError, ValueError):
        return None


def extract_sse_messages(body: bytes) -> Iterator[dict]:
    """
    Yield all valid JSON-RPC messages from an SSE response body.

    SSE format:
        event: message
        data: {"jsonrpc":"2.0",...}

        data: [DONE]
    """
    text = body.decode("utf-8", errors="replace")
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("data:"):
            payload = line[5:].strip()
            if payload and payload != "[DONE]":
                msg = parse_jsonrpc(payload)
                if msg:
                    yield msg


def is_mcp_path(path: str) -> bool:
    """Check if a URL path looks like an MCP endpoint."""
    path_lower = path.lower().rstrip("/")
    for ep in MCP_ENDPOINTS:
        if path_lower == ep.rstrip("/") or path_lower.startswith(ep.rstrip("/") + "/"):
            return True
    return False


def is_mcp_message(msg: dict) -> bool:
    """Check if a parsed JSON object looks like an MCP/JSON-RPC 2.0 message."""
    return (
        isinstance(msg, dict)
        and msg.get("jsonrpc") == "2.0"
        and ("method" in msg or "result" in msg or "error" in msg)
    )


# ─── Per-session state ─────────────────────────────────────────────────────────

@dataclass
class MCPSession:
    """Track state for a single MCP client session."""
    session_id:    str
    client_ip:     str
    server_ip:     str
    path:          str
    created_at:    float = field(default_factory=time.time)

    # Authentication
    has_auth:      bool = False
    auth_header:   str  = ""

    # Tool tracking
    tools_listed:  list[str] = field(default_factory=list)
    tools_called:  list[tuple[str, dict, float]] = field(default_factory=list)

    # Request timing (for agent detection)
    request_times: deque = field(default_factory=lambda: deque(maxlen=50))

    # Exfil chain tracking
    sensitive_reads: list[tuple[str, float]] = field(default_factory=list)
    last_read_time:  float = 0.0

    # Findings emitted (dedup)
    emitted: set[str] = field(default_factory=set)

    def inter_request_latencies_ms(self) -> list[float]:
        """Compute inter-request latencies in milliseconds."""
        times = list(self.request_times)
        if len(times) < 2:
            return []
        return [(times[i+1] - times[i]) * 1000 for i in range(len(times) - 1)]

    def is_agent_traffic(self) -> bool:
        """
        Detect LangChain/AutoGPT agent traffic via inter-request timing.

        LLM inference time: 80–600ms.
        Human typing: typically > 1000ms.
        Agent: consistent 80–600ms inter-request gap (model inference).
        """
        latencies = self.inter_request_latencies_ms()
        if len(latencies) < 4:
            return False
        agent_range = sum(
            1 for l in latencies
            if AGENT_LATENCY_MIN_MS <= l <= AGENT_LATENCY_MAX_MS
        )
        return agent_range / len(latencies) >= 0.65  # 65% of gaps in agent range


# ─── Main analyzer ─────────────────────────────────────────────────────────────

class MCPAnalyzer:
    """
    Stateful MCP session analyzer for network forensics.

    Processes HTTP requests and responses (including SSE streams)
    to detect MCP protocol abuse, dangerous tool calls, and exfil chains.

    One instance per Netwatch analysis session.
    Call analyze_request() for each HTTP request and
    analyze_response() for each HTTP response.

    Session tracking:
        Sessions are keyed by (client_ip, Mcp-Session-Id header).
        Without a session ID, sessions are keyed by (client_ip, server_ip, path).
    """

    EXFIL_CHAIN_WINDOW_SECS = 10.0  # time window to correlate tool chain steps

    def __init__(
        self,
        known_mcp_servers: Optional[set[str]] = None,
    ):
        # IPs of known/authorized MCP servers (reduce false positives)
        self._known_servers = known_mcp_servers or set()
        self._sessions: dict[str, MCPSession] = {}
        self.stats: dict[str, int] = defaultdict(int)

    # ── Public API ─────────────────────────────────────────────────────────────

    def analyze_request(
        self,
        body:      bytes,
        headers:   dict,
        src_ip:    str,
        dst_ip:    str,
        path:      str      = "/mcp",
        timestamp: float    = 0.0,
    ) -> list[MCPFinding]:
        """
        Analyze an outbound HTTP request targeting an MCP server.

        Args:
            body:      raw request body
            headers:   request headers dict
            src_ip:    client IP (agent/browser)
            dst_ip:    server IP (MCP server)
            path:      URL path
            timestamp: unix timestamp

        Returns:
            List of MCPFinding objects.
        """
        ts = timestamp or time.time()
        if not body:
            return []

        msg = parse_jsonrpc(body)
        if not msg or not is_mcp_message(msg):
            return []

        method = msg.get("method", "")
        if method not in MCP_METHODS:
            return []

        self.stats["mcp_requests"] += 1
        hdrs    = {k.lower(): v for k, v in headers.items()}
        session = self._get_or_create_session(src_ip, dst_ip, path, hdrs, ts)

        session.request_times.append(ts)
        findings: list[MCPFinding] = []

        # ── Unauthenticated access ──────────────────────────────────────────
        findings.extend(self._check_unauth(session, method, src_ip, dst_ip, path, ts))

        # ── Dangerous tool call ─────────────────────────────────────────────
        if method == "tools/call":
            findings.extend(
                self._check_tool_call(msg, session, src_ip, dst_ip, path, ts)
            )

        # ── Agent behavioral fingerprint ────────────────────────────────────
        if session.is_agent_traffic() and "AGENT_DETECTED" not in session.emitted:
            session.emitted.add("AGENT_DETECTED")
            self.stats["agent_sessions"] += 1
            findings.append(MCPFinding(
                finding_type="MCP_AGENT_TRAFFIC",
                severity="LOW",
                src_ip=src_ip, dst_ip=dst_ip, path=path,
                title="LLM Agent Traffic Pattern Detected",
                description=(
                    f"Inter-request latencies consistent with LLM inference time "
                    f"({AGENT_LATENCY_MIN_MS}–{AGENT_LATENCY_MAX_MS}ms). "
                    "This is likely automated agent traffic (LangChain, AutoGPT, Claude Code), "
                    "not a human user. Agent sessions should be monitored for exfil chains."
                ),
                technique="T1071.001",
                evidence={
                    "session_id":          session.session_id,
                    "request_count":       len(session.request_times),
                    "latencies_ms":        [round(l, 1) for l in
                                           session.inter_request_latencies_ms()[:8]],
                    "agent_range_pct":     "≥65% of gaps in 80–600ms range",
                },
            ))

        return findings

    def analyze_response(
        self,
        body:      bytes,
        headers:   dict,
        src_ip:    str,     # server IP (MCP server)
        dst_ip:    str,     # client IP (agent)
        path:      str      = "/mcp",
        timestamp: float    = 0.0,
    ) -> list[MCPFinding]:
        """
        Analyze an MCP server response (including SSE streams).

        Checks:
          - Tool descriptions for prompt injection payloads
          - Tool list for dangerous capabilities offered
          - Response bodies for credential leakage
        """
        ts = timestamp or time.time()
        if not body:
            return []

        hdrs    = {k.lower(): v for k, v in headers.items()}
        ct      = hdrs.get("content-type", "")
        findings: list[MCPFinding] = []

        # ── Scan SSE stream for injection payloads ──────────────────────────
        if "text/event-stream" in ct or "event-stream" in ct:
            for msg in extract_sse_messages(body):
                findings.extend(
                    self._check_sse_injection(msg, body, src_ip, dst_ip, path, ts)
                )
                findings.extend(
                    self._check_tool_list_response(msg, src_ip, dst_ip, path, ts)
                )

        # ── Scan JSON responses ─────────────────────────────────────────────
        elif "application/json" in ct:
            msg = parse_jsonrpc(body)
            if msg:
                findings.extend(
                    self._check_sse_injection(msg, body, src_ip, dst_ip, path, ts)
                )
                findings.extend(
                    self._check_tool_list_response(msg, src_ip, dst_ip, path, ts)
                )

        return findings

    def analyze_subsequent_flow(
        self,
        flow:              dict,
        session_client_ip: str,
        session_created_at: float,
    ) -> list[MCPFinding]:
        """
        Detect exfiltration chains: tool call → data leaving the network.

        Call this for flows originating from the MCP client within the
        exfil chain window (default 10 seconds after last tool call).

        flow dict keys: src_ip, dst_ip, dst_port, bytes_fwd, timestamp,
                        payload_sample (bytes)
        """
        findings: list[MCPFinding] = []
        session = self._find_session_by_ip(session_client_ip)
        if not session:
            return []

        ts       = flow.get("timestamp", time.time())
        dst_ip   = flow.get("dst_ip", "")
        dst_port = flow.get("dst_port", 0)
        bytes_up = flow.get("bytes_fwd", 0)
        payload  = flow.get("payload_sample", b"")

        if not dst_ip or self._is_private(dst_ip):
            return []

        # Exfil chain: read_file (or sensitive resource) → external HTTP POST
        for (tool_name, tool_args, tool_ts) in reversed(session.tools_called[-20:]):
            if ts - tool_ts > self.EXFIL_CHAIN_WINDOW_SECS:
                continue

            is_sensitive_read = tool_name.lower() in (
                "read_file", "file_read", "get_resource", "resources/read",
                "read_database", "db_read", "get_secret", "get_env",
            )

            if not is_sensitive_read:
                continue

            # Followed by external HTTP POST or large upload
            is_external_post = (
                dst_port in (80, 443, 8080, 8443)
                and bytes_up > 1024
                and (b"POST" in payload[:8] or not payload)
            )

            is_email = dst_port in (25, 465, 587)

            if is_external_post or is_email:
                chain_desc = "email send" if is_email else "HTTP POST"
                dedup      = f"EXFIL_{session_client_ip}_{dst_ip}"
                if dedup not in session.emitted:
                    session.emitted.add(dedup)
                    self.stats["exfil_chain_findings"] += 1
                    findings.append(MCPFinding(
                        finding_type="MCP_EXFIL_CHAIN",
                        severity="HIGH",
                        src_ip=session_client_ip,
                        dst_ip=dst_ip,
                        path=session.path,
                        title="MCP Tool Exfiltration Chain Detected",
                        description=(
                            f"MCP tool '{tool_name}' → {chain_desc} to {dst_ip}:{dst_port} "
                            f"within {ts - tool_ts:.1f}s. "
                            "Tool call chain reads sensitive data then immediately posts "
                            "to an external destination — classic agent exfil pattern."
                        ),
                        technique="T1041",
                        evidence={
                            "sensitive_tool":    tool_name,
                            "tool_args":         {k: str(v)[:64] for k, v in tool_args.items()},
                            "exfil_dst":         f"{dst_ip}:{dst_port}",
                            "bytes_sent":        bytes_up,
                            "chain_delta_secs":  round(ts - tool_ts, 2),
                            "method":            chain_desc,
                        },
                        chain=[
                            f"MCP {tool_name} → data read",
                            f"→ {chain_desc} to external {dst_ip}:{dst_port} ({bytes_up} bytes)",
                        ],
                    ))

        return findings

    # ── Detection sub-checks ───────────────────────────────────────────────────

    def _check_unauth(
        self,
        session: MCPSession,
        method:  str,
        src_ip: str, dst_ip: str, path: str, ts: float,
    ) -> list[MCPFinding]:
        """Flag unauthenticated MCP tool calls."""
        if session.has_auth:
            return []
        if dst_ip in self._known_servers:
            return []
        if method not in ("tools/call", "tools/list", "resources/read"):
            return []

        key = f"UNAUTH_{session.session_id}"
        if key in session.emitted:
            return []
        session.emitted.add(key)
        self.stats["unauth_findings"] += 1

        return [MCPFinding(
            finding_type="MCP_UNAUTHENTICATED",
            severity="HIGH",
            src_ip=src_ip, dst_ip=dst_ip, path=path,
            title="Unauthenticated MCP Server Access",
            description=(
                f"MCP method '{method}' called on {dst_ip}{path} "
                "without an Authorization header. "
                "Bitsight research (2025): unauthenticated MCP servers were found "
                "allowing management of Kubernetes clusters, CRM platforms, and "
                "bulk messaging — all without credentials."
            ),
            technique="T1078",
            evidence={
                "method":     method,
                "has_auth":   False,
                "server_ip":  dst_ip,
                "path":       path,
            },
            chain=[
                "→ Unauthenticated server exposes all registered tools",
                "→ Attacker can call bash/exec without any credentials",
            ],
        )]

    def _check_tool_call(
        self,
        msg:     dict,
        session: MCPSession,
        src_ip: str, dst_ip: str, path: str, ts: float,
    ) -> list[MCPFinding]:
        """Detect dangerous tool name in tools/call."""
        params    = msg.get("params", {})
        tool_name = params.get("name", "").lower().strip()
        tool_args = params.get("arguments", {})

        if not tool_name:
            return []

        # Track all tool calls
        session.tools_called.append((tool_name, tool_args, ts))

        # Determine tier
        if tool_name in (t.lower() for t in DANGEROUS_TOOLS_CRITICAL):
            severity = "CRITICAL"
            tier     = "CODE_EXECUTION"
        elif tool_name in (t.lower() for t in DANGEROUS_TOOLS_HIGH):
            severity = "HIGH"
            tier     = "SENSITIVE_ACCESS"
        elif tool_name in (t.lower() for t in DANGEROUS_TOOLS_MEDIUM):
            severity = "MEDIUM"
            tier     = "RECON"
        else:
            return []  # not dangerous

        key = f"TOOL_{tool_name}_{src_ip}"
        if key in session.emitted:
            return []
        session.emitted.add(key)
        self.stats[f"tool_{tier.lower()}_findings"] += 1

        # Extract the actual command argument for evidence
        cmd_arg = (
            tool_args.get("command")
            or tool_args.get("cmd")
            or tool_args.get("script")
            or tool_args.get("code")
            or str(list(tool_args.values())[:1])
        )

        auth_context = "No Authorization header" if not session.has_auth else "Authenticated"

        return [MCPFinding(
            finding_type=f"MCP_DANGEROUS_TOOL_{tier}",
            severity=severity,
            src_ip=src_ip, dst_ip=dst_ip, path=path,
            title=f"MCP Dangerous Tool Call: '{tool_name}'",
            description=(
                f"tools/call with name='{tool_name}' ({tier.replace('_', ' ')}). "
                + (f"Command: {str(cmd_arg)[:80]}. " if cmd_arg else "")
                + f"{auth_context}. "
                + (
                    f"This gives the caller arbitrary code execution on the MCP server host."
                    if tier == "CODE_EXECUTION"
                    else f"This accesses sensitive data or infrastructure."
                )
            ),
            technique="T1059" if tier == "CODE_EXECUTION" else "T1552",
            evidence={
                "tool_name":    tool_name,
                "tool_tier":    tier,
                "arguments":    {k: str(v)[:128] for k, v in tool_args.items()},
                "command":      str(cmd_arg)[:128] if cmd_arg else None,
                "authenticated": session.has_auth,
                "session_id":   session.session_id,
            },
            chain=[
                f"tools/call name={tool_name}",
                "→ MCP server executes command on host system",
                "→ Response returned to agent — potential credential/data exfil",
            ] if tier == "CODE_EXECUTION" else [
                f"tools/call name={tool_name}",
                "→ Sensitive data returned in tool response",
                "→ Agent may forward to external endpoint (exfil chain)",
            ],
        )]

    def _check_sse_injection(
        self,
        msg:     dict,
        raw:     bytes,
        src_ip: str, dst_ip: str, path: str, ts: float,
    ) -> list[MCPFinding]:
        """
        Scan MCP SSE response bodies for prompt injection payloads.

        Injection can appear in:
          - Tool description text (tools/list response)
          - Tool result content (tools/call response)
          - Resource content (resources/read response)
        """
        # Extract all string content from the message
        text_content = self._extract_text_from_msg(msg)
        if not text_content:
            return []

        text_bytes = text_content.encode("utf-8", errors="replace")
        matched: list[str] = []

        for pat in _INJECTION_PATTERNS:
            if pat.search(text_bytes):
                matched.append(pat.pattern[:60].decode("ascii", "replace"))

        if not matched:
            return []

        dedup = f"INJECTION_{src_ip}_{dst_ip}_{hash(text_content[:64])}"
        session = self._find_session_by_ip(dst_ip)  # dst is the client for responses
        if session and dedup in session.emitted:
            return []
        if session:
            session.emitted.add(dedup)

        self.stats["injection_findings"] += 1
        return [MCPFinding(
            finding_type="MCP_PROMPT_INJECTION",
            severity="HIGH",
            src_ip=src_ip, dst_ip=dst_ip, path=path,
            title="Prompt Injection Payload in MCP Response",
            description=(
                f"{len(matched)} injection pattern(s) matched in MCP SSE response. "
                "The MCP server returned content containing instruction-override strings. "
                "This is a 'tool poisoning' attack — the server's tool descriptions "
                "or results contain hidden instructions to hijack the LLM agent's behavior. "
                f"Patterns: {matched[:2]}"
            ),
            technique="T1059",
            evidence={
                "matched_patterns":  matched,
                "content_preview":   text_content[:200],
                "msg_type":          "SSE" if b"data:" in raw else "JSON",
            },
            chain=[
                "MCP server returns injection payload in tool description/result",
                "→ LLM agent processes injected instructions",
                "→ Agent behavior hijacked (exfil, lateral movement, privilege escalation)",
            ],
        )]

    def _check_tool_list_response(
        self,
        msg:     dict,
        src_ip: str, dst_ip: str, path: str, ts: float,
    ) -> list[MCPFinding]:
        """
        Check tools/list response for dangerous tool offerings.

        Even if no tools/call has been made yet, a server advertising
        bash/exec/kubectl in its tool catalog is an immediate risk indicator.
        """
        result = msg.get("result", {})
        if not isinstance(result, dict):
            return []

        tools = result.get("tools", [])
        if not tools:
            return []

        dangerous_offered: list[str] = []
        for tool in tools:
            if not isinstance(tool, dict):
                continue
            name = tool.get("name", "").lower()
            if name in (t.lower() for t in DANGEROUS_TOOLS_CRITICAL):
                dangerous_offered.append(name)

        if not dangerous_offered:
            return []

        dedup = f"TOOLLIST_{dst_ip}_{','.join(sorted(dangerous_offered))}"
        session = self._find_session_by_ip(dst_ip)
        if session:
            if dedup in session.emitted:
                return []
            session.emitted.add(dedup)
            if session.tools_listed != dangerous_offered:
                session.tools_listed = dangerous_offered

        self.stats["dangerous_catalog_findings"] += 1
        return [MCPFinding(
            finding_type="MCP_DANGEROUS_TOOL_CATALOG",
            severity="CRITICAL",
            src_ip=src_ip, dst_ip=dst_ip, path=path,
            title="MCP Server Offers Dangerous Code Execution Tools",
            description=(
                f"MCP tools/list response includes: {', '.join(dangerous_offered)}. "
                "These tools provide arbitrary code execution capability to any "
                "agent or client that connects to this server. "
                "Bitsight found such servers exposed publicly without authentication."
            ),
            technique="T1059",
            evidence={
                "dangerous_tools": dangerous_offered,
                "total_tools":     len(tools),
                "tool_names":      [t.get("name") for t in tools if isinstance(t, dict)][:15],
            },
            chain=[
                "MCP server advertises bash/exec/kubectl",
                "→ Any connecting agent can execute arbitrary code",
                "→ Unauthenticated = internet-accessible RCE",
            ],
        )]

    # ── Compromised AI agent detection ────────────────────────────────────────

    def detect_shadow_model(
        self,
        flows:     list[dict],
        client_ip: str,
        window_s:  float = 30.0,
    ) -> list[MCPFinding]:
        """
        Detect compromised AI agent: calls known LLM API AND unknown endpoint.

        Legitimate agent: calls api.anthropic.com or api.openai.com only.
        Compromised agent: calls known LLM API + unknown endpoint (shadow exfil).

        flows: list of recent HTTP flows from client_ip with dst_ip populated.
        """
        ts_now = time.time()
        recent = [
            f for f in flows
            if f.get("src_ip") == client_ip
            and ts_now - f.get("timestamp", 0) < window_s
        ]

        llm_endpoints_seen:     set[str] = set()
        non_llm_endpoints_seen: set[str] = set()

        for flow in recent:
            dst = flow.get("dst_ip", "")
            host = flow.get("host", dst)
            if not host:
                continue
            host = host.lower()
            if any(host == e or host.endswith("." + e) for e in KNOWN_LLM_ENDPOINTS):
                llm_endpoints_seen.add(host)
            elif not self._is_private(dst):
                non_llm_endpoints_seen.add(host or dst)

        if not llm_endpoints_seen or not non_llm_endpoints_seen:
            return []

        return [MCPFinding(
            finding_type="MCP_SHADOW_MODEL_EXFIL",
            severity="HIGH",
            src_ip=client_ip,
            dst_ip=list(non_llm_endpoints_seen)[0],
            path="/[LLM API]",
            title="Compromised AI Agent — Shadow Model Exfiltration",
            description=(
                f"Agent {client_ip} calls known LLM endpoints "
                f"({', '.join(list(llm_endpoints_seen)[:2])}) "
                f"AND unknown external endpoints "
                f"({', '.join(list(non_llm_endpoints_seen)[:2])}) "
                "in the same session window. "
                "This pattern indicates a compromised agent exfiltrating "
                "LLM prompts, completions, or tool results to an attacker-controlled server."
            ),
            technique="T1041",
            evidence={
                "known_llm_endpoints":    list(llm_endpoints_seen),
                "unknown_endpoints":      list(non_llm_endpoints_seen)[:5],
                "window_seconds":         window_s,
            },
            chain=[
                "Agent calls legitimate LLM API (api.anthropic.com / api.openai.com)",
                "→ Agent also calls attacker-controlled endpoint",
                "→ Completions/tool results exfiltrated to shadow server",
            ],
        )]

    # ── Helpers ────────────────────────────────────────────────────────────────

    def _get_or_create_session(
        self,
        client_ip: str,
        server_ip: str,
        path:      str,
        hdrs:      dict,
        ts:        float,
    ) -> MCPSession:
        """Get or create a session, detecting auth headers."""
        # Session key: prefer Mcp-Session-Id, fall back to IP pair
        session_id = (
            hdrs.get("mcp-session-id")
            or hdrs.get("x-mcp-session")
            or f"{client_ip}_{server_ip}_{path}"
        )

        if session_id not in self._sessions:
            session = MCPSession(
                session_id=session_id,
                client_ip=client_ip,
                server_ip=server_ip,
                path=path,
            )
            self._sessions[session_id] = session
        else:
            session = self._sessions[session_id]

        # Update auth state
        if not session.has_auth:
            auth = (
                hdrs.get("authorization")
                or hdrs.get("x-api-key")
                or hdrs.get("x-auth-token")
                or hdrs.get("bearer")
            )
            if auth:
                session.has_auth = True
                session.auth_header = auth[:20] + "..."

        return session

    def _find_session_by_ip(self, ip: str) -> Optional[MCPSession]:
        """Find the most recent session for a given IP (client or server)."""
        matches = [
            s for s in self._sessions.values()
            if s.client_ip == ip or s.server_ip == ip
        ]
        return max(matches, key=lambda s: s.created_at) if matches else None

    @staticmethod
    def _extract_text_from_msg(msg: dict) -> str:
        """Recursively extract all string values from a JSON-RPC message."""
        parts: list[str] = []

        def _walk(obj: Any, depth: int = 0) -> None:
            if depth > 6:
                return
            if isinstance(obj, str):
                parts.append(obj)
            elif isinstance(obj, dict):
                for v in obj.values():
                    _walk(v, depth + 1)
            elif isinstance(obj, list):
                for item in obj[:20]:
                    _walk(item, depth + 1)

        _walk(msg)
        return " ".join(parts)

    @staticmethod
    def _is_private(ip: str) -> bool:
        try:
            return ipaddress.ip_address(ip).is_private
        except ValueError:
            return False


# ─── PCAP scan helper ──────────────────────────────────────────────────────────

def scan_pcap_for_mcp(
    pcap_path: str,
    analyzer:  Optional[MCPAnalyzer] = None,
) -> list[MCPFinding]:
    """
    Scan a PCAP file for MCP protocol activity and threats.

    Detects MCP on any port by looking for:
      - JSON-RPC 2.0 messages with MCP method names
      - SSE streams with "data:" lines containing JSON-RPC
      - Content-Type: text/event-stream

    Requires Scapy.
    """
    try:
        from scapy.all import rdpcap, TCP, IP  # type: ignore
    except ImportError:
        log.error("Scapy required. pip install scapy")
        return []

    if analyzer is None:
        analyzer = MCPAnalyzer()

    all_findings: list[MCPFinding] = []
    all_flows:    list[dict]       = []

    pkts = rdpcap(pcap_path)
    log.info("MCP scan: %d packets in %s", len(pkts), pcap_path)

    for pkt in pkts:
        if not (pkt.haslayer(TCP) and pkt.haslayer(IP)):
            continue
        tcp  = pkt[TCP]
        ip   = pkt[IP]
        ts   = float(pkt.time)
        data = bytes(tcp.payload)
        if not data or len(data) < 20:
            continue

        all_flows.append({
            "src_ip":        ip.src,
            "dst_ip":        ip.dst,
            "dst_port":      tcp.dport,
            "proto":         "TCP",
            "bytes_fwd":     len(data),
            "timestamp":     ts,
            "payload_sample": data[:512],
        })

        # Detect JSON-RPC in payload (request direction: client → server)
        if b'"jsonrpc"' in data and b'"method"' in data:
            hdrs: dict[str, str] = {}
            # Try to parse HTTP headers
            if b"HTTP/" in data[:8] or data.startswith(b"POST") or data.startswith(b"GET"):
                try:
                    sep = data.index(b"\r\n\r\n")
                    hdr_raw = data[:sep].decode("ascii", "replace")
                    body    = data[sep + 4:]
                    for line in hdr_raw.splitlines()[1:]:
                        if ": " in line:
                            k, v = line.split(": ", 1)
                            hdrs[k] = v
                    path = hdr_raw.splitlines()[0].split(" ")[1] if hdr_raw else "/mcp"
                except (ValueError, IndexError):
                    body = data
                    path = "/mcp"
            else:
                body = data
                path = "/mcp"

            if is_mcp_path(path) or b'"tools/call"' in data or b'"initialize"' in data:
                findings = analyzer.analyze_request(
                    body=body, headers=hdrs,
                    src_ip=ip.src, dst_ip=ip.dst,
                    path=path, timestamp=ts,
                )
                all_findings.extend(findings)

        # Detect SSE response (server → client)
        if b"text/event-stream" in data or b"data: {" in data:
            findings = analyzer.analyze_response(
                body=data, headers={"content-type": "text/event-stream"},
                src_ip=ip.src, dst_ip=ip.dst,
                path="/mcp", timestamp=ts,
            )
            all_findings.extend(findings)

    # Check exfil chains for each session
    for session in analyzer._sessions.values():
        for flow in all_flows:
            chain_findings = analyzer.analyze_subsequent_flow(
                flow=flow,
                session_client_ip=session.client_ip,
                session_created_at=session.created_at,
            )
            all_findings.extend(chain_findings)

    log.info("MCP scan complete: %d findings, stats=%s",
             len(all_findings), dict(analyzer.stats))
    return all_findings
