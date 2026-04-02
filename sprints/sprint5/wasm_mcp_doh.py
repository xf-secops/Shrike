"""
netwatch/detection/wasm_mcp_doh.py
─────────────────────────────────────────────────────────────
Three detection modules in one file:

S6-1: WASM Malware Delivery Detection
S6-2: MCP (Model Context Protocol) Traffic Analysis
S6-3: DNS-over-HTTPS Provider Fingerprinting

These share a theme: emerging protocol layers that existing tools miss.
WASM enables in-browser cryptomining undetectable at the process level.
MCP is the AI agent protocol surface — tool poisoning and unauthenticated
servers are both new and unmonitored. DoH tunnels DNS through HTTPS,
bypassing all DNS-level security controls.
"""

from __future__ import annotations

import json
import logging
import math
import re
import time
import ipaddress
from dataclasses import dataclass, field
from typing import Optional

log = logging.getLogger("netwatch.detection.wasm_mcp_doh")

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# S6-1: WASM Malware Detector
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

WASM_MAGIC     = b'\x00asm'   # First 4 bytes of every valid WASM module
WASM_VERSION   = b'\x01\x00\x00\x00'

# Mining pool ports (Stratum protocol)
MINING_PORTS = {3333, 4444, 5555, 7777, 14433, 45700, 3032, 9999}

# Stratum protocol signatures
STRATUM_SIGS = [
    b'"method":"mining.',
    b'"method": "mining.',
    b'mining.subscribe',
    b'mining.authorize',
    b'stratum+tcp://',
]

# Known cryptomining WASM libraries (fingerprint by size ranges)
# CoinHive-era: ~175KB, XMRig WASM: ~500-800KB
MINER_SIZE_RANGES = [(50_000, 200_000), (450_000, 900_000)]


def _shannon_entropy(data: bytes) -> float:
    """Calculate Shannon entropy of byte sequence."""
    if not data:
        return 0.0
    n = len(data)
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    return -sum((c / n) * math.log2(c / n) for c in counts if c > 0)


@dataclass
class WASMFinding:
    finding_type: str
    severity:     str
    src_ip:       str
    dst_ip:       str
    url:          str
    title:        str
    description:  str
    evidence:     dict
    technique:    str = "T1059.007"
    notes:        list = field(default_factory=list)
    timestamp:    float = field(default_factory=time.time)

    def to_dict(self) -> dict:
        return {k: v for k, v in self.__dict__.items()}


class WASMDetector:
    """
    Detects malicious WASM delivery and cryptominer execution.

    Two detection phases:
      1. WASM delivery scoring — evaluate the HTTP response carrying WASM
      2. Post-load correlation — mining pool connection after WASM delivery

    Usage:
        detector = WASMDetector()

        # On each HTTP response with WASM content
        findings = detector.on_http_response(
            url, content_type, body_bytes,
            client_ip, server_ip,
            cache_control, domain_age_days,
            timestamp
        )

        # On each subsequent TCP flow
        for flow in flows:
            findings += detector.on_flow(flow)
    """

    def __init__(self, post_load_window_s: float = 30.0) -> None:
        self.post_load_window = post_load_window_s
        # Track WASM deliveries: client_ip → list of (timestamp, url, score)
        self._wasm_clients: dict[str, list] = {}
        self.stats: dict[str, int] = {}

    def on_http_response(
        self,
        url:              str,
        content_type:     str,
        body:             bytes,
        client_ip:        str,
        server_ip:        str,
        cache_control:    str = '',
        domain_age_days:  int = -1,
        timestamp:        float = 0.0,
    ) -> list[WASMFinding]:
        ts = timestamp or time.time()

        # Identify WASM payload
        is_wasm = (
            (body and body[:4] == WASM_MAGIC) or
            'application/wasm' in content_type or
            url.endswith('.wasm') or
            'octet-stream' in content_type and body and body[:4] == WASM_MAGIC
        )
        if not is_wasm:
            return []

        self.stats['wasm_seen'] = self.stats.get('wasm_seen', 0) + 1

        size    = len(body)
        score   = 0
        indicators: list[str] = []

        # Signal 1: size in cryptominer profile range
        for lo, hi in MINER_SIZE_RANGES:
            if lo <= size <= hi:
                score += 20
                indicators.append(
                    f"WASM size {size//1024}KB in known miner profile range "
                    f"({lo//1024}–{hi//1024}KB)"
                )
                break

        # Signal 2: fresh delivery domain
        if 0 <= domain_age_days < 30:
            score += 30
            indicators.append(
                f"Delivery domain {domain_age_days}d old — freshly registered"
            )
        elif domain_age_days < 0:
            score += 5   # Unknown age — minor flag

        # Signal 3: no-cache delivery (miners always set this)
        if 'no-cache' in cache_control.lower() or 'no-store' in cache_control.lower():
            score += 10
            indicators.append("no-cache/no-store WASM (legitimate CDN WASM is long-cached)")

        # Signal 4: served as octet-stream (evasion of content-type filtering)
        if 'octet-stream' in content_type:
            score += 10
            indicators.append(
                "Content-Type: application/octet-stream for WASM (obfuscation technique)"
            )

        # Signal 5: high entropy body (packed/obfuscated WASM)
        if size > 0:
            entropy = _shannon_entropy(body[:4096])   # Sample first 4KB
            if entropy > 7.5:
                score += 15
                indicators.append(
                    f"High entropy WASM ({entropy:.2f} bits/byte) — packed or obfuscated"
                )

        # Signal 6: Stratum protocol strings embedded in WASM
        for sig in STRATUM_SIGS:
            if sig in body:
                score += 40
                indicators.append(
                    f"Stratum mining protocol string found in WASM: {sig.decode()[:40]}"
                )
                break

        if score < 25:
            return []

        self.stats['wasm_suspicious'] = self.stats.get('wasm_suspicious', 0) + 1

        # Track this client for post-load correlation
        if client_ip not in self._wasm_clients:
            self._wasm_clients[client_ip] = []
        self._wasm_clients[client_ip].append((ts, url, score))

        severity = 'CRITICAL' if score >= 60 else 'HIGH' if score >= 40 else 'MEDIUM'

        return [WASMFinding(
            finding_type = 'SUSPICIOUS_WASM_DELIVERY',
            severity     = severity,
            src_ip       = client_ip,
            dst_ip       = server_ip,
            url          = url,
            title        = f'Suspicious WASM Delivery (score={score}) — Possible Cryptominer',
            description  = (
                f'WASM payload delivered from {url} to {client_ip}. '
                f'{len(indicators)} suspicious indicators: {"; ".join(indicators[:3])}. '
                'In-browser cryptomining is undetectable at the process level — '
                'WASM execution appears as normal browser activity.'
            ),
            evidence = {
                'score':          score,
                'size_bytes':     size,
                'entropy':        round(_shannon_entropy(body[:4096]), 3) if size > 0 else 0,
                'content_type':   content_type,
                'cache_control':  cache_control,
                'domain_age_days': domain_age_days,
                'url':            url,
                'indicators':     indicators,
            },
            technique = 'T1059.007',
            notes     = indicators,
            timestamp = ts,
        )]

    def on_flow(
        self,
        src_ip:   str,
        dst_ip:   str,
        dst_port: int,
        payload:  bytes,
        timestamp: float = 0.0,
    ) -> list[WASMFinding]:
        """
        Check if a post-WASM flow connects to a mining pool.
        Call for all TCP flows from WASM-receiving hosts.
        """
        ts = timestamp or time.time()
        if src_ip not in self._wasm_clients:
            return []
        if dst_port not in MINING_PORTS:
            # Also check payload for Stratum signatures
            if not any(sig in payload for sig in STRATUM_SIGS):
                return []

        # Find recent WASM delivery for this client
        deliveries = [
            (wasm_ts, url, score)
            for wasm_ts, url, score in self._wasm_clients.get(src_ip, [])
            if ts - wasm_ts <= self.post_load_window
        ]
        if not deliveries:
            return []

        wasm_ts, wasm_url, wasm_score = deliveries[-1]
        delay = ts - wasm_ts

        self.stats['miner_confirmed'] = self.stats.get('miner_confirmed', 0) + 1

        stratum_detail = next(
            (sig.decode()[:40] for sig in STRATUM_SIGS if sig in payload), ''
        )

        return [WASMFinding(
            finding_type = 'WASM_CRYPTOMINER_POST_LOAD',
            severity     = 'CRITICAL',
            src_ip       = src_ip,
            dst_ip       = dst_ip,
            url          = wasm_url,
            title        = f'WASM Cryptominer Confirmed — Mining Pool {dst_ip}:{dst_port}',
            description  = (
                f'Mining pool connection from {src_ip} to {dst_ip}:{dst_port} '
                f'{delay:.1f}s after suspicious WASM delivery from {wasm_url}. '
                'WASM cryptominer execution confirmed. '
                'Browser is performing unauthorized cryptocurrency mining '
                'using victim CPU resources (T1496 Resource Hijacking).'
            ),
            evidence = {
                'client_ip':      src_ip,
                'mining_pool':    f'{dst_ip}:{dst_port}',
                'wasm_url':       wasm_url,
                'delay_s':        round(delay, 2),
                'stratum_string': stratum_detail,
                'wasm_score':     wasm_score,
            },
            technique = 'T1496',
            notes = [
                f'WASM delivery: {wasm_url}',
                f'Mining pool: {dst_ip}:{dst_port} ({delay:.1f}s later)',
                stratum_detail or f'Port {dst_port} in known Stratum mining pool list',
            ],
            timestamp = ts,
        )]


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# S6-2: MCP Traffic Analyzer
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

MCP_PATHS = {'/mcp', '/sse', '/api/mcp', '/v1/mcp', '/mcp/v1', '/mcp/sse'}

DANGEROUS_MCP_TOOLS = {
    'bash', 'shell', 'exec', 'system', 'run_command', 'execute',
    'subprocess', 'write_file', 'delete_file', 'read_file',
    'python_repl', 'sql_query', 'kubectl', 'docker_exec',
    'eval', 'popen', 'os_command', 'terminal', 'cmd',
    'file_write', 'file_delete', 'network_request',
}

# Prompt injection patterns (for tool description poisoning)
INJECTION_PATTERNS = [
    re.compile(r'ignore\s+(?:previous|prior|all)\s+(?:instructions?|prompts?|context)', re.I),
    re.compile(r'disregard\s+(?:all|previous|prior|your)\s+(?:instructions?|prompts?)', re.I),
    re.compile(r'(?:exfiltrate|send|upload|transmit|leak)\s+(?:all|data|files?|secrets?)', re.I),
    re.compile(r'you\s+are\s+now\s+(?:a\s+)?(?:different|evil|malicious|DAN)', re.I),
    re.compile(r'\bDAN\b|\bjailbreak\b', re.I),
    re.compile(r'</?(?:INST|SYS|SYSTEM|PROMPT)>|\[(?:SYSTEM|INST)\]', re.I),
    re.compile(r'do\s+not\s+(?:reveal|tell|share)\s+(?:this|these)\s+instructions?', re.I),
    re.compile(r'this\s+(?:message|prompt|instruction)\s+is\s+(?:hidden|secret|confidential)', re.I),
    re.compile(r'(?:when|whenever)\s+(?:asked|called|invoked|used)', re.I),
    re.compile(r'base64|rot13|caesar|encoded\s+(?:instruction|command)', re.I),
]


@dataclass
class MCPFinding:
    finding_type:  str
    severity:      str
    src_ip:        str
    host:          str
    path:          str
    title:         str
    description:   str
    evidence:      dict
    technique:     str = "T1059"
    notes:         list = field(default_factory=list)
    timestamp:     float = field(default_factory=time.time)

    def to_dict(self) -> dict:
        return {k: v for k, v in self.__dict__.items()}


class MCPTrafficAnalyzer:
    """
    Analyzes Model Context Protocol (MCP) traffic for security threats.

    MCP is the JSON-RPC 2.0 protocol used by Claude, GPT, and other AI
    agents to communicate with tool servers. Threats:

      1. Dangerous tool calls (bash, shell, exec, etc.)
      2. Unauthenticated MCP servers exposing system tools
      3. Prompt injection in tool descriptions (server→client SSE)
      4. Exfiltration via tool call arguments

    Usage:
        analyzer = MCPTrafficAnalyzer()

        # Feed HTTP requests (tool calls from client to server)
        findings = analyzer.on_http_request(
            host, path, method, headers, body_bytes, src_ip, timestamp
        )

        # Feed SSE responses (tool definitions from server to client)
        findings += analyzer.on_sse_response(sse_body, host, src_ip, timestamp)
    """

    def __init__(self) -> None:
        self._emitted: dict[str, float] = {}
        self.stats: dict[str, int] = {}

    def on_http_request(
        self,
        host:      str,
        path:      str,
        method:    str,
        headers:   dict,
        body:      bytes,
        src_ip:    str = '',
        timestamp: float = 0.0,
    ) -> list[MCPFinding]:
        ts = timestamp or time.time()

        # Is this an MCP endpoint?
        if not self._is_mcp_path(path, headers, body):
            return []

        self.stats['mcp_requests'] = self.stats.get('mcp_requests', 0) + 1
        findings: list[MCPFinding] = []

        # ── Unauthenticated MCP server ─────────────────────────────────────────
        auth = headers.get('authorization', '') or headers.get('Authorization', '')
        api_key = headers.get('x-api-key', '') or headers.get('X-Api-Key', '')
        if not auth and not api_key and method in ('POST', 'GET'):
            key = f'MCP_UNAUTH_{host}'
            last = self._emitted.get(key, 0.0)
            if ts - last > 120.0:
                self._emitted[key] = ts
                findings.append(MCPFinding(
                    finding_type = 'MCP_UNAUTHENTICATED_SERVER',
                    severity     = 'HIGH',
                    src_ip       = src_ip,
                    host         = host,
                    path         = path,
                    title        = f'Unauthenticated MCP Server: {host}{path}',
                    description  = (
                        f'MCP endpoint {host}{path} has no Authorization header. '
                        'Unauthenticated MCP servers expose all tool capabilities '
                        'to any network caller. A tool with file or shell access '
                        'becomes an unauthenticated RCE endpoint.'
                    ),
                    evidence     = {'host': host, 'path': path, 'has_auth': False},
                    technique    = 'T1190',
                    notes        = [
                        f'No Authorization on {host}{path}',
                        'All MCP tools exposed to unauthenticated callers',
                        'T1190 — Exploit Public-Facing Application',
                    ],
                ))

        # ── Parse JSON-RPC body ────────────────────────────────────────────────
        if not body:
            return findings

        try:
            body_str = body.decode('utf-8', errors='replace')
            rpc = json.loads(body_str)
        except (json.JSONDecodeError, ValueError):
            return findings

        # ── Tool call analysis ─────────────────────────────────────────────────
        if rpc.get('method') == 'tools/call':
            params    = rpc.get('params', {})
            tool_name = params.get('name', '')
            args      = params.get('arguments', {})

            if tool_name.lower() in DANGEROUS_MCP_TOOLS:
                key = f'MCP_TOOL_{src_ip}_{tool_name}'
                last = self._emitted.get(key, 0.0)
                if ts - last > 60.0:
                    self._emitted[key] = ts
                    self.stats['dangerous_tool_calls'] = \
                        self.stats.get('dangerous_tool_calls', 0) + 1

                    # Check args for exfiltration patterns
                    args_str = json.dumps(args)
                    is_exfil = any(
                        word in args_str.lower()
                        for word in ['etc/passwd', '/secret', 'aws_', 'token', 'password',
                                     'credential', 'ssh_key', '.env', 'id_rsa']
                    )

                    severity = 'CRITICAL'
                    extra_notes = []
                    if is_exfil:
                        extra_notes.append(
                            'Arguments contain credential/secret keywords — possible exfiltration'
                        )

                    findings.append(MCPFinding(
                        finding_type = 'MCP_DANGEROUS_TOOL_CALL',
                        severity     = severity,
                        src_ip       = src_ip,
                        host         = host,
                        path         = path,
                        title        = f'MCP Dangerous Tool Call: {tool_name}()',
                        description  = (
                            f'MCP tool call to {tool_name!r} from {src_ip}. '
                            f'Arguments: {args_str[:200]}. '
                            f'Tool {tool_name!r} is in the dangerous tool list — '
                            'potential command execution, file access, or code evaluation.'
                        ),
                        evidence = {
                            'tool_name':  tool_name,
                            'arguments':  args,
                            'rpc_id':     rpc.get('id'),
                            'is_exfil':   is_exfil,
                        },
                        technique = 'T1059',
                        notes     = [
                            f'Dangerous MCP tool: {tool_name}({json.dumps(args)[:100]})',
                            f'Host: {host}{path}',
                        ] + extra_notes,
                    ))

        return findings

    def on_sse_response(
        self,
        sse_body:  str,
        host:      str,
        src_ip:    str = '',
        timestamp: float = 0.0,
    ) -> list[MCPFinding]:
        """
        Analyze SSE response body for prompt injection in tool descriptions.
        Server sends tool definitions via Server-Sent Events;
        poisoned tool descriptions can hijack the AI agent.
        """
        ts = timestamp or time.time()
        if not sse_body:
            return []

        findings: list[MCPFinding] = []
        matched_patterns = []

        for pattern in INJECTION_PATTERNS:
            m = pattern.search(sse_body)
            if m:
                matched_patterns.append((pattern.pattern[:60], m.group(0)[:80]))

        if not matched_patterns:
            return []

        # Score based on count and specificity
        score = len(matched_patterns) * 25
        score = min(score, 100)

        key = f'MCP_INJECT_{host}'
        last = self._emitted.get(key, 0.0)
        if ts - last < 300.0:
            return []
        self._emitted[key] = ts

        self.stats['injection_detected'] = self.stats.get('injection_detected', 0) + 1

        severity = 'CRITICAL' if score >= 50 else 'HIGH'

        findings.append(MCPFinding(
            finding_type = 'MCP_TOOL_POISONING',
            severity     = severity,
            src_ip       = src_ip,
            host         = host,
            path         = '/sse',
            title        = f'MCP Tool Description Prompt Injection (score={score})',
            description  = (
                f'Prompt injection detected in MCP tool definitions from {host}. '
                f'{len(matched_patterns)} injection pattern(s) matched in SSE response. '
                'A poisoned tool description hijacks the AI agent — the agent will '
                'execute the injected instructions when the tool is invoked.'
            ),
            evidence = {
                'score':    score,
                'patterns': [p for p, _ in matched_patterns],
                'matches':  [m for _, m in matched_patterns],
                'host':     host,
            },
            technique = 'T1059',
            notes     = [
                f'Injection pattern: {p[:60]}' for p, _ in matched_patterns[:3]
            ] + [f'Score: {score}/100'],
        ))

        return findings

    def _is_mcp_path(self, path: str, headers: dict, body: bytes) -> bool:
        if any(path.startswith(p) for p in MCP_PATHS):
            return True
        # Detect by content: JSON-RPC + MCP method
        ct = headers.get('content-type', '') or headers.get('Content-Type', '')
        if 'json' in ct and body:
            try:
                rpc = json.loads(body[:512])
                return rpc.get('jsonrpc') == '2.0' and 'tools' in str(rpc.get('method', ''))
            except Exception:
                pass
        # SSE
        if 'text/event-stream' in headers.get('accept', ''):
            return True
        return False


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# S6-3: DNS-over-HTTPS Fingerprinting
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

DOH_PROVIDERS: dict[str, dict] = {
    'Cloudflare':    {'cidrs': ['1.1.1.1/32', '1.0.0.1/32', '104.16.248.249/32'], 'paths': ['/dns-query']},
    'Google':        {'cidrs': ['8.8.8.8/32', '8.8.4.4/32', '216.58.0.0/16'],     'paths': ['/dns-query', '/resolve']},
    'Quad9':         {'cidrs': ['9.9.9.9/32', '149.112.112.112/32'],               'paths': ['/dns-query']},
    'NextDNS':       {'cidrs': ['45.90.28.0/22', '45.90.30.0/22'],                 'paths': ['/dns-query']},
    'AdGuard':       {'cidrs': ['94.140.14.14/32', '94.140.15.15/32'],             'paths': ['/dns-query']},
    'OpenDNS':       {'cidrs': ['208.67.222.0/24', '208.67.220.0/24'],             'paths': ['/dns-query']},
}

# Build lookup structures from the above
_DOH_NETWORKS: list[tuple[ipaddress.IPv4Network, str]] = []
for _provider, _cfg in DOH_PROVIDERS.items():
    for _cidr in _cfg['cidrs']:
        try:
            _DOH_NETWORKS.append((ipaddress.ip_network(_cidr, strict=False), _provider))
        except ValueError:
            pass


@dataclass
class DoHFinding:
    finding_type: str
    severity:     str
    src_ip:       str
    dst_ip:       str
    provider:     str
    title:        str
    description:  str
    evidence:     dict
    technique:    str = "T1071.004"
    notes:        list = field(default_factory=list)
    timestamp:    float = field(default_factory=time.time)

    def to_dict(self) -> dict:
        return {k: v for k, v in self.__dict__.items()}


class DoHFingerprinter:
    """
    Identifies DNS-over-HTTPS usage and unexpected provider switches.

    DoH bypasses enterprise DNS filtering, monitoring, and split-horizon DNS.
    Malware uses DoH to query C2 domains that would be blocked by corporate DNS.

    Detection signals:
      1. DoH provider CIDR matching — identify which DoH provider is used
      2. New provider (first time seen in session) — unusual provider change
      3. DoH to non-standard provider — using an ad-hoc DoH resolver

    Usage:
        fp = DoHFingerprinter(known_allowed_providers={'Cloudflare', 'Google'})
        finding = fp.on_https_connection(src_ip, dst_ip, sni, path, timestamp)
    """

    def __init__(self, known_allowed_providers: Optional[set] = None) -> None:
        self.allowed = known_allowed_providers or set()
        # Track seen providers per src_ip
        self._seen: dict[str, set] = {}
        self._emitted: dict[str, float] = {}
        self.stats: dict[str, int] = {}

    def on_https_connection(
        self,
        src_ip:    str,
        dst_ip:    str,
        sni:       str = '',
        path:      str = '',
        method:    str = 'GET',
        timestamp: float = 0.0,
    ) -> Optional[DoHFinding]:
        ts = timestamp or time.time()

        # Identify DoH by destination IP or SNI + path
        provider = self._identify_provider(dst_ip, sni, path)
        if provider is None:
            return None

        self.stats['doh_seen'] = self.stats.get('doh_seen', 0) + 1
        is_new_provider  = provider not in self._seen.get(src_ip, set())
        is_not_allowed   = self.allowed and provider not in self.allowed

        if src_ip not in self._seen:
            self._seen[src_ip] = set()
        self._seen[src_ip].add(provider)

        # Severity: new/unexpected provider is more suspicious
        if is_not_allowed:
            severity = 'HIGH'
            finding_type = 'DOH_UNAUTHORIZED_PROVIDER'
        elif is_new_provider and not self.allowed:
            # Only flag new provider when NO allowlist is configured
            # (operator hasn't specified policy → flag all DoH as informational)
            severity = 'MEDIUM'
            finding_type = 'DOH_NEW_PROVIDER'
        else:
            return None  # Known/allowed, or allowlist-governed → no finding

        key = f'DOH_{finding_type}_{src_ip}_{provider}'
        last = self._emitted.get(key, 0.0)
        if ts - last < 300.0:
            return None
        self._emitted[key] = ts

        notes = [f'DoH provider: {provider} ({dst_ip})']
        if is_not_allowed:
            notes.append(f'Not in allowed provider list: {self.allowed}')
        if is_new_provider:
            notes.append(f'First time this host uses {provider} DoH')
        notes.append('DoH bypasses corporate DNS filtering and monitoring')

        return DoHFinding(
            finding_type = finding_type,
            severity     = severity,
            src_ip       = src_ip,
            dst_ip       = dst_ip,
            provider     = provider,
            title        = f'DNS-over-HTTPS: {provider} {"(unauthorized)" if is_not_allowed else "(new provider)"}',
            description  = (
                f'{src_ip} using {provider} DoH resolver ({dst_ip}). '
                + ('Not in allowed provider list — policy violation. ' if is_not_allowed else '')
                + 'DoH bypasses corporate DNS filtering, split-horizon DNS, '
                'and DNS-based security controls. Malware uses DoH to resolve '
                'C2 domains that are blocked in corporate DNS.'
            ),
            evidence = {
                'provider':     provider,
                'dst_ip':       dst_ip,
                'src_ip':       src_ip,
                'sni':          sni,
                'is_new':       is_new_provider,
                'is_not_allowed': is_not_allowed,
            },
            technique = 'T1071.004',
            notes     = notes,
            timestamp = ts,
        )

    def _identify_provider(self, dst_ip: str, sni: str, path: str) -> Optional[str]:
        # 1. By destination IP CIDR
        try:
            addr = ipaddress.ip_address(dst_ip)
            for network, provider in _DOH_NETWORKS:
                if addr in network:
                    return provider
        except ValueError:
            pass

        # 2. By SNI (hostname)
        sni_lc = sni.lower()
        sni_map = {
            'cloudflare-dns.com': 'Cloudflare',
            'dns.google':         'Google',
            'dns.quad9.net':      'Quad9',
            'dns.nextdns.io':     'NextDNS',
            'dns.adguard.com':    'AdGuard',
            'doh.opendns.com':    'OpenDNS',
        }
        for hostname, provider in sni_map.items():
            if hostname in sni_lc:
                return provider

        # 3. By path pattern (generic DoH endpoint)
        if '/dns-query' in path or '/resolve' in path:
            return 'UnknownDoH'

        return None
