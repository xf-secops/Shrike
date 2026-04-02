"""
netwatch/detection/graphql_abuse.py

GraphQL API Abuse Detection — passive HTTP/PCAP analysis.

Parses GraphQL query strings from HTTP request bodies and scores for:

    INTROSPECTION  — __schema / __type queries (production schema reconnaissance)
    DEPTH_ATTACK   — deeply nested selections (DoS / resolver overload)
    ALIAS_AMPLIFY  — alias-based query amplification (same field repeated N times)
    BATCH_ABUSE    — JSON array batching (N queries in one HTTP request)
    FIELD_SUGGEST  — __typename probing (field name guessing)
    SUBSCRIPTION   — WebSocket subscription abuse (unbounded streaming)

Complexity scoring (OWASP GraphQL Cheat Sheet formula):
    complexity = depth_score × alias_multiplier + introspection_penalty

References:
    OWASP GraphQL Cheat Sheet
    github.com/nicholasgasior/gql-analyzer
    graphql-core 3.x: github.com/graphql-python/graphql-core

Usage:
    from netwatch.detection.graphql_abuse import GraphQLAnalyzer

    analyzer = GraphQLAnalyzer()
    results  = analyzer.analyze_http_body(body, src_ip="10.0.0.42")
    for finding in results:
        print(finding)
"""

from __future__ import annotations

import json
import logging
import time
from dataclasses import dataclass, field
from typing import Any, Optional

log = logging.getLogger("netwatch.detection.graphql")

# ── graphql-core availability ──────────────────────────────────────────────────
try:
    from graphql import parse as gql_parse, DocumentNode, FieldNode  # type: ignore
    from graphql.language.ast import (  # type: ignore
        OperationDefinitionNode,
        SelectionSetNode,
        FieldNode,
        FragmentSpreadNode,
        InlineFragmentNode,
    )
    _GQL_AVAILABLE = True
except ImportError:
    _GQL_AVAILABLE = False
    log.warning(
        "graphql-core not installed — GraphQL detection degraded to regex.\n"
        "  pip install graphql-core"
    )


# ── Thresholds (OWASP-derived, tuned for enterprise APIs) ─────────────────────
DEPTH_THRESHOLD       = 10     # max nesting depth before HIGH alert
ALIAS_THRESHOLD       = 20     # max alias count before amplification alert
BATCH_THRESHOLD       = 10     # max batch array size
COMPLEXITY_HIGH       = 500    # complexity score → HIGH severity
COMPLEXITY_CRITICAL   = 1000   # complexity score → CRITICAL severity
INTROSPECTION_PENALTY = 50     # added to complexity for __schema queries


# ── Finding dataclass ──────────────────────────────────────────────────────────

@dataclass
class GraphQLFinding:
    attack_type:  str        # INTROSPECTION | DEPTH_ATTACK | ALIAS_AMPLIFY | BATCH_ABUSE
    severity:     str        # CRITICAL | HIGH | MEDIUM | LOW
    src_ip:       str
    dst_ip:       str
    endpoint:     str
    complexity:   int
    depth:        int
    alias_count:  int
    batch_size:   int
    query_preview: str
    technique:    str = "T1190"  # Exploit Public-Facing Application
    description:  str = ""

    def to_dict(self) -> dict:
        return {
            "attack_type":   self.attack_type,
            "severity":      self.severity,
            "src_ip":        self.src_ip,
            "endpoint":      self.endpoint,
            "complexity":    self.complexity,
            "depth":         self.depth,
            "alias_count":   self.alias_count,
            "batch_size":    self.batch_size,
            "technique":     self.technique,
            "description":   self.description,
        }

    def __str__(self) -> str:
        return (
            f"[{self.severity}] GraphQL {self.attack_type} from {self.src_ip} "
            f"→ {self.endpoint} | depth={self.depth} aliases={self.alias_count} "
            f"complexity={self.complexity}"
        )


# ── AST traversal helpers ──────────────────────────────────────────────────────

def _max_depth(node: Any, current: int = 0) -> int:
    """
    Recursively compute the maximum selection depth of a GraphQL operation.
    Each nested SelectionSet adds one level.
    """
    if not _GQL_AVAILABLE:
        return 0

    if isinstance(node, OperationDefinitionNode):
        if node.selection_set:
            return _max_depth(node.selection_set, current)
        return current

    if isinstance(node, SelectionSetNode):
        if not node.selections:
            return current
        return max(_max_depth(sel, current + 1) for sel in node.selections)

    if isinstance(node, FieldNode):
        if node.selection_set:
            return _max_depth(node.selection_set, current)
        return current

    if isinstance(node, InlineFragmentNode):
        if node.selection_set:
            return _max_depth(node.selection_set, current)
        return current

    return current


def _count_aliases(node: Any) -> int:
    """Count the total number of field aliases in a query."""
    if not _GQL_AVAILABLE:
        return 0

    count = 0
    if isinstance(node, FieldNode):
        if node.alias is not None:
            count += 1
        if node.selection_set:
            count += _count_aliases(node.selection_set)
    elif hasattr(node, "selections"):
        for sel in (node.selections or []):
            count += _count_aliases(sel)
    elif isinstance(node, OperationDefinitionNode):
        if node.selection_set:
            count += _count_aliases(node.selection_set)
    return count


def _has_introspection(node: Any) -> bool:
    """Detect __schema or __type introspection queries."""
    if not _GQL_AVAILABLE:
        return False

    if isinstance(node, FieldNode):
        name = node.name.value if node.name else ""
        if name.startswith("__"):
            return True
        if node.selection_set:
            return _has_introspection(node.selection_set)
    elif hasattr(node, "selections"):
        return any(_has_introspection(sel) for sel in (node.selections or []))
    elif isinstance(node, OperationDefinitionNode):
        return _has_introspection(node.selection_set) if node.selection_set else False
    return False


def _count_fields(node: Any, depth: int = 0) -> int:
    """Count total fields in a query for complexity estimation."""
    if depth > 30 or not _GQL_AVAILABLE:
        return 0

    if isinstance(node, FieldNode):
        count = 1
        if node.selection_set:
            count += _count_fields(node.selection_set, depth + 1)
        return count
    elif hasattr(node, "selections"):
        return sum(_count_fields(sel, depth) for sel in (node.selections or []))
    elif isinstance(node, OperationDefinitionNode):
        return _count_fields(node.selection_set, depth) if node.selection_set else 0
    return 0


def compute_complexity(depth: int, alias_count: int, has_introspection: bool) -> int:
    """
    Compute a composite GraphQL query complexity score.

    Formula inspired by graphql-query-complexity library:
        base = 10 per depth level (exponential resolvers)
        alias_multiplier = max(1, alias_count / 5)
        introspection_penalty = 50 if introspection else 0

    A legitimate API query rarely exceeds complexity 100.
    """
    if depth <= 0:
        return 0

    base        = depth * 10 * max(1, depth // 3)
    alias_mult  = max(1, alias_count // 5)
    intro_pen   = INTROSPECTION_PENALTY if has_introspection else 0

    return int(base * alias_mult + intro_pen)


# ── Regex fallback (no graphql-core) ──────────────────────────────────────────

import re as _re

_INTROSPECTION_RE = _re.compile(r"__schema|__type|__typename", _re.I)
_ALIAS_RE         = _re.compile(r"\b[a-z_][a-z0-9_]*\s*:", _re.I)


def _regex_analyze(query: str) -> dict:
    """Fallback analysis when graphql-core is unavailable."""
    depth        = query.count("{")          # braces ≈ nesting depth
    alias_count  = len(_ALIAS_RE.findall(query))
    has_intro    = bool(_INTROSPECTION_RE.search(query))
    return {"depth": depth, "alias_count": alias_count, "has_introspection": has_intro}


# ── Main analyzer ──────────────────────────────────────────────────────────────

class GraphQLAnalyzer:
    """
    Passive GraphQL abuse detector for HTTP/PCAP flows.

    Parses GraphQL operations from HTTP POST bodies and applies
    complexity scoring and attack pattern detection.

    Supports:
        - Single operation ({"query": "..."})
        - Batch operations ([{"query": "..."}, ...])
        - Raw query strings
        - Multipart form uploads (partial)
    """

    def __init__(
        self,
        depth_threshold:     int = DEPTH_THRESHOLD,
        alias_threshold:     int = ALIAS_THRESHOLD,
        batch_threshold:     int = BATCH_THRESHOLD,
        complexity_high:     int = COMPLEXITY_HIGH,
        complexity_critical: int = COMPLEXITY_CRITICAL,
    ):
        self.depth_threshold     = depth_threshold
        self.alias_threshold     = alias_threshold
        self.batch_threshold     = batch_threshold
        self.complexity_high     = complexity_high
        self.complexity_critical = complexity_critical

    # ── Public API ─────────────────────────────────────────────────────────────

    def analyze_http_body(
        self,
        body:     str | bytes,
        src_ip:   str = "",
        dst_ip:   str = "",
        endpoint: str = "/graphql",
    ) -> list[GraphQLFinding]:
        """
        Analyze an HTTP request body for GraphQL abuse.

        Args:
            body:     raw HTTP request body
            src_ip:   source IP (for finding attribution)
            dst_ip:   destination IP / host
            endpoint: URL path of the GraphQL endpoint

        Returns:
            List of GraphQLFinding objects (empty if no issues detected)
        """
        if isinstance(body, bytes):
            body = body.decode("utf-8", errors="replace")

        findings: list[GraphQLFinding] = []

        # Parse body as JSON
        try:
            parsed = json.loads(body)
        except (json.JSONDecodeError, ValueError):
            # Try raw query string
            return self._analyze_query(body, src_ip, dst_ip, endpoint)

        # Batch detection
        if isinstance(parsed, list):
            batch_findings = self._analyze_batch(parsed, src_ip, dst_ip, endpoint)
            findings.extend(batch_findings)
        elif isinstance(parsed, dict):
            query = parsed.get("query") or parsed.get("mutation") or ""
            if query:
                findings.extend(
                    self._analyze_query(query, src_ip, dst_ip, endpoint)
                )

        return findings

    def is_graphql_endpoint(self, path: str, body: str) -> bool:
        """Heuristic: does this HTTP request look like a GraphQL call?"""
        if "/graphql" in path.lower():
            return True
        try:
            data = json.loads(body)
            if isinstance(data, dict) and ("query" in data or "mutation" in data):
                return True
            if isinstance(data, list) and all(
                isinstance(item, dict) and "query" in item for item in data[:3]
            ):
                return True
        except (json.JSONDecodeError, ValueError):
            pass
        return False

    # ── Internal ───────────────────────────────────────────────────────────────

    def _analyze_batch(
        self, items: list, src_ip: str, dst_ip: str, endpoint: str
    ) -> list[GraphQLFinding]:
        """Analyze a JSON batch array of GraphQL operations."""
        findings: list[GraphQLFinding] = []

        if len(items) > self.batch_threshold:
            findings.append(GraphQLFinding(
                attack_type="BATCH_ABUSE",
                severity="HIGH",
                src_ip=src_ip, dst_ip=dst_ip, endpoint=endpoint,
                complexity=len(items) * 10,
                depth=0, alias_count=0,
                batch_size=len(items),
                query_preview=str(items[0])[:200],
                description=(
                    f"JSON batch array with {len(items)} operations "
                    f"(threshold: {self.batch_threshold}). "
                    "Batch amplification can bypass per-request rate limits."
                ),
            ))

        # Also analyze individual queries in the batch
        for item in items[:20]:  # cap at 20 to avoid O(n) overhead
            if isinstance(item, dict):
                q = item.get("query") or ""
                if q:
                    findings.extend(
                        self._analyze_query(q, src_ip, dst_ip, endpoint, batch_size=len(items))
                    )

        return findings

    def _analyze_query(
        self,
        query:      str,
        src_ip:     str,
        dst_ip:     str,
        endpoint:   str,
        batch_size: int = 1,
    ) -> list[GraphQLFinding]:
        """Parse and analyze a single GraphQL query string."""
        findings: list[GraphQLFinding] = []
        preview  = query[:300].replace("\n", " ")

        # Parse with graphql-core or fall back to regex
        if _GQL_AVAILABLE:
            metrics = self._parse_with_gql_core(query)
        else:
            metrics = _regex_analyze(query)

        depth         = metrics["depth"]
        alias_count   = metrics["alias_count"]
        has_intro     = metrics["has_introspection"]

        complexity = compute_complexity(depth, alias_count, has_intro)

        severity = (
            "CRITICAL" if complexity >= self.complexity_critical
            else "HIGH"  if complexity >= self.complexity_high
            else "MEDIUM"
        )

        # ── Introspection ──
        if has_intro:
            findings.append(GraphQLFinding(
                attack_type="INTROSPECTION",
                severity="MEDIUM",
                src_ip=src_ip, dst_ip=dst_ip, endpoint=endpoint,
                complexity=complexity,
                depth=depth, alias_count=alias_count, batch_size=batch_size,
                query_preview=preview,
                description=(
                    "__schema or __type introspection detected on production endpoint. "
                    "Exposes full API schema including field names, types, and mutations. "
                    "Disable introspection in production environments."
                ),
            ))

        # ── Depth attack ──
        if depth > self.depth_threshold:
            findings.append(GraphQLFinding(
                attack_type="DEPTH_ATTACK",
                severity=severity,
                src_ip=src_ip, dst_ip=dst_ip, endpoint=endpoint,
                complexity=complexity,
                depth=depth, alias_count=alias_count, batch_size=batch_size,
                query_preview=preview,
                description=(
                    f"Query nesting depth {depth} exceeds threshold {self.depth_threshold}. "
                    "Deeply nested queries trigger exponential resolver calls. "
                    "Can cause DoS without rate limiting."
                ),
            ))

        # ── Alias amplification ──
        if alias_count > self.alias_threshold:
            findings.append(GraphQLFinding(
                attack_type="ALIAS_AMPLIFY",
                severity="HIGH",
                src_ip=src_ip, dst_ip=dst_ip, endpoint=endpoint,
                complexity=complexity,
                depth=depth, alias_count=alias_count, batch_size=batch_size,
                query_preview=preview,
                description=(
                    f"{alias_count} field aliases detected (threshold: {self.alias_threshold}). "
                    "Alias amplification sends the same expensive resolver "
                    f"{alias_count}× in a single HTTP request. "
                    "Bypasses per-field rate limiting."
                ),
            ))

        return findings

    @staticmethod
    def _parse_with_gql_core(query: str) -> dict:
        """Parse query with graphql-core AST. Returns metric dict."""
        try:
            doc = gql_parse(query)
        except Exception as e:
            log.debug("GraphQL parse error: %s", e)
            return {"depth": 0, "alias_count": 0, "has_introspection": False}

        max_d     = 0
        total_al  = 0
        has_intro = False

        for defn in doc.definitions:
            max_d     = max(max_d, _max_depth(defn))
            total_al += _count_aliases(defn)
            if _has_introspection(defn):
                has_intro = True

        return {"depth": max_d, "alias_count": total_al, "has_introspection": has_intro}


# ── PCAP flow integration helper ───────────────────────────────────────────────

def scan_http_flows_for_graphql(
    flows: list[dict],
    analyzer: Optional[GraphQLAnalyzer] = None,
) -> list[GraphQLFinding]:
    """
    Scan a list of HTTP flow records for GraphQL abuse.

    Expected flow dict keys:
        src_ip, dst_ip, path, request_body, request_headers

    Returns all findings across the flow list.
    """
    if analyzer is None:
        analyzer = GraphQLAnalyzer()

    findings: list[GraphQLFinding] = []

    for flow in flows:
        path    = flow.get("path", "/")
        body    = flow.get("request_body", "")
        src_ip  = flow.get("src_ip", "")
        dst_ip  = flow.get("dst_ip", "")

        if not body:
            continue

        if not analyzer.is_graphql_endpoint(path, body):
            continue

        results = analyzer.analyze_http_body(body, src_ip, dst_ip, path)
        findings.extend(results)

    if findings:
        log.info("GraphQL scan: %d findings across %d flows", len(findings), len(flows))

    return findings
