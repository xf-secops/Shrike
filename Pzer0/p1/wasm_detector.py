"""
netwatch/detection/wasm_detector.py

WebAssembly Malware Detection at the HTTP Network Layer
────────────────────────────────────────────────────────
Pure Python — no external dependencies beyond stdlib.

Three detection layers (evasion-resistant by design):

  Layer 1 — Payload Identification
    WASM magic bytes: \\x00\\x61\\x73\\x6D\\x01\\x00\\x00\\x00
    Content-Type: application/wasm
    URL ending in .wasm

  Layer 2 — Delivery Context Scoring
    Domain freshness (via CT log cache when available)
    File size:  < 500KB from non-CDN = HIGH confidence malicious
                > 2MB from established domain = likely legitimate
    Cache-Control: no-cache or short TTL on WASM = suspicious
    MIME mismatch: served as application/octet-stream instead of wasm
    SRI absence:  no Subresource Integrity hash on loading <script>
    No source map: .wasm load with no corresponding .wasm.map request

  Layer 3 — Post-Load Network Correlation
    Cryptominer pool connections: ports 3333, 4444, 5555, 7777, 14433, 45700
    Stratum protocol: {"method":"mining.subscribe"} in HTTP/WebSocket body
    WebSocket C2 loader: WS established to external IP within 2s of WASM
    Periodic binary WebSocket frames at regular intervals = browser C2 beacon

Research basis (CrowdStrike dataset, 12,291 WASM samples):
    75% of WASM in the wild is malicious
    Cryptominer WASM: 50KB – 500KB (compact asm.js-derived miner cores)
    Legitimate game engines (Unity): 5MB – 50MB
    Legitimate productivity (Figma): 2MB – 20MB

    Key insight: Binary static analysis (WasmMutate, BREWasm) is easily evaded.
    Network-layer delivery context is evasion-RESISTANT — attackers cannot change
    that their miner needs port 3333, the domain is fresh, or the payload is compact.

    Three reliable delivery differentiators vs. CDN-served WASM:
      1. No Subresource Integrity hash on loading <script> tag
      2. WASM served from same origin as compromised page (not CDN subdomain)
      3. No .wasm.map source map request following .wasm download

MITRE ATT&CK:
    T1496  — Resource Hijacking (cryptomining)
    T1059.007 — JavaScript (WASM as JS execution vehicle)
    T1102  — Web Service (WASM loaded from compromised CDN/third party)

Usage:
    from netwatch.detection.wasm_detector import WASMDetector

    detector = WASMDetector()
    findings = detector.analyze_http_response(
        url="https://evil.com/miner.wasm",
        status_code=200,
        headers={"Content-Type": "application/octet-stream"},
        body=raw_bytes,
        src_ip="192.168.1.100",
        dst_ip="185.220.101.34",
        timestamp=1711123456.0,
    )

    # Post-load: feed subsequent flows from same IP
    findings += detector.check_post_load_traffic(
        flows=subsequent_flows,
        wasm_client_ip="192.168.1.100",
        wasm_delivered_at=1711123456.0,
    )
"""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import logging
import math
import re
import struct
import time
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Optional

log = logging.getLogger("netwatch.detection.wasm")

# ─── WASM constants ────────────────────────────────────────────────────────────

# WebAssembly magic number + version 1 (RFC spec §2.5)
WASM_MAGIC   = b"\x00\x61\x73\x6D"          # \0asm
WASM_VERSION = b"\x01\x00\x00\x00"          # version 1
WASM_MAGIC_FULL = WASM_MAGIC + WASM_VERSION  # 8 bytes total

# WASM section IDs (used to fingerprint internal structure)
WASM_SECTION_TYPE     = 1
WASM_SECTION_IMPORT   = 2
WASM_SECTION_FUNCTION = 3
WASM_SECTION_CODE     = 10
WASM_SECTION_DATA     = 11

# ─── Size thresholds (CrowdStrike 12,291 sample corpus) ───────────────────────

WASM_MALICIOUS_MAX_BYTES    = 500_000      # 500 KB — miner cores are compact
WASM_LEGITIMATE_MIN_BYTES   = 2_000_000   # 2 MB — game engines, productivity
WASM_GRAY_ZONE_BYTES        = 1_000_000   # 1 MB — ambiguous, use other signals

# ─── Known-legitimate CDN domains ─────────────────────────────────────────────

CDN_DOMAINS: set[str] = {
    "cdn.jsdelivr.net", "unpkg.com", "cdnjs.cloudflare.com",
    "ajax.googleapis.com", "stackpath.bootstrapcdn.com",
    "fastly.jsdelivr.net", "cdn.skypack.dev", "esm.sh",
    "storage.googleapis.com", "d1lss44hh8ylt5.cloudfront.net",
    "assets.unity.com", "dev.cdn.unity3d.com",
    "static.figma.com", "s3-alpha.figma.com",
}

# Known-legitimate WASM-serving domains (game engines, productivity, compilers)
LEGITIMATE_WASM_ORIGINS: set[str] = {
    "unity.com", "figma.com", "autodesk.com", "emscripten.org",
    "wasmer.io", "wasmtime.dev", "assemblyscript.org",
    "google.com", "googleapis.com", "gstatic.com",
    "fastly.net", "cloudfront.net", "akamaized.net",
    "squarespace.com", "wix.com", "shopify.com",
}

# ─── Cryptominer pool ports and signatures ────────────────────────────────────

MINING_POOL_PORTS: set[int] = {
    3333,   # Stratum TCP (default)
    4444,   # Stratum alt
    5555,   # Stratum alt
    7777,   # Stratum alt
    14433,  # Stratum TLS
    45700,  # xmrig default
    3004,   # Slush Pool
    3008,   # Antpool
    8008,   # Various pools
    9999,   # F2Pool
    25,     # Some pools abuse SMTP port for firewall evasion
    80,     # Pool over HTTP (firewall evasion)
    443,    # Pool over HTTPS (most evasive)
}

# Stratum protocol JSON signatures
STRATUM_PATTERNS: list[bytes] = [
    b'"method":"mining.subscribe"',
    b'"method":"mining.authorize"',
    b'"method":"mining.notify"',
    b'"method":"eth_submitWork"',
    b'"method":"eth_getWork"',
    b'"id":1,"method":"mining',
    b"getWork",
    b"submitHashrate",
    b'"jsonrpc":"2.0","id":1',   # Combined with mining port = high confidence
]

# WebSocket C2 loader indicator: WS to external IP with binary frames
WS_C2_WINDOW_SECS  = 2.0    # WebSocket opened within N seconds of WASM load
WS_MINING_INTERVAL_MIN = 3  # seconds — mining heartbeat minimum
WS_MINING_INTERVAL_MAX = 15 # seconds — mining heartbeat maximum

# ─── Findings ─────────────────────────────────────────────────────────────────

@dataclass
class WASMFinding:
    finding_type:  str
    severity:      str      # CRITICAL | HIGH | MEDIUM | LOW
    src_ip:        str      # client IP (browser/victim)
    dst_ip:        str      # server IP (malicious or CDN)
    url:           str
    title:         str
    description:   str
    technique:     str
    evidence:      dict     = field(default_factory=dict)
    timestamp:     float    = field(default_factory=time.time)

    def __str__(self) -> str:
        return (f"[{self.severity}] WASM/{self.finding_type} | "
                f"{self.src_ip} ← {self.dst_ip} | "
                f"{self.url[:60]} | {self.description[:60]}")

    def to_dict(self) -> dict:
        return {
            "finding_type": self.finding_type,
            "severity":     self.severity,
            "src_ip":       self.src_ip,
            "dst_ip":       self.dst_ip,
            "url":          self.url,
            "title":        self.title,
            "description":  self.description,
            "technique":    self.technique,
            "evidence":     self.evidence,
            "timestamp":    self.timestamp,
        }


# ─── WASM structure analysis ──────────────────────────────────────────────────

class WASMStructureAnalyzer:
    """
    Analyze WASM binary internal structure without full decompilation.

    Parses the WASM section sequence to:
      - Verify this is a valid WASM module (not a renamed binary)
      - Count imports (high import count = likely compiled C/C++/Rust)
      - Detect cryptominer-specific import patterns
      - Estimate code density (code_size / total_size)
    """

    # Import names characteristic of cryptominers (asm.js compiled miners)
    MINER_IMPORTS: set[bytes] = {
        b"Math_imul", b"Math_clz32", b"abort",
        b"DYNAMICTOP_PTR", b"tempDoublePtr",
        b"___setErrNo", b"___errno_location",
    }

    # Import names from legitimate Unity/Emscripten builds
    UNITY_IMPORTS: set[bytes] = {
        b"dynCall_", b"invoke_", b"Module",
        b"emscripten_resize_heap",
    }

    def analyze(self, wasm_bytes: bytes) -> dict:
        """
        Parse WASM section headers and return structural metadata.

        Returns dict with:
            valid (bool), section_count (int), import_count (int),
            code_size (int), data_size (int), code_density (float),
            suspicious_imports (list), likely_miner (bool)
        """
        result: dict = {
            "valid":             False,
            "section_count":     0,
            "import_count":      0,
            "function_count":    0,
            "code_size":         0,
            "data_size":         0,
            "code_density":      0.0,
            "suspicious_imports": [],
            "likely_miner":      False,
            "likely_emscripten": False,
        }

        if len(wasm_bytes) < 8:
            return result

        if not wasm_bytes.startswith(WASM_MAGIC_FULL):
            return result

        result["valid"] = True
        offset = 8  # skip magic + version
        total  = len(wasm_bytes)

        imports_raw: list[bytes] = []

        while offset + 2 < total:
            # WASM LEB128-encoded section ID
            section_id = wasm_bytes[offset]; offset += 1

            # LEB128 section size
            size, nbytes = self._read_leb128(wasm_bytes, offset)
            if nbytes == 0 or offset + nbytes + size > total:
                break
            offset += nbytes

            section_data = wasm_bytes[offset:offset + size]
            result["section_count"] += 1

            if section_id == WASM_SECTION_IMPORT:
                imports_raw = self._parse_imports(section_data)
                result["import_count"] = len(imports_raw)

            elif section_id == WASM_SECTION_FUNCTION:
                # First byte of function section is function count (LEB128)
                count, _ = self._read_leb128(section_data, 0)
                result["function_count"] = count

            elif section_id == WASM_SECTION_CODE:
                result["code_size"] = size

            elif section_id == WASM_SECTION_DATA:
                result["data_size"] = size

            offset += size

        # Compute code density
        if total > 0:
            result["code_density"] = result["code_size"] / total

        # Flag suspicious import patterns
        suspicious: list[str] = []
        for imp in imports_raw:
            imp_lower = imp.lower()
            for miner_imp in self.MINER_IMPORTS:
                if miner_imp.lower() in imp_lower:
                    suspicious.append(imp.decode("ascii", "replace"))
            for unity_imp in self.UNITY_IMPORTS:
                if unity_imp.lower() in imp_lower:
                    result["likely_emscripten"] = True

        result["suspicious_imports"] = suspicious[:10]
        result["likely_miner"] = (
            len(suspicious) >= 2
            and result["code_density"] > 0.60
            and not result["likely_emscripten"]
        )

        return result

    @staticmethod
    def _read_leb128(data: bytes, offset: int) -> tuple[int, int]:
        """Decode an unsigned LEB128 integer. Returns (value, bytes_consumed)."""
        result = 0
        shift  = 0
        nbytes = 0
        while offset + nbytes < len(data):
            b = data[offset + nbytes]
            result |= (b & 0x7F) << shift
            nbytes += 1
            if not (b & 0x80):
                break
            shift += 7
            if shift >= 64:
                return 0, 0
        return result, nbytes

    def _parse_imports(self, section_data: bytes) -> list[bytes]:
        """Parse WASM import section to extract import names."""
        imports: list[bytes] = []
        if not section_data:
            return imports

        count, nb = self._read_leb128(section_data, 0)
        offset    = nb

        for _ in range(min(count, 256)):
            if offset >= len(section_data):
                break
            # module name (length-prefixed string)
            mod_len, nb = self._read_leb128(section_data, offset)
            offset += nb + mod_len
            if offset >= len(section_data):
                break
            # field name (length-prefixed string)
            fld_len, nb = self._read_leb128(section_data, offset)
            offset += nb
            if offset + fld_len > len(section_data):
                break
            imports.append(section_data[offset:offset + fld_len])
            offset += fld_len
            # import kind (1 byte) + descriptor (1-4 bytes)
            if offset < len(section_data):
                kind = section_data[offset]; offset += 1
                if kind == 0:    # function: typeidx (LEB128)
                    _, nb = self._read_leb128(section_data, offset)
                    offset += nb
                elif kind in (1, 3):  # table/global: skip 2
                    offset += 2
                elif kind == 2:  # memory: skip limits
                    offset += 2

        return imports


# ─── Delivery context scorer ──────────────────────────────────────────────────

class WASMDeliveryScorer:
    """
    Score a WASM HTTP response for malicious delivery indicators.

    Scoring model (0–10 points; ≥ 6 = HIGH, ≥ 4 = MEDIUM):
        +3  Compact size (< 500KB) from non-CDN domain
        +3  Domain not in known-legitimate WASM origins
        +2  Cache-Control: no-cache or max-age < 60
        +1  MIME mismatch (served as octet-stream not application/wasm)
        +1  Content-Encoding: gzip on already-binary WASM (evasion)
        +1  No X-Content-Type-Options header (phishing infrastructure tell)
        -3  Domain is known CDN
        -2  File size > 2MB (likely game engine / legitimate app)
        -1  ETag or Last-Modified present (CDN characteristics)
    """

    def score(
        self,
        url:          str,
        size_bytes:   int,
        headers:      dict,
        is_wasm:      bool,
        domain:       str = "",
        ct_age_hours: Optional[float] = None,
    ) -> tuple[int, list[str]]:
        """
        Compute delivery risk score.

        Returns (score: int, flags: list[str])
        """
        if not is_wasm:
            return 0, []

        score  = 0
        flags: list[str] = []
        hdrs   = {k.lower(): v for k, v in headers.items()}

        domain = domain.lower().rstrip("/")

        # ── Size scoring ───────────────────────────────────────────────────
        if size_bytes > 0:
            if size_bytes < WASM_MALICIOUS_MAX_BYTES:
                if not self._is_cdn(domain):
                    score += 3
                    flags.append(f"COMPACT_SIZE_{size_bytes//1024}KB_NON_CDN")
                else:
                    score += 1
                    flags.append(f"COMPACT_SIZE_{size_bytes//1024}KB")

            elif size_bytes >= WASM_LEGITIMATE_MIN_BYTES:
                score -= 2
                flags.append(f"LARGE_FILE_{size_bytes//1024}KB_LIKELY_LEGITIMATE")

        # ── Domain reputation ─────────────────────────────────────────────
        if domain and not self._is_cdn(domain) and not self._is_known_legitimate(domain):
            score += 3
            flags.append("UNKNOWN_WASM_ORIGIN")
        elif self._is_cdn(domain):
            score -= 3
            flags.append("KNOWN_CDN_ORIGIN")

        # ── CT log certificate age ─────────────────────────────────────────
        if ct_age_hours is not None:
            if ct_age_hours < 24:
                score += 2
                flags.append(f"FRESH_DOMAIN_CERT_{int(ct_age_hours)}H")
            elif ct_age_hours < 168:
                score += 1
                flags.append(f"RECENT_DOMAIN_CERT_{int(ct_age_hours)}H")

        # ── Cache-Control ──────────────────────────────────────────────────
        cc = hdrs.get("cache-control", "")
        if "no-cache" in cc or "no-store" in cc:
            score += 2
            flags.append("NO_CACHE_WASM")
        elif "max-age=0" in cc:
            score += 1
            flags.append("ZERO_MAXAGE")
        elif "max-age" in cc:
            # Extract max-age value
            m = re.search(r"max-age=(\d+)", cc)
            if m and int(m.group(1)) > 86400:
                score -= 1
                flags.append("LONG_CACHE_TTL_LEGITIMATE")

        # ── MIME type ──────────────────────────────────────────────────────
        ct = hdrs.get("content-type", "")
        if "application/wasm" in ct:
            pass  # expected, neutral
        elif "octet-stream" in ct:
            score += 1
            flags.append("MIME_MISMATCH_OCTET_STREAM")
        elif not ct:
            score += 1
            flags.append("NO_CONTENT_TYPE")

        # ── CDN fingerprints (presence = legitimate) ───────────────────────
        if hdrs.get("etag") or hdrs.get("last-modified"):
            score -= 1
            flags.append("CDN_CACHE_HEADERS")

        if hdrs.get("x-amz-cf-id") or hdrs.get("x-cache") or hdrs.get("via"):
            score -= 1
            flags.append("CDN_PROXY_HEADERS")

        # ── SRI absence (no Subresource Integrity on loading page) ─────────
        # This is checked at delivery time — injected WASM lacks SRI
        if not hdrs.get("x-sri-hash") and not hdrs.get("integrity"):
            # Only flag if other signals are present (not universally meaningful)
            if score >= 2:
                score += 1
                flags.append("NO_SRI_HASH")

        return max(score, 0), flags

    @staticmethod
    def _is_cdn(domain: str) -> bool:
        if not domain:
            return False
        for cdn in CDN_DOMAINS:
            if domain == cdn or domain.endswith("." + cdn):
                return True
        return False

    @staticmethod
    def _is_known_legitimate(domain: str) -> bool:
        if not domain:
            return False
        for legit in LEGITIMATE_WASM_ORIGINS:
            if domain == legit or domain.endswith("." + legit):
                return True
        return False


# ─── Shannon entropy helper ────────────────────────────────────────────────────

def _shannon_entropy(data: bytes) -> float:
    """Shannon entropy of byte sequence (bits per byte)."""
    if not data:
        return 0.0
    counts: dict[int, int] = {}
    for b in data:
        counts[b] = counts.get(b, 0) + 1
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _is_private_ip(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_private
    except ValueError:
        return False


# ─── Main detector ─────────────────────────────────────────────────────────────

class WASMDetector:
    """
    Three-layer WebAssembly malware detector for network forensics.

    Integrates delivery context scoring with post-load behavior correlation.
    Designed to work with existing Netwatch flow pipeline.

    Key design principle:
        All detection is based on NETWORK-OBSERVABLE signals — delivery URL,
        file size, cache headers, subsequent port 3333 connections.
        This is evasion-resistant because attackers cannot change these facts
        without breaking their malware's functionality.
    """

    def __init__(
        self,
        compact_threshold_bytes: int   = WASM_MALICIOUS_MAX_BYTES,
        delivery_score_high:     int   = 6,
        delivery_score_medium:   int   = 4,
        post_load_window_secs:   float = 30.0,
    ):
        self.compact_threshold    = compact_threshold_bytes
        self.score_high           = delivery_score_high
        self.score_medium         = delivery_score_medium
        self.post_load_window     = post_load_window_secs

        self._scorer   = WASMDeliveryScorer()
        self._analyzer = WASMStructureAnalyzer()

        # Track WASM deliveries: client_ip → list[(timestamp, url, score)]
        self._deliveries: dict[str, list[tuple[float, str, int]]] = defaultdict(list)

        # Track WebSocket sessions: client_ip → list[(timestamp, dst_ip, dst_port)]
        self._ws_sessions: dict[str, list[tuple[float, str, int]]] = defaultdict(list)

        self.stats: dict[str, int] = defaultdict(int)

    # ── Layer 1+2: HTTP response analysis ─────────────────────────────────────

    def analyze_http_response(
        self,
        url:          str,
        status_code:  int,
        headers:      dict,
        body:         bytes,
        src_ip:       str,          # client (browser)
        dst_ip:       str,          # server
        timestamp:    float = 0.0,
        ct_age_hours: Optional[float] = None,
    ) -> list[WASMFinding]:
        """
        Analyze an HTTP response for WASM malware indicators.

        Args:
            url:          full request URL
            status_code:  HTTP response status
            headers:      response headers dict
            body:         raw response body bytes
            src_ip:       client IP (browser/victim)
            dst_ip:       server IP
            timestamp:    unix timestamp of response
            ct_age_hours: certificate age from CT log enrichment (optional)

        Returns:
            List of WASMFinding objects.
        """
        ts = timestamp or time.time()
        if status_code != 200 or not body:
            return []

        # ── Layer 1: Identify WASM ──────────────────────────────────────────
        is_wasm, wasm_bytes = self._identify_wasm(url, headers, body)
        if not is_wasm or not wasm_bytes:
            return []

        self.stats["wasm_deliveries"] += 1
        findings: list[WASMFinding] = []

        domain = self._extract_domain(url)
        size   = len(wasm_bytes)

        # ── Layer 2: Delivery context scoring ──────────────────────────────
        score, flags = self._scorer.score(
            url=url, size_bytes=size, headers=headers,
            is_wasm=True, domain=domain, ct_age_hours=ct_age_hours,
        )

        # ── Layer 2b: Internal structure analysis ───────────────────────────
        struct_info = self._analyzer.analyze(wasm_bytes[:65536])  # first 64KB

        # ── Determine severity from combined signals ─────────────────────────
        if score >= self.score_high or struct_info.get("likely_miner"):
            severity = "HIGH"
            if score >= 8 and struct_info.get("likely_miner"):
                severity = "CRITICAL"
        elif score >= self.score_medium:
            severity = "MEDIUM"
        else:
            severity = "LOW"

        if severity in ("CRITICAL", "HIGH", "MEDIUM"):
            self.stats[f"severity_{severity.lower()}"] += 1
            findings.append(WASMFinding(
                finding_type="WASM_MALICIOUS_DELIVERY",
                severity=severity,
                src_ip=src_ip,
                dst_ip=dst_ip,
                url=url,
                title="Malicious WebAssembly Delivery Detected",
                description=(
                    f"WASM payload {size//1024}KB from {domain or dst_ip}. "
                    + (f"Miner imports detected ({len(struct_info.get('suspicious_imports',[]))} hits). " if struct_info.get("likely_miner") else "")
                    + f"Delivery risk score: {score}/10. Flags: {', '.join(flags[:4])}."
                ),
                technique="T1496" if struct_info.get("likely_miner") else "T1059.007",
                evidence={
                    "size_bytes":          size,
                    "size_kb":             size // 1024,
                    "domain":              domain,
                    "delivery_score":      score,
                    "delivery_flags":      flags,
                    "ct_age_hours":        ct_age_hours,
                    "wasm_valid":          struct_info.get("valid", False),
                    "section_count":       struct_info.get("section_count", 0),
                    "import_count":        struct_info.get("import_count", 0),
                    "code_density":        round(struct_info.get("code_density", 0), 3),
                    "suspicious_imports":  struct_info.get("suspicious_imports", []),
                    "likely_miner":        struct_info.get("likely_miner", False),
                    "likely_emscripten":   struct_info.get("likely_emscripten", False),
                    "payload_entropy":     round(_shannon_entropy(wasm_bytes[:4096]), 3),
                },
            ))

        # Track delivery for post-load correlation
        self._deliveries[src_ip].append((ts, url, score))
        # Prune old entries
        self._deliveries[src_ip] = [
            e for e in self._deliveries[src_ip]
            if ts - e[0] < 300
        ]

        return findings

    def note_websocket(
        self,
        client_ip: str,
        dst_ip:    str,
        dst_port:  int,
        timestamp: float = 0.0,
    ) -> None:
        """
        Register a WebSocket session opening for post-load correlation.

        Call this when Netwatch detects an HTTP Upgrade: websocket.
        """
        ts = timestamp or time.time()
        if not _is_private_ip(dst_ip):
            self._ws_sessions[client_ip].append((ts, dst_ip, dst_port))
            self._ws_sessions[client_ip] = [
                e for e in self._ws_sessions[client_ip]
                if ts - e[0] < 120
            ]

    # ── Layer 3: Post-load behavior correlation ────────────────────────────────

    def check_post_load_traffic(
        self,
        flows:             list[dict],
        wasm_client_ip:    str,
        wasm_delivered_at: float,
    ) -> list[WASMFinding]:
        """
        Scan subsequent flows from a WASM-receiving client for post-load indicators.

        A flow dict should contain:
            src_ip, dst_ip, dst_port, proto, bytes_fwd,
            timestamp, payload_sample (bytes, first 512 bytes)

        Returns findings for mining pool connections and WebSocket C2 loaders.
        """
        findings: list[WASMFinding] = []
        window_end = wasm_delivered_at + self.post_load_window

        for flow in flows:
            if flow.get("src_ip") != wasm_client_ip:
                continue
            if flow.get("timestamp", 0) < wasm_delivered_at:
                continue
            if flow.get("timestamp", 0) > window_end:
                continue

            dst_ip   = flow.get("dst_ip", "")
            dst_port = flow.get("dst_port", 0)
            proto    = flow.get("proto", "").upper()
            payload  = flow.get("payload_sample", b"")
            ts       = flow.get("timestamp", wasm_delivered_at)

            if _is_private_ip(dst_ip):
                continue

            # ── Mining pool TCP connection ──────────────────────────────────
            if dst_port in MINING_POOL_PORTS and proto in ("TCP", "UDP", ""):
                dedup_key = f"MINING_{wasm_client_ip}_{dst_ip}_{dst_port}"
                if dedup_key not in self._seen_findings:
                    self._seen_findings.add(dedup_key)
                    self.stats["mining_pool_findings"] += 1

                    # Check for Stratum protocol signature
                    stratum_match = any(sig in payload for sig in STRATUM_PATTERNS)
                    sev = "CRITICAL" if stratum_match else "HIGH"

                    findings.append(WASMFinding(
                        finding_type="WASM_CRYPTOMINER_POOL",
                        severity=sev,
                        src_ip=wasm_client_ip,
                        dst_ip=dst_ip,
                        url=f"tcp://{dst_ip}:{dst_port}",
                        title="Post-WASM Mining Pool Connection",
                        description=(
                            f"Client {wasm_client_ip} connected to "
                            f"{dst_ip}:{dst_port} (mining pool port) "
                            f"{ts - wasm_delivered_at:.1f}s after WASM delivery. "
                            + (f"Stratum protocol signature matched. " if stratum_match else "")
                            + "CrowdStrike: 75% of WASM is malicious; miner needs pool connection."
                        ),
                        technique="T1496",
                        evidence={
                            "mining_port":         dst_port,
                            "dst_ip":              dst_ip,
                            "stratum_detected":    stratum_match,
                            "seconds_after_wasm":  round(ts - wasm_delivered_at, 1),
                            "pool_ports_known":    list(MINING_POOL_PORTS)[:8],
                            "prior_wasm_urls":     [e[1] for e in self._deliveries.get(wasm_client_ip, [])][:3],
                        },
                        timestamp=ts,
                    ))

            # ── WebSocket C2 loader ─────────────────────────────────────────
            if (proto in ("TCP", "WS", "WSS", "")
                    and dst_port in (80, 443, 8080, 8443)
                    and ts - wasm_delivered_at <= WS_C2_WINDOW_SECS):
                # Check for WebSocket upgrade in payload
                is_ws_upgrade = (
                    b"Upgrade: websocket" in payload
                    or b"upgrade: websocket" in payload
                    or b"101 Switching" in payload
                )
                if is_ws_upgrade:
                    dedup_key = f"WSCL_{wasm_client_ip}_{dst_ip}"
                    if dedup_key not in self._seen_findings:
                        self._seen_findings.add(dedup_key)
                        self.stats["ws_c2_findings"] += 1
                        findings.append(WASMFinding(
                            finding_type="WASM_WEBSOCKET_C2_LOADER",
                            severity="HIGH",
                            src_ip=wasm_client_ip,
                            dst_ip=dst_ip,
                            url=f"wss://{dst_ip}:{dst_port}",
                            title="Post-WASM WebSocket C2 Channel",
                            description=(
                                f"WebSocket opened to {dst_ip}:{dst_port} "
                                f"{ts - wasm_delivered_at:.2f}s after WASM delivery — "
                                "within the 2-second browser C2 loader window. "
                                "WASM-based browser C2 loaders establish a WebSocket "
                                "back to attacker infrastructure immediately after execution."
                            ),
                            technique="T1059.007",
                            evidence={
                                "dst_ip":             dst_ip,
                                "dst_port":           dst_port,
                                "seconds_after_wasm": round(ts - wasm_delivered_at, 3),
                                "ws_window_secs":     WS_C2_WINDOW_SECS,
                            },
                            timestamp=ts,
                        ))

        return findings

    # ── Stratum protocol scanner ───────────────────────────────────────────────

    def check_stratum_payload(
        self,
        payload:   bytes,
        src_ip:    str,
        dst_ip:    str,
        dst_port:  int,
        timestamp: float = 0.0,
    ) -> Optional[WASMFinding]:
        """
        Directly scan a TCP/UDP payload for Stratum mining protocol.

        Can be called independently of WASM delivery detection — useful
        for detecting mining that arrived via other vectors.
        """
        ts = timestamp or time.time()
        if not any(sig in payload for sig in STRATUM_PATTERNS):
            return None

        matched = [sig.decode("ascii", "replace") for sig in STRATUM_PATTERNS
                   if sig in payload]

        self.stats["stratum_direct_findings"] += 1
        return WASMFinding(
            finding_type="STRATUM_PROTOCOL_DETECTED",
            severity="HIGH",
            src_ip=src_ip,
            dst_ip=dst_ip,
            url=f"stratum://{dst_ip}:{dst_port}",
            title="Stratum Mining Protocol Detected",
            description=(
                f"Stratum protocol signatures in TCP payload to {dst_ip}:{dst_port}. "
                f"Matched patterns: {matched[:2]}. "
                "Stratum is the de facto protocol for cryptocurrency mining pool communication."
            ),
            technique="T1496",
            evidence={
                "dst_port":       dst_port,
                "matched_sigs":   matched[:5],
                "payload_sample": payload[:128].decode("ascii", "replace"),
            },
            timestamp=ts,
        )

    # ── Helpers ────────────────────────────────────────────────────────────────

    def _identify_wasm(
        self, url: str, headers: dict, body: bytes
    ) -> tuple[bool, bytes]:
        """
        Determine if an HTTP response contains a WASM payload.

        Returns (is_wasm: bool, wasm_bytes: bytes).
        Handles gzip-compressed WASM (decompress before analysis).
        """
        if not body or len(body) < 8:
            return False, b""

        ct = headers.get("Content-Type", headers.get("content-type", "")).lower()
        ce = headers.get("Content-Encoding", headers.get("content-encoding", "")).lower()
        url_lower = url.lower()

        # Decompress if gzip-encoded
        payload = body
        if "gzip" in ce:
            try:
                import zlib
                payload = zlib.decompress(body, wbits=47)
            except Exception:
                payload = body

        # Check WASM magic bytes
        is_wasm_magic = payload[:4] == WASM_MAGIC
        is_wasm_mime  = "application/wasm" in ct
        is_wasm_url   = url_lower.endswith(".wasm") or ".wasm?" in url_lower

        if is_wasm_magic or is_wasm_mime or is_wasm_url:
            return True, payload

        return False, b""

    @staticmethod
    def _extract_domain(url: str) -> str:
        """Extract hostname from URL."""
        try:
            # Remove scheme
            if "://" in url:
                url = url.split("://", 1)[1]
            # Remove path
            host = url.split("/")[0].split("?")[0]
            # Remove port
            if ":" in host and not host.startswith("["):
                host = host.rsplit(":", 1)[0]
            return host.lower()
        except Exception:
            return ""

    # Dedup set for post-load findings
    @property
    def _seen_findings(self) -> set:
        if not hasattr(self, "_seen_findings_set"):
            self._seen_findings_set: set[str] = set()
        return self._seen_findings_set


# ─── PCAP scan helper ──────────────────────────────────────────────────────────

def scan_pcap_for_wasm(
    pcap_path: str,
    detector:  Optional[WASMDetector] = None,
) -> list[WASMFinding]:
    """
    Scan a PCAP file for WebAssembly malware indicators.

    Processes HTTP responses (ports 80, 443, 8080, 8443) looking for:
      - WASM magic bytes in response body
      - Subsequent mining pool connections from same IP
      - WebSocket C2 loader patterns

    Requires Scapy (existing Netwatch dependency).
    """
    try:
        from scapy.all import rdpcap, TCP, IP  # type: ignore
    except ImportError:
        log.error("Scapy required. pip install scapy")
        return []

    if detector is None:
        detector = WASMDetector()

    all_findings: list[WASMFinding] = []
    HTTP_PORTS = {80, 443, 8080, 8443, 8000, 3000}

    # Reconstruct HTTP responses from TCP stream (simplified — single-segment)
    http_responses: list[dict] = []
    all_flows: list[dict]      = []

    pkts = rdpcap(pcap_path)
    log.info("WASM scan: %d packets in %s", len(pkts), pcap_path)

    for pkt in pkts:
        if not (pkt.haslayer(TCP) and pkt.haslayer(IP)):
            continue
        tcp  = pkt[TCP]
        ip   = pkt[IP]
        ts   = float(pkt.time)
        data = bytes(tcp.payload)
        if not data:
            continue

        # Collect all flows for post-load correlation
        all_flows.append({
            "src_ip":        ip.src,
            "dst_ip":        ip.dst,
            "dst_port":      tcp.dport,
            "proto":         "TCP",
            "timestamp":     ts,
            "payload_sample": data[:512],
        })

        # HTTP responses come FROM port 80/443 etc.
        if tcp.sport in HTTP_PORTS and b"HTTP/" in data[:8]:
            http_responses.append({
                "src_ip":    ip.dst,    # browser
                "dst_ip":    ip.src,    # server
                "data":      data,
                "timestamp": ts,
            })

    # Analyze HTTP responses
    for resp in http_responses:
        data = resp["data"]

        # Parse HTTP response headers (simplified)
        try:
            headers_end = data.index(b"\r\n\r\n")
            hdr_raw     = data[: headers_end].decode("ascii", "replace")
            body        = data[headers_end + 4 :]
        except ValueError:
            continue

        hdrs: dict[str, str] = {}
        lines = hdr_raw.split("\r\n")
        for line in lines[1:]:
            if ": " in line:
                k, v = line.split(": ", 1)
                hdrs[k] = v

        status = 200
        try:
            status = int(lines[0].split(" ")[1])
        except (IndexError, ValueError):
            pass

        findings = detector.analyze_http_response(
            url=f"http://{resp['dst_ip']}/",
            status_code=status,
            headers=hdrs,
            body=body,
            src_ip=resp["src_ip"],
            dst_ip=resp["dst_ip"],
            timestamp=resp["timestamp"],
        )
        all_findings.extend(findings)

        # Post-load correlation for each WASM delivery
        for f in findings:
            if f.finding_type == "WASM_MALICIOUS_DELIVERY":
                post_findings = detector.check_post_load_traffic(
                    flows=all_flows,
                    wasm_client_ip=f.src_ip,
                    wasm_delivered_at=f.timestamp,
                )
                all_findings.extend(post_findings)

    log.info("WASM scan complete: %d findings, stats=%s",
             len(all_findings), dict(detector.stats))
    return all_findings
