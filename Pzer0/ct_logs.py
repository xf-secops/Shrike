"""
netwatch/enrichment/ct_logs.py

Certificate Transparency Log Correlation.

Two modes:

    Mode 1 — crt.sh API (offline/batch)
        Cross-references TLS certificates extracted from PCAP against
        the crt.sh PostgreSQL CT log database. Flags newly-issued certs,
        self-signed CAs, Let's Encrypt on raw IPs, and typosquatting.
        Rate limit: ~10 req/min unauthenticated (SQLite cache: 24h TTL).

    Mode 2 — Certstream (real-time)
        Subscribes to the Certstream WebSocket feed for live CT log events.
        Matches domains observed in PCAP DNS traffic against newly-issued
        certs, providing early warning of phishing infrastructure preparation.

Usage:
    from netwatch.enrichment.ct_logs import CTLogCorrelator

    # Batch mode (PCAP analysis)
    correlator = CTLogCorrelator()
    result = correlator.enrich_cert(domain="c2hub.net", fingerprint="aa:bb:cc...")
    print(result)

    # Real-time mode (live capture)
    from netwatch.enrichment.ct_logs import CertstreamMonitor
    monitor = CertstreamMonitor(domains_of_interest=["corp.com", "company-name"])
    monitor.start()
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
import sqlite3
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Optional
from urllib.parse import quote_plus

log = logging.getLogger("netwatch.enrichment.ct_logs")

# ── Cache database ─────────────────────────────────────────────────────────────
_CACHE_DIR  = Path(__file__).parent.parent.parent / "data"
_CACHE_PATH = _CACHE_DIR / "ct_cache.db"
_CACHE_TTL  = 86_400          # 24 hours in seconds
_RATE_LIMIT  = 6              # requests per minute to crt.sh


# ── Risk indicators ────────────────────────────────────────────────────────────

LOW_TRUST_CAS = {
    "self-signed",
    "unknown ca",
    "r3",                     # Let's Encrypt (legitimate but fast/cheap)
    "e1", "e2",               # Let's Encrypt ECDSA
    "zerossl",
    "sectigo",
    "dv",
}

SUSPICIOUS_CA_PATTERNS = [
    re.compile(r"let.?s\s*encrypt", re.I),
    re.compile(r"zero\s*ssl", re.I),
]

# Cert age thresholds
CERT_AGE_CRITICAL_HOURS   = 24   # Cert issued < 24h before connection → CRITICAL
CERT_AGE_HIGH_HOURS       = 168  # < 7 days → HIGH


# ── Result dataclass ───────────────────────────────────────────────────────────

@dataclass
class CTResult:
    domain:           str
    cert_cn:          Optional[str]
    cert_sans:        list[str]
    issuer:           Optional[str]
    not_before:       Optional[datetime]
    not_after:        Optional[datetime]
    cert_age_hours:   Optional[float]    # age at time of connection
    ct_entries:       int                # number of CT log entries for domain
    is_fresh:         bool               # cert age < 24h
    risk_flags:       list[str]
    risk_score:       float              # 0.0–1.0
    severity:         str                # CLEAN | LOW | MEDIUM | HIGH | CRITICAL
    source:           str = "crt.sh"
    cached:           bool = False

    def to_dict(self) -> dict:
        return {
            "domain":         self.domain,
            "cert_cn":        self.cert_cn,
            "issuer":         self.issuer,
            "cert_age_hours": round(self.cert_age_hours, 1) if self.cert_age_hours else None,
            "ct_entries":     self.ct_entries,
            "risk_flags":     self.risk_flags,
            "risk_score":     round(self.risk_score, 3),
            "severity":       self.severity,
            "cached":         self.cached,
        }

    def __str__(self) -> str:
        age = f"{self.cert_age_hours:.0f}h" if self.cert_age_hours else "unknown"
        return (
            f"CT({self.domain}) age={age} issuer={self.issuer} "
            f"flags={self.risk_flags} [{self.severity}]"
        )


# ── SQLite cache ───────────────────────────────────────────────────────────────

class _CTCache:
    """Simple SQLite cache for crt.sh API responses."""

    def __init__(self, path: Path = _CACHE_PATH):
        path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(path), check_same_thread=False)
        self._lock = threading.Lock()
        self._create_table()

    def _create_table(self) -> None:
        with self._lock:
            self._conn.execute("""
                CREATE TABLE IF NOT EXISTS ct_cache (
                    domain      TEXT PRIMARY KEY,
                    response    TEXT,
                    cached_at   INTEGER
                )
            """)
            self._conn.commit()

    def get(self, domain: str) -> Optional[list]:
        with self._lock:
            row = self._conn.execute(
                "SELECT response, cached_at FROM ct_cache WHERE domain = ?",
                (domain,)
            ).fetchone()
        if not row:
            return None
        cached_at = row[1]
        if time.time() - cached_at > _CACHE_TTL:
            self.delete(domain)
            return None
        try:
            return json.loads(row[0])
        except json.JSONDecodeError:
            return None

    def set(self, domain: str, data: list) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT OR REPLACE INTO ct_cache (domain, response, cached_at) VALUES (?,?,?)",
                (domain, json.dumps(data), int(time.time()))
            )
            self._conn.commit()

    def delete(self, domain: str) -> None:
        with self._lock:
            self._conn.execute("DELETE FROM ct_cache WHERE domain = ?", (domain,))
            self._conn.commit()


# ── crt.sh API client ──────────────────────────────────────────────────────────

class _CrtShClient:
    """
    Queries the crt.sh Certificate Transparency search API.

    Endpoint: https://crt.sh/?q=<domain>&output=json
    Rate limit: politely capped at _RATE_LIMIT req/min.
    Returns JSON list of certificate records.
    """

    BASE_URL = "https://crt.sh/"

    def __init__(self):
        self._last_request  = 0.0
        self._min_interval  = 60.0 / _RATE_LIMIT   # seconds between requests

    def query_domain(self, domain: str) -> list[dict]:
        """
        Query crt.sh for all CT log entries for a domain.
        Returns list of cert record dicts.
        """
        self._rate_limit()

        try:
            import urllib.request
            url = f"{self.BASE_URL}?q={quote_plus(domain)}&output=json"
            req = urllib.request.Request(
                url,
                headers={"User-Agent": "netwatch/5.0 security-research"}
            )
            with urllib.request.urlopen(req, timeout=10) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                if isinstance(data, list):
                    return data
                return []
        except Exception as e:
            log.debug("crt.sh query failed for %s: %s", domain, e)
            return []

    def _rate_limit(self) -> None:
        elapsed = time.time() - self._last_request
        if elapsed < self._min_interval:
            time.sleep(self._min_interval - elapsed)
        self._last_request = time.time()


# ── Certificate parser ─────────────────────────────────────────────────────────

def _parse_not_before(cert: dict) -> Optional[datetime]:
    """Parse not_before string from crt.sh response."""
    raw = cert.get("not_before") or cert.get("entry_timestamp")
    if not raw:
        return None
    try:
        # crt.sh format: "2026-03-10T08:22:11"
        return datetime.fromisoformat(raw.replace("Z", "+00:00")).replace(tzinfo=timezone.utc)
    except (ValueError, AttributeError):
        return None


def _extract_cn(cert: dict) -> Optional[str]:
    """Extract Common Name from crt.sh name_value field."""
    name_value = cert.get("name_value") or cert.get("common_name") or ""
    # name_value may contain multiple SANs separated by newlines
    names = [n.strip() for n in name_value.split("\n") if n.strip()]
    return names[0] if names else None


def _cert_age_hours(not_before: datetime, connection_time: Optional[datetime] = None) -> float:
    """Return cert age in hours at time of observed connection."""
    reference = connection_time or datetime.now(timezone.utc)
    if not_before.tzinfo is None:
        not_before = not_before.replace(tzinfo=timezone.utc)
    return (reference - not_before).total_seconds() / 3600


# ── Main correlator ────────────────────────────────────────────────────────────

class CTLogCorrelator:
    """
    Cross-references TLS certificates from PCAP against CT logs.

    Enrichment pipeline:
        1. Extract domain from TLS handshake (SNI or cert CN)
        2. Check SQLite cache (24h TTL)
        3. Query crt.sh API if not cached
        4. Analyze cert properties for C2 infrastructure indicators
        5. Return CTResult with risk flags and severity
    """

    def __init__(
        self,
        cache_path: Path = _CACHE_PATH,
        connection_time: Optional[datetime] = None,
    ):
        self._cache   = _CTCache(cache_path)
        self._client  = _CrtShClient()
        self._conn_time = connection_time

    def enrich_cert(
        self,
        domain:      str,
        issuer:      Optional[str] = None,
        fingerprint: Optional[str] = None,
        is_self_signed: bool = False,
    ) -> CTResult:
        """
        Enrich a domain/cert with CT log data and risk scoring.

        Args:
            domain:         domain name from TLS SNI or cert CN
            issuer:         CA name extracted from cert (optional)
            fingerprint:    SHA-256 cert fingerprint (optional, for dedup)
            is_self_signed: True if cert appears self-signed

        Returns:
            CTResult with risk flags and severity
        """
        # Check cache
        cached_data = self._cache.get(domain)
        if cached_data is not None:
            return self._analyze(domain, cached_data, issuer, is_self_signed, cached=True)

        # Query crt.sh
        log.debug("crt.sh lookup: %s", domain)
        data = self._client.query_domain(domain)
        self._cache.set(domain, data)

        return self._analyze(domain, data, issuer, is_self_signed, cached=False)

    def enrich_batch(self, domains: list[str]) -> dict[str, CTResult]:
        """Enrich a list of domains. Returns domain → CTResult map."""
        results = {}
        for domain in set(domains):
            if domain:
                results[domain] = self.enrich_cert(domain)
        return results

    # ── Analysis ───────────────────────────────────────────────────────────────

    def _analyze(
        self,
        domain:        str,
        crt_data:      list[dict],
        issuer:        Optional[str],
        is_self_signed: bool,
        cached:        bool,
    ) -> CTResult:
        """Apply risk scoring to crt.sh response data."""

        risk_flags: list[str] = []
        risk_score = 0.0

        # Parse most recent cert
        not_before = None
        cert_cn    = None
        cert_issuer = issuer or "unknown"
        ct_entries = len(crt_data)

        if crt_data:
            # Sort by not_before descending (most recent first)
            sorted_certs = sorted(
                crt_data,
                key=lambda c: c.get("not_before") or "",
                reverse=True,
            )
            latest = sorted_certs[0]
            not_before  = _parse_not_before(latest)
            cert_cn     = _extract_cn(latest)
            cert_issuer = latest.get("issuer_name") or issuer or "unknown"

        # ── Risk flag 1: Fresh cert ──
        cert_age_hours = None
        is_fresh = False
        if not_before:
            cert_age_hours = _cert_age_hours(not_before, self._conn_time)
            is_fresh = cert_age_hours < CERT_AGE_CRITICAL_HOURS

            if cert_age_hours < CERT_AGE_CRITICAL_HOURS:
                risk_flags.append(f"CERT_FRESH_{int(cert_age_hours)}H")
                risk_score += 0.45
            elif cert_age_hours < CERT_AGE_HIGH_HOURS:
                risk_flags.append(f"CERT_RECENT_{int(cert_age_hours)}H")
                risk_score += 0.25

        # ── Risk flag 2: Self-signed ──
        if is_self_signed:
            risk_flags.append("SELF_SIGNED")
            risk_score += 0.50

        # ── Risk flag 3: Let's Encrypt + IP address ──
        is_letsencrypt = any(p.search(cert_issuer) for p in SUSPICIOUS_CA_PATTERNS)
        is_ip = bool(re.match(r"^\d+\.\d+\.\d+\.\d+$", domain))

        if is_letsencrypt and is_ip:
            risk_flags.append("LETS_ENCRYPT_ON_IP")
            risk_score += 0.60   # Let's Encrypt doesn't issue certs for raw IPs legitimately

        elif is_letsencrypt and is_fresh:
            risk_flags.append("LETS_ENCRYPT_FRESH")
            risk_score += 0.25

        # ── Risk flag 4: No CT log entries (cert not yet visible) ──
        if ct_entries == 0:
            risk_flags.append("NO_CT_ENTRIES")
            risk_score += 0.30

        # ── Risk flag 5: Typosquatting heuristic ──
        if self._looks_like_typosquat(domain):
            risk_flags.append("TYPOSQUAT_PATTERN")
            risk_score += 0.35

        # ── Risk flag 6: SAN mismatch / wildcard abuse ──
        if cert_cn and cert_cn.startswith("*"):
            risk_flags.append("WILDCARD_CERT")
            risk_score += 0.10

        risk_score = min(risk_score, 1.0)

        # Severity
        if risk_score >= 0.75:
            severity = "CRITICAL"
        elif risk_score >= 0.50:
            severity = "HIGH"
        elif risk_score >= 0.25:
            severity = "MEDIUM"
        elif risk_score > 0:
            severity = "LOW"
        else:
            severity = "CLEAN"

        return CTResult(
            domain=domain,
            cert_cn=cert_cn,
            cert_sans=[],
            issuer=cert_issuer,
            not_before=not_before,
            not_after=None,
            cert_age_hours=cert_age_hours,
            ct_entries=ct_entries,
            is_fresh=is_fresh,
            risk_flags=risk_flags,
            risk_score=round(risk_score, 3),
            severity=severity,
            source="crt.sh",
            cached=cached,
        )

    @staticmethod
    def _looks_like_typosquat(domain: str) -> bool:
        """
        Basic typosquatting heuristic — detect look-alike patterns.
        Full implementation uses editDistance against brand name list.
        """
        BRAND_PATTERNS = [
            re.compile(r"g[0o]0?gle", re.I),
            re.compile(r"micros[0o]ft", re.I),
            re.compile(r"app1e|appl[3e]", re.I),
            re.compile(r"amaz[0o]n", re.I),
            re.compile(r"faceb[0o]{2}k", re.I),
            re.compile(r"paypa1|paypa[1l]", re.I),
        ]
        return any(p.search(domain) for p in BRAND_PATTERNS)


# ── Certstream real-time monitor ───────────────────────────────────────────────

class CertstreamMonitor:
    """
    Real-time Certificate Transparency monitoring via Certstream WebSocket.

    Subscribes to the Certstream feed (certstream.calidog.io) and matches
    newly-issued domains against a watchlist of organizational assets.

    Useful for:
        - Early warning of phishing infrastructure prep (new cert for typosquat)
        - C2 domain infrastructure detection (new Let's Encrypt cert + DGA-like)
        - Threat hunting before attack campaign launches

    Requires: pip install certstream websocket-client
    """

    CERTSTREAM_URL = "wss://certstream.calidog.io/"

    def __init__(
        self,
        domains_of_interest: Optional[list[str]] = None,
        on_match: Optional[Callable] = None,
        dga_scorer=None,
    ):
        self._watchlist    = set(domains_of_interest or [])
        self._on_match     = on_match or self._default_on_match
        self._dga_scorer   = dga_scorer
        self._thread: Optional[threading.Thread] = None
        self._stop         = threading.Event()
        self.matches: list[dict] = []

    def start(self) -> None:
        """Start background thread subscribing to Certstream."""
        self._thread = threading.Thread(
            target=self._run, daemon=True, name="netwatch-certstream"
        )
        self._thread.start()
        log.info("Certstream monitor started")

    def stop(self) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=3)
        log.info("Certstream monitor stopped. %d matches captured.", len(self.matches))

    def add_watchlist(self, domain: str) -> None:
        """Add a domain pattern to the watchlist at runtime."""
        self._watchlist.add(domain.lower())

    def _run(self) -> None:
        try:
            import certstream  # type: ignore
            certstream.listen(
                self._on_cert_message,
                url=self.CERTSTREAM_URL,
            )
        except ImportError:
            log.warning(
                "certstream not installed.\n"
                "  pip install certstream\n"
                "Falling back to polling crt.sh for watchlist domains."
            )
            self._poll_fallback()
        except Exception as e:
            if not self._stop.is_set():
                log.error("Certstream error: %s", e)

    def _on_cert_message(self, message: dict, context) -> None:
        """Called for each certificate event from Certstream."""
        if self._stop.is_set():
            return

        if message.get("message_type") != "certificate_update":
            return

        data  = message.get("data", {})
        leaf  = data.get("leaf_cert", {})
        domains = leaf.get("all_domains", [])
        issuer  = leaf.get("issuer", {}).get("O", "unknown")
        not_before_str = data.get("seen", "")

        for domain in domains:
            self._check_domain(domain, issuer, not_before_str)

    def _check_domain(self, domain: str, issuer: str, timestamp: str) -> None:
        """Check a newly-seen domain against watchlist and DGA scorer."""
        domain = domain.lower().lstrip("*.")

        # Watchlist match (substring for org-wide coverage)
        for watch in self._watchlist:
            if watch in domain and domain != watch:
                event = {
                    "type":      "WATCHLIST_TYPOSQUAT",
                    "domain":    domain,
                    "matched":   watch,
                    "issuer":    issuer,
                    "timestamp": timestamp,
                    "severity":  "HIGH",
                }
                self.matches.append(event)
                self._on_match(event)

        # DGA score if scorer available
        if self._dga_scorer:
            try:
                score = self._dga_scorer.score(domain)
                if score.is_malicious():
                    event = {
                        "type":           "CT_DGA_DOMAIN",
                        "domain":         domain,
                        "dga_score":      score.dga_score,
                        "classification": score.classification,
                        "issuer":         issuer,
                        "timestamp":      timestamp,
                        "severity":       "MEDIUM",
                    }
                    self.matches.append(event)
                    self._on_match(event)
            except Exception:
                pass

        # Fresh Let's Encrypt for IP-like or DGA-like domain
        is_letsencrypt = bool(re.search(r"let.?s\s*encrypt|r3\b|e1\b|e2\b", issuer, re.I))
        is_short_numeric = bool(re.match(r"^[0-9a-f]{8,}$", domain))

        if is_letsencrypt and is_short_numeric:
            event = {
                "type":      "CT_FRESH_LETSENCRYPT_SUSPICIOUS",
                "domain":    domain,
                "issuer":    issuer,
                "timestamp": timestamp,
                "severity":  "MEDIUM",
            }
            self.matches.append(event)
            self._on_match(event)

    def _poll_fallback(self) -> None:
        """Fallback: periodically poll crt.sh for watchlist domains."""
        client = _CrtShClient()
        cache  = _CTCache()

        while not self._stop.is_set():
            for domain in list(self._watchlist):
                if self._stop.is_set():
                    break
                data = client.query_domain(domain)
                for cert in data:
                    not_before = _parse_not_before(cert)
                    if not_before:
                        age = _cert_age_hours(not_before)
                        if age < 24:
                            event = {
                                "type":           "CT_FRESH_CERT",
                                "domain":         domain,
                                "cert_cn":        _extract_cn(cert),
                                "issuer":         cert.get("issuer_name", ""),
                                "age_hours":      round(age, 1),
                                "severity":       "HIGH" if age < 4 else "MEDIUM",
                            }
                            self.matches.append(event)
                            self._on_match(event)
            time.sleep(3600)  # poll hourly

    @staticmethod
    def _default_on_match(event: dict) -> None:
        log.warning("CT MATCH [%s] %s → %s", event["severity"], event["type"], event["domain"])

    def __enter__(self):
        self.start()
        return self

    def __exit__(self, *_):
        self.stop()
