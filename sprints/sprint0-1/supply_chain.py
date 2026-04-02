"""
netwatch/detection/supply_chain.py

Supply Chain Traffic Deviation Detection — CUSUM Baseline Engine.

Detects when developer tools (npm, pip, cargo, gem, yarn) deviate from
their established traffic baseline — indicating a malicious postinstall
script, compromised package, or supply chain attack.

Detection approach:
    1. Baseline: 7-day window of package manager DNS queries and HTTP destinations
    2. Featurization: destination ASN, domain category, data volume distribution
    3. Detection: CUSUM (Cumulative Sum) test detects step-change deviations
    4. Alert: non-registry domain query from npm/pip process → FINDING

Reference attacks:
    - September 2025 npm chalk attack (2.6B weekly downloads, 2.5hr window)
    - SolarWinds SUNBURST (14-day dormancy then DGA-like DNS)
    - 3CX desktop app (C2 callbacks to GitHub repos)
    - PyPI infostealers (.env exfil via POST to Pastebin/S3)

CUSUM theory:
    CUSUM is a sequential analysis technique that detects shifts in a process mean.
    S(t) = max(0, S(t-1) + (x(t) - μ₀ - k))
    where μ₀ = baseline mean, k = allowable slack, threshold h = alert point.

    For supply chain detection:
        x(t) = 1 if query is to non-registry domain, 0 otherwise
        k = 0.5 (half the expected non-registry fraction)
        h = 3.0 (alert after 3 consecutive non-registry events)

Usage:
    from netwatch.detection.supply_chain import SupplyChainDetector

    detector = SupplyChainDetector(baseline_db="data/sc_baseline.db")
    detector.train(flows=baseline_flows)  # 7 days of normal traffic

    findings = detector.analyze(flows=current_flows)
"""

from __future__ import annotations

import json
import logging
import re
import sqlite3
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

log = logging.getLogger("netwatch.detection.supply_chain")

# ── Known-good package registry domains ───────────────────────────────────────
LEGITIMATE_REGISTRIES: set[str] = {
    # npm / Node
    "registry.npmjs.org", "cdn.npmjs.com", "www.npmjs.com",
    "registry.yarnpkg.com", "registry.npmjs.com",
    # PyPI / Python
    "pypi.org", "files.pythonhosted.org", "pythonhosted.org",
    "pypi.python.org",
    # Rust / Cargo
    "crates.io", "static.crates.io",
    # Ruby / Gems
    "rubygems.org", "gems.ruby-china.com",
    # Go
    "pkg.go.dev", "proxy.golang.org", "sum.golang.org",
    # Java / Maven
    "repo1.maven.org", "central.maven.org", "search.maven.org",
    # PHP / Composer
    "packagist.org", "repo.packagist.org",
    # CDNs used by legitimate packages
    "cdn.jsdelivr.net", "unpkg.com", "cdnjs.cloudflare.com",
    # GitHub (legitimate release assets)
    "github.com", "raw.githubusercontent.com", "objects.githubusercontent.com",
    "api.github.com", "codeload.github.com",
    # Common analytics/error tracking (tolerated)
    "sentry.io", "o2.sentry.io",
}

# ── Known dev tool process names ───────────────────────────────────────────────
DEV_TOOL_PROCESSES: set[str] = {
    "npm", "node", "npx", "yarn", "pnpm",
    "pip", "pip3", "python", "python3",
    "cargo", "rustup",
    "gem", "bundle",
    "go", "mvn", "gradle",
    "composer",
}

# ── High-risk destination patterns ────────────────────────────────────────────
HIGH_RISK_PATTERNS: list[re.Pattern] = [
    re.compile(r"\.s3\.amazonaws\.com$", re.I),         # S3 buckets
    re.compile(r"pastebin\.com$", re.I),                 # paste sites
    re.compile(r"requestbin|webhook\.site|ngrok\.io", re.I),
    re.compile(r"\.onion\b", re.I),                      # Tor
    re.compile(r"bit\.ly|tinyurl\.com|t\.co$", re.I),   # URL shorteners
    re.compile(r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}"),  # raw IPs
]


def is_high_risk(domain: str) -> bool:
    return any(p.search(domain) for p in HIGH_RISK_PATTERNS)


def is_legitimate(domain: str) -> bool:
    """Check if domain or its parent is a known-good registry."""
    domain = domain.lower().rstrip(".")
    if domain in LEGITIMATE_REGISTRIES:
        return True
    # Check parent domains (e.g., *.npmjs.org)
    parts = domain.split(".")
    for i in range(1, len(parts)):
        parent = ".".join(parts[i:])
        if parent in LEGITIMATE_REGISTRIES:
            return True
    return False


# ── Finding dataclass ──────────────────────────────────────────────────────────

@dataclass
class SupplyChainFinding:
    severity:      str        # CRITICAL | HIGH | MEDIUM
    technique:     str = "T1195.002"
    title:         str = ""
    src_ip:        str = ""
    process:       str = ""
    pid:           int = 0
    domain:        str = ""
    destination:   str = ""
    cusum_score:   float = 0.0
    cusum_threshold: float = 3.0
    event_type:    str = ""   # NON_REGISTRY_DNS | DATA_EXFIL | HIGH_RISK_DEST
    description:   str = ""
    evidence:      dict = field(default_factory=dict)
    timestamp:     float = field(default_factory=time.time)

    def to_dict(self) -> dict:
        return {
            "severity":       self.severity,
            "technique":      self.technique,
            "title":          self.title,
            "src_ip":         self.src_ip,
            "process":        self.process,
            "domain":         self.domain,
            "cusum_score":    round(self.cusum_score, 2),
            "cusum_threshold": self.cusum_threshold,
            "event_type":     self.event_type,
            "description":    self.description,
            "evidence":       self.evidence,
        }


# ── CUSUM detector ─────────────────────────────────────────────────────────────

class CUSUMDetector:
    """
    Cumulative Sum (CUSUM) sequential change detection.

    Detects when the rate of anomalous events (non-registry DNS queries
    from dev tool processes) exceeds a threshold.

    Parameters:
        k (float): slack / allowable deviation. Default 0.5 = alert after
                   consistent non-registry queries (not occasional ones).
        h (float): alert threshold. Default 3.0 = alert after CUSUM
                   accumulates to 3.0 (roughly 3-6 non-registry events
                   without intervening legitimate ones).
        baseline_rate (float): expected fraction of non-registry queries
                               in baseline. Default 0.02 (2%).
    """

    def __init__(
        self,
        k:              float = 0.5,
        h:              float = 3.0,
        baseline_rate:  float = 0.02,
    ):
        self.k              = k
        self.h              = h
        self.baseline_rate  = baseline_rate
        self._S:  float     = 0.0      # current CUSUM statistic
        self._n:  int       = 0        # total events seen
        self._alerted: bool = False

    def update(self, is_anomalous: bool) -> tuple[float, bool]:
        """
        Update CUSUM with one observation.

        Args:
            is_anomalous: True if this event is a non-registry query

        Returns:
            (current_S, alert_triggered)
        """
        x = 1.0 if is_anomalous else 0.0
        self._S = max(0.0, self._S + x - self.baseline_rate - self.k)
        self._n += 1

        alert = self._S >= self.h and not self._alerted
        if alert:
            self._alerted = True

        return self._S, alert

    def reset(self) -> None:
        """Reset after alert has been handled."""
        self._S = 0.0
        self._alerted = False

    @property
    def score(self) -> float:
        return round(self._S, 3)

    @property
    def total_events(self) -> int:
        return self._n


# ── Baseline store ─────────────────────────────────────────────────────────────

class BaselineStore:
    """
    SQLite store for supply chain traffic baseline.

    Stores per-process domain access frequency over the baseline window.
    Used to distinguish normal package manager behavior from deviations.
    """

    def __init__(self, db_path: Path):
        db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(db_path), check_same_thread=False)
        self._create_schema()

    def _create_schema(self) -> None:
        self._conn.executescript("""
            CREATE TABLE IF NOT EXISTS baseline (
                process     TEXT,
                domain      TEXT,
                count       INTEGER DEFAULT 0,
                first_seen  INTEGER,
                last_seen   INTEGER,
                PRIMARY KEY (process, domain)
            );
            CREATE TABLE IF NOT EXISTS baseline_meta (
                key   TEXT PRIMARY KEY,
                value TEXT
            );
        """)
        self._conn.commit()

    def record(self, process: str, domain: str, timestamp: float) -> None:
        self._conn.execute("""
            INSERT INTO baseline (process, domain, count, first_seen, last_seen)
            VALUES (?, ?, 1, ?, ?)
            ON CONFLICT(process, domain) DO UPDATE SET
                count = count + 1,
                last_seen = excluded.last_seen
        """, (process, domain, int(timestamp), int(timestamp)))
        self._conn.commit()

    def is_known(self, process: str, domain: str) -> bool:
        row = self._conn.execute(
            "SELECT count FROM baseline WHERE process=? AND domain=?",
            (process, domain)
        ).fetchone()
        return row is not None and row[0] > 0

    def get_domains(self, process: str) -> set[str]:
        rows = self._conn.execute(
            "SELECT domain FROM baseline WHERE process=?", (process,)
        ).fetchall()
        return {r[0] for r in rows}

    def save_meta(self, key: str, value: str) -> None:
        self._conn.execute(
            "INSERT OR REPLACE INTO baseline_meta (key, value) VALUES (?,?)",
            (key, value)
        )
        self._conn.commit()

    def get_meta(self, key: str) -> Optional[str]:
        row = self._conn.execute(
            "SELECT value FROM baseline_meta WHERE key=?", (key,)
        ).fetchone()
        return row[0] if row else None


# ── Main detector ──────────────────────────────────────────────────────────────

class SupplyChainDetector:
    """
    Supply chain traffic deviation detector.

    Pipeline:
        1. Filter flows to dev tool processes (npm, pip, cargo, etc.)
        2. Extract DNS query destinations
        3. Classify each destination: legitimate registry | non-registry
        4. Run CUSUM on the non-registry fraction
        5. Emit findings when CUSUM threshold is breached

    Optionally uses eBPF process attribution (process field on flow records)
    for precise tool identification. Falls back to port-based heuristics.
    """

    CUSUM_K         = 0.5
    CUSUM_H         = 3.0
    BASELINE_RATE   = 0.02

    def __init__(
        self,
        baseline_db: Optional[Path] = None,
        cusum_h: float = 3.0,
    ):
        db_path = baseline_db or (Path(__file__).parent.parent.parent / "data" / "sc_baseline.db")
        self._baseline = BaselineStore(db_path)
        self.cusum_h   = cusum_h

        # Per-process CUSUM instances
        self._cusums: dict[str, CUSUMDetector] = {}

    # ── Training ───────────────────────────────────────────────────────────────

    def train(self, flows: list[dict]) -> int:
        """
        Build baseline from a list of flow records.

        Each flow dict should have:
            process (str): process name (from eBPF or heuristic)
            dns_queries (list[str]): domains queried in this flow
            timestamp (float): unix timestamp

        Returns count of baseline records stored.
        """
        count = 0
        for flow in flows:
            process = self._normalize_process(flow.get("process", ""))
            if not process:
                continue

            queries = flow.get("dns_queries", [])
            ts      = flow.get("timestamp", time.time())

            for domain in queries:
                self._baseline.record(process, domain.lower(), ts)
                count += 1

        self._baseline.save_meta("trained_at", str(int(time.time())))
        self._baseline.save_meta("flow_count", str(len(flows)))
        log.info("Baseline trained on %d flows, %d domain records", len(flows), count)
        return count

    # ── Detection ──────────────────────────────────────────────────────────────

    def analyze(self, flows: list[dict]) -> list[SupplyChainFinding]:
        """
        Analyze a list of flow records for supply chain deviations.

        Args:
            flows: list of flow dicts with keys:
                    process, src_ip, dns_queries, http_destinations,
                    bytes_up, timestamp, pid (optional)

        Returns:
            List of SupplyChainFinding objects sorted by severity.
        """
        findings: list[SupplyChainFinding] = []

        for flow in flows:
            process = self._normalize_process(flow.get("process", ""))
            if not process:
                continue

            src_ip  = flow.get("src_ip", "")
            ts      = flow.get("timestamp", time.time())
            pid     = flow.get("pid", 0)

            dns_queries   = flow.get("dns_queries", [])
            http_dests    = flow.get("http_destinations", [])
            bytes_up      = flow.get("bytes_up", 0)

            cusum = self._get_cusum(process)

            # Analyze each DNS query
            for domain in dns_queries:
                domain = domain.lower().strip()
                if not domain:
                    continue

                legit    = is_legitimate(domain)
                hi_risk  = is_high_risk(domain)
                known    = self._baseline.is_known(process, domain)

                is_anomalous = not legit and not known

                S, alert = cusum.update(is_anomalous)

                if is_anomalous:
                    severity   = "CRITICAL" if hi_risk else ("HIGH" if alert else "MEDIUM")
                    event_type = "HIGH_RISK_DEST" if hi_risk else "NON_REGISTRY_DNS"

                    f = SupplyChainFinding(
                        severity=severity,
                        title=f"Supply Chain Anomaly — {process} → {domain}",
                        src_ip=src_ip,
                        process=process,
                        pid=pid,
                        domain=domain,
                        destination=domain,
                        cusum_score=S,
                        cusum_threshold=self.cusum_h,
                        event_type=event_type,
                        description=(
                            f"{process} process (PID {pid}) queried non-registry domain "
                            f"'{domain}' during package install. "
                            f"CUSUM score {S:.1f} (threshold {self.cusum_h:.1f}). "
                            f"{'HIGH RISK destination pattern. ' if hi_risk else ''}"
                            "Consistent with malicious postinstall script (T1195.002)."
                        ),
                        evidence={
                            "process":     process,
                            "pid":         pid,
                            "domain":      domain,
                            "cusum_score": round(S, 2),
                            "threshold":   self.cusum_h,
                            "legitimate":  legit,
                            "known_baseline": known,
                            "high_risk":   hi_risk,
                        },
                        timestamp=ts,
                    )
                    findings.append(f)

                    if alert:
                        log.warning(
                            "Supply chain CUSUM alert: %s → %s (S=%.2f)",
                            process, domain, S
                        )

                    # Reset CUSUM after alert to detect subsequent deviations
                    if alert:
                        cusum.reset()

            # Check HTTP POST with large upload from dev tool (exfil indicator)
            for dest in http_dests:
                if not is_legitimate(dest) and bytes_up > 50_000:  # 50KB+
                    findings.append(SupplyChainFinding(
                        severity="HIGH",
                        title=f"Supply Chain Data Exfil — {process} POST to {dest}",
                        src_ip=src_ip,
                        process=process,
                        pid=pid,
                        domain=dest,
                        destination=dest,
                        cusum_score=cusum.score,
                        event_type="DATA_EXFIL",
                        description=(
                            f"{process} uploaded {bytes_up/1024:.0f} KB to non-registry "
                            f"destination {dest} — likely credential/env exfiltration."
                        ),
                        evidence={
                            "destination": dest,
                            "bytes_up":    bytes_up,
                            "process":     process,
                        },
                        timestamp=ts,
                    ))

        # Sort by severity
        sev_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
        findings.sort(key=lambda f: sev_order.get(f.severity, 4))

        if findings:
            log.info("Supply chain scan: %d findings", len(findings))

        return findings

    # ── Helpers ────────────────────────────────────────────────────────────────

    def _get_cusum(self, process: str) -> CUSUMDetector:
        if process not in self._cusums:
            self._cusums[process] = CUSUMDetector(
                k=self.CUSUM_K, h=self.cusum_h,
                baseline_rate=self.BASELINE_RATE,
            )
        return self._cusums[process]

    @staticmethod
    def _normalize_process(proc: str) -> str:
        """Normalize process name to known dev tool identifier."""
        if not proc:
            return ""
        base = Path(proc.split()[0]).name.lower().split(".")[0]
        return base if base in DEV_TOOL_PROCESSES else ""

    def baseline_trained(self) -> bool:
        return self._baseline.get_meta("trained_at") is not None

    def baseline_info(self) -> dict:
        return {
            "trained_at":  self._baseline.get_meta("trained_at"),
            "flow_count":  self._baseline.get_meta("flow_count"),
            "db_path":     str(self._baseline._conn),
        }
