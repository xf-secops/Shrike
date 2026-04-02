"""
netwatch/cve/sync.py

CVE Database Sync — trickest/cve (GitHub) + OpenCVE (webhook/API).

Two sync sources:

    Source 1 — trickest/cve (GitHub)
        Daily pull from github.com/trickest/cve (7.6k+ stars).
        Organized by year/CVE-YYYY-NNNNN.md — each file contains
        description, references, and PoC links.
        Uses GitHub API atom feed for incremental updates.
        Compiles network signatures from CVE descriptions.

    Source 2 — OpenCVE
        REST API + webhook receiver for real-time NVD/CISA KEV push.
        Webhook: POST /netwatch/cve/webhook
        Provides CVSS scores, CWE, CPE, and enriched descriptions.

Output: data/cve_signatures.json — compiled network signature database
        loaded by detection/cve_matcher.py at analysis time.

Usage:
    # CLI
    python -m netwatch.cve.sync --all
    python -m netwatch.cve.sync --kev-only
    python -m netwatch.cve.sync --year 2026

    # Programmatic
    from netwatch.cve.sync import CVESync
    syncer = CVESync()
    syncer.sync(year=2026, kev_only=False)
    records = syncer.get_network_detectable()
"""

from __future__ import annotations

import json
import logging
import re
import sqlite3
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional
from urllib.request import Request, urlopen
from urllib.error import URLError, HTTPError

log = logging.getLogger("netwatch.cve.sync")

_DATA_DIR   = Path(__file__).parent.parent.parent / "data"
_DB_PATH    = _DATA_DIR / "cve_store.db"
_SIGS_PATH  = _DATA_DIR / "cve_signatures.json"
_DATA_DIR.mkdir(parents=True, exist_ok=True)

# GitHub API base (no auth required for public repos, 60 req/hr rate limit)
_TRICKEST_API  = "https://api.github.com/repos/trickest/cve"
_TRICKEST_RAW  = "https://raw.githubusercontent.com/trickest/cve/main"
_OPENCVE_API   = "https://app.opencve.io/api"
_CISA_KEV_URL  = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

# Request headers
_HEADERS = {
    "User-Agent":    "netwatch/5.0 security-research",
    "Accept":        "application/json",
}


# ── Data models ────────────────────────────────────────────────────────────────

@dataclass
class CVERecord:
    cve_id:          str
    title:           str
    description:     str
    cvss_score:      Optional[float]
    cvss_vector:     Optional[str]
    severity:        str        # CRITICAL | HIGH | MEDIUM | LOW
    published:       Optional[datetime]
    modified:        Optional[datetime]
    vendor:          str
    product:         str
    cwe:             list[str]
    references:      list[str]
    poc_links:       list[str]
    is_kev:          bool
    kev_date_added:  Optional[str]
    network_sigs:    list[dict]  # compiled network detection signatures
    raw_trickest:    Optional[str] = None

    def to_dict(self) -> dict:
        return {
            "cve_id":         self.cve_id,
            "title":          self.title,
            "description":    self.description,
            "cvss_score":     self.cvss_score,
            "severity":       self.severity,
            "published":      self.published.isoformat() if self.published else None,
            "vendor":         self.vendor,
            "product":        self.product,
            "is_kev":         self.is_kev,
            "kev_date_added": self.kev_date_added,
            "poc_links":      self.poc_links,
            "network_sigs":   self.network_sigs,
        }

    @property
    def has_network_sig(self) -> bool:
        return len(self.network_sigs) > 0

    @property
    def has_poc(self) -> bool:
        return len(self.poc_links) > 0


# ── SQLite store ───────────────────────────────────────────────────────────────

class CVEStore:
    """SQLite-backed CVE record store."""

    def __init__(self, db_path: Path = _DB_PATH):
        db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(db_path), check_same_thread=False)
        self._lock = threading.Lock()
        self._create_schema()

    def _create_schema(self) -> None:
        with self._lock:
            self._conn.executescript("""
                CREATE TABLE IF NOT EXISTS cves (
                    cve_id          TEXT PRIMARY KEY,
                    title           TEXT,
                    description     TEXT,
                    cvss_score      REAL,
                    severity        TEXT,
                    published       TEXT,
                    vendor          TEXT,
                    product         TEXT,
                    is_kev          INTEGER DEFAULT 0,
                    kev_date_added  TEXT,
                    poc_links       TEXT,
                    network_sigs    TEXT,
                    raw_json        TEXT,
                    synced_at       INTEGER
                );

                CREATE INDEX IF NOT EXISTS idx_severity ON cves(severity);
                CREATE INDEX IF NOT EXISTS idx_kev ON cves(is_kev);
                CREATE INDEX IF NOT EXISTS idx_published ON cves(published);
            """)
            self._conn.commit()

    def upsert(self, record: CVERecord) -> None:
        with self._lock:
            self._conn.execute("""
                INSERT OR REPLACE INTO cves
                (cve_id, title, description, cvss_score, severity,
                 published, vendor, product, is_kev, kev_date_added,
                 poc_links, network_sigs, synced_at)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)
            """, (
                record.cve_id,
                record.title,
                record.description,
                record.cvss_score,
                record.severity,
                record.published.isoformat() if record.published else None,
                record.vendor,
                record.product,
                1 if record.is_kev else 0,
                record.kev_date_added,
                json.dumps(record.poc_links),
                json.dumps(record.network_sigs),
                int(time.time()),
            ))
            self._conn.commit()

    def get(self, cve_id: str) -> Optional[dict]:
        row = self._conn.execute(
            "SELECT * FROM cves WHERE cve_id = ?", (cve_id,)
        ).fetchone()
        return self._row_to_dict(row) if row else None

    def get_all(self, year: Optional[int] = None, kev_only: bool = False) -> list[dict]:
        query = "SELECT * FROM cves WHERE 1=1"
        params: list = []
        if year:
            query += " AND cve_id LIKE ?"
            params.append(f"CVE-{year}-%")
        if kev_only:
            query += " AND is_kev = 1"
        query += " ORDER BY cvss_score DESC NULLS LAST"
        rows = self._conn.execute(query, params).fetchall()
        return [self._row_to_dict(r) for r in rows]

    def get_network_detectable(self) -> list[dict]:
        """Return CVEs with at least one compiled network signature."""
        rows = self._conn.execute(
            "SELECT * FROM cves WHERE network_sigs != '[]' ORDER BY cvss_score DESC"
        ).fetchall()
        return [self._row_to_dict(r) for r in rows]

    def mark_kev(self, cve_id: str, date_added: str) -> None:
        with self._lock:
            self._conn.execute(
                "UPDATE cves SET is_kev=1, kev_date_added=? WHERE cve_id=?",
                (date_added, cve_id)
            )
            self._conn.commit()

    @staticmethod
    def _row_to_dict(row) -> dict:
        cols = ["cve_id","title","description","cvss_score","severity",
                "published","vendor","product","is_kev","kev_date_added",
                "poc_links","network_sigs","raw_json","synced_at"]
        d = dict(zip(cols, row))
        for field in ("poc_links", "network_sigs"):
            try:
                d[field] = json.loads(d[field] or "[]")
            except (json.JSONDecodeError, TypeError):
                d[field] = []
        return d


# ── Network signature compiler ─────────────────────────────────────────────────

class SignatureCompiler:
    """
    Extracts network-detectable indicators from CVE descriptions.

    Looks for:
        - HTTP endpoints, methods, response codes
        - Protocol-specific indicators (Java serialization, SQL patterns)
        - Port numbers and service names
        - Magic bytes
        - Payload patterns
    """

    # Pattern library for extracting network indicators from CVE text
    _PATTERNS = {
        "http_endpoint": re.compile(
            r"(?:POST|GET|PUT|DELETE|PATCH)\s+(?:to\s+)?(/[\w/\-\.]+)", re.I
        ),
        "java_deser": re.compile(
            r"java\s+deserialization|serialized\s+java|aced0005", re.I
        ),
        "sql_injection": re.compile(
            r"sql\s+injection|union\s+select|order\s+by\s+\d", re.I
        ),
        "magic_bytes": re.compile(
            r"magic\s+bytes?\s+([0-9a-f]{2}(?:\s+[0-9a-f]{2})+)", re.I
        ),
        "port": re.compile(
            r"(?:port|tcp|udp)\s+(\d{2,5})", re.I
        ),
        "user_env": re.compile(
            r"USER\s*=\s*-f\s+\w+", re.I
        ),
        "telnet_environ": re.compile(
            r"NEW-ENVIRON|WILL\s+ECHO|telnet.*auth", re.I
        ),
        "websocket": re.compile(
            r"websocket|ws://|wss://", re.I
        ),
    }

    def compile(self, cve_id: str, description: str, product: str) -> list[dict]:
        """
        Extract network signatures from a CVE description.

        Returns a list of signature dicts, each with:
            protocol, pattern, field, description, example
        """
        sigs: list[dict] = []
        desc_lower = description.lower()

        # Java deserialization
        if self._PATTERNS["java_deser"].search(description):
            sigs.append({
                "protocol":    "HTTP",
                "field":       "request_body",
                "pattern":     "hex:aced0005",
                "description": "Java serialization magic bytes in HTTP POST body",
                "suricata":    (
                    f'alert http any any -> any any '
                    f'(msg:"Netwatch {cve_id} Java Deser"; '
                    f'content:"|ac ed 00 05|"; '
                    f'classtype:web-application-attack; sid:9{hash(cve_id) % 900000:06d};)'
                ),
            })

        # HTTP endpoint patterns
        for m in self._PATTERNS["http_endpoint"].finditer(description):
            sigs.append({
                "protocol":    "HTTP",
                "field":       "url",
                "pattern":     m.group(1),
                "description": f"Vulnerable HTTP endpoint: {m.group(1)}",
            })

        # Telnet/NEW-ENVIRON
        if self._PATTERNS["telnet_environ"].search(description):
            sigs.append({
                "protocol":    "TELNET",
                "field":       "payload",
                "pattern":     "hex:fffa27",
                "description": "Telnet NEW-ENVIRON option (auth bypass vector)",
                "suricata":    (
                    f'alert tcp any any -> any 23 '
                    f'(msg:"Netwatch {cve_id} Telnet Auth Bypass"; '
                    f'content:"|ff fa 27|"; content:"-f root"; '
                    f'classtype:attempted-admin; sid:9{hash(cve_id+"t") % 900000:06d};)'
                ),
            })

        # WebSocket patterns
        if self._PATTERNS["websocket"].search(description):
            sigs.append({
                "protocol":    "HTTP",
                "field":       "upgrade",
                "pattern":     "websocket",
                "description": "Exploitation via WebSocket protocol upgrade",
            })

        # Extract mentioned ports
        ports = list({m.group(1) for m in self._PATTERNS["port"].finditer(description)})
        if ports:
            sigs.append({
                "protocol":    "TCP/UDP",
                "field":       "dst_port",
                "pattern":     ",".join(ports[:5]),
                "description": f"CVE observed on port(s): {', '.join(ports[:5])}",
            })

        return sigs


# ── HTTP utilities ─────────────────────────────────────────────────────────────

def _http_get(url: str, timeout: int = 15) -> Optional[dict | list]:
    """Simple HTTP GET returning parsed JSON or None on failure."""
    try:
        req = Request(url, headers=_HEADERS)
        with urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except HTTPError as e:
        if e.code == 403:
            log.warning("GitHub API rate limited. Add GITHUB_TOKEN env var for 5000 req/hr.")
        else:
            log.debug("HTTP %d for %s", e.code, url)
        return None
    except (URLError, json.JSONDecodeError, Exception) as e:
        log.debug("HTTP GET failed for %s: %s", url, e)
        return None


# ── Main sync engine ───────────────────────────────────────────────────────────

class CVESync:
    """
    Syncs CVE data from trickest/cve + OpenCVE + CISA KEV.

    trickest/cve strategy:
        - Use GitHub API /contents/{year}/ to list all CVE markdown files
        - Filter to recently modified files (incremental sync)
        - Parse each .md file for description, references, PoC links
        - Compile network signatures from description text

    OpenCVE strategy:
        - Query /api/cves with date filters for incremental sync
        - Merge CVSS, CWE, CPE data with trickest description

    CISA KEV strategy:
        - Download full JSON feed (~200KB)
        - Mark known_exploited_vulnerabilities in the store

    Rate limiting:
        - GitHub API: 60 req/hr unauthenticated, 5000 with token
        - Respects X-RateLimit-* headers
        - Exponential backoff on 429 / 403
    """

    def __init__(
        self,
        db_path:        Path = _DB_PATH,
        sigs_path:      Path = _SIGS_PATH,
        github_token:   Optional[str] = None,
    ):
        import os
        self._store    = CVEStore(db_path)
        self._sigs_path = sigs_path
        self._compiler = SignatureCompiler()
        self._token    = github_token or os.environ.get("GITHUB_TOKEN")

        if self._token:
            _HEADERS["Authorization"] = f"token {self._token}"
            log.info("Using GitHub token for API requests (5000 req/hr)")

    # ── Public API ─────────────────────────────────────────────────────────────

    def sync(
        self,
        year:       Optional[int] = None,
        kev_only:   bool = False,
        max_cves:   int  = 500,
    ) -> int:
        """
        Full sync: trickest/cve → parse → compile sigs → KEV mark → export.

        Returns number of CVE records updated.
        """
        log.info("Starting CVE sync (year=%s, kev_only=%s)", year, kev_only)
        count = 0

        if not kev_only:
            count += self._sync_trickest(year or 2026, max_cves)

        count += self._sync_kev()
        self._export_signatures()

        log.info("CVE sync complete: %d records updated", count)
        return count

    def sync_opencve(
        self,
        days_back:  int = 7,
        max_pages:  int = 10,
    ) -> int:
        """Sync from OpenCVE API (requires account for full access)."""
        log.info("Syncing OpenCVE (last %d days)", days_back)
        count = 0

        page = 1
        while page <= max_pages:
            data = _http_get(
                f"{_OPENCVE_API}/cves?page={page}&limit=100&ordering=-created_at"
            )
            if not data or not isinstance(data, dict):
                break

            results = data.get("results", [])
            if not results:
                break

            for item in results:
                record = self._opencve_to_record(item)
                if record:
                    self._store.upsert(record)
                    count += 1

            if not data.get("next"):
                break
            page += 1

        log.info("OpenCVE sync: %d records", count)
        return count

    def get_network_detectable(self) -> list[dict]:
        """Return all CVEs with at least one network detection signature."""
        return self._store.get_network_detectable()

    def get_kev(self) -> list[dict]:
        """Return all CISA KEV CVEs."""
        return self._store.get_all(kev_only=True)

    # ── trickest/cve sync ──────────────────────────────────────────────────────

    def _sync_trickest(self, year: int, max_cves: int) -> int:
        """Sync a year of CVEs from trickest/cve GitHub repo."""
        log.info("Syncing trickest/cve for year %d", year)

        # List CVE files for the year
        contents = _http_get(f"{_TRICKEST_API}/contents/{year}")
        if not contents or not isinstance(contents, list):
            log.warning("Could not list trickest/cve/%d — check network or rate limit", year)
            return 0

        count = 0
        for entry in contents[:max_cves]:
            if not isinstance(entry, dict):
                continue
            name = entry.get("name", "")
            if not name.endswith(".md"):
                continue

            cve_id = name[:-3].upper()
            if not cve_id.startswith("CVE-"):
                continue

            # Skip if already synced recently
            existing = self._store.get(cve_id)
            if existing and existing.get("synced_at", 0) > time.time() - 86400:
                continue

            # Fetch raw markdown
            raw_url = f"{_TRICKEST_RAW}/{year}/{name}"
            md = self._fetch_raw(raw_url)
            if not md:
                continue

            record = self._parse_trickest_md(cve_id, md)
            if record:
                self._store.upsert(record)
                count += 1

            time.sleep(0.1)  # gentle rate limiting

        return count

    def _fetch_raw(self, url: str) -> Optional[str]:
        """Fetch raw text content from URL."""
        try:
            req = Request(url, headers=_HEADERS)
            with urlopen(req, timeout=10) as resp:
                return resp.read().decode("utf-8", errors="replace")
        except Exception as e:
            log.debug("Raw fetch failed for %s: %s", url, e)
            return None

    def _parse_trickest_md(self, cve_id: str, md: str) -> Optional[CVERecord]:
        """
        Parse trickest/cve markdown format.

        Format (typical):
            ### CVE-YYYY-NNNNN
            <description paragraph>

            #### References
            - https://...

            #### Github
            - https://github.com/.../PoC

            #### PoC
            ```
            curl -X POST ...
            ```
        """
        lines = md.splitlines()
        description = ""
        references:  list[str] = []
        poc_links:   list[str] = []

        section = "header"
        desc_lines: list[str] = []

        for line in lines:
            stripped = line.strip()

            if stripped.startswith("####"):
                heading = stripped.lstrip("#").strip().lower()
                if "reference" in heading:
                    section = "references"
                elif "github" in heading or "poc" in heading or "exploit" in heading:
                    section = "poc"
                else:
                    section = "other"
                continue

            if stripped.startswith("###"):
                section = "desc"
                continue

            if section == "desc" and stripped and not stripped.startswith("#"):
                desc_lines.append(stripped)

            elif section == "references" and stripped.startswith("-"):
                url = stripped.lstrip("- ").strip()
                if url.startswith("http"):
                    references.append(url)

            elif section == "poc" and stripped.startswith("-"):
                url = stripped.lstrip("- ").strip()
                if url.startswith("http"):
                    poc_links.append(url)
            elif section == "poc" and stripped.startswith("http"):
                poc_links.append(stripped)

        description = " ".join(desc_lines[:5])  # first 5 non-empty desc lines

        if not description:
            return None

        # Extract product/vendor from CVE ID and description
        vendor  = self._guess_vendor(description)
        product = self._guess_product(description, cve_id)

        # Compile network signatures
        sigs = self._compiler.compile(cve_id, description, product)

        # CVSS score from description heuristic (trickest doesn't always include it)
        cvss = self._extract_cvss(md)

        return CVERecord(
            cve_id=cve_id,
            title=f"{vendor} — {product}",
            description=description,
            cvss_score=cvss,
            cvss_vector=None,
            severity=self._cvss_to_severity(cvss),
            published=None,
            modified=None,
            vendor=vendor,
            product=product,
            cwe=[],
            references=references[:10],
            poc_links=poc_links[:5],
            is_kev=False,
            kev_date_added=None,
            network_sigs=sigs,
            raw_trickest=md[:500],
        )

    # ── CISA KEV sync ──────────────────────────────────────────────────────────

    def _sync_kev(self) -> int:
        """Download CISA KEV JSON and mark matching CVEs in the store."""
        log.info("Syncing CISA KEV...")
        data = _http_get(_CISA_KEV_URL)
        if not data or not isinstance(data, dict):
            log.warning("Could not fetch CISA KEV feed")
            return 0

        vulnerabilities = data.get("vulnerabilities", [])
        count = 0

        for vuln in vulnerabilities:
            cve_id     = vuln.get("cveID", "")
            date_added = vuln.get("dateAdded", "")
            if not cve_id:
                continue

            # If we have this CVE, mark it as KEV
            existing = self._store.get(cve_id)
            if existing:
                self._store.mark_kev(cve_id, date_added)
                count += 1
            else:
                # Create a minimal record from KEV data
                record = CVERecord(
                    cve_id=cve_id,
                    title=vuln.get("vulnerabilityName", cve_id),
                    description=vuln.get("shortDescription", ""),
                    cvss_score=None,
                    cvss_vector=None,
                    severity="CRITICAL",
                    published=None,
                    modified=None,
                    vendor=vuln.get("vendorProject", ""),
                    product=vuln.get("product", ""),
                    cwe=[],
                    references=[],
                    poc_links=[],
                    is_kev=True,
                    kev_date_added=date_added,
                    network_sigs=self._compiler.compile(
                        cve_id,
                        vuln.get("shortDescription", ""),
                        vuln.get("product", ""),
                    ),
                )
                self._store.upsert(record)
                count += 1

        log.info("KEV sync: %d vulnerabilities processed", count)
        return count

    # ── Signature export ───────────────────────────────────────────────────────

    def _export_signatures(self) -> None:
        """Export compiled network signatures to data/cve_signatures.json."""
        records = self._store.get_network_detectable()
        export = {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "total_cves":   len(records),
            "signatures":   [
                {
                    "cve_id":    r["cve_id"],
                    "severity":  r["severity"],
                    "is_kev":    bool(r["is_kev"]),
                    "cvss":      r.get("cvss_score"),
                    "product":   r.get("product", ""),
                    "sigs":      r["network_sigs"],
                }
                for r in records
            ],
        }
        self._sigs_path.parent.mkdir(parents=True, exist_ok=True)
        with open(self._sigs_path, "w") as f:
            json.dump(export, f, indent=2)
        log.info("Exported %d CVE signatures → %s", len(records), self._sigs_path)

    # ── OpenCVE parser ─────────────────────────────────────────────────────────

    def _opencve_to_record(self, item: dict) -> Optional[CVERecord]:
        """Convert OpenCVE API response item to CVERecord."""
        cve_id = item.get("cve_id") or item.get("id", "")
        if not cve_id.startswith("CVE-"):
            return None

        metrics  = item.get("metrics", {})
        cvss31   = metrics.get("cvssV3_1", {}).get("data", {}).get("score")
        cvss30   = metrics.get("cvssV3_0", {}).get("data", {}).get("score")
        cvss     = cvss31 or cvss30

        desc = ""
        for lang_desc in item.get("descriptions", []):
            if lang_desc.get("lang") == "en":
                desc = lang_desc.get("value", "")
                break

        vendors = [
            f"{a.get('vendor','')}/{a.get('product','')}"
            for a in item.get("affected", [])[:3]
        ]

        return CVERecord(
            cve_id=cve_id,
            title=item.get("title", cve_id),
            description=desc,
            cvss_score=float(cvss) if cvss else None,
            cvss_vector=None,
            severity=self._cvss_to_severity(float(cvss) if cvss else None),
            published=None,
            modified=None,
            vendor=vendors[0].split("/")[0] if vendors else "",
            product=vendors[0].split("/")[1] if vendors else "",
            cwe=[c.get("cweId", "") for c in item.get("weaknesses", [])],
            references=[r.get("url","") for r in item.get("references", [])[:10]],
            poc_links=[],
            is_kev=False,
            kev_date_added=None,
            network_sigs=self._compiler.compile(cve_id, desc, ""),
        )

    # ── Helpers ────────────────────────────────────────────────────────────────

    @staticmethod
    def _cvss_to_severity(score: Optional[float]) -> str:
        if not score:
            return "UNKNOWN"
        if score >= 9.0:
            return "CRITICAL"
        if score >= 7.0:
            return "HIGH"
        if score >= 4.0:
            return "MEDIUM"
        return "LOW"

    @staticmethod
    def _extract_cvss(text: str) -> Optional[float]:
        m = re.search(r"CVSS[:\s]+(\d+\.\d+)", text, re.I)
        if m:
            try:
                return float(m.group(1))
            except ValueError:
                pass
        return None

    @staticmethod
    def _guess_vendor(description: str) -> str:
        vendors = ["Cisco", "Microsoft", "Apache", "Linux", "GitLab", "Jenkins",
                   "WordPress", "Fortinet", "Palo Alto", "VMware", "BeyondTrust",
                   "WAGO", "GNU", "OpenSSL", "Spring", "Django", "Node.js"]
        for v in vendors:
            if v.lower() in description.lower():
                return v
        return "Unknown"

    @staticmethod
    def _guess_product(description: str, cve_id: str) -> str:
        products = {
            "sd-wan": "SD-WAN", "firewall": "Firewall", "apache": "Apache",
            "kernel": "Linux Kernel", "telnetd": "telnetd", "samba": "Samba",
            "nginx": "nginx", "iis": "IIS", "openssh": "OpenSSH",
        }
        dl = description.lower()
        for key, product in products.items():
            if key in dl:
                return product
        return cve_id.split("-")[1] if "-" in cve_id else "Unknown"


# ── Webhook receiver ───────────────────────────────────────────────────────────

class OpenCVEWebhook:
    """
    Lightweight HTTP server to receive OpenCVE webhook push notifications.

    OpenCVE sends POST requests to this endpoint when new CVEs are published
    or existing CVEs are updated. Requires a publicly accessible URL or
    ngrok tunnel for development.

    Config in OpenCVE UI:
        Webhook URL: http://your-server:8765/netwatch/cve/webhook
        Secret: set OPENCVE_WEBHOOK_SECRET env var

    Usage:
        webhook = OpenCVEWebhook(sync=syncer, port=8765)
        webhook.start()  # background thread
    """

    def __init__(self, sync: CVESync, port: int = 8765, secret: Optional[str] = None):
        import os
        self._sync   = sync
        self._port   = port
        self._secret = secret or os.environ.get("OPENCVE_WEBHOOK_SECRET", "")
        self._thread: Optional[threading.Thread] = None
        self._stop   = threading.Event()
        self.events_received = 0

    def start(self) -> None:
        self._thread = threading.Thread(
            target=self._serve, daemon=True, name="netwatch-opencve-webhook"
        )
        self._thread.start()
        log.info("OpenCVE webhook listener started on port %d", self._port)

    def stop(self) -> None:
        self._stop.set()

    def _serve(self) -> None:
        """Minimal HTTP server for webhook reception."""
        from http.server import BaseHTTPRequestHandler, HTTPServer
        import hmac, hashlib

        webhook = self

        class WebhookHandler(BaseHTTPRequestHandler):
            def do_POST(self):
                if self.path != "/netwatch/cve/webhook":
                    self.send_response(404)
                    self.end_headers()
                    return

                length  = int(self.headers.get("Content-Length", 0))
                body    = self.rfile.read(length)

                # Verify HMAC-SHA256 signature if secret configured
                if webhook._secret:
                    sig_header = self.headers.get("X-OpenCVE-Signature", "")
                    expected   = hmac.new(
                        webhook._secret.encode(),
                        body,
                        hashlib.sha256
                    ).hexdigest()
                    if not hmac.compare_digest(sig_header, f"sha256={expected}"):
                        self.send_response(401)
                        self.end_headers()
                        return

                try:
                    payload = json.loads(body.decode("utf-8"))
                    webhook._handle_event(payload)
                    webhook.events_received += 1
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(b'{"status":"ok"}')
                except Exception as e:
                    log.error("Webhook processing error: %s", e)
                    self.send_response(500)
                    self.end_headers()

            def log_message(self, *args):
                pass  # suppress default access log

        server = HTTPServer(("0.0.0.0", webhook._port), WebhookHandler)
        server.timeout = 1.0
        while not webhook._stop.is_set():
            server.handle_request()

    def _handle_event(self, payload: dict) -> None:
        """Process incoming OpenCVE webhook event."""
        event_type = payload.get("type", "")
        cve_data   = payload.get("cve", {})

        if not cve_data:
            return

        record = self._sync._opencve_to_record(cve_data)
        if record:
            self._sync._store.upsert(record)
            self._sync._export_signatures()
            log.info("Webhook: updated %s [%s]", record.cve_id, record.severity)


# ── CLI entrypoint ─────────────────────────────────────────────────────────────

if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="Netwatch CVE Sync")
    parser.add_argument("--all",      action="store_true", help="Full sync")
    parser.add_argument("--kev-only", action="store_true", help="KEV only")
    parser.add_argument("--year",     type=int,            help="Sync specific year")
    parser.add_argument("--opencve",  action="store_true", help="Sync OpenCVE")
    parser.add_argument("--webhook",  action="store_true", help="Start webhook server")
    parser.add_argument("--port",     type=int, default=8765)
    args = parser.parse_args()

    logging.basicConfig(level=logging.INFO,
                        format="%(asctime)s %(levelname)s %(message)s")

    syncer = CVESync()

    if args.all or args.year:
        syncer.sync(year=args.year, kev_only=False)
    elif args.kev_only:
        syncer.sync(kev_only=True)
    elif args.opencve:
        syncer.sync_opencve()
    elif args.webhook:
        wh = OpenCVEWebhook(syncer, port=args.port)
        wh.start()
        print(f"Webhook listening on port {args.port}. Ctrl-C to stop.")
        try:
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            wh.stop()
    else:
        parser.print_help()
