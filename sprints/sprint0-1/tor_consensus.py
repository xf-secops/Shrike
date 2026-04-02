"""
netwatch/enrichment/tor_consensus.py

Tor Exit Node Detection via Live Consensus Verification.

Downloads the current Tor Project consensus file and maintains a local
cache of exit relay IP addresses and fingerprints. Cross-references
IPs observed in PCAP against the live consensus.

Consensus source: https://collector.torproject.org/
Exit node list: https://check.torproject.org/torbulkexitlist

Consensus file format (microdesc-consensus):
    r <nickname> <fingerprint_b64> <published> <IP> <ORPort> <DirPort>
    s <flags>  ← includes "Exit" if exit relay
    a [IPv6]

Usage:
    from netwatch.enrichment.tor_consensus import TorConsensus

    tc = TorConsensus()
    await tc.refresh()  # or tc.refresh_sync()

    result = tc.check_ip("185.220.101.1")
    if result.is_exit:
        print(result)  # TorCheckResult(ip=..., is_exit=True, nickname=...)
"""

from __future__ import annotations

import gzip
import json
import logging
import re
import sqlite3
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional
from urllib.request import Request, urlopen
from urllib.error import URLError

log = logging.getLogger("netwatch.enrichment.tor")

_DATA_DIR    = Path(__file__).parent.parent.parent / "data"
_CACHE_PATH  = _DATA_DIR / "tor_exit_cache.db"
_CACHE_TTL   = 3600          # Tor consensus updates every hour

# Tor Project sources (multiple for resilience)
_CONSENSUS_SOURCES = [
    "https://check.torproject.org/torbulkexitlist",   # Simple IP list (no auth)
    "https://collector.torproject.org/recent/relay-descriptors/consensuses/",
]

_EXIT_LIST_URL = "https://check.torproject.org/torbulkexitlist"
_DAN_ME_URL    = "https://www.dan.me.uk/torlist/"    # Alternative source


# ── Result dataclass ───────────────────────────────────────────────────────────

@dataclass
class TorCheckResult:
    ip:          str
    is_exit:     bool
    is_relay:    bool       # relay but not exit
    nickname:    Optional[str] = None
    fingerprint: Optional[str] = None
    bandwidth:   Optional[int] = None   # KB/s
    flags:       list[str] = field(default_factory=list)
    consensus_age_s: Optional[float] = None   # how old is our consensus data

    @property
    def confidence(self) -> str:
        if self.consensus_age_s is None:
            return "UNKNOWN"
        if self.consensus_age_s < 3600:
            return "HIGH"
        if self.consensus_age_s < 7200:
            return "MEDIUM"
        return "LOW"

    def __str__(self) -> str:
        role = "EXIT" if self.is_exit else ("RELAY" if self.is_relay else "NOT_TOR")
        return (
            f"TorCheckResult({self.ip}) role={role} "
            f"nickname={self.nickname} confidence={self.confidence}"
        )

    def to_dict(self) -> dict:
        return {
            "ip":              self.ip,
            "is_exit":         self.is_exit,
            "is_relay":        self.is_relay,
            "nickname":        self.nickname,
            "flags":           self.flags,
            "confidence":      self.confidence,
            "consensus_age_s": round(self.consensus_age_s, 0) if self.consensus_age_s else None,
        }


# ── SQLite exit node cache ─────────────────────────────────────────────────────

class _TorCache:
    """
    SQLite cache storing Tor exit/relay IP data.
    Updated every hour from the Tor consensus.
    """

    def __init__(self, path: Path = _CACHE_PATH):
        path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(path), check_same_thread=False)
        self._lock = threading.Lock()
        self._create_schema()
        self._last_refresh: float = 0.0

    def _create_schema(self) -> None:
        with self._lock:
            self._conn.executescript("""
                CREATE TABLE IF NOT EXISTS exit_nodes (
                    ip          TEXT PRIMARY KEY,
                    nickname    TEXT,
                    fingerprint TEXT,
                    flags       TEXT,
                    bandwidth   INTEGER,
                    added_at    INTEGER
                );

                CREATE TABLE IF NOT EXISTS relay_nodes (
                    ip          TEXT PRIMARY KEY,
                    nickname    TEXT,
                    fingerprint TEXT,
                    flags       TEXT,
                    added_at    INTEGER
                );

                CREATE TABLE IF NOT EXISTS meta (
                    key   TEXT PRIMARY KEY,
                    value TEXT
                );
            """)
            self._conn.commit()

    def is_exit(self, ip: str) -> Optional[dict]:
        """Return exit node record or None."""
        row = self._conn.execute(
            "SELECT * FROM exit_nodes WHERE ip=?", (ip,)
        ).fetchone()
        if not row:
            return None
        return {
            "ip": row[0], "nickname": row[1], "fingerprint": row[2],
            "flags": (row[3] or "").split(","), "bandwidth": row[4]
        }

    def is_relay(self, ip: str) -> Optional[dict]:
        """Return relay node record or None."""
        row = self._conn.execute(
            "SELECT * FROM relay_nodes WHERE ip=?", (ip,)
        ).fetchone()
        if not row:
            return None
        return {"ip": row[0], "nickname": row[1], "fingerprint": row[2],
                "flags": (row[3] or "").split(",")}

    def bulk_insert_exits(self, nodes: list[dict]) -> None:
        """Replace entire exit node table with fresh data."""
        with self._lock:
            self._conn.execute("DELETE FROM exit_nodes")
            self._conn.executemany(
                "INSERT OR IGNORE INTO exit_nodes (ip, nickname, fingerprint, flags, bandwidth, added_at) "
                "VALUES (:ip, :nickname, :fingerprint, :flags, :bandwidth, :added_at)",
                nodes
            )
            self._conn.execute(
                "INSERT OR REPLACE INTO meta (key, value) VALUES ('exit_count', ?)",
                (str(len(nodes)),)
            )
            self._conn.execute(
                "INSERT OR REPLACE INTO meta (key, value) VALUES ('refreshed_at', ?)",
                (str(int(time.time())),)
            )
            self._conn.commit()
        self._last_refresh = time.time()
        log.info("Tor consensus: cached %d exit nodes", len(nodes))

    def exit_count(self) -> int:
        row = self._conn.execute(
            "SELECT value FROM meta WHERE key='exit_count'"
        ).fetchone()
        return int(row[0]) if row else 0

    def refreshed_at(self) -> Optional[float]:
        row = self._conn.execute(
            "SELECT value FROM meta WHERE key='refreshed_at'"
        ).fetchone()
        return float(row[0]) if row else None

    def needs_refresh(self) -> bool:
        ra = self.refreshed_at()
        if ra is None:
            return True
        return time.time() - ra > _CACHE_TTL


# ── Consensus parser ───────────────────────────────────────────────────────────

class _ConsensusParser:
    """
    Parses the Tor bulk exit list and microdescriptor consensus.

    Bulk exit list format (check.torproject.org/torbulkexitlist):
        One IP per line — simple, no extra metadata.

    Microdesc-consensus format:
        r <nickname> <fp_b64> <published_dt> <IP> <ORPort> <DirPort>
        s <flags...>
        [a <IPv6>]
        w Bandwidth=<KB/s>
        m <sha256>
    """

    def parse_exit_list(self, text: str) -> list[dict]:
        """Parse simple IP-per-line exit list."""
        nodes = []
        ts = int(time.time())
        for line in text.splitlines():
            line = line.strip()
            if line and not line.startswith("#") and self._is_ip(line):
                nodes.append({
                    "ip":          line,
                    "nickname":    None,
                    "fingerprint": None,
                    "flags":       "Exit",
                    "bandwidth":   None,
                    "added_at":    ts,
                })
        return nodes

    def parse_consensus(self, text: str) -> list[dict]:
        """
        Parse Tor microdesc-consensus for exit nodes with metadata.
        Extracts IP, nickname, fingerprint, flags, and bandwidth.
        """
        nodes = []
        ts    = int(time.time())

        # State machine over consensus lines
        current: dict = {}
        is_exit = False

        for line in text.splitlines():
            if line.startswith("r "):
                # Save previous router if it was an exit
                if current and is_exit:
                    nodes.append({**current, "added_at": ts})

                # Parse router line
                parts = line.split()
                if len(parts) >= 8:
                    current = {
                        "nickname":    parts[1],
                        "fingerprint": parts[2],  # base64-encoded
                        "ip":          parts[5],
                        "flags":       "",
                        "bandwidth":   None,
                    }
                is_exit = False

            elif line.startswith("s ") and current:
                flags = line[2:].strip()
                current["flags"] = flags
                is_exit = "Exit" in flags

            elif line.startswith("w ") and current:
                m = re.search(r"Bandwidth=(\d+)", line)
                if m:
                    current["bandwidth"] = int(m.group(1))

        # Don't forget the last router
        if current and is_exit:
            nodes.append({**current, "added_at": ts})

        return nodes

    @staticmethod
    def _is_ip(s: str) -> bool:
        return bool(re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", s))


# ── Main Tor consensus class ───────────────────────────────────────────────────

class TorConsensus:
    """
    Tor exit node detection with live consensus verification.

    Maintains a local SQLite cache of Tor exit relay IPs.
    Refreshes every hour from the Tor Project bulk exit list.
    Can optionally fetch the full microdesc-consensus for richer metadata.

    Usage:
        tc = TorConsensus()
        tc.refresh_sync()               # initial fetch
        result = tc.check_ip("1.2.3.4")
        result.is_exit → True/False
        result.confidence → "HIGH"

    Background refresh:
        tc.start_background_refresh()   # auto-refresh every hour
        # ... analysis runs ...
        tc.stop_background_refresh()
    """

    def __init__(
        self,
        cache_path:  Path = _CACHE_PATH,
        use_full_consensus: bool = False,  # True = richer data but larger download
    ):
        self._cache   = _TorCache(cache_path)
        self._parser  = _ConsensusParser()
        self._full    = use_full_consensus
        self._bg_thread: Optional[threading.Thread] = None
        self._bg_stop = threading.Event()

    # ── Public API ─────────────────────────────────────────────────────────────

    def check_ip(self, ip: str) -> TorCheckResult:
        """
        Check if an IP address is a known Tor exit node.

        Args:
            ip: IPv4 address string

        Returns:
            TorCheckResult with is_exit, nickname, confidence
        """
        # Auto-refresh if stale
        if self._cache.needs_refresh():
            self.refresh_sync()

        exit_data  = self._cache.is_exit(ip)
        relay_data = self._cache.is_relay(ip) if not exit_data else None

        consensus_age = None
        refreshed_at  = self._cache.refreshed_at()
        if refreshed_at:
            consensus_age = time.time() - refreshed_at

        if exit_data:
            return TorCheckResult(
                ip=ip,
                is_exit=True,
                is_relay=True,  # all exits are also relays
                nickname=exit_data.get("nickname"),
                fingerprint=exit_data.get("fingerprint"),
                flags=exit_data.get("flags", []),
                bandwidth=exit_data.get("bandwidth"),
                consensus_age_s=consensus_age,
            )

        if relay_data:
            return TorCheckResult(
                ip=ip,
                is_exit=False,
                is_relay=True,
                nickname=relay_data.get("nickname"),
                flags=relay_data.get("flags", []),
                consensus_age_s=consensus_age,
            )

        return TorCheckResult(
            ip=ip,
            is_exit=False,
            is_relay=False,
            consensus_age_s=consensus_age,
        )

    def check_batch(self, ips: list[str]) -> dict[str, TorCheckResult]:
        """Check multiple IPs. Returns {ip: TorCheckResult} map."""
        return {ip: self.check_ip(ip) for ip in set(ips) if ip}

    def exit_ips(self) -> set[str]:
        """Return full set of known exit relay IPs."""
        rows = self._cache._conn.execute("SELECT ip FROM exit_nodes").fetchall()
        return {r[0] for r in rows}

    def exit_count(self) -> int:
        return self._cache.exit_count()

    # ── Refresh ────────────────────────────────────────────────────────────────

    def refresh_sync(self) -> int:
        """
        Synchronously refresh exit node list from Tor Project.
        Returns number of exit nodes loaded.
        """
        log.info("Refreshing Tor consensus...")

        # Try bulk exit list first (simple, fast)
        nodes = self._fetch_exit_list()

        if not nodes:
            log.warning("Could not fetch Tor exit list from any source")
            return 0

        self._cache.bulk_insert_exits(nodes)
        log.info("Tor consensus refreshed: %d exit nodes", len(nodes))
        return len(nodes)

    def start_background_refresh(self, interval_s: int = 3600) -> None:
        """Start background thread that refreshes the consensus every hour."""
        self._bg_stop.clear()
        self._bg_thread = threading.Thread(
            target=self._bg_loop,
            args=(interval_s,),
            daemon=True,
            name="netwatch-tor-refresh"
        )
        self._bg_thread.start()
        log.info("Tor consensus background refresh started (interval=%ds)", interval_s)

    def stop_background_refresh(self) -> None:
        self._bg_stop.set()
        if self._bg_thread:
            self._bg_thread.join(timeout=5)

    def __enter__(self):
        self.refresh_sync()
        return self

    def __exit__(self, *_):
        self.stop_background_refresh()

    # ── Internal ───────────────────────────────────────────────────────────────

    def _bg_loop(self, interval_s: int) -> None:
        """Background refresh loop."""
        while not self._bg_stop.is_set():
            try:
                self.refresh_sync()
            except Exception as e:
                log.warning("Tor consensus background refresh error: %s", e)
            self._bg_stop.wait(timeout=interval_s)

    def _fetch_exit_list(self) -> list[dict]:
        """Fetch and parse the bulk exit list from Tor Project."""
        urls = [
            _EXIT_LIST_URL,
            _DAN_ME_URL,
        ]
        for url in urls:
            try:
                req  = Request(
                    url,
                    headers={"User-Agent": "netwatch/5.0 security-research"}
                )
                with urlopen(req, timeout=20) as resp:
                    content_type = resp.headers.get("Content-Type", "")
                    raw = resp.read()

                    if "gzip" in content_type or url.endswith(".gz"):
                        raw = gzip.decompress(raw)

                    text  = raw.decode("utf-8", errors="replace")
                    nodes = self._parser.parse_exit_list(text)

                    if nodes:
                        log.info("Fetched %d exit nodes from %s", len(nodes), url)
                        return nodes

            except (URLError, Exception) as e:
                log.debug("Could not fetch Tor list from %s: %s", url, e)
                continue

        return []

    def _fetch_full_consensus(self) -> list[dict]:
        """
        Fetch the full microdesc-consensus for richer metadata.
        Larger download (~2MB) but includes nicknames, fingerprints, bandwidth.
        """
        try:
            req  = Request(
                "https://collector.torproject.org/recent/relay-descriptors/consensuses/",
                headers={"User-Agent": "netwatch/5.0 security-research"}
            )
            with urlopen(req, timeout=30) as resp:
                # Parse directory listing to find latest consensus file
                listing = resp.read().decode("utf-8", errors="replace")

            # Find latest consensus URL in the listing
            m = re.search(r'href="(\d{4}-\d{2}-\d{2}-\d{2}-\d{2}-\d{2}-consensus)"', listing)
            if not m:
                return []

            consensus_url = (
                "https://collector.torproject.org/recent/relay-descriptors/consensuses/"
                + m.group(1)
            )
            req = Request(consensus_url, headers={"User-Agent": "netwatch/5.0"})
            with urlopen(req, timeout=60) as resp:
                text = resp.read().decode("utf-8", errors="replace")

            return self._parser.parse_consensus(text)

        except Exception as e:
            log.warning("Could not fetch full consensus: %s", e)
            return []
