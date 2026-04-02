# NETWATCH — v6 Execution Plan
> Generated: 2026-03-29 · Covers all research from Sessions 1 & 2
> Scope: 42 new features + 13 pending specced items across 10 sprints (~20 weeks)

---

## How to Read This Document

Each sprint has a theme, a set of modules, and per-module implementation specs.
Every module entry includes:
- **File path** — exactly where the code lives
- **Depends on** — what must exist first
- **Inputs** — what data it consumes
- **Outputs** — what it returns (Finding objects, enriched flows, etc.)
- **Key logic** — the actual detection algorithm, not pseudocode abstractions
- **Acceptance criteria** — how you know it's done
- **Report integration** — which HTML tab it surfaces in
- **MITRE mapping** — technique IDs for the mapper
- **Effort** — realistic working-day estimate

**Priority tiers used in sequencing:**
- `UNLOCK` — unblocks other work; do first regardless of interview value
- `INTERVIEW` — highest immediate portfolio signal, disproportionate ROI
- `COVERAGE` — fills genuine gaps, strong in aggregate
- `FRONTIER` — research-grade, takes longer, worth flagging in interviews as "in development"

---

## Sprint 0 — Foundation (Days 1–5)
**Theme: Make the specced items real so every subsequent sprint builds on working infrastructure.**

These are already in the HTML report with demo data. Getting them working means every sprint after this has a real pipeline to plug into.

---

### S0-1: SQLite Enrichment Cache
**File:** `enrichment/cache.py`
**Depends on:** Nothing — this is a prerequisite for everything else
**Effort:** 0.5 days
**Priority:** UNLOCK

**Key logic:**
```python
import sqlite3, json, time

class EnrichmentCache:
    def __init__(self, db_path="~/.netwatch/cache.db"):
        self.conn = sqlite3.connect(db_path)
        self._init_schema()

    def _init_schema(self):
        self.conn.execute("""
            CREATE TABLE IF NOT EXISTS enrichment (
                key TEXT PRIMARY KEY,
                value TEXT,
                expires_at REAL
            )
        """)

    def get(self, key: str):
        row = self.conn.execute(
            "SELECT value FROM enrichment WHERE key=? AND expires_at > ?",
            (key, time.time())
        ).fetchone()
        return json.loads(row[0]) if row else None

    def set(self, key: str, value, ttl_seconds=86400):
        self.conn.execute(
            "INSERT OR REPLACE INTO enrichment VALUES (?,?,?)",
            (key, json.dumps(value), time.time() + ttl_seconds)
        )
        self.conn.commit()
```

**Acceptance criteria:** VT/AbuseIPDB/OTX calls cache results; repeat runs on same PCAP skip API calls for known IPs.

---

### S0-2: API Rate Limiter with Exponential Backoff
**File:** `enrichment/rate_limiter.py`
**Depends on:** S0-1
**Effort:** 0.5 days
**Priority:** UNLOCK

**Key logic:** Token bucket per API key. VT: 4 req/min (free tier). AbuseIPDB: 1000/day. Implement as `asyncio.Semaphore` + sliding window counter. On 429 response: exponential backoff starting at 5s, max 300s.

**Acceptance criteria:** 100-IP enrichment batch completes without 429 errors on free tier keys.

---

### S0-3: trickest/cve Daily Sync + OpenCVE Webhook
**File:** `cve/sync.py`
**Depends on:** S0-1 (cache for CVE data)
**Effort:** 1 day
**Priority:** UNLOCK (CVE Intelligence tab depends on this)

**Key logic:**
- Poll `https://github.com/trickest/cve/commits/main.atom` daily via `aiohttp`
- For each new CVE commit: fetch raw JSON from trickest repo, extract network-visible indicators
- Store in SQLite: `(cve_id, description, network_indicators, kev_status, updated_at)`
- OpenCVE: poll REST API `/api/v1/cves?page=1&limit=50` sorted by `updated_at`
- `netwatch update --cves` CLI command triggers sync manually

**Acceptance criteria:** `cve/signatures.py` can load 500+ CVE signatures from local DB without network call.

---

### S0-4: Tor Consensus Live Fetch
**File:** `enrichment/tor_consensus.py`
**Depends on:** S0-1
**Effort:** 0.5 days
**Priority:** UNLOCK

**Key logic:** Fetch `https://onionoo.torproject.org/details?type=relay&running=true` → extract `or_addresses` list → cache in SQLite with 6-hour TTL. Fall back to bundled `data/tor_exit_nodes.txt` if fetch fails. Expose as `is_tor_exit(ip: str) -> bool`.

**Acceptance criteria:** Tor exit node check works offline using cached data; refreshes automatically when cache expires.

---

### S0-5: QUIC Transport Parameter Fingerprint DB
**File:** `data/quic_tp_threats.json` + `fingerprinting/quic_tp.py` (update)
**Depends on:** Nothing
**Effort:** 0.5 days
**Priority:** UNLOCK

**Key logic:** Populate `quic_tp_threats.json` with known fingerprints:
- Merlin: `{initial_max_data: 0, initial_max_stream_data: 0, CID_length: 20}`
- Non-browser QUIC: missing `grease` transport parameter
- Chrome QUIC: `max_idle_timeout: 30000`, GREASE values present
Build lookup function: `match_quic_fingerprint(params: dict) -> Optional[str]`

**Acceptance criteria:** Merlin QUIC traffic in `tests/pcaps/quic_c2_merlin.pcap` triggers fingerprint match.

---

### S0-6: SARIF Output Format
**File:** `reporting/sarif_reporter.py`
**Depends on:** Existing Finding model
**Effort:** 1 day
**Priority:** UNLOCK (GitHub Advanced Security integration)

**Key logic:** SARIF 2.1.0 schema. Each Finding → `result` object with `ruleId` (MITRE technique), `message`, `locations` (flow 5-tuple as artifactLocation), `level` mapped from severity. Bundle all results under single `run` with `tool.driver` = Netwatch metadata.

**Acceptance criteria:** SARIF output validates against `sariffiles.com` validator; GitHub uploads it without schema errors.

---

### S0-7: IsolationForest Flow Anomaly + HDBSCAN Clustering
**Files:** `ml/anomaly.py`, `ml/clustering.py`
**Depends on:** `core/flow_builder.py`
**Effort:** 1 day combined
**Priority:** COVERAGE

**Key logic (anomaly.py):**
```python
from sklearn.ensemble import IsolationForest
import numpy as np

FEATURES = ['duration', 'bytes_sent', 'bytes_recv', 'pkts_sent',
            'pkts_recv', 'avg_pkt_size', 'unique_dst_ports']

def score_flows(flows: list[Flow]) -> list[tuple[Flow, float]]:
    X = np.array([[getattr(f, feat) for feat in FEATURES] for f in flows])
    clf = IsolationForest(contamination=0.01, random_state=42)
    scores = clf.fit_predict(X)          # -1 = anomaly
    raw_scores = clf.score_samples(X)    # lower = more anomalous
    return list(zip(flows, raw_scores))
```

**Key logic (clustering.py):** HDBSCAN on same feature matrix. Cluster -1 (noise) = unclassified anomalous flows. Group by cluster label to find behavioral families (e.g., all beacon flows cluster together).

**Acceptance criteria:** On Cobalt Strike PCAP, beacon flows cluster separately from normal traffic with silhouette score > 0.4.

---

## Sprint 1 — Active Directory Attack Suite (Days 6–12)
**Theme: The highest competitive gap in PCAP tooling. No existing tool detects AD attacks from packets.**
**Priority: INTERVIEW — lead with this in every SOC interview.**

---

### S1-1: Kerberos Protocol Parser
**File:** `protocols/kerberos.py` (new)
**Depends on:** `core/flow_builder.py`
**Effort:** 1.5 days
**Priority:** INTERVIEW

**Key logic:**
```python
from impacket.krb5.asn1 import AS_REQ, AS_REP, TGS_REQ
from impacket.krb5.constants import EncryptionTypes
import dpkt

RC4_ETYPE = 23
AES128_ETYPE = 17
AES256_ETYPE = 18

class KerberosParser:
    def parse_packet(self, raw: bytes, src_ip: str, dst_port: int) -> Optional[KerberosMessage]:
        if dst_port != 88:
            return None
        try:
            msg_type = raw[6]  # Kerberos application tag
            if msg_type == 10:   # AS-REQ
                return self._parse_as_req(raw, src_ip)
            elif msg_type == 12: # TGS-REQ
                return self._parse_tgs_req(raw, src_ip)
        except Exception:
            return None

    def _parse_tgs_req(self, raw, src_ip) -> TGSRequest:
        req = TGS_REQ.load(raw)
        return TGSRequest(
            src_ip=src_ip,
            etypes=list(req['req-body']['etype']),
            target_spn=str(req['req-body']['sname']),
            till=str(req['req-body']['till']),  # far-future = tool automation
        )

    def _parse_as_req(self, raw, src_ip) -> ASRequest:
        req = AS_REQ.load(raw)
        pa_data_types = [pa['padata-type'] for pa in req.get('padata', [])]
        return ASRequest(
            src_ip=src_ip,
            has_enc_timestamp=128 not in pa_data_types and 2 not in pa_data_types,
            etypes=list(req['req-body']['etype']),
            target_user=str(req['req-body'].get('cname', {}).get('name-string', [''])[0]),
        )
```

**Acceptance criteria:** Correctly parses Kerberos traffic from `tests/pcaps/` (add kerberos test PCAP from Netresec/malware-traffic-analysis).

---

### S1-2: Kerberoasting Detection
**File:** `detection/ad_attacks.py` (new — primary AD module)
**Depends on:** S1-1
**Effort:** 0.5 days
**Priority:** INTERVIEW

**Detection logic:**
```python
def detect_kerberoasting(tgs_requests: list[TGSRequest]) -> list[Finding]:
    findings = []
    # Group by source IP
    by_src = defaultdict(list)
    for req in tgs_requests:
        by_src[req.src_ip].append(req)

    for src_ip, reqs in by_src.items():
        rc4_only = [r for r in reqs if RC4_ETYPE in r.etypes
                    and AES256_ETYPE not in r.etypes
                    and AES128_ETYPE not in r.etypes]
        if not rc4_only:
            continue

        severity = 'HIGH'
        notes = [f"RC4-only TGS-REQ targeting: {r.target_spn}" for r in rc4_only]

        # Escalate: multiple SPNs in short window = automated tool
        if len(rc4_only) > 3:
            severity = 'CRITICAL'
            notes.append(f"Automated sweep: {len(rc4_only)} SPNs requested")

        # Escalate further: far-future 'till' field = Rubeus/Impacket
        far_future = [r for r in rc4_only if '2037' in r.till]
        if far_future:
            notes.append("Tool indicator: till=20370913 (Rubeus/Impacket default)")

        findings.append(Finding(
            type='KERBEROASTING',
            severity=severity,
            src_ip=src_ip,
            mitre='T1558.003',
            notes=notes,
            sigma_rule=KERBEROASTING_SIGMA,
        ))
    return findings
```

**MITRE:** T1558.003 — Steal or Forge Kerberos Tickets: Kerberoasting
**Report tab:** New "Active Directory" tab (see S1-7)

---

### S1-3: AS-REP Roasting Detection
**File:** `detection/ad_attacks.py` (same module)
**Depends on:** S1-1
**Effort:** 0.5 days
**Priority:** INTERVIEW

**Detection logic:**
```python
def detect_asrep_roasting(as_requests: list[ASRequest]) -> list[Finding]:
    findings = []
    by_src = defaultdict(list)
    for req in as_requests:
        by_src[req.src_ip].append(req)

    for src_ip, reqs in by_src.items():
        # Core signal: AS-REQ with no pre-auth encrypted timestamp
        # AND RC4 in etype list
        vulnerable = [
            r for r in reqs
            if not r.has_enc_timestamp       # no PA-ENC-TIMESTAMP
            and RC4_ETYPE in r.etypes        # RC4 requested
        ]
        if not vulnerable:
            continue

        findings.append(Finding(
            type='ASREP_ROASTING',
            severity='CRITICAL' if len(vulnerable) > 1 else 'HIGH',
            src_ip=src_ip,
            mitre='T1558.004',
            notes=[
                f"Pre-auth disabled for: {r.target_user}" for r in vulnerable
            ] + (["Automated sweep: GetNPUsers/Rubeus pattern"]
                 if len(vulnerable) > 2 else []),
        ))
    return findings
```

**MITRE:** T1558.004 — AS-REP Roasting

---

### S1-4: LDAP Enumeration Detection (BloodHound/SharpHound Signatures)
**File:** `protocols/ldap.py` (new)
**Depends on:** `core/flow_builder.py`
**Effort:** 1.5 days
**Priority:** INTERVIEW

**Key logic:**
```python
import dpkt

BLOODHOUND_INDICATORS = {
    'sdflags_oid': '1.2.840.113556.1.4.801',  # SD_FLAGS control
    'dangerous_attributes': {'nTSecurityDescriptor', 'servicePrincipalName',
                              'userAccountControl', 'msDS-AllowedToDelegateTo'},
    'dangerous_filters': [
        '(servicePrincipalName=*)',          # Kerberoast prep
        '(userAccountControl:1.2.840.113556.1.4.803:=4194304)',  # AS-REP targets
        '(sAMAccountType=268435456)',         # group enumeration
        '(objectCategory=computer)',          # computer enumeration
    ],
}

class LDAPParser:
    def analyze_search(self, ldap_search: LDAPSearch, src_ip: str, timestamp: float):
        score = 0
        indicators = []

        # SDFlags control = near-unique to BloodHound
        if self.BLOODHOUND_INDICATORS['sdflags_oid'] in ldap_search.controls:
            score += 40
            indicators.append("SDFlags=0x04/0x05 control (BloodHound indicator)")

        # nTSecurityDescriptor attribute request
        if 'nTSecurityDescriptor' in ldap_search.attributes:
            score += 20
            indicators.append("nTSecurityDescriptor attribute (ACL enumeration)")

        # servicePrincipalName=* filter
        for dangerous_filter in self.BLOODHOUND_INDICATORS['dangerous_filters']:
            if dangerous_filter.lower() in ldap_search.filter.lower():
                score += 25
                indicators.append(f"Suspicious filter: {dangerous_filter}")

        # Broad SUBTREE scope across whole domain
        if ldap_search.scope == 'SUBTREE' and ldap_search.base_dn in ('DC=', ''):
            score += 15
            indicators.append("Domain-wide SUBTREE scope")

        return LDAPAnalysis(src_ip=src_ip, score=score, indicators=indicators,
                            timestamp=timestamp)
```

**Acceptance criteria:** Generates HIGH finding on SharpHound PCAP (generate one: `Invoke-BloodHound -CollectionMethod All` in test AD lab).

---

### S1-5: DCSync Detection (DRSUAPI Analysis)
**File:** `detection/ad_attacks.py` (same module)
**Depends on:** `core/flow_builder.py` (DCE/RPC flow tracking)
**Effort:** 1 day
**Priority:** INTERVIEW

**Key logic:**
```python
# DRSUAPI interface UUID (directory replication service)
DRSUAPI_UUID = bytes.fromhex('352514e3064bd111ab0400c04fc22ddc')
DSGETNC_FUNC = b'\x03\x00'  # DsGetNCChanges opcode at offset 22

# Impacket pre-sequence: SMB bind → DRSUAPI bind (within same src IP, <10s)
# Mimikatz pre-sequence: LDAP bind → DRSUAPI bind (within same src IP, <10s)

def detect_dcsync(flows: list[Flow], dc_ips: set[str]) -> list[Finding]:
    drsuapi_flows = [f for f in flows if DRSUAPI_UUID in f.payload_sample]
    findings = []

    for flow in drsuapi_flows:
        # Source is not a known DC = immediate HIGH
        is_non_dc_source = flow.src_ip not in dc_ips
        severity = 'HIGH' if is_non_dc_source else 'INFO'

        # Protocol-level escalation: Impacket SMB→DRSUAPI sequence
        preceding_smb = find_preceding_flow(flows, flow.src_ip, 'SMB', window=10)
        preceding_ldap = find_preceding_flow(flows, flow.src_ip, 'LDAP', window=10)

        if preceding_smb:
            severity = 'CRITICAL'
            tool = 'Impacket secretsdump (SMB→DRSUAPI sequence)'
        elif preceding_ldap:
            severity = 'CRITICAL'
            tool = 'Mimikatz (LDAP→DRSUAPI sequence)'
        else:
            tool = 'Unknown DCSync tool'

        # KRBTGT targeting = Golden Ticket preparation
        if b'KRBTGT' in flow.payload_sample.upper():
            severity = 'CRITICAL'
            tool += ' — KRBTGT targeted (Golden Ticket preparation)'

        findings.append(Finding(
            type='DCSYNC',
            severity=severity,
            src_ip=flow.src_ip,
            dst_ip=flow.dst_ip,
            mitre='T1003.006',
            notes=[tool, f"Non-DC source: {is_non_dc_source}"],
        ))
    return findings
```

**MITRE:** T1003.006 — OS Credential Dumping: DCSync

---

### S1-6: AD Kill-Chain Correlator
**File:** `detection/ad_attack_chain.py` (new)
**Depends on:** S1-1 through S1-5
**Effort:** 1 day
**Priority:** INTERVIEW — this is the novel capability

**Key logic:**
```python
TECHNIQUE_SCORES = {
    'ldap_spn_enum': 15,       # servicePrincipalName=* filter
    'ldap_asrep_enum': 15,     # userAccountControl pre-auth enum
    'ldap_bloodhound': 30,     # SDFlags + nTSecurityDescriptor
    'kerberoasting': 35,       # TGS-REQ etype=23 no AES
    'asrep_roasting': 35,      # AS-REQ no preauth etype=23
    'dcsync_non_dc': 50,       # DRSUAPI from workstation
    'dcsync_impacket': 65,     # SMB→DRSUAPI sequence
    'dcsync_mimikatz': 65,     # LDAP→DRSUAPI sequence
    'pass_the_hash': 40,       # LmChallengeResponseLen=0
    'lateral_smb': 20,         # ADMIN$ + PSEXESVC
    'ntlm_relay': 45,          # Responder poisoning + relay
}

SCORE_THRESHOLDS = {
    50:  ('HIGH',     'Active AD reconnaissance'),
    80:  ('HIGH',     'AD credential attack in progress'),
    100: ('CRITICAL', 'Full AD attack chain confirmed'),
    130: ('CRITICAL', 'AD domain compromise — immediate response required'),
}

class ADAttackCorrelator:
    def __init__(self):
        self.scores: dict[str, int] = defaultdict(int)
        self.events: dict[str, list] = defaultdict(list)

    def record(self, src_ip: str, technique: str, timestamp: float, detail: str):
        self.scores[src_ip] += TECHNIQUE_SCORES.get(technique, 0)
        self.events[src_ip].append({
            'technique': technique,
            'timestamp': timestamp,
            'detail': detail,
        })

    def get_chain_findings(self) -> list[Finding]:
        findings = []
        for src_ip, score in self.scores.items():
            if score < 50:
                continue
            severity, description = max(
                ((thresh, desc) for thresh, (sev, desc) in SCORE_THRESHOLDS.items()
                 if score >= thresh),
                key=lambda x: x[0]
            )[1], None
            # Determine severity
            for thresh in sorted(SCORE_THRESHOLDS.keys(), reverse=True):
                if score >= thresh:
                    severity, description = SCORE_THRESHOLDS[thresh]
                    break

            chain_events = sorted(self.events[src_ip], key=lambda e: e['timestamp'])
            attack_duration = (chain_events[-1]['timestamp']
                               - chain_events[0]['timestamp'])

            findings.append(Finding(
                type='AD_ATTACK_CHAIN',
                severity=severity,
                src_ip=src_ip,
                mitre='T1078.002',  # Valid Accounts: Domain Accounts
                notes=[
                    f"Cumulative threat score: {score}/130",
                    f"Techniques observed: {len(chain_events)}",
                    f"Attack duration: {attack_duration:.0f}s",
                    f"Chain: {' → '.join(e['technique'] for e in chain_events)}",
                    description,
                ],
                raw_chain=chain_events,
            ))
        return findings
```

**Report integration:** New "Active Directory" tab showing:
- Threat score gauge per source IP
- Attack chain timeline (each technique as a node, arrows showing progression)
- MITRE ATT&CK sub-technique breakdown

**Acceptance criteria:** On a simulated attack PCAP (BloodHound + Kerberoast + DCSync from same IP), correlator fires CRITICAL with full chain narrative.

---

### S1-7: Active Directory Report Tab
**File:** `reporting/html_reporter.py` (add tab)
**Depends on:** S1-1 through S1-6
**Effort:** 0.5 days
**Priority:** INTERVIEW

**Tab content:**
- Summary card: "X source IPs triggered AD attack detection"
- Threat score table: IP | Score | Techniques | First seen | Last seen
- Chain visualization: horizontal kill-chain strip per high-scoring IP (reuse existing attack chain component)
- Per-finding expandable: raw LDAP queries, Kerberos etype lists, DRSUAPI UUID confirmation
- Export: Sigma rules for all AD techniques detected

---

## Sprint 2 — HTTP/2 C2 Detection Suite (Days 13–19)
**Theme: Zero competition. No PCAP tool in existence does HTTP/2 stream-level behavioral analysis.**

---

### S2-1: HTTP/2 Frame Parser
**File:** `protocols/http2.py` (new)
**Depends on:** `core/flow_builder.py` (TCP stream reassembly)
**Effort:** 1.5 days
**Priority:** INTERVIEW

**Key logic:**
```python
from h2.connection import H2Connection
from h2.config import H2Configuration
from h2.events import (RequestReceived, StreamEnded, SettingsAcknowledged,
                        ConnectionTerminated, StreamReset)

class HTTP2Parser:
    """
    Parses HTTP/2 frames from raw reassembled TCP byte stream.
    Uses hyper-h2 in server mode to consume client-originated frames.
    pip install h2
    """
    def parse_stream(self, tcp_payload: bytes) -> HTTP2Session:
        config = H2Configuration(client_side=False)
        conn = H2Connection(config=config)
        session = HTTP2Session()

        try:
            events = conn.receive_data(tcp_payload)
            for event in events:
                if isinstance(event, SettingsAcknowledged):
                    session.settings = dict(conn.remote_settings)
                elif isinstance(event, RequestReceived):
                    session.add_stream(event.stream_id, event.headers)
                elif isinstance(event, StreamReset):
                    session.record_rst(event.stream_id, event.error_code)
        except Exception:
            pass  # Partial captures, TLS, etc.

        return session
```

**Acceptance criteria:** Correctly extracts SETTINGS frames and stream sequences from a captured HTTP/2 PCAP (generate using `curl --http2 https://target`).

---

### S2-2: HTTP/2 C2 Detection Engine
**File:** `detection/http2_c2.py` (new)
**Depends on:** S2-1
**Effort:** 2 days
**Priority:** INTERVIEW

**Detection logic — four independent signals:**

```python
# --- Signal 1: SETTINGS Frame Fingerprint ---
BROWSER_SETTINGS = {
    'INITIAL_WINDOW_SIZE': {6291456, 131072},   # Chrome, Firefox
    'ENABLE_PUSH': {0},                           # Both disable push
    'MAX_HEADER_LIST_SIZE': {262144},             # Chrome only; absence = non-Chrome
}
C2_WINDOW_SIZES = {65535, 4096}  # Go/Python net/http defaults

def score_settings(settings: dict) -> tuple[int, list[str]]:
    score, indicators = 0, []
    window = settings.get('INITIAL_WINDOW_SIZE', 65535)
    if window in C2_WINDOW_SIZES:
        score += 30
        indicators.append(f"Non-browser INITIAL_WINDOW_SIZE={window} (Go/Python default)")
    if settings.get('ENABLE_PUSH', 0) == 1:
        score += 15
        indicators.append("ENABLE_PUSH=1 (browsers disable; C2 misconfiguration)")
    if 'MAX_HEADER_LIST_SIZE' not in settings:
        score += 10
        indicators.append("MAX_HEADER_LIST_SIZE absent (Chrome sets 262144)")
    return score, indicators

# --- Signal 2: HPACK Compression Ratio (beaconing fingerprint) ---
def score_hpack_compression(streams: list[H2Stream]) -> tuple[int, list[str]]:
    if len(streams) < 3:
        return 0, []
    # After stream 1, repeated headers should be HPACK-indexed
    # C2 beaconing: same User-Agent/Host/Cookie every stream = high compression
    # Humans: headers vary (Referer changes, Cookie updates)
    compression_ratios = []
    for stream in streams[2:]:  # Skip first two (fresh table)
        if stream.headers_raw_size > 0:
            ratio = 1 - (stream.headers_wire_size / stream.headers_raw_size)
            compression_ratios.append(ratio)
    if not compression_ratios:
        return 0, []
    avg_ratio = sum(compression_ratios) / len(compression_ratios)
    if avg_ratio > 0.85:  # >85% compression = identical headers every request
        return 35, [f"HPACK compression ratio {avg_ratio:.2f} (beaconing: identical headers)"]
    return 0, []

# --- Signal 3: Rapid Reset Detection (CVE-2023-44487) ---
def detect_rapid_reset(session: HTTP2Session) -> tuple[int, list[str]]:
    # HEADERS→RST_STREAM pairs within 10ms
    rapid_resets = sum(
        1 for stream_id, rst_ts in session.rst_timestamps.items()
        if stream_id in session.headers_timestamps
        and rst_ts - session.headers_timestamps[stream_id] < 0.010
    )
    if rapid_resets > 10:
        return 80, [f"Rapid Reset: {rapid_resets} HEADERS→RST_STREAM < 10ms (CVE-2023-44487)"]
    if rapid_resets > 3:
        return 40, [f"Suspicious RST_STREAM rate: {rapid_resets} rapid cancellations"]
    return 0, []

# --- Signal 4: Stream Ordering Pattern ---
def detect_beacon_streams(session: HTTP2Session) -> tuple[int, list[str]]:
    # C2 beaconing: monotonically increasing odd stream IDs, same path
    paths = [s.path for s in session.streams if s.path]
    if len(paths) < 5:
        return 0, []
    unique_paths = set(paths)
    if len(unique_paths) == 1 and len(paths) > 5:
        return 40, [f"Single path repeated {len(paths)}x across streams: {paths[0]}"]
    if len(unique_paths) <= 2 and len(paths) > 10:
        return 25, [f"Only {len(unique_paths)} distinct paths across {len(paths)} streams"]
    return 0, []
```

**Scoring thresholds:** ≥40 = MEDIUM, ≥60 = HIGH, ≥80 = CRITICAL
**MITRE:** T1071.001 (Application Layer Protocol: Web Protocols), T1219 (Remote Access Software)
**Report tab:** Fingerprints tab (new HTTP/2 sub-section) + Threats tab

---

### S2-3: HTTP/2 Integration with Existing FFT Beacon Detection
**File:** `detection/beaconing.py` (extend)
**Depends on:** S2-2
**Effort:** 0.5 days
**Priority:** INTERVIEW

**Key logic:** Extract HTTP/2 PING frame timestamps from sessions identified in S2-2. Feed the PING→PONG inter-arrival times into the existing `fft_beacon_score()` function. HTTP/2 PING is the WebSocket PING equivalent — C2 frameworks use it as a heartbeat. The FFT engine doesn't care whether the timing series came from TCP flow intervals or H2 PING frames.

**Acceptance criteria:** CS beacon that uses HTTP/2 transport triggers both H2 SETTINGS finding AND FFT beacon finding.

---

## Sprint 3 — WebSocket & mTLS C2 Detection (Days 20–24)
**Theme: Close the gap on Sliver (mTLS) and Mythic/custom implants (WebSocket). Together these cover the top two emerging C2 transports.**

---

### S3-1: WebSocket C2 Detector
**File:** `detection/websocket_c2.py` (new)
**Depends on:** `protocols/http.py`, `detection/beaconing.py`
**Effort:** 2 days
**Priority:** INTERVIEW

**Key logic:**
```python
WS_UPGRADE_INDICATORS = {
    'upgrade_header': 'websocket',
    'connection_header': 'upgrade',
    'required_headers': {'Sec-WebSocket-Key'},
}

class WebSocketC2Detector:

    def analyze_upgrade(self, http_request: HTTPRequest) -> Optional[WSSession]:
        if http_request.headers.get('Upgrade', '').lower() != 'websocket':
            return None

        # Browsers always negotiate per-message deflate compression
        extensions = http_request.headers.get('Sec-WebSocket-Extensions', '')
        no_compression = 'permessage-deflate' not in extensions

        return WSSession(
            src_ip=http_request.src_ip,
            dst_ip=http_request.dst_ip,
            host=http_request.host,
            timestamp=http_request.timestamp,
            no_compression=no_compression,
        )

    def analyze_session(self, session: WSSession, frames: list[WSFrame]) -> list[Finding]:
        findings = []
        score, indicators = 0, []

        # --- Signal 1: Binary-only frames ---
        opcodes = [f.opcode for f in frames]
        binary_ratio = opcodes.count(0x2) / len(opcodes) if opcodes else 0
        if binary_ratio > 0.95:
            score += 35
            indicators.append(f"Binary-only frames ({binary_ratio:.0%}) — C2 data channel")

        # --- Signal 2: No permessage-deflate negotiated ---
        if session.no_compression:
            score += 15
            indicators.append("No per-message compression (all browsers negotiate this)")

        # --- Signal 3: Apply FFT to PING frame intervals ---
        ping_timestamps = [f.timestamp for f in frames if f.opcode == 0x9]
        if len(ping_timestamps) > 8:
            fft_score = fft_beacon_score(ping_timestamps)
            if fft_score > 0.7:
                score += 40
                indicators.append(f"FFT beacon pattern in PING intervals (score={fft_score:.2f})")

        # --- Signal 4: Long-duration WebSocket from non-browser process ---
        duration = frames[-1].timestamp - frames[0].timestamp if len(frames) > 1 else 0
        if duration > 1800:  # 30+ minute persistent session
            score += 20
            indicators.append(f"Persistent WebSocket {duration/60:.0f}min — unusual for browsers")

        # --- Signal 5: Frame size bimodal distribution (command+response pattern) ---
        sizes = [f.payload_length for f in frames if f.opcode == 0x2]
        if sizes:
            small = [s for s in sizes if s < 200]
            large = [s for s in sizes if s > 1000]
            if len(small) > 5 and len(large) > 5:
                score += 20
                indicators.append("Bimodal frame sizes: small commands + large responses")

        if score >= 40:
            findings.append(Finding(
                type='WEBSOCKET_C2',
                severity='CRITICAL' if score >= 80 else 'HIGH',
                src_ip=session.src_ip,
                dst_ip=session.dst_ip,
                mitre='T1071.001',
                notes=indicators,
            ))
        return findings
```

**MITRE:** T1071.001, T1102 (Web Service)

---

### S3-2: mTLS Fingerprinting (Sliver Detection)
**File:** `fingerprinting/ja4.py` (extend) + `detection/mtls_c2.py` (new)
**Depends on:** Existing TLS handshake parser
**Effort:** 1 day
**Priority:** INTERVIEW

**Key logic:**
```python
class MTLSAnalyzer:
    """
    Mutual TLS is extremely rare in normal HTTPS.
    When present: check if client cert is from known enterprise CA.
    If CA is unknown + cert is self-signed or fresh → very likely Sliver/custom implant.
    """

    def analyze_handshake(self, tls_handshake: TLSHandshake) -> Optional[Finding]:
        # Only fire if server sent CertificateRequest AND client responded
        if not (tls_handshake.server_requested_cert and tls_handshake.client_cert):
            return None

        client_cert = tls_handshake.client_cert
        indicators = []

        # Self-signed: issuer == subject
        if client_cert.issuer == client_cert.subject:
            indicators.append("Self-signed client certificate (enterprise mTLS uses CA)")

        # CA not in trusted enterprise CA list
        if client_cert.issuer not in KNOWN_ENTERPRISE_CAs:
            indicators.append(f"Unknown CA: {client_cert.issuer}")

        # Cert age: Sliver default = 1 year, but very fresh = new implant deployment
        cert_age_days = (datetime.now() - client_cert.not_before).days
        if cert_age_days < 7:
            indicators.append(f"Client cert {cert_age_days}d old — new implant deployment")

        # CN is random hex/UUID (Sliver pattern)
        if re.match(r'^[0-9a-f]{8,}$', client_cert.cn, re.I):
            indicators.append(f"Random hex CN: {client_cert.cn} (Sliver implant pattern)")

        # No Subject Alternative Names
        if not client_cert.sans:
            indicators.append("No SANs in client cert (enterprise certs always have SANs)")

        # Cross-reference: CA not in CT logs (using existing ct_logs.py)
        ca_ct_result = ct_logs.check_cert(client_cert.issuer_fingerprint)
        if not ca_ct_result.found:
            indicators.append("CA certificate has no CT log entries")

        if len(indicators) >= 2:
            return Finding(
                type='MTLS_C2_IMPLANT',
                severity='HIGH',
                src_ip=tls_handshake.src_ip,
                mitre='T1573.002',  # Encrypted Channel: Asymmetric Cryptography
                notes=indicators,
                note="Sliver C2 or custom implant using mutual TLS",
            )
        return None
```

**MITRE:** T1573.002, T1219

---

## Sprint 4 — Network Layer Expansion (Days 25–32)
**Theme: Three high-value detections with clean implementations. DNS rebinding is a 1-day win. IPv6 closes an architectural gap. NTLM relay completes lateral movement coverage.**

---

### S4-1: DNS Rebinding Detection
**File:** `detection/dns_rebinding.py` (new)
**Depends on:** `protocols/dns.py`
**Effort:** 1 day
**Priority:** COVERAGE

**Key logic:**
```python
RFC1918_RANGES = [
    ipaddress.ip_network('10.0.0.0/8'),
    ipaddress.ip_network('172.16.0.0/12'),
    ipaddress.ip_network('192.168.0.0/16'),
    ipaddress.ip_network('127.0.0.0/8'),
    ipaddress.ip_network('169.254.0.0/16'),
]

class DNSRebindingDetector:
    def __init__(self):
        # Cache: domain → list of (timestamp, resolved_ip, ttl)
        self.resolution_history: dict[str, list] = defaultdict(list)

    def process_dns_response(self, response: DNSResponse):
        for answer in response.answers:
            if answer.type != 'A':
                continue
            history = self.resolution_history[answer.name]
            history.append({
                'ts': response.timestamp,
                'ip': answer.rdata,
                'ttl': answer.ttl,
                'is_private': any(
                    ipaddress.ip_address(answer.rdata) in net
                    for net in RFC1918_RANGES
                ),
            })
            self._check_rebind(answer.name, history)

    def _check_rebind(self, domain: str, history: list) -> Optional[Finding]:
        if len(history) < 2:
            return None
        recent = history[-1]
        previous = history[-2]

        # Short TTL on previous response = rebinding setup
        ttl_was_short = previous['ttl'] < 60

        # Resolution flipped from public to private
        flipped = (not previous['is_private'] and recent['is_private'])

        if ttl_was_short and flipped:
            return Finding(
                type='DNS_REBINDING',
                severity='HIGH',
                domain=domain,
                mitre='T1557',  # Adversary-in-the-Middle
                notes=[
                    f"Domain: {domain}",
                    f"Phase 1: resolved to {previous['ip']} (public), TTL={previous['ttl']}s",
                    f"Phase 2: resolved to {recent['ip']} (private RFC 1918)",
                    "Classic DNS rebinding attack — browser now treats internal IP as same origin",
                ],
            )
        return None
```

**MITRE:** T1557 (Adversary-in-the-Middle), CAPEC-275

---

### S4-2: IPv6 Attack Suite
**File:** `protocols/ipv6.py` (new), `detection/ipv6_attacks.py` (new)
**Depends on:** `core/flow_builder.py`
**Effort:** 2 days
**Priority:** COVERAGE

**Five detections in one module:**

```python
class IPv6AttackDetector:

    def detect_rogue_ra(self, pkt) -> Optional[Finding]:
        """Rogue Router Advertisement — DHCPv6 hijack precursor."""
        if ICMPv6ND_RA not in pkt:
            return None
        src_mac = pkt[Ether].src if Ether in pkt else None
        if src_mac not in self.known_router_macs:
            return Finding(
                type='ROGUE_ROUTER_ADVERTISEMENT',
                severity='HIGH',
                src_ip=pkt[IPv6].src,
                mitre='T1557.001',
                notes=[
                    f"ICMPv6 Router Advertisement from unknown MAC: {src_mac}",
                    "Possible mitm6/Responder DHCPv6 attack",
                    f"M-flag={pkt[ICMPv6ND_RA].M}, O-flag={pkt[ICMPv6ND_RA].O}",
                ],
            )

    def detect_rogue_dhcpv6(self, pkt) -> Optional[Finding]:
        """Rogue DHCPv6 server — DNS hijack via IPv6 address assignment."""
        # DHCPv6 Advertise from non-authorized server
        if not (UDP in pkt and pkt[UDP].sport == 547):
            return None
        if pkt[IPv6].src not in self.authorized_dhcpv6_servers:
            return Finding(
                type='ROGUE_DHCPV6_SERVER',
                severity='CRITICAL',
                src_ip=pkt[IPv6].src,
                mitre='T1557.001',
                notes=[
                    "DHCPv6 Advertise from unauthorized server",
                    "mitm6 attack vector — assigns attacker as DNS server",
                    "All NTLM auth on network may be relayable",
                ],
            )

    def detect_unsolicited_na(self, pkt) -> Optional[Finding]:
        """Unsolicited Neighbor Advertisement — IPv6 ARP-spoof equivalent."""
        if ICMPv6ND_NA not in pkt:
            return None
        na = pkt[ICMPv6ND_NA]
        # Unsolicited NA has Override flag set, no preceding NS
        if na.O and not self.has_preceding_ns(pkt[IPv6].src):
            return Finding(
                type='IPV6_NEIGHBOR_CACHE_POISONING',
                severity='HIGH',
                src_ip=pkt[IPv6].src,
                mitre='T1557',
                notes=["Unsolicited NA with Override flag — IPv6 neighbor cache poisoning"],
            )

    def detect_ipv6_tunnel(self, pkt) -> Optional[Finding]:
        """6to4 / Teredo IPv6-in-IPv4 tunneling (firewall bypass)."""
        if IP not in pkt:
            return None
        # 6to4: IP protocol 41
        if pkt[IP].proto == 41:
            return Finding(
                type='IPV6_IN_IPV4_TUNNEL',
                severity='MEDIUM',
                src_ip=pkt[IP].src,
                mitre='T1599.001',  # Network Boundary Bridging: Network Address Translation Traversal
                notes=["6to4 encapsulation (IP proto 41) — possible IPv4 firewall bypass"],
            )
        # Teredo: UDP/3544
        if UDP in pkt and pkt[UDP].dport == 3544:
            return Finding(
                type='TEREDO_TUNNEL',
                severity='MEDIUM',
                src_ip=pkt[IP].src,
                mitre='T1599.001',
                notes=["Teredo IPv6 tunnel (UDP/3544) — possible firewall bypass via NAT traversal"],
            )
```

---

### S4-3: NTLM Relay Detection
**File:** `detection/lateral_movement.py` (extend)
**Depends on:** Existing NTLM parsing in lateral_movement.py
**Effort:** 1.5 days
**Priority:** COVERAGE

**Key logic:**
```python
def detect_ntlm_relay(flows: list[Flow]) -> list[Finding]:
    """
    NTLM relay requires an attacker to receive auth from Host A
    and simultaneously forward it to Host B.
    Signature: two NTLM auth sequences from same relay IP, < 100ms apart.
    """
    # Step 1: Find all NTLM CHALLENGE→AUTHENTICATE sequences
    ntlm_sessions = extract_ntlm_sessions(flows)

    # Step 2: Group by IP that RECEIVED the authenticate
    by_receiver = defaultdict(list)
    for session in ntlm_sessions:
        by_receiver[session.server_ip].append(session)

    findings = []
    for relay_ip, sessions in by_receiver.items():
        # Step 3: For each IP that received NTLM auth,
        # check if it ALSO initiated NTLM auth to a different host shortly after
        inbound = [s for s in sessions if s.server_ip == relay_ip]
        outbound = [s for s in ntlm_sessions
                    if s.client_ip == relay_ip and s.server_ip != relay_ip]

        for inb in inbound:
            for out in outbound:
                relay_latency = abs(out.timestamp - inb.timestamp)
                if relay_latency < 0.1:  # 100ms relay window
                    findings.append(Finding(
                        type='NTLM_RELAY',
                        severity='CRITICAL',
                        src_ip=relay_ip,
                        mitre='T1557.001',
                        notes=[
                            f"Relay: {inb.client_ip} → {relay_ip} → {out.server_ip}",
                            f"Relay latency: {relay_latency*1000:.0f}ms",
                            "NTLMRelayx/Responder pattern",
                        ],
                    ))

    # Also detect: LLMNR/NBT-NS poisoning precursor
    llmnr_responses = [f for f in flows
                       if f.dst_ip == 'ff02::1:3' or f.dst_ip == '224.0.0.252'
                       and f.protocol == 'LLMNR']
    # Check for responses from non-queried hosts
    for resp in llmnr_responses:
        if resp.src_ip not in known_responder_ips:
            findings.append(Finding(
                type='LLMNR_POISONING',
                severity='HIGH',
                src_ip=resp.src_ip,
                mitre='T1557.001',
                notes=["LLMNR response from unexpected source — possible Responder poisoning"],
            ))

    return findings
```

---

## Sprint 5 — Kubernetes & Cloud C2 (Days 33–40)
**Theme: The modern attack surface. K8s is in 90% of enterprises. Cloud API C2 is the APT playbook.**

---

### S5-1: Kubernetes Attack Detection
**File:** `detection/k8s_attacks.py` (new)
**Depends on:** `protocols/http.py`
**Effort:** 2.5 days
**Priority:** COVERAGE

**Key logic:**
```python
K8S_API_PATHS = {
    '/api/v1/secrets': ('SECRET_ENUMERATION', 'CRITICAL', 'T1552.007'),
    '/api/v1/pods': ('POD_ENUMERATION', 'HIGH', 'T1613'),
    '/api/v1/namespaces': ('NAMESPACE_ENUMERATION', 'HIGH', 'T1613'),
    '/apis/rbac.authorization.k8s.io': ('RBAC_ENUMERATION', 'HIGH', 'T1087'),
}

K8S_DANGEROUS_METHODS = {
    ('POST', '/api/v1/namespaces/{ns}/pods'): ('PRIVILEGED_POD_CREATION', 'CRITICAL'),
    ('POST', '/api/v1/namespaces/{ns}/pods/{pod}/exec'): ('POD_EXEC', 'CRITICAL'),
    ('PATCH', '/api/v1/nodes/{node}'): ('NODE_COMPROMISE', 'CRITICAL'),
}

class K8sAttackDetector:
    def __init__(self, api_server_ips: set[str], cluster_cidr: str):
        self.api_server_ips = api_server_ips
        self.cluster_cidr = ipaddress.ip_network(cluster_cidr)

    def analyze_request(self, req: HTTPRequest) -> list[Finding]:
        findings = []

        # Requests to K8s API (port 6443) from outside cluster CIDR
        if req.dst_port == 6443:
            src = ipaddress.ip_address(req.src_ip)
            if src not in self.cluster_cidr:
                findings.append(Finding(
                    type='K8S_EXTERNAL_API_ACCESS',
                    severity='HIGH',
                    src_ip=req.src_ip,
                    mitre='T1613',
                    notes=[f"K8s API access from external IP: {req.src_ip}",
                           f"Path: {req.path}"],
                ))

        # etcd direct access — ALWAYS CRITICAL
        if req.dst_port == 2379:
            findings.append(Finding(
                type='ETCD_DIRECT_ACCESS',
                severity='CRITICAL',
                src_ip=req.src_ip,
                mitre='T1552.007',
                notes=[
                    "Direct etcd access (port 2379) — bypasses K8s admission control",
                    "All cluster secrets readable/writable without audit logging",
                    f"Request path: {req.path}",
                ],
            ))

        # kubelet unauthorized exec (port 10250)
        if req.dst_port == 10250 and '/exec' in req.path:
            if req.src_ip not in self.api_server_ips:
                findings.append(Finding(
                    type='KUBELET_UNAUTHORIZED_EXEC',
                    severity='CRITICAL',
                    src_ip=req.src_ip,
                    mitre='T1609',  # Container Administration Command
                    notes=[
                        "Kubelet exec API called from non-API-server IP",
                        "Remote code execution on Kubernetes node",
                        f"Target pod: {req.path}",
                    ],
                ))

        # Dangerous API paths
        for path_pattern, (finding_type, severity, mitre) in K8S_API_PATHS.items():
            if req.path.startswith(path_pattern):
                findings.append(Finding(
                    type=f'K8S_{finding_type}',
                    severity=severity,
                    src_ip=req.src_ip,
                    mitre=mitre,
                    notes=[f"K8s {finding_type.replace('_', ' ').lower()}: {req.path}"],
                ))

        return findings
```

**MITRE:** T1613, T1552.007, T1609, T1611 (Escape to Host)

---

### S5-2: Cloud API C2 Detection
**File:** `detection/cloud_c2.py` (new)
**Depends on:** `protocols/http.py`, `ebpf/attribution.py`
**Effort:** 2 days
**Priority:** COVERAGE

**Key logic:**
```python
CLOUD_C2_ENDPOINTS = {
    'graph.microsoft.com': {
        'legitimate_processes': {'msedge.exe', 'OUTLOOK.EXE', 'Teams.exe', 'onedrive.exe'},
        'c2_paths': ['/v1.0/me/mailFolders/drafts', '/v1.0/me/drive/root:/',
                     '/v1.0/teams/', '/v1.0/users/'],
        'mitre': 'T1102.002',
    },
    'api.github.com': {
        'legitimate_processes': {'git', 'gh', 'code'},
        'c2_paths': ['/repos/', '/gists/'],
        'mitre': 'T1102',
    },
    '*.sharepoint.com': {
        'legitimate_processes': {'OUTLOOK.EXE', 'WINWORD.EXE', 'msedge.exe'},
        'c2_paths': ['/sites/', '/_api/web/'],
        'mitre': 'T1102.002',
    },
    'slack.com': {  # Extends existing Slack webhook detection
        'legitimate_processes': {'slack'},
        'c2_paths': ['/api/chat.postMessage', '/api/files.upload'],
        'mitre': 'T1102.002',
    },
}

def detect_cloud_api_c2(req: HTTPRequest, process_name: Optional[str]) -> Optional[Finding]:
    """
    Primary signal: cloud service API call from unexpected process.
    Requires eBPF attribution to be most effective.
    Without eBPF: flag based on User-Agent anomalies + path patterns.
    """
    for domain, config in CLOUD_C2_ENDPOINTS.items():
        if not matches_domain(req.host, domain):
            continue

        # With eBPF: check if process is in legitimate list
        if process_name and process_name not in config['legitimate_processes']:
            c2_path_match = any(req.path.startswith(p) for p in config['c2_paths'])
            if c2_path_match:
                return Finding(
                    type='CLOUD_API_C2',
                    severity='CRITICAL',
                    src_ip=req.src_ip,
                    mitre=config['mitre'],
                    notes=[
                        f"Cloud API C2: {req.host}{req.path}",
                        f"Unexpected process: {process_name} (not in {config['legitimate_processes']})",
                        "Living-off-trusted-platform C2 technique",
                    ],
                )

        # Without eBPF: fall back to User-Agent analysis
        ua = req.headers.get('User-Agent', '')
        suspicious_uas = not any(legit in ua for legit in ['Chrome', 'Firefox', 'Edge', 'Safari'])
        if suspicious_uas and any(req.path.startswith(p) for p in config['c2_paths']):
            return Finding(
                type='CLOUD_API_C2_SUSPECTED',
                severity='HIGH',
                src_ip=req.src_ip,
                mitre=config['mitre'],
                notes=[
                    f"Cloud API {req.host}{req.path} from non-browser User-Agent: {ua[:100]}",
                    "Possible cloud API C2 (enable eBPF for process confirmation)",
                ],
            )
    return None
```

---

## Sprint 6 — WASM + MCP + DoH Fingerprinting (Days 41–47)
**Theme: Three distinct threat surfaces with a shared theme — new protocol layers that existing tools don't analyze.**

---

### S6-1: WASM Malware Detector
**File:** `detection/wasm_detector.py` (new)
**Depends on:** `protocols/http.py`, `enrichment/ct_logs.py`
**Effort:** 2 days
**Priority:** COVERAGE

**Key logic:**
```python
WASM_MAGIC = b'\x00\x61\x73\x6D\x01\x00\x00\x00'
MINING_PORTS = {3333, 4444, 5555, 7777, 14433, 45700}
STRATUM_SIGNATURE = b'"method":"mining.'

def detect_wasm_delivery(http_response: HTTPResponse, flows: list[Flow]) -> list[Finding]:
    findings = []

    # Identify WASM payload
    if not (http_response.body[:8] == WASM_MAGIC
            or 'application/wasm' in http_response.content_type
            or http_response.url.endswith('.wasm')):
        return []

    size = len(http_response.body)
    score, indicators = 0, []

    # Size: miners are compact
    if size < 512_000:
        score += 20
        indicators.append(f"Compact WASM payload ({size/1024:.0f}KB) — cryptominer profile")

    # Delivery domain: CT log age check (reuse existing ct_logs.py)
    ct_result = ct_logs.check_domain(http_response.host)
    if ct_result.cert_age_days < 30:
        score += 30
        indicators.append(f"WASM delivery domain {ct_result.cert_age_days}d old — fresh registration")

    # No Cache-Control (miners don't cache)
    if 'no-cache' in http_response.cache_control.lower():
        score += 10
        indicators.append("no-cache WASM delivery (legitimate CDN Wasm is long-cached)")

    # Served as octet-stream instead of application/wasm
    if 'octet-stream' in http_response.content_type:
        score += 10
        indicators.append("Content-Type: application/octet-stream for WASM (evasion technique)")

    # WASM entropy — high entropy compressed vs. low entropy = obfuscated code
    entropy = calculate_entropy(http_response.body)
    if entropy > 7.8:
        score += 15
        indicators.append(f"High entropy WASM ({entropy:.2f} bits/byte) — packed/obfuscated")

    if score >= 30:
        findings.append(Finding(
            type='SUSPICIOUS_WASM_DELIVERY',
            severity='HIGH' if score >= 50 else 'MEDIUM',
            src_ip=http_response.client_ip,
            dst_ip=http_response.server_ip,
            mitre='T1059.007',
            notes=indicators,
        ))

    # Post-load: check for mining pool connections from same client within 30s
    wasm_client = http_response.client_ip
    wasm_ts = http_response.timestamp

    for flow in flows:
        if (flow.src_ip == wasm_client
                and flow.dst_port in MINING_PORTS
                and abs(flow.timestamp - wasm_ts) < 30):
            findings.append(Finding(
                type='WASM_CRYPTOMINER_POST_LOAD',
                severity='CRITICAL',
                src_ip=wasm_client,
                dst_ip=flow.dst_ip,
                mitre='T1496',
                notes=[
                    f"Mining pool connection {flow.dst_ip}:{flow.dst_port} "
                    f"{flow.timestamp - wasm_ts:.1f}s after WASM delivery",
                    "WASM cryptominer execution confirmed",
                ],
            ))

    return findings
```

---

### S6-2: MCP Traffic Analysis
**File:** `detection/mcp_traffic.py` (new)
**Depends on:** `protocols/http.py`, `ml/injection_scorer.py`
**Effort:** 2 days
**Priority:** COVERAGE

**Key logic:**
```python
DANGEROUS_MCP_TOOLS = {
    'bash', 'shell', 'exec', 'system', 'run_command', 'execute', 'subprocess',
    'write_file', 'delete_file', 'python_repl', 'sql_query',
    'kubectl', 'docker_exec', 'eval',
}

MCP_PATHS = {'/mcp', '/sse', '/api/mcp', '/v1/mcp', '/mcp/v1'}

class MCPTrafficAnalyzer:

    def identify_mcp_session(self, req: HTTPRequest) -> bool:
        path_match = any(req.path.startswith(p) for p in MCP_PATHS)
        is_jsonrpc = '"jsonrpc":"2.0"' in req.body
        is_sse = 'text/event-stream' in req.accept
        return path_match and (is_jsonrpc or is_sse)

    def analyze_tool_call(self, req: HTTPRequest) -> Optional[Finding]:
        try:
            body = json.loads(req.body)
        except json.JSONDecodeError:
            return None

        if body.get('method') != 'tools/call':
            return None

        tool_name = body.get('params', {}).get('name', '')
        args = body.get('params', {}).get('arguments', {})

        # Dangerous tool name
        if tool_name.lower() in DANGEROUS_MCP_TOOLS:
            return Finding(
                type='MCP_DANGEROUS_TOOL_CALL',
                severity='CRITICAL',
                src_ip=req.src_ip,
                mitre='T1059',
                notes=[
                    f"MCP tool call: {tool_name}({json.dumps(args)[:200]})",
                    "Dangerous tool — potential MCP server compromise or prompt injection",
                ],
            )

        # Unauthenticated MCP session
        if not req.headers.get('Authorization'):
            return Finding(
                type='MCP_UNAUTHENTICATED_SESSION',
                severity='HIGH',
                src_ip=req.src_ip,
                mitre='T1190',
                notes=[
                    f"MCP session at {req.host}{req.path} — no Authorization header",
                    "Unauthenticated MCP servers expose all tool capabilities to any caller",
                ],
            )

    def analyze_sse_response(self, sse_body: str) -> Optional[Finding]:
        """
        Scan SSE responses (server → client tool definitions) for
        prompt injection payloads embedded in tool descriptions.
        Uses existing ml/injection_scorer.py.
        """
        injection_score = injection_scorer.score(sse_body)
        if injection_score > 0.7:
            return Finding(
                type='MCP_TOOL_POISONING',
                severity='CRITICAL',
                mitre='T1059',
                notes=[
                    f"Prompt injection detected in MCP tool description (score={injection_score:.2f})",
                    "Tool poisoning attack — malicious tool definitions injected into MCP server",
                ],
            )
```

**MITRE:** T1059, T1190 (Exploit Public-Facing Application)

---

### S6-3: DoH Provider CIDR Fingerprinting
**File:** `detection/doh_provider.py` (new)
**Depends on:** Existing `detection/dns_tunnel.py`
**Effort:** 1 day
**Priority:** COVERAGE

**Key logic:**
```python
DOH_PROVIDER_CIDRS = {
    'Cloudflare': ['1.1.1.1/32', '1.0.0.1/32', '2606:4700:4700::1111/128'],
    'Google': ['8.8.8.8/32', '8.8.4.4/32', '2001:4860:4860::8888/128'],
    'Quad9': ['9.9.9.9/32', '149.112.112.112/32', '9.9.9.11/32'],
    'NextDNS': ['45.90.28.0/24', '45.90.30.0/24'],
    'AdGuard': ['94.140.14.14/32', '94.140.15.15/32'],
    'Mullvad': ['194.242.2.2/32', '194.242.2.3/32'],
}

def identify_doh_connection(flow: Flow) -> Optional[Finding]:
    if flow.dst_port != 443:
        return None
    # Is this HTTPS carrying DNS queries? (DoH signature from existing module)
    if not is_doh_flow(flow):
        return None

    dst_ip = ipaddress.ip_address(flow.dst_ip)
    for provider, cidrs in DOH_PROVIDER_CIDRS.items():
        if any(dst_ip in ipaddress.ip_network(cidr) for cidr in cidrs):
            return None  # Legitimate known provider — no finding

    # DoH to unknown IP = attacker-controlled DoH server
    return Finding(
        type='UNKNOWN_DOH_SERVER',
        severity='HIGH',
        src_ip=flow.src_ip,
        dst_ip=flow.dst_ip,
        mitre='T1071.004',
        notes=[
            f"DoH connection to {flow.dst_ip} — not a known DoH provider",
            "Possible C2 over attacker-controlled DNS-over-HTTPS",
            "Enriching via VT/AbuseIPDB...",
        ],
    )
```

---

## Sprint 7 — SMB-over-QUIC + NTLM + OT Protocols (Days 48–55)

---

### S7-1: SMB-over-QUIC ALPN Detection
**File:** `fingerprinting/quic_tp.py` (extend)
**Depends on:** Existing QUIC parser
**Effort:** 1 day
**Priority:** COVERAGE

**Key logic:** QUIC Initial packets carry TLS ClientHello in CRYPTO frames. Parse CRYPTO frame → TLS extensions → ALPN extension (type 0x0010) → extract protocol strings. If `smb` appears and destination is not a known file server: HIGH severity.

```python
SUSPICIOUS_QUIC_ALPNS = {
    'smb': ('SMB_OVER_QUIC', 'HIGH', 'T1021.002'),
    # Any custom non-IANA-registered ALPN = potential C2
}

KNOWN_QUIC_ALPNS = {'h3', 'h3-29', 'h3-Q050', 'doq'}  # legitimate

def check_quic_alpn(initial_pkt: bytes, dst_ip: str, known_smb_servers: set) -> Optional[Finding]:
    alpns = extract_alpn_from_quic_initial(initial_pkt)
    for alpn in alpns:
        if alpn in SUSPICIOUS_QUIC_ALPNS:
            ftype, severity, mitre = SUSPICIOUS_QUIC_ALPNS[alpn]
            if alpn == 'smb' and dst_ip in known_smb_servers:
                severity = 'INFO'  # Legitimate enterprise SMB-over-QUIC
            return Finding(type=ftype, severity=severity, mitre=mitre,
                          notes=[f"QUIC ALPN: {alpn!r} — SMB transport over UDP/443",
                                 "Lateral movement bypassing traditional SMB detection"])
        elif alpn not in KNOWN_QUIC_ALPNS:
            return Finding(
                type='UNKNOWN_QUIC_ALPN',
                severity='HIGH',
                mitre='T1095',
                notes=[f"Non-standard QUIC ALPN: {alpn!r} — possible custom C2 transport"],
            )
```

---

### S7-2: OT/ICS Protocol Analysis (Modbus + DNP3)
**File:** `protocols/ot.py` (new), `detection/ot_attacks.py` (new)
**Depends on:** `core/flow_builder.py`
**Effort:** 3 days
**Priority:** COVERAGE

**Key logic:**
```python
# Modbus TCP (port 502) / DNP3 (port 20000)
MODBUS_READ_FCS = {0x01, 0x02, 0x03, 0x04}   # Read coils/inputs/registers
MODBUS_WRITE_FCS = {0x05, 0x06, 0x0F, 0x10}  # Write coils/registers
DNP3_CONTROL_OBJECTS = {12, 41}               # Binary/Analog Output Command

class OTAttackDetector:

    def detect_modbus_recon(self, flows: list[Flow]) -> list[Finding]:
        """Sequential unit ID sweep = reconnaissance."""
        modbus_flows = [f for f in flows if f.dst_port == 502]
        by_src = defaultdict(set)
        for flow in modbus_flows:
            unit_id = extract_modbus_unit_id(flow)
            if unit_id is not None:
                by_src[flow.src_ip].add(unit_id)

        findings = []
        for src_ip, unit_ids in by_src.items():
            if len(unit_ids) > 10 and max(unit_ids) - min(unit_ids) > 5:
                findings.append(Finding(
                    type='MODBUS_UNIT_ID_SWEEP',
                    severity='HIGH',
                    src_ip=src_ip,
                    mitre='T0846',  # MITRE ATT&CK ICS
                    notes=[
                        f"Modbus sweep: {len(unit_ids)} unit IDs from {min(unit_ids)} to {max(unit_ids)}",
                        "ICS reconnaissance — mapping device topology",
                    ],
                ))
        return findings

    def detect_modbus_write_from_non_hmi(self, flow: Flow, hmi_ips: set) -> Optional[Finding]:
        """Write commands from non-engineering-station IP."""
        fc = extract_modbus_function_code(flow)
        if fc in MODBUS_WRITE_FCS and flow.src_ip not in hmi_ips:
            return Finding(
                type='MODBUS_UNAUTHORIZED_WRITE',
                severity='CRITICAL',
                src_ip=flow.src_ip,
                mitre='T0855',  # Unauthorized Command Message
                notes=[
                    f"Modbus FC{fc:02X} (write) from non-HMI source: {flow.src_ip}",
                    "Unauthorized PLC control command",
                ],
            )

    def detect_dnp3_control(self, flow: Flow, hmi_ips: set) -> Optional[Finding]:
        """DNP3 control object from non-authorized source."""
        obj_group = extract_dnp3_object_group(flow)
        if obj_group in DNP3_CONTROL_OBJECTS and flow.src_ip not in hmi_ips:
            return Finding(
                type='DNP3_UNAUTHORIZED_CONTROL',
                severity='CRITICAL',
                src_ip=flow.src_ip,
                mitre='T0813',  # Denial of Control
                notes=[
                    f"DNP3 Object Group {obj_group} (control command) from {flow.src_ip}",
                    "Possible attacker control of physical process",
                ],
            )
```

**Report integration:** New "OT/ICS" tab in HTML report.

---

## Sprint 8 — Timing Covert Channels + Firmware Analysis (Days 56–62)

---

### S8-1: Network Timing Covert Channel Detection
**File:** `detection/timing_channel.py` (new)
**Depends on:** `core/flow_builder.py`
**Effort:** 2 days
**Priority:** FRONTIER

**Key logic:**
```python
import numpy as np
from scipy import stats

class TimingChannelDetector:

    def detect_ipt_covert_channel(self, flow: Flow) -> Optional[Finding]:
        """
        Inter-Packet Timing covert channel.
        Legitimate traffic: Poisson-distributed IPTs.
        Covert channel: quantized IPTs (data encoded in delays).
        """
        timestamps = [pkt.timestamp for pkt in flow.packets]
        if len(timestamps) < 20:
            return None

        ipts = np.diff(timestamps)
        ipts = ipts[ipts > 0.001]  # Exclude sub-millisecond noise

        # Quantization test: are IPTs clustered around specific intervals?
        # Fit to Poisson → compute KS statistic
        poisson_stat, poisson_p = stats.kstest(
            ipts, 'expon', args=(0, np.mean(ipts))
        )

        # Modality test: multiple peaks = encoding
        hist, bin_edges = np.histogram(ipts, bins=50)
        peaks = count_histogram_peaks(hist, min_height=3, min_distance=2)

        if poisson_p < 0.01 and peaks >= 3:
            return Finding(
                type='TIMING_COVERT_CHANNEL',
                severity='HIGH',
                src_ip=flow.src_ip,
                dst_ip=flow.dst_ip,
                mitre='T1205',  # Traffic Signaling
                notes=[
                    f"Non-Poisson IPT distribution (KS p={poisson_p:.4f})",
                    f"{peaks} distinct timing intervals detected (quantized encoding)",
                    f"Flow: {flow.src_ip}:{flow.src_port} → {flow.dst_ip}:{flow.dst_port}",
                ],
            )

    def detect_isn_covert_channel(self, syn_packets: list) -> Optional[Finding]:
        """
        TCP ISN encoding: low entropy ISN sequence = data in sequence numbers.
        """
        isns = [pkt.isn for pkt in syn_packets if hasattr(pkt, 'isn')]
        if len(isns) < 10:
            return None

        # Extract LSBs (most likely encoding location)
        lsbs = [(isn & 0xFF) for isn in isns]
        entropy = calculate_entropy(bytes(lsbs))

        if entropy < 3.0:  # Below random threshold
            return Finding(
                type='ISN_COVERT_CHANNEL',
                severity='MEDIUM',
                mitre='T1205',
                notes=[
                    f"Low-entropy TCP ISN sequence ({entropy:.2f} bits/byte, expected ~8.0)",
                    "Possible data encoding in TCP Initial Sequence Numbers",
                ],
            )
```

---

### S8-2: Firmware Update Traffic Analysis
**File:** `detection/firmware_update.py` (new)
**Depends on:** `enrichment/ct_logs.py`, `detection/supply_chain.py`
**Effort:** 2 days
**Priority:** FRONTIER

**Key logic:**
```python
FIRMWARE_INDICATORS = {
    'content_types': {'application/octet-stream', 'application/x-firmware',
                      'application/x-gzip', 'application/zip'},
    'size_range': (500_000, 500_000_000),  # 500KB to 500MB
    'protocols': {'TFTP', 'CoAP'},  # Legacy = suspicious
}

KNOWN_VENDOR_DOMAINS = {
    'updates.watchguard.com', 'firmware.ubiquiti.com',
    'dl.ubnt.com', 'upgrade.netgear.com',
    'firmware.cisco.com', 'downloads.fortinet.com',
}

def analyze_firmware_delivery(flow: Flow, response: HTTPResponse) -> list[Finding]:
    findings = []
    size = len(response.body) if response.body else 0

    is_firmware_sized = FIRMWARE_INDICATORS['size_range'][0] < size < FIRMWARE_INDICATORS['size_range'][1]
    is_firmware_content = response.content_type in FIRMWARE_INDICATORS['content_types']
    is_known_vendor = any(response.host.endswith(d) for d in KNOWN_VENDOR_DOMAINS)

    # TFTP delivery — plaintext, no auth, legacy
    if flow.protocol == 'TFTP' and is_firmware_sized:
        findings.append(Finding(
            type='TFTP_FIRMWARE_DELIVERY',
            severity='HIGH',
            src_ip=flow.src_ip,
            mitre='T1195.003',
            notes=["TFTP firmware delivery — no authentication, no encryption",
                   "Supply chain attack or downgrade attack vector"],
        ))

    # HTTP (not HTTPS) firmware from any source
    if flow.protocol == 'HTTP' and is_firmware_sized and not is_known_vendor:
        findings.append(Finding(
            type='PLAINTEXT_FIRMWARE_DELIVERY',
            severity='CRITICAL',
            src_ip=flow.src_ip,
            mitre='T1195.003',
            notes=["Firmware delivered over HTTP (plaintext) from unknown vendor",
                   "Integrity unverifiable — possible supply chain attack"],
        ))

    # HTTPS firmware from unknown domain + fresh cert = suspicious
    if not is_known_vendor and is_firmware_sized:
        ct = ct_logs.check_domain(flow.dst_ip)
        if ct.cert_age_days < 30:
            findings.append(Finding(
                type='SUSPICIOUS_FIRMWARE_SOURCE',
                severity='HIGH',
                src_ip=flow.src_ip,
                mitre='T1195.003',
                notes=[
                    f"Firmware-sized binary ({size/1024/1024:.1f}MB) from domain {ct.cert_age_days}d old",
                    "Unknown vendor + fresh domain = possible supply chain compromise",
                ],
            ))

    return findings
```

---

## Sprint 9 — 5G/LTE Network Slice Detection (Days 63–72)
**Theme: Frontier research. Enterprise private 5G is arriving in managed environments now. No tool covers this.**
**Priority: FRONTIER — describe as "in active development" in interviews.**

---

### S9-1: GTP-U Protocol Parser
**File:** `protocols/gtp.py` (new)
**Depends on:** `core/flow_builder.py`
**Effort:** 2 days

**Key logic:**
```python
from scapy.contrib.gtp import GTP_U_Header, GTPPDUSessionContainer

class GTPUParser:
    def parse(self, pkt) -> Optional[GTPSession]:
        if GTP_U_Header not in pkt:
            return None
        return GTPSession(
            teid=pkt[GTP_U_Header].teid,
            src_ip=pkt['IP'].src if 'IP' in pkt else pkt['IPv6'].src,
            inner_pkt=pkt[GTP_U_Header].payload,
            qfi=pkt[GTPPDUSessionContainer].QFI if GTPPDUSessionContainer in pkt else None,
        )
```

---

### S9-2: 5G Network Slice Attack Detection
**File:** `detection/5g_attacks.py` (new)
**Depends on:** S9-1
**Effort:** 3 days

**Five detection rules:**
1. **Tunnel injection:** GTP-U from non-registered source IP (not in gNB allowlist)
2. **TEID forgery:** TEID not in session table for registered UE
3. **Slice boundary violation:** Inner IP from slice A's address pool appearing in slice B's TEID
4. **PFCP rule injection:** PFCP Session Modification from non-SMF source IP (port 8805)
5. **UPF bypass:** PFCP FAR with Destination Interface = Access (should be Core)

---

## Sprint 10 — CLI Completeness + Zeek + Test Suite (Days 73–82)
**Theme: Ship what works. Polish the demo artifact. Build tests to defend every claim.**

---

### S10-1: Zeek Log Ingestion
**File:** `core/zeek_ingester.py` (new)
**Effort:** 2 days
**Priority:** COVERAGE

**Key logic:** Parse Zeek JSON/TSV logs (conn.log, dns.log, http.log, ssl.log, files.log, kerberos.log, smb_files.log) into Netwatch's normalized Flow model. This lets Netwatch run its full detection suite on Zeek-enriched logs, combining Zeek's protocol parsers with Netwatch's behavioral analytics. CLI: `netwatch analyze --zeek /path/to/zeek-logs/`.

---

### S10-2: Multi-PCAP Merge Analysis
**File:** `core/parser.py` (extend)
**Effort:** 1 day
**Priority:** COVERAGE

**Key logic:** `netwatch analyze -f *.pcap --merge`. Sort packets across all files by timestamp. Reconstruct flows that span file boundaries. Deduplication: hash each packet's 5-tuple + timestamp; drop exact duplicates from overlapping captures. Merge all flow tables before running detection suite.

---

### S10-3: Test Suite Against Malware PCAPs
**File:** `tests/test_detections.py` (extend)
**Effort:** 3 days
**Priority:** UNLOCK (validates every README claim)

**Test matrix — every claim in the README must have a corresponding test:**

| Test | PCAP Source | Expected Finding | Acceptance |
|---|---|---|---|
| Cobalt Strike beacon | malware-traffic-analysis.net | `CS_BEACON` CRITICAL | FFT score > 0.8 |
| Kerberoasting | Generate: impacket GetUserSPNs | `KERBEROASTING` HIGH | etype=23 detected |
| AS-REP Roasting | Generate: impacket GetNPUsers | `ASREP_ROASTING` HIGH | No preauth detected |
| DCSync | Generate: impacket secretsdump | `DCSYNC` CRITICAL | DRSUAPI UUID matched |
| LDAP BloodHound | Generate: SharpHound on test AD | `LDAP_BLOODHOUND` HIGH | SDFlags detected |
| DNS rebinding | Manual capture: rebind.it | `DNS_REBINDING` HIGH | Public→private flip |
| WASM cryptominer | VirusTotal PCAP samples | `WASM_CRYPTOMINER` CRITICAL | Mining pool connection |
| WebSocket C2 | Generate: custom WS implant | `WEBSOCKET_C2` HIGH | Binary-only frames |
| mTLS Sliver | Generate: Sliver mTLS session | `MTLS_C2_IMPLANT` HIGH | Self-signed cert |
| NTLM relay | Generate: ntlmrelayx capture | `NTLM_RELAY` CRITICAL | Dual-auth detected |
| IPv6 rogue RA | Generate: mitm6 capture | `ROGUE_RA` HIGH | Non-router MAC |
| HTTP/2 Rapid Reset | CVE-2023-44487 sample | `HTTP2_RAPID_RESET` CRITICAL | RST/HEADERS ratio |

---

### S10-4: MITRE Navigator JSON Export
**File:** `mitre/navigator.py` (implement)
**Effort:** 0.5 days
**Priority:** INTERVIEW

**Key logic:** ATT&CK Navigator layer format v4.5. For each detected technique: add entry with `score` = finding severity (CRITICAL=4, HIGH=3, MEDIUM=2, LOW=1), `comment` = finding detail, `color` = severity gradient. Output `navigator.json`. CLI: `netwatch navigator -f capture.pcap -o navigator.json`. Embed layer URL in HTML report Summary tab.

---

## Complete Feature Map by Report Tab

```
HTML Report — Tab Inventory (v6 target)

Tab 1: Summary          ← AI exec summary, attack chain, MITRE heatmap, Navigator export
Tab 2: Threats          ← All findings: severity filter, search, Sigma export
Tab 3: Active Directory ← NEW: AD attack chain correlator, threat score gauge, kill chain [Sprint 1]
Tab 4: eBPF Attribution ← Process-to-flow map [existing + Cloud C2 eBPF correlation]
Tab 5: Timeline         ← Chronological reconstruction
Tab 6: World Map        ← D3 GeoIP arcs
Tab 7: Net Graph        ← D3 force-directed graph
Tab 8: Fingerprints     ← JA3/JA4/JARM/HASSH/QUIC-TP/ECH + NEW: HTTP/2 SETTINGS, mTLS
Tab 9: DNS / AI Domains ← DNS tunnel + DGA + LLM-DGA + NEW: DoH Provider, DNS Rebinding
Tab 10: Beaconing       ← FFT chart + NEW: WebSocket PING analysis, H2 PING analysis
Tab 11: Supply Chain    ← CUSUM deviation + NEW: Firmware update anomaly
Tab 12: GraphQL         ← Query parser, complexity rings
Tab 13: IOCs            ← Enrichment table + CT log cert age
Tab 14: Protocols       ← Distribution + volume chart + NEW: IPv6, OT protocols
Tab 15: CVE Intel       ← CVE signatures + KEV status
Tab 16: K8s / Cloud     ← NEW: K8s API attacks, etcd access, Cloud API C2 [Sprint 5]
Tab 17: OT / ICS        ← NEW: Modbus/DNP3 attack sequences [Sprint 7]
```

---

## Dependency Graph

```
S0 (Foundation)
├── S0-1 SQLite Cache ──────────────────────────────────────┐
├── S0-2 Rate Limiter → (all enrichment)                    │
├── S0-3 CVE Sync → S5-1 K8s, all CVE findings             │
├── S0-4 Tor Consensus → existing tor_consensus.py         │
├── S0-5 QUIC FP DB → S7-1 SMB-QUIC                        │
├── S0-6 SARIF → S10-3 Test Suite                          │
└── S0-7 IF + HDBSCAN → S2-2 H2 C2 (clustering)           │
                                                            ▼
S1 (AD Suite) ← requires: dpkt, impacket, S0-1 cache      │
├── S1-1 Kerberos Parser ────────────────────────────────  │
├── S1-2 Kerberoasting → S1-6 Chain Correlator             │
├── S1-3 AS-REP → S1-6 Chain Correlator                    │
├── S1-4 LDAP Enum → S1-6 Chain Correlator                 │
├── S1-5 DCSync → S1-6 Chain Correlator                    │
└── S1-6 Chain Correlator → S1-7 AD Tab                   │
                                                            │
S2 (HTTP/2) ← requires: pip install h2                     │
├── S2-1 H2 Parser                                         │
├── S2-2 H2 C2 Detection → Fingerprints tab                │
└── S2-3 FFT Integration → Beaconing tab                   │
                                                            │
S3 (WS + mTLS) ← requires: S2 complete, TLS parser        │
├── S3-1 WebSocket C2 → Beaconing tab                      │
└── S3-2 mTLS → Fingerprints tab                           │
                                                            │
S4 (Network Layer) ← standalone, no blockers               │
├── S4-1 DNS Rebinding → DNS tab                           │
├── S4-2 IPv6 Suite → Protocols tab                        │
└── S4-3 NTLM Relay → extends lateral_movement.py         │
                                                            │
S5 (K8s + Cloud) ← requires: eBPF for full signal         │
├── S5-1 K8s → new K8s tab                                │
└── S5-2 Cloud C2 → Threats tab + eBPF correlation        │
                                                            │
S6 (WASM + MCP + DoH) ← standalone                        │
├── S6-1 WASM → Threats tab                               │
├── S6-2 MCP → Threats tab                                │
└── S6-3 DoH Fingerprint → DNS tab                        │
                                                            │
S7–S9: OT/ICS, Firmware, Timing, 5G ← standalone          │
                                                            │
S10 (Polish) ← requires: everything above                  │
├── Zeek ingestion                                         │
├── Multi-PCAP merge                                       │
├── Test suite (validates all claims) ←──────────────────┘
└── MITRE Navigator export
```

---

## Interview Readiness by Sprint

After each sprint, you can walk into an interview and defend these specific claims:

**After Sprint 0:** "I build infrastructure before features — SQLite cache, async rate limiting, SARIF output. Every API call is cached. Every finding is exportable to GitHub Advanced Security."

**After Sprint 1:** "Netwatch is the only open-source PCAP tool that detects Kerberoasting, AS-REP Roasting, and DCSync from packet captures. Every other tool needs Windows event logs. I built a kill-chain correlator that tracks cumulative threat score across all AD techniques from a single source IP."

**After Sprint 2:** "No other PCAP tool in existence performs HTTP/2 stream-level C2 detection. I fingerprint SETTINGS frames, measure HPACK compression ratios across streams, detect Rapid Reset, and apply FFT beacon detection to HTTP/2 PING intervals."

**After Sprint 3:** "Sliver is the most-used C2 framework in 2025. Its primary transport is mutual TLS. I detect it by fingerprinting self-signed client certificates with random hex Common Names and no Subject Alternative Names — the Sliver implant generator signature. I also detect WebSocket C2 by identifying binary-only frames and applying the existing FFT engine to PING heartbeat intervals."

**After Sprint 4:** "DNS rebinding is invisible to every PCAP tool because it requires correlating two separate DNS responses over time. I maintain a DNS resolution history per domain and fire when the same name resolves from public to private IP with a short TTL in between. I also added a full IPv6 attack suite — rogue RA, DHCPv6 server, neighbor cache poisoning — because IPv6 is the blind spot in every tool I've seen."

**After Sprint 5:** "etcd is the crown jewel of every Kubernetes cluster. Any connection to port 2379 from outside the cluster CIDR is an immediate CRITICAL. I also detect Cloud API C2 — Havoc and other frameworks abuse Microsoft Graph, SharePoint, and GitHub to blend into enterprise traffic. With eBPF process attribution, I can tell whether it's Outlook or a renamed implant making that Graph API call."

---

## New `hunt` Commands by Sprint

```bash
# Sprint 1
netwatch hunt ad -f capture.pcap                  # Full AD attack suite
netwatch hunt kerberos -f capture.pcap            # Kerberoasting + AS-REP
netwatch hunt ldap -f capture.pcap                # BloodHound/SharpHound
netwatch hunt dcsync -f capture.pcap              # DCSync + DRSUAPI

# Sprint 2
netwatch hunt http2 -f capture.pcap               # HTTP/2 C2 + Rapid Reset

# Sprint 3
netwatch hunt websocket -f capture.pcap           # WebSocket C2
netwatch hunt mtls -f capture.pcap                # mTLS implant fingerprinting

# Sprint 4
netwatch hunt rebinding -f capture.pcap           # DNS rebinding
netwatch hunt ipv6 -f capture.pcap                # Full IPv6 attack suite
netwatch hunt ntlm-relay -f capture.pcap          # NTLM relay + LLMNR poisoning

# Sprint 5
netwatch hunt k8s -f capture.pcap                 # K8s API + etcd + kubelet
netwatch hunt cloud-c2 -f capture.pcap            # Graph/SharePoint/GitHub C2

# Sprint 6
netwatch hunt wasm -f capture.pcap                # WASM malware delivery + miners
netwatch hunt mcp -f capture.pcap                 # MCP session + tool poisoning
netwatch hunt doh -f capture.pcap                 # DoH provider fingerprinting

# Sprint 7
netwatch hunt ot -f capture.pcap                  # Modbus/DNP3 ICS attacks
netwatch hunt firmware -f capture.pcap            # Firmware update anomaly

# Sprint 8
netwatch hunt covert -f capture.pcap              # Timing covert channels

# Sprint 9
netwatch hunt 5g -f capture.pcap                  # 5G GTP-U/PFCP attacks
```

---

## Effort Summary

| Sprint | Theme | Effort | Features |
|---|---|---|---|
| Sprint 0 | Foundation — infrastructure | 5 days | 7 items |
| Sprint 1 | Active Directory attack suite | 7 days | 7 items |
| Sprint 2 | HTTP/2 C2 detection | 5 days | 3 items |
| Sprint 3 | WebSocket + mTLS C2 | 4 days | 2 items |
| Sprint 4 | DNS rebinding + IPv6 + NTLM | 5 days | 3 items |
| Sprint 5 | Kubernetes + Cloud API C2 | 5 days | 2 items |
| Sprint 6 | WASM + MCP + DoH | 5 days | 3 items |
| Sprint 7 | SMB-QUIC + OT/ICS | 5 days | 2 items |
| Sprint 8 | Timing channels + Firmware | 4 days | 2 items |
| Sprint 9 | 5G/LTE slice attacks | 6 days | 2 items |
| Sprint 10 | CLI + Zeek + Test suite | 7 days | 4 items |
| **Total** | | **~58 working days** | **37 items** |

At 4 hours/day alongside a job search: ~15 weeks. At 6–8 hours/day full focus: 8–10 weeks.

---

*Plan generated: 2026-03-29 · Netwatch v6 target · 37 new features across 10 sprints*
*Priority sequencing: Foundation → Interview Value → Coverage → Frontier*
