# NETWATCH v6 — Execution Plan
## From Research to Implementation: 11 Detection Frontiers

> Based on: netwatch-research.md deep research brief — March 2026  
> Status: Planning → Implementation  
> Target: netwatch v6.0.0

---

## Priority Matrix

| Priority | Module | Effort | Competition | Interview ROI | MITRE |
|---|---|---|---|---|---|
| **P0** | `detection/http2_c2.py` | 4–6 days | **Zero** | ☕ Coffee-down moment | T1071.001, T1219 |
| **P0** | `detection/ad_attacks.py` | 3–5 days | **Zero** (all tools use host logs) | Unique capability | T1558.003, T1003.006, T1087.002 |
| **P1** | `detection/wasm_detector.py` | 2–3 days | Zero | High | T1496, T1059.007 |
| **P1** | `detection/mcp_traffic.py` | 2–3 days | Zero | MCPAUDIT extension | T1071.001, T1059 |
| **P2** | DoH provider CIDR (enhance dns_tunnel.py) | 1–2 days | Low | Good | T1071.004 |
| **P2** | SMB-over-QUIC ALPN (enhance quic_tp.py) | 1 day | Low | Good | T1021.002 |
| **P2** | `detection/mdns_recon.py` | 1–2 days | Low | Solid | T1046 |
| **P3** | `detection/ot_protocol.py` — Modbus/DNP3 | 5–7 days | Commercial tools only | Niche but strong | ICS T0846, T0855, T0813 |
| **P4** | `detection/firmware_update.py` | 3–4 days | Zero | Portfolio completeness | T1195.003 |
| **Research** | `detection/ml_security.py` — FL poisoning | 6–12 weeks | **Publishable** | Long-term | Frontier TTPs |
| **Research** | `detection/5g_slicing.py` — GTP-U/PFCP | 2–4 weeks | Virgin territory | Long-term | Emerging |

**Total execution time (P0–P2): ~3 weeks**  
**Total execution time (P0–P4): ~5 weeks**

---

## P0-A: `detection/http2_c2.py`
### HTTP/2 Stream-Level C2 Detection

**Why this is the most important module:**  
Every PCAP tool stops at the TCP connection. Netwatch would be the first to analyze what's inside HTTP/2 frames — SETTINGS fingerprinting, HPACK compression ratios, Rapid Reset signatures, and stream ordering patterns that expose C2 regardless of malleable profiles. Zero competition, academic literature confirms the gap.

**Dependency:**
```bash
pip install h2          # hyper-h2 — parses HTTP/2 frames from raw TCP bytes
pip install hpack       # HPACK header compression table state tracking
```

**Module spec: `detection/http2_c2.py`**

```python
"""
HTTP/2 Frame-Level C2 Detection

Three detection layers:
  1. SETTINGS frame fingerprinting — browser vs C2 framework defaults
  2. HPACK compression ratio analysis — beaconing creates near-perfect compression
  3. Rapid Reset detection — CVE-2023-44487 pattern + throttled variants
  4. Stream ordering analysis — C2 uses monotonic odd IDs; browsers skip/reorder

Key research finding:
  Chrome INITIAL_WINDOW_SIZE = 6,291,456 (unique, non-RFC value)
  All C2 frameworks (CS, Sliver, Havoc, Merlin) use 65,535 (Go/Python RFC default)
  This single value discriminates browser vs non-browser with ~zero false positives.
"""

import h2.connection
import h2.config
import h2.events
from dataclasses import dataclass
from typing import Optional

# ── Browser SETTINGS baselines (from Chrome 120+, Firefox 124+) ──────────────
BROWSER_SETTINGS = {
    'chrome': {
        'HEADER_TABLE_SIZE':      65536,
        'ENABLE_PUSH':            0,
        'MAX_CONCURRENT_STREAMS': 1000,
        'INITIAL_WINDOW_SIZE':    6291456,   # ← THE DISCRIMINATING VALUE
        'MAX_HEADER_LIST_SIZE':   262144,
    },
    'firefox': {
        'HEADER_TABLE_SIZE':      65536,
        'ENABLE_PUSH':            0,
        'MAX_CONCURRENT_STREAMS': 100,
        'INITIAL_WINDOW_SIZE':    131072,
        # MAX_HEADER_LIST_SIZE: absent (firefox doesn't send this)
    },
}

# Known C2 framework SETTINGS defaults (Go net/http + Python hyper-h2 defaults)
C2_WINDOW_SIZE_SIGNATURE = 65535   # RFC default — all Go/Python C2 frameworks

RAPID_RESET_THRESHOLD_PER_SEC   = 50   # RST_STREAM frames/second
RAPID_RESET_LATENCY_MS_MAX      = 10   # ms between HEADERS and RST_STREAM
HPACK_COMPRESSION_BEACON_MIN    = 0.85  # compression ratio indicating repeated headers

@dataclass
class HTTP2Finding:
    finding_type:  str   # SETTINGS_NON_BROWSER | RAPID_RESET | HPACK_BEACON | STREAM_PATTERN
    severity:      str
    src_ip:        str
    dst_ip:        str
    dport:         int
    detail:        str
    evidence:      dict
    technique:     str = "T1071.001"

class HTTP2StreamAnalyzer:
    
    def analyze_settings(self, settings: dict, src_ip: str, dst_ip: str, dport: int) -> list[HTTP2Finding]:
        findings = []
        window = settings.get('INITIAL_WINDOW_SIZE', 65535)
        push   = settings.get('ENABLE_PUSH', 0)
        mhl    = settings.get('MAX_HEADER_LIST_SIZE')
        
        # Primary discriminator: window size
        if window == C2_WINDOW_SIZE_SIGNATURE:
            # Not Chrome (6,291,456) and not Firefox (131,072)
            # → non-browser HTTP/2 implementation
            findings.append(HTTP2Finding(
                finding_type='H2_NON_BROWSER_SETTINGS',
                severity='MEDIUM',
                src_ip=src_ip, dst_ip=dst_ip, dport=dport,
                detail=f'INITIAL_WINDOW_SIZE={window} matches Go/Python C2 default (not browser)',
                evidence={'window_size': window, 'enable_push': push},
                technique='T1071.001',
            ))
        
        # ENABLE_PUSH=1 with no subsequent PUSH_PROMISE = C2 misconfiguration
        if push == 1:
            findings.append(HTTP2Finding(
                finding_type='H2_PUSH_ADVERTISED',
                severity='LOW',
                src_ip=src_ip, dst_ip=dst_ip, dport=dport,
                detail='ENABLE_PUSH=1 advertised — browsers send ENABLE_PUSH=0; C2 copies RFC default',
                evidence={'enable_push': 1},
            ))
        
        # MAX_HEADER_LIST_SIZE absent = not Chrome (Chrome always sends 262144)
        if mhl is None and window == C2_WINDOW_SIZE_SIGNATURE:
            findings[-1].severity = 'HIGH'   # combine signals → escalate
            findings[-1].evidence['max_header_list_size'] = 'absent'
        
        return findings
    
    def analyze_rapid_reset(self, stream_events: list, src_ip: str, dst_ip: str, dport: int) -> list[HTTP2Finding]:
        """
        Detect CVE-2023-44487 Rapid Reset and throttled variants.
        
        In attack PCAP: packet 15 contained 525 HEADERS+RST pairs.
        First HEADERS frame = 26 bytes (full HPACK).
        All subsequent = 9 bytes (HPACK compressed — same headers).
        RST_STREAM follows HEADERS in <10ms (same TCP segment).
        """
        findings = []
        rst_count = 0
        headers_rst_pairs = []
        last_headers_time = {}
        
        for event in stream_events:
            if hasattr(event, 'stream_id'):
                sid = event.stream_id
                
                if event.__class__.__name__ == 'RequestReceived':
                    last_headers_time[sid] = event.timestamp
                
                elif event.__class__.__name__ == 'StreamReset':
                    rst_count += 1
                    if sid in last_headers_time:
                        latency_ms = (event.timestamp - last_headers_time[sid]) * 1000
                        if latency_ms < RAPID_RESET_LATENCY_MS_MAX:
                            headers_rst_pairs.append((sid, latency_ms))
        
        if len(headers_rst_pairs) > RAPID_RESET_THRESHOLD_PER_SEC:
            findings.append(HTTP2Finding(
                finding_type='H2_RAPID_RESET',
                severity='CRITICAL',
                src_ip=src_ip, dst_ip=dst_ip, dport=dport,
                detail=f'CVE-2023-44487 Rapid Reset: {len(headers_rst_pairs)} HEADERS→RST pairs, avg {sum(l for _,l in headers_rst_pairs)/len(headers_rst_pairs):.1f}ms latency',
                evidence={
                    'rst_pairs':     len(headers_rst_pairs),
                    'total_rst':     rst_count,
                    'avg_latency_ms': round(sum(l for _,l in headers_rst_pairs)/len(headers_rst_pairs), 2),
                },
                technique='T1499.003',  # Endpoint Denial of Service — Application Exhaustion Flood
            ))
        
        return findings
    
    def analyze_hpack_compression(self, stream_headers: list[dict], src_ip: str, dst_ip: str, dport: int) -> list[HTTP2Finding]:
        """
        HPACK compression ratio analysis for C2 beacon detection.
        
        C2 implant sends same User-Agent on every beacon:
          Stream 1: User-Agent sent as literal (62 bytes on wire)
          Stream 3+: User-Agent sent as HPACK index (1–3 bytes)
          → Compression ratio approaches 0.95 for all streams after warmup
        
        Legitimate browsers have header variance (Referer changes,
        Accept-Language negotiation, Cookie updates) → lower compression ratio.
        """
        findings = []
        if len(stream_headers) < 5:
            return findings
        
        # Compute per-stream compression ratio (estimated from wire sizes)
        ratios = []
        for stream in stream_headers[2:]:  # skip first 2 (warmup)
            raw_size  = stream.get('raw_bytes', 0)
            est_size  = stream.get('estimated_uncompressed', 0)
            if est_size > 0:
                ratio = 1.0 - (raw_size / est_size)
                ratios.append(ratio)
        
        if not ratios:
            return findings
        
        avg_ratio = sum(ratios) / len(ratios)
        
        if avg_ratio >= HPACK_COMPRESSION_BEACON_MIN:
            findings.append(HTTP2Finding(
                finding_type='H2_HPACK_BEACON_PATTERN',
                severity='HIGH',
                src_ip=src_ip, dst_ip=dst_ip, dport=dport,
                detail=f'HPACK compression ratio {avg_ratio:.2f} across {len(ratios)} streams — repeated headers indicate C2 beaconing automation',
                evidence={
                    'avg_compression_ratio': round(avg_ratio, 3),
                    'streams_analyzed':      len(ratios),
                    'threshold':             HPACK_COMPRESSION_BEACON_MIN,
                },
            ))
        
        return findings
    
    def analyze_stream_ordering(self, stream_ids: list[int], src_ip: str, dst_ip: str, dport: int) -> list[HTTP2Finding]:
        """
        C2 implants use monotonically increasing odd stream IDs (1, 3, 5, 7...).
        Browsers create streams on-demand, skip IDs (canceled requests),
        and don't follow strict monotonic ordering at high load.
        
        25+ consecutive monotonically increasing odd-only stream IDs = automation.
        """
        if len(stream_ids) < 10:
            return []
        
        odd_ids = [s for s in stream_ids if s % 2 == 1]
        if len(odd_ids) < 10:
            return []
        
        # Check for strict monotonic sequence
        diffs = [odd_ids[i+1] - odd_ids[i] for i in range(len(odd_ids)-1)]
        if all(d == 2 for d in diffs) and len(odd_ids) >= 20:
            return [HTTP2Finding(
                finding_type='H2_MONOTONIC_STREAM_IDS',
                severity='MEDIUM',
                src_ip=src_ip, dst_ip=dst_ip, dport=dport,
                detail=f'Strict monotonic stream ID sequence (1,3,5...{odd_ids[-1]}) over {len(odd_ids)} streams — browser automation or C2',
                evidence={'stream_count': len(odd_ids), 'last_stream': odd_ids[-1]},
            )]
        
        return []
```

**Testing:**
- Download `cobalt_strike_beacon_http2.pcap` from malware-traffic-analysis.net
- Generate control PCAP with `curl -v --http2 https://example.com`
- Verify SETTINGS fingerprint fires on CS, silent on curl/Chrome

**Interview talking point:**  
> "Chrome sends `INITIAL_WINDOW_SIZE=6,291,456` — a non-standard value that reflects Chrome's performance optimization. Every C2 framework built on Go or Python uses `65,535` — the RFC default. That single integer in the HTTP/2 SETTINGS frame is the strongest non-decryptable C2 discriminator that exists. No tool reads it. Netwatch does."

---

## P0-B: `detection/ad_attacks.py`
### Active Directory Network Forensics — Kerberoasting, LDAP Enumeration, DCSync

**Why this wins interviews:**  
Every defender and interviewer knows Kerberoasting and DCSync. Every detection tool uses Windows Event ID 4769. Netwatch detects it from the wire — attackers can disable event logging, they cannot forge Kerberos frames.

**Dependencies:**
```bash
pip install impacket    # Kerberos + DRSUAPI parsing
pip install ldap3       # LDAP packet parsing (for non-impacket path)
```

**Module spec: `detection/ad_attacks.py`**

```python
"""
Active Directory Attack Detection from Network Traffic

Coverage:
  - Kerberoasting (T1558.003): RC4-only TGS-REQ from non-DC sources
  - AS-REP Roasting (T1558.004): TGS-REQ with DONT_REQUIRE_PREAUTH flag
  - BloodHound/SharpHound LDAP (T1087.002): SDFlags control + nTSecurityDescriptor
  - DCSync/DRSUAPI (T1003.006): DRSUAPI UUID bind with pre-protocol SMB/LDAP
  - SPN Enumeration: servicePrincipalName=* LDAP queries
  - ADWS enumeration (SoapHound evasion): TCP 9389 unusual client

Key research: Huntress SDFlags research (Jan 2026) — SDFlags=0x05 + nTSecurityDescriptor
is near-unique to SharpHound. No legitimate admin tool uses this combination.
"""
from impacket.krb5.asn1 import TGS_REQ, AS_REQ
from impacket.krb5.constants import EncryptionTypes
import struct
import re
from dataclasses import dataclass, field

# Kerberoasting
RC4_ETYPE          = 23    # etype 23 = RC4-HMAC
AES256_ETYPE       = 18    # etype 18 = AES256
AES128_ETYPE       = 17    # etype 17 = AES128
FAR_FUTURE_TILL    = "20370913"   # Rubeus/Impacket automation tell

# DRSUAPI (DCSync) UUID
DRSUAPI_UUID = bytes.fromhex("35425ce3064bd111ab0400c04ffc2d")
DRSUAPI_FUNC_DSGETNCCHANGES = 3   # function number for DsGetNCChanges

# LDAP SDFlags
SDFLAG_OID       = "1.2.840.113556.1.4.801"
SDFLAG_OWNER_DACL = b'\x04'      # 0x04 = DACL only
SDFLAG_OWNER_PLUS = b'\x05'      # 0x05 = Owner + DACL (SharpHound default)

# LDAP attack signatures
BLOODHOUND_ATTRIBUTES = {"nTSecurityDescriptor", "msds-groupmsamembership"}
KERBEROAST_LDAP_FILTER = re.compile(r"servicePrincipalName=\*", re.I)
ASREP_LDAP_FILTER      = re.compile(r"userAccountControl:.*4194304", re.I)
SPN_LDAP_FILTER        = re.compile(r"serviceprincipalname=\*", re.I)


@dataclass
class ADFinding:
    attack_type: str  # KERBEROASTING | BLOODHOUND_LDAP | DCSYNC | ASREPROASTING | SPN_ENUM
    severity:    str
    src_ip:      str
    dst_ip:      str
    detail:      str
    technique:   str
    evidence:    dict = field(default_factory=dict)
    chain:       list[str] = field(default_factory=list)  # correlated attack steps


class KerberoastDetector:
    """
    Parse Kerberos TGS-REQ on port 88 and flag RC4-only requests.
    
    Attack signature (all three = CRITICAL):
      1. etype list contains [23] (RC4) but NOT [17] or [18] (AES)
      2. 'till' field far-future (20370913) = tool automation
      3. Multiple TGS-REQs from same source in < 30 seconds
    """
    
    def __init__(self):
        self._tgs_log: dict[str, list[float]] = {}  # src_ip → [timestamps]
    
    def analyze(self, kerberos_bytes: bytes, src_ip: str, dst_ip: str, ts: float) -> list[ADFinding]:
        findings = []
        try:
            tgs = TGS_REQ.load(kerberos_bytes)
        except Exception:
            return []
        
        body   = tgs['req-body']
        etypes = [int(e) for e in body.get('etype', [])]
        till   = str(body.get('till', ''))
        sname  = body.get('sname', {})
        
        is_rc4_only = (RC4_ETYPE in etypes and 
                       AES256_ETYPE not in etypes and 
                       AES128_ETYPE not in etypes)
        is_automated = FAR_FUTURE_TILL in till
        
        if is_rc4_only:
            self._tgs_log.setdefault(src_ip, []).append(ts)
            # Prune old entries
            self._tgs_log[src_ip] = [t for t in self._tgs_log[src_ip] if ts - t < 30]
            
            spn_count  = len(self._tgs_log[src_ip])
            is_burst   = spn_count >= 3
            
            severity = "CRITICAL" if (is_automated and is_burst) else "HIGH" if is_rc4_only else "MEDIUM"
            
            findings.append(ADFinding(
                attack_type='KERBEROASTING',
                severity=severity,
                src_ip=src_ip, dst_ip=dst_ip,
                detail=f'RC4-only TGS-REQ (etype=[23], no AES). SPNs requested in 30s: {spn_count}. {"Automated (far-future till). " if is_automated else ""}',
                technique='T1558.003',
                evidence={
                    'etypes':      etypes,
                    'till':        till,
                    'sname':       str(sname),
                    'spn_burst':   spn_count,
                    'is_automated': is_automated,
                },
            ))
        
        return findings


class LDAPEnumDetector:
    """
    Analyze LDAP queries for BloodHound/SharpHound signatures.
    
    The Huntress research (Jan 2026) confirmed: SDFlags=0x05 + nTSecurityDescriptor
    is near-unique to SharpHound in production environments.
    Legitimate admins do not use SDFlags. Only security research tools do.
    """
    
    def __init__(self):
        self._ldap_log: dict[str, list] = {}   # src_ip → query history
    
    def analyze_ldap_query(self, query: str, attributes: list[str], 
                            controls: list, src_ip: str, dst_ip: str, ts: float) -> list[ADFinding]:
        findings = []
        
        # Track query history per source
        self._ldap_log.setdefault(src_ip, []).append({'query': query, 'ts': ts, 'attrs': attributes})
        
        # BloodHound: SDFlags control + nTSecurityDescriptor
        has_sdflag = any(SDFLAG_OID in str(c) for c in controls)
        has_ntsec  = "nTSecurityDescriptor" in attributes or "ntsecuritydescriptor" in [a.lower() for a in attributes]
        
        if has_sdflag and has_ntsec:
            findings.append(ADFinding(
                attack_type='BLOODHOUND_LDAP',
                severity='CRITICAL',
                src_ip=src_ip, dst_ip=dst_ip,
                detail='SDFlags control (OID 1.2.840.113556.1.4.801) + nTSecurityDescriptor query — SharpHound/BloodHound near-unique signature (Huntress Jan 2026)',
                technique='T1087.002',
                evidence={'control': SDFLAG_OID, 'attribute': 'nTSecurityDescriptor'},
            ))
        
        # SPN enumeration (Kerberoasting precursor)
        if KERBEROAST_LDAP_FILTER.search(query):
            findings.append(ADFinding(
                attack_type='SPN_ENUMERATION',
                severity='HIGH',
                src_ip=src_ip, dst_ip=dst_ip,
                detail='servicePrincipalName=* LDAP filter — enumerating all Kerberoastable accounts',
                technique='T1087.002',
                chain=['→ likely precursor to KERBEROASTING'],
                evidence={'filter': query},
            ))
        
        # AS-REP roasting target enumeration
        if ASREP_LDAP_FILTER.search(query):
            findings.append(ADFinding(
                attack_type='ASREP_ENUM',
                severity='HIGH',
                src_ip=src_ip, dst_ip=dst_ip,
                detail='userAccountControl DONT_REQUIRE_PREAUTH filter — AS-REP Roasting target enumeration',
                technique='T1558.004',
                evidence={'filter': query},
            ))
        
        # Burst detection: many different objectClass queries in < 30s
        recent = [e for e in self._ldap_log[src_ip] if ts - e['ts'] < 30]
        if len(recent) > 20:
            findings.append(ADFinding(
                attack_type='LDAP_BURST_ENUM',
                severity='HIGH',
                src_ip=src_ip, dst_ip=dst_ip,
                detail=f'{len(recent)} LDAP queries in 30s from single source — automated enumeration (BloodHound, ADExplorer, PowerView)',
                technique='T1087.002',
                evidence={'queries_30s': len(recent)},
            ))
        
        return findings


class DCSync_Detector:
    """
    Detect DCSync attacks via DRSUAPI protocol analysis.
    
    Key research finding: impacket does SMB→DRSUAPI; Mimikatz does LDAP→DRSUAPI.
    Neither pre-protocol sequence is normal for legitimate DC replication.
    DCs go directly to DRSUAPI. This sequence is the discriminating signal.
    
    Also: legitimate replication syncs full naming contexts; 
    attack DCSync targets 1-3 specific high-value accounts (KRBTGT, Administrator).
    """
    
    def __init__(self):
        self._recent_smb: dict[str, float]  = {}  # src_ip → last SMB bind ts
        self._recent_ldap: dict[str, float] = {}  # src_ip → last LDAP bind ts
        self._drsuapi_log: dict[str, list]  = {}  # src_ip → DRSUAPI events
    
    def on_smb_bind(self, src_ip: str, ts: float) -> None:
        self._recent_smb[src_ip] = ts
    
    def on_ldap_bind(self, src_ip: str, ts: float) -> None:
        self._recent_ldap[src_ip] = ts
    
    def on_drsuapi_bind(self, drsuapi_uuid: bytes, src_ip: str, dst_ip: str, ts: float) -> list[ADFinding]:
        if drsuapi_uuid != DRSUAPI_UUID:
            return []
        
        findings = []
        self._drsuapi_log.setdefault(src_ip, []).append(ts)
        
        # Check for pre-protocol SMB (Impacket)
        smb_ts  = self._recent_smb.get(src_ip, 0)
        ldap_ts = self._recent_ldap.get(src_ip, 0)
        
        if ts - smb_ts < 30:
            findings.append(ADFinding(
                attack_type='DCSYNC_IMPACKET',
                severity='CRITICAL',
                src_ip=src_ip, dst_ip=dst_ip,
                detail=f'DRSUAPI bind preceded by SMB bind {ts-smb_ts:.1f}s earlier — Impacket secretsdump signature. Legitimate DCs bind DRSUAPI directly.',
                technique='T1003.006',
                evidence={'smb_preceded_by_s': round(ts - smb_ts, 1)},
                chain=['SMB bind → DRSUAPI bind (Impacket pattern)'],
            ))
        
        elif ts - ldap_ts < 30:
            findings.append(ADFinding(
                attack_type='DCSYNC_MIMIKATZ',
                severity='CRITICAL',
                src_ip=src_ip, dst_ip=dst_ip,
                detail=f'DRSUAPI bind preceded by LDAP bind {ts-ldap_ts:.1f}s earlier — Mimikatz lsadump::dcsync signature.',
                technique='T1003.006',
                evidence={'ldap_preceded_by_s': round(ts - ldap_ts, 1)},
                chain=['LDAP bind → DRSUAPI bind (Mimikatz pattern)'],
            ))
        
        else:
            # Non-DC source doing DRSUAPI bind without expected pre-protocol
            findings.append(ADFinding(
                attack_type='DRSUAPI_NON_DC',
                severity='HIGH',
                src_ip=src_ip, dst_ip=dst_ip,
                detail='DRSUAPI bind from non-DC source with no preceding SMB/LDAP — suspicious replication attempt',
                technique='T1003.006',
                evidence={'source': src_ip},
            ))
        
        return findings
    
    def on_dsgetncchanges(self, target_dn: str, src_ip: str, dst_ip: str) -> list[ADFinding]:
        """Flag DsGetNCChanges targeting KRBTGT or Administrator (Golden/Silver Ticket prep)."""
        HIGH_VALUE_TARGETS = {"krbtgt", "administrator", "admin"}
        
        target_lower = target_dn.lower()
        for hvt in HIGH_VALUE_TARGETS:
            if hvt in target_lower:
                return [ADFinding(
                    attack_type='DCSYNC_GOLDEN_TICKET_PREP',
                    severity='CRITICAL',
                    src_ip=src_ip, dst_ip=dst_ip,
                    detail=f'DsGetNCChanges targeting {target_dn} — KRBTGT/Administrator hash extraction for Golden/Silver Ticket creation',
                    technique='T1003.006',
                    evidence={'target_dn': target_dn},
                    chain=['→ Golden Ticket attack (T1558.001) likely to follow'],
                )]
        return []
```

**Testing:**
- Generate test PCAP: `impacket-secretsdump domain.com/user:pass@dc.ip -just-dc`
- Capture with Wireshark on DC interface during BloodHound run
- Verify RC4 detection fires on Rubeus Kerberoasting output

**Interview talking point:**  
> "Kerberoasting is the most commonly detected attack in red team assessments. But detection always relies on Windows Event ID 4769. Netwatch reads it from the wire — the RC4 etype in the Kerberos TGS-REQ, the far-future 'till' field that Rubeus always sets, the burst of 50 SPN requests in 10 seconds. Attackers can clear Windows logs. They cannot modify the Kerberos frames already captured in the PCAP."

---

## P1-A: `detection/wasm_detector.py`
### WebAssembly Malware Delivery Detection

**Key insight (from research):**  
75% of WASM in the wild is malicious (CrowdStrike dataset, 12,291 samples). Binary static analysis is easily evaded (WasmMutate, BREWasm). Network-layer delivery context is evasion-resistant — attackers cannot change that their miner is compact, the domain is fresh, and the post-load traffic goes to mining pool port 3333.

```python
"""
WebAssembly Malware Detection at the HTTP Layer

Three-layer approach:
  1. Delivery identification: Content-Type: application/wasm OR magic bytes \x00asm
  2. Context scoring: domain age + file size + cache headers + SRI absence
  3. Post-load correlation: cryptominer pool connections within 30s of WASM delivery

Size thresholds (CrowdStrike 2024 corpus):
  < 500KB from non-CDN domain → HIGH confidence malicious
  > 2MB from established domain → legitimate game engine / productivity app
"""

WASM_MAGIC = b'\x00\x61\x73\x6D\x01\x00\x00\x00'  # 00 61 73 6D + version
MINING_PORTS = {3333, 4444, 5555, 7777, 14433, 45700}
STRATUM_SIGNATURE = b'"method":"mining.'
WASM_MALICIOUS_SIZE_MAX = 500_000    # 500KB
WASM_LEGITIMATE_SIZE_MIN = 2_000_000 # 2MB

MINING_INDICATORS = [
    b'"method":"mining.subscribe"',
    b'"method":"mining.authorize"',
    b'"params":["stratum+tcp',
    b'getWork',
]
```

**Detection logic:**
1. `detect_wasm_delivery(http_response)` → score based on size + CT log age (calls existing `ct_logs.py`) + cache headers + MIME mismatch
2. `detect_mining_pool(flows, wasm_ip, wasm_time)` → scan for port 3333/5555/7777 connections within 30s from same IP
3. `detect_websocket_c2(flows, wasm_ip, wasm_time)` → WebSocket to external IP within 2s of WASM load → browser C2 loader indicator

**MITRE:** T1496 (Resource Hijacking — cryptomining), T1059.007 (JavaScript)

---

## P1-B: `detection/mcp_traffic.py`
### MCP Session Analysis and Tool Poisoning Detection

**Why this is portfolio gold:**  
MCPAUDIT is already in the Netwatch portfolio. This is the network-layer detection component. Research confirms MCP servers exposed unauthenticated on the internet allowing Kubernetes execution, CRM access, bulk messaging — all via JSON-RPC 2.0 over HTTP.

```python
"""
MCP (Model Context Protocol) Session Analysis

MCP Wire Format (2025-06-18 spec):
  Transport: HTTP POST /mcp or /sse  (Server-Sent Events for streaming)
  Protocol:  JSON-RPC 2.0
  Session:   Mcp-Session-Id header (new spec) or ?session_id= (old spec)

Detection:
  1. Unauthenticated MCP server (no Authorization header)
  2. Dangerous tool names in tools/call requests
  3. Prompt injection in SSE tool descriptions (calls ml/injection_scorer.py)
  4. Exfil via tool response: read_file → http_request chain
  5. Compromised AI agent: api.anthropic.com calls + non-standard LLM endpoint
"""

# MCP initialization handshake
MCP_INIT_METHOD = "initialize"
MCP_TOOLS_CALL  = "tools/call"
MCP_TOOLS_LIST  = "tools/list"

# Dangerous tool names (arbitrary code execution capability)
DANGEROUS_MCP_TOOLS = {
    'bash', 'shell', 'exec', 'system', 'run_command', 'execute',
    'write_file', 'delete_file', 'subprocess', 'python_repl',
    'sql_query', 'kubectl', 'docker_exec', 'run_python',
    'terminal', 'cmd', 'powershell',
}

# Known AI coding assistant telemetry endpoints (legitimate)
LEGITIMATE_LLM_ENDPOINTS = {
    'api.anthropic.com', 'statsig.anthropic.com',
    'api.openai.com', 'copilot-proxy.githubusercontent.com',
    'api.githubcopilot.com', 'api2.cursor.sh', 'statsig.cursor.sh',
    'openrouter.ai',
}

# LangChain agent behavioral signature
# Inter-request latency of ~100-500ms (LLM inference time)
AGENT_INTER_REQUEST_MS_MIN = 80
AGENT_INTER_REQUEST_MS_MAX = 600
```

**Detection methods:**
1. `detect_unauthenticated_mcp(request_headers)` → no Authorization, no session auth
2. `detect_dangerous_tool_call(json_rpc_body)` → `tools/call` with dangerous tool name
3. `detect_injection_in_sse(sse_body)` → pipe SSE response through `ml/injection_scorer.py`
4. `detect_agent_exfil_chain(flows)` → `read_file` tool → external HTTP within 5s
5. `detect_compromised_agent(flows)` → LLM endpoint call + non-standard destination

**MITRE:** T1071.001, T1059, T1552 (Unsecured Credentials in tool responses)

---

## P2-A: DoH Provider CIDR Fingerprinting
### Enhance `detection/dns_tunnel.py`

**1-2 day addition to existing module:**

```python
# Add to dns_tunnel.py

DOH_PROVIDERS = {
    'Cloudflare':  [('1.1.1.1', 32), ('1.0.0.1', 32)],
    'Google':      [('8.8.8.8', 32), ('8.8.4.4', 32)],
    'Quad9':       [('9.9.9.9', 32), ('149.112.112.112', 32)],
    'NextDNS':     [('45.90.28.0', 24), ('45.90.30.0', 24)],
    'AdGuard':     [('94.140.14.14', 32), ('94.140.15.15', 32)],
    'Mullvad':     [('194.242.2.2', 32), ('194.242.2.3', 32)],
}

def classify_doh_destination(dst_ip: str) -> tuple[str, bool]:
    """
    Returns (provider_name, is_known_provider).
    Unknown DoH server → potential attacker-controlled C2 DoH endpoint.
    """
    for provider, cidrs in DOH_PROVIDERS.items():
        for ip, prefix in cidrs:
            if ip_in_cidr(dst_ip, ip, prefix):
                return provider, True
    return "UNKNOWN", False

# Alert if:
# 1. HTTPS to port 443 with DNS query patterns (existing DoH detection)
# 2. Destination NOT in DOH_PROVIDERS → POTENTIAL_C2_DOH, severity HIGH
# Cross-reference with ct_logs.py for cert age + AbuseIPDB
```

---

## P2-B: SMB-over-QUIC ALPN Detection  
### Enhance `fingerprinting/quic_tp.py`

**1 day addition to existing module:**

```python
# Add to quic_tp.py — ALPN extraction from QUIC Initial

ALPN_SMB  = b'smb'    # SMB over QUIC (Windows 11 feature)
ALPN_H3   = b'h3'     # HTTP/3 (legitimate)

def extract_alpn_from_quic_initial(data: bytes) -> list[str]:
    """
    Extract ALPN protocol list from QUIC Initial packet TLS ClientHello.
    ALPN extension type = 0x0010.
    Returns list of protocol strings (e.g., ['smb'], ['h3']).
    """
    # Parse QUIC CRYPTO frame → TLS record → ClientHello → extensions → ALPN
    ...

def detect_smb_over_quic(alpn_list: list[str], dst_ip: str,
                          known_smb_servers: set[str]) -> Optional[Finding]:
    if 'smb' in alpn_list:
        if dst_ip not in known_smb_servers:
            return Finding(
                type='SMB_OVER_QUIC_UNKNOWN_SERVER',
                severity='HIGH',
                detail=f'SMB-over-QUIC (ALPN: smb) to {dst_ip} — not in known file server list. Lateral movement bypass of TCP-based SMB detection.',
                technique='T1021.002',
            )
    
    # Custom non-registered ALPN = potential port-knocking C2
    for alpn in alpn_list:
        if alpn not in ('h3', 'smb', 'http/1.1', 'h2'):
            return Finding(
                type='QUIC_CUSTOM_ALPN',
                severity='MEDIUM',
                detail=f'Unregistered ALPN "{alpn}" in QUIC connection — potential covert C2 channel',
                technique='T1095',
            )
```

---

## P2-C: `detection/mdns_recon.py`
### mDNS/LLMNR Reconnaissance Detection

```python
"""
Multicast DNS and LLMNR Recon Detection

BloodHound-style mDNS enumeration:
  - >100 queries/minute (vs <10 legitimate)
  - All service types queried sequentially (_smb, _rdp, _ssh, _ftp, _http, _https)
  - SSDP M-SEARCH with ST: ssdp:all = "give me everything"
  
Responder precursor:
  - LLMNR queries for non-existent hostnames
  - NBT-NS broadcasts for random-looking names
"""

MDNS_ADDR     = "224.0.0.251"
MDNS_PORT     = 5353
LLMNR_ADDR    = "224.0.0.252"
LLMNR_PORT    = 5355
SSDP_ADDR     = "239.255.255.250"
SSDP_PORT     = 1900

BLOODHOUND_SERVICE_TYPES = {
    '_smb._tcp.local', '_rdp._tcp.local', '_ssh._tcp.local',
    '_ftp._tcp.local', '_http._tcp.local', '_https._tcp.local',
    '_kerberos._tcp.local', '_ldap._tcp.local',
}
MDNS_RATE_THRESHOLD = 100   # queries/minute from single source
SSDP_CATCH_ALL = "ssdp:all"
```

---

## P3: `detection/ot_protocol.py`
### Modbus / DNP3 Threat Detection (ICS)

**5–7 days — requires libmodbus or custom Modbus parser**

```python
"""
OT Protocol Threat Detection — Modbus TCP + DNP3

MITRE ATT&CK for ICS:
  T0846 — Remote System Discovery (Modbus unit ID sweep FC01-04)
  T0855 — Unauthorized Command Message (FC05/06 write from non-HMI)
  T0813 — Denial of Control (DNP3 Binary Output Command Object 12)

Three-phase ICS attack chain:
  Phase 1 — Recon: FC01-04 sweep across unit IDs 1→255 from non-engineer-station
  Phase 2 — Control: FC05/06 (write coil/register) from anomalous source
  Phase 3 — Impact: DNP3 Group 12 (breaker trip commands)

WAGO CVE-2026-3587 post-access:
  Modbus/CODESYS recon → CODESYS TCP:1740 → FTP to stage tools → outbound HTTPS from PLC
"""

MODBUS_PORT = 502
DNP3_PORT   = 20000
CODESYS_PORT = 1740

# Modbus function code classification
MODBUS_READ_CODES  = {1, 2, 3, 4}   # reconnaissance
MODBUS_WRITE_CODES = {5, 6, 15, 16}  # control plane manipulation

# DNP3 Attack: Application Control Object Group 12
DNP3_CONTROL_OBJECT_GROUP = 12
```

**Detection logic:**
1. `detect_modbus_sweep` — sequential unit ID queries from non-HMI IP
2. `detect_unauthorized_write` — FC05/06 from IP not in engineer-station allowlist
3. `detect_dnp3_control` — Object Group 12 Binary Output Commands
4. `detect_wago_post_exploit` — Modbus sweep → CODESYS → FTP → outbound HTTPS chain

---

## P4: `detection/firmware_update.py`
### Firmware Supply Chain Detection

**3–4 days — integrates with existing `ct_logs.py`**

```python
"""
Firmware Update Anomaly Detection

Legitimate vendor firmware pattern:
  - TLS to known vendor FQDN (updates.vendor.com) with stable CT history
  - Large binary download (1MB–500MB)
  - ETag/Last-Modified CDN headers
  - OCSP check preceding download

Malicious indicators:
  - Firmware-sized binary from fresh domain (calls ct_logs.py)
  - TFTP delivery (UDP 69) — plaintext, no auth, legacy
  - HTTP (not HTTPS) for device that previously used HTTPS (downgrade)
  - Cyclops Blink IOC: C2 to TCP 8080 from firewall management IP
"""

TFTP_PORT = 69
COAP_PORT = 5683
FIRMWARE_SIZE_MIN = 1_000_000       # 1MB minimum — smaller is not firmware
CYCLOPS_BLINK_C2_PORT = 8080

# Cyclops Blink (WatchGuard) network IOCs
CYCLOPS_BLINK_IOCS = {
    'protocol':      'tcp',
    'src_hint':      'firewall_management_ip',
    'dst_port':      8080,
    'pattern':       'periodic callback from same device IP',
}
```

---

## Research Track: `detection/ml_security.py`
### Federated Learning Gradient Poisoning (Publishable)

**6–12 weeks — frontier research, no existing tooling**

Key signals from research:
- **Upload size outlier**: all participants send 50MB, one sends 2GB → poisoned gradient
- **Upload timing**: poisoning participant uploads immediately (pre-computed); legitimate after GPU-hours
- **Gradient entropy**: legitimate ≈ 7.9 bits/byte (compressed float32 tensors); malicious ≈ 8.0 bits/byte (large-magnitude injection values)
- **Source IP change**: participant IP changes between rounds = infrastructure substitution

This module would make Netwatch the **only tool in existence capable of network-layer ML security monitoring**. The academic literature is purely algorithmic defenses. Publication opportunity: USENIX Security 2027.

**Framework fingerprints:**
- Flower: gRPC on port 9090, protobuf binary payloads
- PySyft: HTTP/WebSocket on custom ports, JSON-serialized tensors
- Custom: HTTPS with large binary uploads on scheduled intervals

---

## Research Track: `detection/5g_slicing.py`
### 5G SA Core Lateral Movement (Virgin Territory)

**2–4 weeks — no tooling exists, Wireshark has dissectors but zero detection**

| Interface | Protocol | Attack Surface |
|---|---|---|
| N3 (user plane) | GTP-U / UDP | Tunnel injection, slice bypass via TEID manipulation |
| N4 (control) | PFCP / UDP | UPF flow rule manipulation |
| SBI (service mesh) | HTTP/2 + JSON | OAuth token theft, NF impersonation |

GTP-U lateral movement: Inner IP inside tunnel outside allocated UE pool for that slice → slice boundary breach. PFCP session establishment from unknown SMF IP → rogue network function.

---

## Execution Timeline

```
Week 1-2:  P0 — http2_c2.py + ad_attacks.py
           → Test against CS HTTP/2 PCAP + BloodHound capture
           → Update HTML report with 8+ new findings

Week 3:    P1 — wasm_detector.py + mcp_traffic.py  
           → Test against WASM cryptominer PCAP + MCP session capture
           → Add new tabs to HTML report: WASM + MCP/AI Agent

Week 4:    P2 — DoH CIDR + SMB-QUIC ALPN + mDNS recon
           → 1-day each, enhancement PRs to existing modules

Week 5:    P3 — ot_protocol.py
           → Use Modbus test PCAPs from Modbuspal or ICS-Security-Tools
           → Consider releasing as netwatch-ics plugin

Week 6-8:  P4 — firmware_update.py + documentation + README update
           → Update NETWATCH_ROADMAP.md
           → Bump version to v6.0.0

Month 3+:  Research track — ml_security.py
           → Draft arXiv preprint: "Network-Layer Detection of Federated Learning Gradient Poisoning"
           → 5g_slicing.py — partner with 5G lab environment
```

---

## HTML Report — New Tabs for v6

Based on new modules, the report gains:

| Tab | Module | New Findings |
|---|---|---|
| **AD Attacks** | `ad_attacks.py` | Kerberoasting RC4 bursts, SharpHound SDFlags, DCSync Impacket/Mimikatz chains |
| **HTTP/2** | `http2_c2.py` | SETTINGS non-browser, HPACK beacon ratio, Rapid Reset, stream ordering |
| **WASM** | `wasm_detector.py` | Delivery context, post-load mining pool, WebSocket C2 loader |
| **AI Agent / MCP** | `mcp_traffic.py` | Unauthenticated servers, dangerous tool calls, agent exfil chains |
| **OT / ICS** | `ot_protocol.py` | Modbus sweep, unauthorized write, DNP3 control commands |

**New finding count target: 28–35 total findings across full demo PCAP**

---

## Interview Readiness — New Talking Points

After implementing P0–P1, add to the interview prep checklist:

- [ ] **HTTP/2 SETTINGS fingerprint**: Chrome sends `INITIAL_WINDOW_SIZE=6,291,456`. Every C2 framework sends `65,535`. Explain why this number matters and what `h2` library you use to read it.
- [ ] **HPACK compression ratio**: explain why a beaconing implant's HPACK table reaches 95% efficiency by stream 3, and how Netwatch measures this from raw TCP bytes.
- [ ] **Kerberoasting from wire vs. event log**: explain RC4 etype 23, what the `till` field being `20370913` tells you about automation, and why wire-level detection survives event log clearing.
- [ ] **SharpHound SDFlags**: explain OID `1.2.840.113556.1.4.801` + `nTSecurityDescriptor` combination and why Huntress research confirmed this is near-unique to BloodHound in production.
- [ ] **DCSync pre-protocol**: explain why `SMB bind → DRSUAPI bind` is Impacket and `LDAP bind → DRSUAPI bind` is Mimikatz, and why neither sequence occurs in legitimate DC replication.
- [ ] **WASM delivery heuristic**: 75% of WASM is malicious. Explain why binary static analysis is fragile (WasmMutate evasion) and why delivery context — domain age + file size + post-load pool connection — is evasion-resistant.
- [ ] **MCP unauthenticated exposure**: explain the JSON-RPC 2.0 wire format, what makes `tools/call` with `name: bash` dangerous, and how Netwatch's injection scorer runs against SSE response bodies.

---

## v6 Differentiators Summary — Full Competitive Table

| Capability | Wireshark | Zeek | Suricata | Splunk ES | **Netwatch v6** |
|---|---|---|---|---|---|
| HTTP/2 SETTINGS fingerprint | — | — | — | — | **✅ First** |
| HPACK beacon detection | — | — | — | — | **✅ First** |
| Kerberoasting from PCAP | Dissector only | Parse only | RC4 rule | Event-based | **✅ Behavioral + RC4** |
| SharpHound SDFlags LDAP | — | Partial | — | — | **✅ Full** |
| DCSync tool attribution | — | — | UUID rule | Event-based | **✅ Impacket vs Mimikatz** |
| WASM malware delivery | — | — | — | — | **✅ First** |
| MCP session analysis | — | — | — | — | **✅ First** |
| SMB-over-QUIC ALPN | Dissector | — | — | — | **✅ First detection** |
| mDNS recon (BloodHound) | — | — | — | — | **✅ First** |
| Modbus ICS threat | — | Partial | Partial | Commercial | **✅ PCAP-native** |
| eBPF process attribution | — | — | — | — | **✅ First (v5)** |
| LLM-DGA perplexity | — | — | — | — | **✅ First (v5)** |
| Supply chain CUSUM | — | — | — | — | **✅ First (v5)** |

---

_Plan compiled 2026-03-28 · Mac Calarco / fevra-dev · netwatch v6 target_
