# NETWATCH
## Network Traffic Analyzer & PCAP Forensics Platform
### Detailed Build Plan — February 2026

---

## Project Identity

**Name:** Netwatch
**Tagline:** *Hunt What Hides in the Packets*
**GitHub:** `github.com/fevra-dev/netwatch`
**Stack:** Python 3.11+, Scapy, dpkt, pyshark, scikit-learn, pyvis
**Positioning:** CLI-native network forensics tool built for the encrypted traffic era. While Wireshark shows you packets and NetworkMiner extracts files, Netwatch detects threats — C2 beaconing, DNS tunneling, TLS fingerprint matching, lateral movement patterns — and maps every finding to MITRE ATT&CK. The only Python PCAP tool with JA4 fingerprinting, FFT-based beaconing detection, and DGA scoring built in.

---

## Why Netwatch Exists (README Framing)

Wireshark is a packet viewer. NetworkMiner is a file extractor. Neither detects threats.

With TLS 1.3 now dominant, traditional deep packet inspection is largely dead — you can't read the payload of most modern traffic without private keys. Netwatch is built for this reality. It doesn't try to decrypt traffic. Instead it does what modern threat detection actually requires: behavioral analysis, TLS fingerprinting, temporal pattern analysis, and protocol metadata extraction — finding threats without ever reading a payload.

Built to detect the C2 frameworks, DNS tunneling tools, and lateral movement patterns that dominate the 2026 threat landscape.

---

## Repository Structure

```
netwatch/
├── netwatch/
│   ├── __init__.py
│   ├── cli.py                      # Click CLI entry point
│   ├── core/
│   │   ├── parser.py               # PCAP → normalized packet stream
│   │   ├── flow_builder.py         # Packets → bidirectional flow records
│   │   ├── protocol_router.py      # Route flows to protocol analyzers
│   │   └── filters.py              # BPF, IP, port, time range filters
│   ├── protocols/
│   │   ├── dns.py                  # DNS query/response extraction + analysis
│   │   ├── tls.py                  # TLS handshake parsing + JA3/JA4/JARM
│   │   ├── http.py                 # HTTP metadata extraction (headers, URIs)
│   │   ├── smb.py                  # SMB protocol analysis
│   │   ├── icmp.py                 # ICMP tunneling detection
│   │   └── arp.py                  # ARP table + spoofing detection
│   ├── detection/
│   │   ├── beaconing.py            # FFT-based C2 beacon detection
│   │   ├── dns_tunnel.py           # DNS tunneling + DGA detection
│   │   ├── c2_fingerprint.py       # JA3/JA4 hash threat matching
│   │   ├── port_scan.py            # SYN/NULL/XMAS/UDP scan detection
│   │   ├── lateral_movement.py     # SMB sweep, PsExec, Pass-the-Hash
│   │   ├── exfiltration.py         # Volume anomaly + protocol abuse
│   │   └── vscode_tunnel.py        # VS Code dev tunnel C2 detection
│   ├── fingerprinting/
│   │   ├── ja3.py                  # JA3 TLS client fingerprinting
│   │   ├── ja4.py                  # JA4+ next-gen fingerprinting
│   │   ├── jarm.py                 # JARM server fingerprinting
│   │   ├── hassh.py                # HASSH SSH fingerprinting
│   │   └── threat_db.py            # Known malicious hash database
│   ├── ml/
│   │   ├── anomaly.py              # IsolationForest flow anomaly
│   │   ├── dga_detector.py         # Domain generation algorithm scoring
│   │   ├── clustering.py           # HDBSCAN flow clustering
│   │   └── models/                 # Serialized trained models
│   ├── enrichment/
│   │   ├── pipeline.py             # Async enrichment orchestrator
│   │   ├── virustotal.py
│   │   ├── abuseipdb.py
│   │   ├── shodan.py
│   │   ├── geoip.py                # MaxMind GeoLite2 (local DB)
│   │   ├── threatfox.py
│   │   └── cache.py                # SQLite enrichment cache
│   ├── mitre/
│   │   ├── mapper.py               # Finding → MITRE ATT&CK technique
│   │   └── navigator.py            # ATT&CK Navigator JSON export
│   ├── graph/
│   │   ├── builder.py              # NetworkX graph construction
│   │   └── renderer.py             # pyvis interactive HTML render
│   ├── reporting/
│   │   ├── json_reporter.py
│   │   ├── html_reporter.py        # Jinja2 full report
│   │   ├── sarif_reporter.py
│   │   └── ioc_reporter.py         # Extracted IOC export
│   └── utils/
│       ├── entropy.py              # Shannon entropy calculations
│       ├── geoip_loader.py         # MaxMind DB management
│       └── rate_limiter.py         # API rate limiting
├── data/
│   ├── ja3_threats.json            # Known malicious JA3 hashes + labels
│   ├── ja4_threats.json            # Known malicious JA4 hashes + labels
│   ├── jarm_threats.json           # Known malicious JARM fingerprints
│   ├── hassh_threats.json          # Known malicious HASSH fingerprints
│   ├── dga_families.json           # Known DGA family characteristics
│   ├── lolbin_network.yaml         # Network indicators of LOLBin abuse
│   ├── alexa_top1m.txt             # Top 1M domains for DGA baseline
│   └── GeoLite2-City.mmdb          # MaxMind GeoIP2 DB
├── rules/
│   └── suricata/                   # Optional Suricata rule integration
├── templates/
│   └── report.html                 # Jinja2 HTML report template
├── tests/
│   ├── pcaps/                      # Test PCAPs (malware-traffic-analysis.net)
│   │   ├── cobalt_strike_beacon.pcap
│   │   ├── dns_tunneling_iodine.pcap
│   │   ├── arp_poisoning.pcap
│   │   └── port_scan_nmap.pcap
│   └── test_detections.py
├── docs/
│   └── technique_coverage.md
├── requirements.txt
├── setup.py
└── README.md
```

---

## CLI Design

```bash
# ─────────────────────────────────────────
# CORE ANALYSIS
# ─────────────────────────────────────────

# Full analysis — all modules
netwatch analyze -f capture.pcap
netwatch analyze -f capture.pcap -o report.html --format html
netwatch analyze -f capture.pcap --enrich          # With VT/AbuseIPDB enrichment
netwatch analyze -f *.pcap --merge                 # Merge + analyze multiple files

# Fast triage — critical findings only
netwatch triage -f capture.pcap

# Live capture mode
netwatch capture -i eth0 --duration 60
netwatch capture -i eth0 --filter "port 53" --output dns.pcap


# ─────────────────────────────────────────
# HUNT MODULES
# ─────────────────────────────────────────

# C2 beaconing detection
netwatch hunt beaconing -f capture.pcap
netwatch hunt beaconing -f capture.pcap --interval-min 10 --interval-max 600

# DNS tunneling + DGA
netwatch hunt dns -f capture.pcap
netwatch hunt dns -f capture.pcap --entropy-threshold 3.5

# TLS fingerprinting
netwatch hunt tls -f capture.pcap                  # Extract all JA3/JA4 hashes
netwatch hunt tls -f capture.pcap --lookup          # Cross-reference threat DB

# Lateral movement
netwatch hunt lateral -f capture.pcap

# Exfiltration
netwatch hunt exfil -f capture.pcap --threshold-mb 50


# ─────────────────────────────────────────
# ANALYSIS & EXPORT
# ─────────────────────────────────────────

# Network graph
netwatch graph -f capture.pcap -o network.html

# IOC extraction + enrichment
netwatch iocs -f capture.pcap
netwatch iocs -f capture.pcap --enrich --format json

# MITRE ATT&CK coverage
netwatch navigator -f results.json -o heatmap.json

# Protocol summary
netwatch protocols -f capture.pcap                 # Breakdown by protocol/port


# ─────────────────────────────────────────
# DATA MANAGEMENT
# ─────────────────────────────────────────

# Update threat databases
netwatch update                                    # Pull latest JA4/JARM threat DBs
netwatch update --geoip                            # Refresh MaxMind GeoIP DB


# ─────────────────────────────────────────
# OUTPUT FLAGS (consistent across all commands)
# ─────────────────────────────────────────
--format json|html|sarif|csv
--severity critical|high|medium|low|info
--output / -o <filepath>
--enrich              # Enable threat intel API enrichment
--no-cache            # Bypass enrichment cache
--quiet / -q          # Minimal output
--verbose / -v        # Debug output
```

---

## Module 1: Core Parser + Flow Builder

**File:** `netwatch/core/parser.py` + `netwatch/core/flow_builder.py`

**Responsibility:** Convert raw PCAP to normalized flow records. Everything downstream operates on flows, not individual packets.

**Parser decisions:**
- Use `dpkt` as primary parser — 5-10x faster than Scapy for bulk processing
- Fall back to `pyshark` (TShark wrapper) for complex protocol dissection
- Stream via generator — never load entire PCAP into memory
- Handle pcap and pcapng formats

**Flow record schema:**
```python
@dataclass
class Flow:
    flow_id: str            # Hash(src_ip, dst_ip, src_port, dst_port, proto)
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str           # TCP/UDP/ICMP/ARP
    start_time: datetime
    end_time: datetime
    duration_seconds: float
    packets_fwd: int        # Src→Dst packet count
    packets_rev: int        # Dst→Src packet count
    bytes_fwd: int
    bytes_rev: int
    timestamps: list[float] # All packet timestamps — used for beaconing FFT
    payload_sizes: list[int] # Packet sizes — used for C2 size analysis
    flags: set[str]         # TCP flags seen
    metadata: dict          # Protocol-specific metadata added by analyzers
```

**Flow aggregation logic:**
- Group packets by 5-tuple: src_ip, dst_ip, src_port, dst_port, protocol
- Bidirectional: same flow regardless of direction
- Timeout: create new flow after 120s inactivity on same 5-tuple
- Store up to 10,000 flows in memory, flush older flows to SQLite for large captures

---

## Module 2: Protocol Analyzers

### 2a. DNS Analyzer
**File:** `netwatch/protocols/dns.py`

Extracts from every DNS packet in the PCAP:
```python
@dataclass
class DNSRecord:
    timestamp: datetime
    src_ip: str
    dst_ip: str
    query_name: str         # Full FQDN queried
    query_type: str         # A, AAAA, TXT, MX, CNAME, NULL, etc.
    response_code: str      # NOERROR, NXDOMAIN, SERVFAIL
    response_ips: list[str] # Resolved IPs (for A records)
    response_data: str      # Full response payload (TXT records = data channel)
    ttl: int
    payload_size: int       # Response size
    subdomain: str          # Extracted subdomain portion
    base_domain: str        # TLD-extracted base domain
```

Aggregate per base_domain:
```python
@dataclass
class DomainProfile:
    domain: str
    total_queries: int
    unique_subdomains: int
    unique_subdomain_ratio: float   # unique/total — near 1.0 = tunnel
    avg_subdomain_length: float     # >30 = encoded payload
    avg_subdomain_entropy: float    # >3.5 = random/encoded data
    query_types: Counter            # TXT/NULL heavy = tunnel
    queries_per_minute: float
    first_seen: datetime
    last_seen: datetime
    response_ips: set[str]
```

### 2b. TLS Analyzer
**File:** `netwatch/protocols/tls.py`

Parse TLS ClientHello and ServerHello from raw TCP payloads:
```python
@dataclass
class TLSHandshake:
    timestamp: datetime
    src_ip: str
    dst_ip: str
    dst_port: int
    sni: str                    # Server Name Indication — hostname before encryption
    version: str                # TLS 1.0/1.1/1.2/1.3
    cipher_suites: list[int]
    extensions: list[int]
    elliptic_curves: list[int]
    ec_point_formats: list[int]
    alpn: list[str]             # Application layer protocol (h2, http/1.1)
    ja3_hash: str               # Computed JA3
    ja4_hash: str               # Computed JA4
    certificate: dict           # Subject, issuer, validity, SANs
```

### 2c. HTTP Analyzer
**File:** `netwatch/protocols/http.py`

For unencrypted HTTP (still common internally and over port 80):
```python
@dataclass
class HTTPTransaction:
    timestamp: datetime
    src_ip: str
    dst_ip: str
    method: str             # GET/POST/HEAD
    host: str
    uri: str
    user_agent: str
    content_type: str
    request_size: int
    response_size: int
    response_code: int
    headers: dict
```

For HTTPS — extract from metadata only:
- SNI hostname (from TLS ClientHello — visible before encryption)
- Connection frequency per host
- Request/response size patterns
- Certificate details

---

## Module 3: JA3 / JA4 / JARM / HASSH Fingerprinting

**File:** `netwatch/fingerprinting/`

### JA3 Implementation
```python
def compute_ja3(handshake: TLSHandshake) -> str:
    """
    JA3 = MD5(SSLVersion,Ciphers,Extensions,EllipticCurves,EllipticCurvePointFormats)
    
    All values are comma-separated, groups are dash-separated.
    GREASE values (0x0a0a, 0x1a1a, etc.) are excluded.
    """
    components = [
        str(handshake.version_int),
        ",".join(str(c) for c in handshake.cipher_suites if not is_grease(c)),
        ",".join(str(e) for e in handshake.extensions if not is_grease(e)),
        ",".join(str(c) for c in handshake.elliptic_curves if not is_grease(c)),
        ",".join(str(f) for f in handshake.ec_point_formats)
    ]
    ja3_string = "-".join(components)
    return hashlib.md5(ja3_string.encode()).hexdigest()
```

### JA4 Implementation
```python
def compute_ja4(handshake: TLSHandshake) -> str:
    """
    JA4 format: [protocol][version][SNI][cipher_count][ext_count]_[ciphers]_[extensions]
    
    More stable than JA3 because:
    - Extensions sorted (permutation-resistant)
    - Counts included
    - ALPN encoded
    - Human-readable components
    """
    protocol = "t"  # t=TLS, q=QUIC
    version = tls_version_to_ja4(handshake.version)
    sni = "d" if handshake.sni else "i"  # d=domain, i=IP
    cipher_count = f"{min(len(handshake.cipher_suites), 99):02d}"
    ext_count = f"{min(len(handshake.extensions), 99):02d}"
    alpn = handshake.alpn[0][:2] if handshake.alpn else "00"

    # Sorted, GREASE-filtered
    ciphers = sorted([c for c in handshake.cipher_suites if not is_grease(c)])
    extensions = sorted([e for e in handshake.extensions if not is_grease(e)])

    part_a = f"{protocol}{version}{sni}{cipher_count}{ext_count}{alpn}"
    part_b = hashlib.sha256(",".join(f"{c:04x}" for c in ciphers).encode()).hexdigest()[:12]
    part_c = hashlib.sha256(",".join(f"{e:04x}" for e in extensions).encode()).hexdigest()[:12]

    return f"{part_a}_{part_b}_{part_c}"
```

### Threat Hash Database
**File:** `netwatch/fingerprinting/threat_db.py`

```python
# data/ja3_threats.json — ship with tool, update via `netwatch update`
JA3_THREATS = {
    "6734f37431670b3ab4292b8f60f29984": {
        "label": "Trickbot C2 client",
        "severity": "critical",
        "family": "trickbot",
        "mitre": "T1071.001"
    },
    "51c64c77e60f3980eea90869b68c58a8": {
        "label": "Cobalt Strike Beacon",
        "severity": "critical",
        "family": "cobaltstrike",
        "mitre": "T1071.001"
    },
    "72a589da586844d7f0818ce684948eea": {
        "label": "Metasploit Meterpreter",
        "severity": "critical",
        "family": "metasploit",
        "mitre": "T1071.001"
    },
    "a0e9f5d64349fb13191bc781f81f42e1": {
        "label": "Metasploit Meterpreter (domain target)",
        "severity": "critical",
        "family": "metasploit",
        "mitre": "T1071.001"
    },
    "fc54e0d16d9764783542f0146a98b300": {
        "label": "Dridex banking trojan",
        "severity": "critical",
        "family": "dridex",
        "mitre": "T1071.001"
    },
    "4d7a28d6f2263ed61de88ca66eb011e3": {
        "label": "Emotet C2 client",
        "severity": "critical",
        "family": "emotet",
        "mitre": "T1071.001"
    }
    # ... 50+ more from Salesforce JA3 database + FoxIO JA4 database
}

JARM_THREATS = {
    "07d14d16d21d21d07c42d41d00041d24a458a375eef0c576d23a7bab9a9fb1": {
        "label": "Cobalt Strike default TLS stack",
        "severity": "critical",
        "family": "cobaltstrike",
        "mitre": "T1071.001"
    },
    "2ad2ad0002ad2ad22c42d42d000000faabb8d41d4da5d8b5deaa508881c8400": {
        "label": "Metasploit default server",
        "severity": "critical",
        "family": "metasploit",
        "mitre": "T1071.001"
    }
}
```

---

## Module 4: C2 Beaconing Detector

**File:** `netwatch/detection/beaconing.py`

The most technically interesting module. Uses FFT to detect periodicity in connection timing.

```python
import numpy as np
from scipy.fft import fft, fftfreq
from scipy.stats import entropy as scipy_entropy
from dataclasses import dataclass

@dataclass
class BeaconingResult:
    flow: Flow
    is_beaconing: bool
    confidence: float           # 0.0 to 1.0
    interval_seconds: float     # Detected beacon interval
    jitter_percent: float       # Variance around interval
    spectral_entropy: float     # Low = regular pattern
    c2_framework_guess: str     # If interval matches known framework
    mitre_technique: str        # T1071.001 / T1071.004 / T1572

class BeaconingDetector:

    # Known C2 default intervals (seconds)
    KNOWN_INTERVALS = {
        60: "Cobalt Strike (default)",
        300: "Cobalt Strike (5min profile)",
        3600: "Cobalt Strike (1hr low-and-slow)",
        60: "Metasploit Meterpreter",
        5: "Sliver (aggressive profile)",
        120: "Brute Ratel (default)"
    }

    def analyze(self, flows: list[Flow], min_connections=8) -> list[BeaconingResult]:
        results = []

        # Group flows by dst_ip + dst_port (same C2 endpoint)
        endpoint_groups = defaultdict(list)
        for flow in flows:
            endpoint_groups[(flow.dst_ip, flow.dst_port)].append(flow)

        for endpoint, endpoint_flows in endpoint_groups.items():
            if len(endpoint_flows) < min_connections:
                continue  # Not enough data points

            # Extract connection initiation timestamps
            timestamps = sorted([f.start_time.timestamp() for f in endpoint_flows])
            iats = np.diff(timestamps)  # Inter-arrival times

            if len(iats) < 5:
                continue

            result = self._analyze_iats(iats, endpoint_flows[0])
            if result.is_beaconing:
                results.append(result)

        return sorted(results, key=lambda r: r.confidence, reverse=True)

    def _analyze_iats(self, iats: np.ndarray, representative_flow: Flow) -> BeaconingResult:
        mean_iat = np.mean(iats)
        std_iat = np.std(iats)
        jitter = (std_iat / mean_iat) if mean_iat > 0 else 1.0

        # FFT to find dominant frequency
        n = len(iats)
        fft_vals = np.abs(fft(iats - mean_iat))  # Remove DC component
        fft_vals[0] = 0  # Zero out DC

        # Spectral entropy — measure of periodicity
        # Low entropy = energy concentrated at one frequency = regular pattern
        normalized = fft_vals / (fft_vals.sum() + 1e-10)
        spectral_ent = float(scipy_entropy(normalized[:n//2] + 1e-10))

        # Dominant frequency and corresponding interval
        dominant_idx = np.argmax(fft_vals[:n//2]) + 1
        freqs = fftfreq(n, d=mean_iat)
        dominant_interval = 1.0 / (abs(freqs[dominant_idx]) + 1e-10)

        # Beaconing decision: low spectral entropy + dominant frequency present
        is_beaconing = (
            spectral_ent < 3.5 and          # Regular pattern
            jitter < 0.5 and                 # Not too much variance
            10 < dominant_interval < 7200    # Interval 10s–2hr (reasonable C2 range)
        )

        confidence = max(0.0, min(1.0, (3.5 - spectral_ent) / 3.5)) if is_beaconing else 0.0

        # Match against known C2 intervals
        c2_guess = ""
        for known_interval, framework in self.KNOWN_INTERVALS.items():
            if abs(dominant_interval - known_interval) / known_interval < 0.15:  # 15% tolerance
                c2_guess = framework
                confidence = min(1.0, confidence + 0.2)  # Boost confidence
                break

        return BeaconingResult(
            flow=representative_flow,
            is_beaconing=is_beaconing,
            confidence=confidence,
            interval_seconds=dominant_interval,
            jitter_percent=jitter * 100,
            spectral_entropy=spectral_ent,
            c2_framework_guess=c2_guess,
            mitre_technique="T1071.001"
        )
```

---

## Module 5: DNS Tunneling + DGA Detector

**File:** `netwatch/detection/dns_tunnel.py`

### Tunneling Detection
```python
class DNSTunnelDetector:

    WEIGHTS = {
        "entropy":          0.35,
        "length":           0.25,
        "unique_ratio":     0.20,
        "frequency":        0.10,
        "record_type":      0.10
    }

    def score_domain(self, profile: DomainProfile) -> TunnelScore:
        score = 0.0

        # Entropy of subdomain labels
        entropy_score = min(1.0, profile.avg_subdomain_entropy / 5.0)
        score += entropy_score * self.WEIGHTS["entropy"]

        # Subdomain length
        length_score = min(1.0, profile.avg_subdomain_length / 50.0)
        score += length_score * self.WEIGHTS["length"]

        # Unique subdomain ratio (near 1.0 = every query is unique = data channel)
        score += profile.unique_subdomain_ratio * self.WEIGHTS["unique_ratio"]

        # Query frequency
        freq_score = min(1.0, profile.queries_per_minute / 20.0)
        score += freq_score * self.WEIGHTS["frequency"]

        # Record type abuse (TXT/NULL/MX used as data channels)
        suspicious_types = profile.query_types.get("TXT", 0) + \
                          profile.query_types.get("NULL", 0) + \
                          profile.query_types.get("MX", 0)
        total_queries = sum(profile.query_types.values())
        if total_queries > 0:
            type_score = suspicious_types / total_queries
            score += type_score * self.WEIGHTS["record_type"]

        tool_hint = self._identify_tunnel_tool(profile)

        return TunnelScore(
            domain=profile.domain,
            score=score,                      # 0.0 to 1.0
            is_tunnel=score > 0.65,
            confidence_label=self._label(score),
            tool_hint=tool_hint,
            mitre_technique="T1071.004"       # DNS C2
        )

    def _identify_tunnel_tool(self, profile: DomainProfile) -> str:
        """Signature matching for known DNS tunnel tools"""
        # dnscat2: NULL record preference, session ID prefix pattern
        if profile.query_types.get("NULL", 0) > profile.total_queries * 0.5:
            return "dnscat2 (likely)"

        # iodine: specific NULL + A record pattern
        if "iodine" in str(profile.unique_subdomains).lower():
            return "iodine (likely)"

        # Cobalt Strike DNS C2: three-letter prefix pattern (xds, cdn, etc.)
        if any(len(sub.split('.')[0]) == 3 and sub.split('.')[0].isalpha()
               for sub in list(profile.unique_subdomains)[:20]):
            return "Cobalt Strike DNS C2 (possible)"

        return ""
```

### DGA Detection
```python
class DGADetector:

    def __init__(self):
        self.legit_domains = self._load_alexa_top1m()  # Pre-load on init
        self.trigram_model = self._build_trigram_model()  # Train on legitimate domains

    def score(self, domain: str) -> DGAScore:
        subdomain = tldextract.extract(domain).domain

        # Fast-path: known legitimate domain
        if domain in self.legit_domains:
            return DGAScore(domain=domain, probability=0.0, is_dga=False)

        features = {
            "entropy": shannon_entropy(subdomain),
            "length": len(subdomain),
            "consonant_ratio": self._consonant_ratio(subdomain),
            "digit_ratio": sum(c.isdigit() for c in subdomain) / len(subdomain),
            "trigram_score": self.trigram_model.score(subdomain),  # Low = unnatural
            "unique_char_ratio": len(set(subdomain)) / len(subdomain),
            "has_meaningful_words": self._has_meaningful_words(subdomain)
        }

        # Weighted combination → DGA probability
        probability = self._compute_probability(features)

        return DGAScore(
            domain=domain,
            probability=probability,
            is_dga=probability > 0.75,
            features=features,
            family_hint=self._identify_family(features),
            mitre_technique="T1568.002"  # DGA
        )
```

---

## Module 6: VS Code Tunnel C2 Detection

**File:** `netwatch/detection/vscode_tunnel.py`

The 2026-specific detection. Attackers are hiding C2 inside VS Code dev tunnels, which blend into trusted Azure infrastructure.

```python
class VSCodeTunnelDetector:
    """
    VS Code tunnels connect to:
    - *.tunnels.api.visualstudio.com
    - *.servicebus.windows.net
    - *.vscode-cdn.net
    
    Legitimate use: developer machines with VS Code installed
    Malicious use: implants using vscode CLI for persistent reverse tunnel C2
    
    Detection strategy: flag VS Code tunnel traffic from non-developer hosts
    (servers, workstations without VS Code installed, unusual hours)
    """

    VSCODE_TUNNEL_DOMAINS = [
        "tunnels.api.visualstudio.com",
        "global.rel.tunnels.api.visualstudio.com",
        "servicebus.windows.net",
        "vscode-cdn.net"
    ]

    def detect(self, dns_records: list[DNSRecord], flows: list[Flow]) -> list[Finding]:
        findings = []

        # Find flows to VS Code tunnel infrastructure
        tunnel_flows = [
            f for f in flows
            if any(domain in f.metadata.get("sni", "") for domain in self.VSCODE_TUNNEL_DOMAINS)
        ]

        for flow in tunnel_flows:
            # Flag if: unusual hour + persistent connection + non-standard host
            finding = Finding(
                name="VS Code Tunnel C2 (Possible)",
                severity="high",
                description=(
                    f"Connection to VS Code tunnel infrastructure detected from {flow.src_ip}. "
                    "Attackers abuse VS Code CLI tunnels for persistent, trusted C2 channels "
                    "that bypass perimeter controls. Verify if VS Code is legitimately "
                    "installed and used on this host."
                ),
                mitre_technique="T1572",  # Protocol Tunneling
                mitre_tactic="command-and-control",
                evidence={
                    "src_ip": flow.src_ip,
                    "tunnel_endpoint": flow.metadata.get("sni"),
                    "duration": flow.duration_seconds,
                    "bytes": flow.bytes_fwd + flow.bytes_rev
                },
                recommendation="Verify VS Code installation + developer activity on source host. "
                               "Block if unauthorized. Check for 'code tunnel' process in event logs."
            )
            findings.append(finding)

        return findings
```

---

## Module 7: Port Scan & ARP Detection

### Port Scan Detection
```python
class PortScanDetector:

    SCAN_TYPES = {
        "syn_scan": {
            "flags": {"S"},                  # SYN only
            "no_flags": {"A"},               # No ACK
            "threshold_ports": 15,
            "window_seconds": 10,
            "mitre": "T1046",
            "description": "TCP SYN scan (Nmap -sS)"
        },
        "null_scan": {
            "flags": set(),                  # No flags at all
            "threshold_ports": 5,
            "window_seconds": 10,
            "mitre": "T1046",
            "description": "TCP NULL scan — firewall evasion"
        },
        "xmas_scan": {
            "flags": {"F", "P", "U"},        # FIN+PSH+URG
            "threshold_ports": 5,
            "window_seconds": 10,
            "mitre": "T1046",
            "description": "TCP XMAS scan — firewall evasion"
        },
        "connect_scan": {
            "flags": {"S", "A"},             # Full handshake attempts
            "threshold_ports": 20,
            "window_seconds": 30,
            "mitre": "T1046",
            "description": "TCP Connect scan (Nmap -sT)"
        }
    }

    def detect(self, flows: list[Flow]) -> list[Finding]:
        # Group by src_ip → track unique dst_ports per source
        src_activity = defaultdict(lambda: defaultdict(list))
        for flow in flows:
            src_activity[flow.src_ip][flow.flags_frozenset].append(
                (flow.dst_ip, flow.dst_port, flow.start_time)
            )
        # Apply scan type thresholds within time windows
        ...
```

### ARP Spoofing Detection
```python
class ARPSpoofingDetector:

    def detect(self, packets) -> list[Finding]:
        """
        Track IP→MAC mappings from ARP replies.
        Flag when same IP claimed by 2+ different MACs.
        Also flag gratuitous ARP floods (>10/min from same source).
        """
        ip_to_macs = defaultdict(set)
        arp_timestamps = defaultdict(list)

        for pkt in packets:
            if pkt.haslayer(ARP) and pkt[ARP].op == 2:  # ARP Reply
                ip = pkt[ARP].psrc
                mac = pkt[ARP].hwsrc
                ip_to_macs[ip].add(mac)
                arp_timestamps[pkt[ARP].hwsrc].append(float(pkt.time))

        findings = []

        # Multiple MACs for same IP = spoofing
        for ip, macs in ip_to_macs.items():
            if len(macs) > 1:
                findings.append(Finding(
                    name="ARP Cache Poisoning",
                    severity="critical",
                    mitre_technique="T1557.002",
                    description=f"IP {ip} claimed by {len(macs)} different MAC addresses: {macs}",
                    recommendation="Investigate MITM attack. Implement Dynamic ARP Inspection (DAI)."
                ))

        return findings
```

---

## Module 8: IOC Enrichment Pipeline

**File:** `netwatch/enrichment/pipeline.py`

**Critical design:** All enrichment is cached in SQLite. A PCAP with 10,000 flows might contain only 50 unique external IPs — enrich once, cache forever (TTL: 24 hours).

```python
class EnrichmentPipeline:

    def __init__(self, cache_db="netwatch_cache.db"):
        self.cache = EnrichmentCache(cache_db)
        self.providers = [
            VirusTotalProvider(),      # Rate: 4/min free
            AbuseIPDBProvider(),       # Rate: 1000/day free
            ThreatFoxProvider(),       # Rate: unlimited free
            GeoIPProvider(),           # Local MaxMind DB — no rate limit
            ShodanProvider()           # Rate: 1/sec free
        ]

    async def enrich_ip(self, ip: str) -> EnrichmentResult:
        # Check cache first
        cached = self.cache.get(ip)
        if cached and not cached.is_expired():
            return cached

        # Skip private IPs
        if ipaddress.ip_address(ip).is_private:
            return EnrichmentResult(ip=ip, is_private=True)

        # Async enrichment across all providers
        tasks = [provider.enrich(ip) for provider in self.providers]
        results = await asyncio.gather(*tasks, return_exceptions=True)

        merged = self._merge_results(results)
        self.cache.store(ip, merged)
        return merged

    async def enrich_all(self, iocs: list[str]) -> dict:
        """Batch enrich all unique IPs from a PCAP with rate limiting"""
        unique_ips = list(set(iocs))
        semaphore = asyncio.Semaphore(4)  # Respect VT rate limit

        async def enrich_with_limit(ip):
            async with semaphore:
                return await self.enrich_ip(ip)

        results = await asyncio.gather(*[enrich_with_limit(ip) for ip in unique_ips])
        return {ip: result for ip, result in zip(unique_ips, results)}
```

---

## Module 9: Network Graph

**File:** `netwatch/graph/`

```python
from pyvis.network import Network
import networkx as nx

class NetworkGraphBuilder:

    def build(self, flows: list[Flow], findings: list[Finding],
              enrichment: dict) -> str:
        """
        Produces an interactive HTML network graph showing:
        - Internal hosts as blue nodes
        - External hosts as gray nodes (sized by traffic volume)
        - Flagged hosts/connections in red
        - GeoIP country flags on external nodes
        - Edge width = traffic volume (log scaled)
        - Hover tooltips with enrichment data
        """
        net = Network(
            height="750px",
            width="100%",
            bgcolor="#0d1117",
            font_color="#c9d1d9",
            directed=False
        )

        G = nx.Graph()

        # Categorize all IPs
        flagged_ips = {f.evidence.get("src_ip") for f in findings} | \
                      {f.evidence.get("dst_ip") for f in findings}

        for flow in flows:
            for ip in [flow.src_ip, flow.dst_ip]:
                if ip not in G.nodes:
                    geo = enrichment.get(ip, {})
                    is_internal = ipaddress.ip_address(ip).is_private
                    is_flagged = ip in flagged_ips

                    G.add_node(ip,
                        color="#e74c3c" if is_flagged
                              else "#3498db" if is_internal
                              else "#95a5a6",
                        title=self._build_tooltip(ip, geo, findings),
                        size=15 if is_flagged else 10,
                        label=ip
                    )

        # Add edges weighted by bytes
        for flow in flows:
            total_bytes = flow.bytes_fwd + flow.bytes_rev
            is_flagged = any(
                f.evidence.get("src_ip") == flow.src_ip and
                f.evidence.get("dst_ip") == flow.dst_ip
                for f in findings
            )
            G.add_edge(flow.src_ip, flow.dst_ip,
                width=max(1, min(10, np.log1p(total_bytes / 1024))),
                color="#e74c3c" if is_flagged else "#4a4a5a",
                title=f"{flow.protocol} | {total_bytes:,} bytes | {flow.packets_fwd + flow.packets_rev} pkts"
            )

        net.from_nx(G)
        return net.generate_html()
```

---

## Module 10: HTML Report

The HTML report is the most visible deliverable — what you show in interviews and demos.

**Sections:**
1. **Executive Summary** — total flows, external IPs, protocols, unique threats detected
2. **Threat Findings** — card per finding with severity badge, evidence, MITRE technique link
3. **Network Graph** — embedded interactive pyvis graph
4. **TLS Fingerprint Table** — all JA3/JA4 hashes with threat DB matches highlighted
5. **DNS Analysis** — top queried domains, tunnel candidates, DGA suspects
6. **Beaconing Analysis** — detected beacon intervals with timeline chart
7. **Top Talkers** — top 10 src/dst IPs by bytes with enrichment data
8. **IOC Table** — all extracted IPs, domains, with VirusTotal/AbuseIPDB scores
9. **ATT&CK Heatmap** — embedded Navigator layer (inline iframe or screenshot)
10. **Protocol Breakdown** — pie chart of traffic by protocol/port

---

## MITRE ATT&CK Coverage Map

| Detection Module | Techniques Covered |
|-----------------|-------------------|
| Beaconing | T1071.001, T1071.004, T1572, T1573 |
| DNS Tunneling | T1071.004, T1568.002 |
| DGA | T1568.002 |
| JA3/JA4 Match | T1071.001, T1573.002 |
| Port Scan | T1046, T1595.001 |
| ARP Spoofing | T1557.002 |
| SMB Lateral | T1021.002, T1210 |
| Pass-the-Hash | T1550.002 |
| Exfiltration | T1041, T1048, T1030 |
| VS Code Tunnel | T1572 |
| ICMP Tunnel | T1095 |
| LOLBin Network | T1105, T1197, T1048 |

---

## Testing Strategy

**Download these PCAP datasets before writing detection code:**

| Source | What To Download | Tests |
|--------|-----------------|-------|
| `malware-traffic-analysis.net` | Cobalt Strike beacon, Emotet, Trickbot | Beaconing, JA3 |
| `Netresec` | CTF competition captures | Multi-protocol |
| `Stratosphere IPS` | Labeled ML malware datasets | ML anomaly |
| `PacketLife` | Protocol analysis exercises | Protocol parsers |
| Manual generation | `dnscat2` DNS tunnel capture | DNS tunneling |
| Manual generation | `nmap -sS` against test host | Port scan |
| Manual generation | `arpspoof` in test VLAN | ARP spoofing |

**Detection rate target for README:**
```
Cobalt Strike beacon PCAP → detected in X/10 samples
DNS tunneling PCAP → detected in X/10 samples  
Malicious JA3 hash → matched in X/10 samples
```
Run against each test case before writing README claims.

---

## Differentiators Summary

| Feature | Wireshark | NetworkMiner | PcapXray | Netwatch |
|---------|---------|-------------|---------|---------|
| Threat detection | ❌ | ❌ | Partial | ✅ |
| JA4 fingerprinting | ❌ | ❌ | JA3 only | ✅ Both |
| FFT beaconing | ❌ | ❌ | ❌ | ✅ |
| DNS tunneling ML | ❌ | ❌ | ❌ | ✅ |
| DGA detection | ❌ | ❌ | ❌ | ✅ |
| VS Code tunnel | ❌ | ❌ | ❌ | ✅ |
| MITRE ATT&CK map | ❌ | ❌ | ❌ | ✅ |
| IOC enrichment | ❌ | Partial | Partial | ✅ Full |
| ML anomaly | ❌ | ❌ | ❌ | ✅ |
| Network graph | ❌ | ❌ | ✅ Basic | ✅ Interactive |
| CLI-first | ❌ | ❌ | ❌ | ✅ |
| SARIF output | ❌ | ❌ | ❌ | ✅ |

---

## Phase Timeline

| Phase | Scope | Timeline |
|-------|-------|---------|
| 1 | PCAP parser + flow builder + protocol router + JSON output | Week 1 |
| 2 | DNS analyzer + TLS handshake parser + HTTP metadata | Week 2 |
| 3 | JA3/JA4/JARM fingerprinting + threat hash DB | Week 3 |
| 4 | C2 beaconing detection (FFT) | Week 4 |
| 5 | DNS tunneling + DGA detector | Week 5 |
| 6 | Port scan + ARP spoofing + SMB lateral movement | Week 6 |
| 7 | IOC enrichment pipeline + SQLite cache | Week 7 |
| 8 | VS Code tunnel + exfiltration detection | Week 8 |
| 9 | ML anomaly (IsolationForest) + flow clustering | Week 9 |
| 10 | Network graph (pyvis) + HTML report (Jinja2) | Week 10 |
| 11 | MITRE ATT&CK mapper + Navigator export + SARIF | Week 11 |
| 12 | Testing against malware PCAPs + README + demo GIF | Week 12 |

**Total: 12 weeks**
Phase 1-4 = presentable, demo-able tool.
Phase 1-8 = strong portfolio piece.
Phase 1-12 = exceptional, genuinely better than most commercial tools in its specific niche.

---

## Interview Talking Points

**"Walk me through investigating suspicious network traffic"**

You: "I'd capture the traffic or load the PCAP into Netwatch. It immediately builds flow records and runs all detection modules in parallel. For TLS traffic it computes JA4 hashes and cross-references against a database of known malicious fingerprints — Cobalt Strike, Metasploit, Dridex all have documented JA4 signatures. For DNS it scores every queried domain for tunneling indicators: entropy, subdomain length, unique query ratio. For any connection with 8+ occurrences it runs FFT analysis to detect beaconing periodicity — even Cobalt Strike with jitter enabled has a detectable spectral signature. The HTML report gives me an interactive network graph with all flagged connections in red and a MITRE ATT&CK heatmap showing which kill chain stages are active. The whole analysis runs in under 30 seconds on a typical 1GB PCAP."

---

*Plan compiled February 2026 | Mac Calarco / fevra-dev*
