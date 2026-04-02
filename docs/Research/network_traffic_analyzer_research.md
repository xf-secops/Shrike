# Network Traffic Analyzer — Deep Research Brief
**For: Mac Calarco | Project Codename: TBD (Wraith / Ripley / Netwatch / Specter)**
**Date: February 2026**

---

## 1. The 2026 Network Threat Landscape

**The single biggest shift:** With TLS 1.3 now dominant, traditional deep packet inspection is largely dead. You cannot read the payload of most modern traffic without the private keys. This means the entire field has pivoted toward **Encrypted Traffic Analysis (ETA)** — detecting threats through metadata, behavioral patterns, and handshake fingerprinting without ever decrypting a byte.

This is actually your advantage. A tool built for 2026 should lean *into* encrypted traffic analysis rather than treating it as a limitation. The competitors (Wireshark, NetworkMiner) are built for an era of plaintext traffic. Your tool is built for the era where everything is encrypted.

**Key 2026 threat vectors your tool must detect:**

- **C2 beaconing** — Cobalt Strike, Metasploit, Sliver, Brute Ratel all beacon over HTTPS. Detection is behavioral (timing, interval regularity, jitter) not signature-based
- **DNS tunneling** — Cobalt Strike, DNSCat2, Iodine, dnstt used for covert C2 and exfiltration. Cobalt Strike DNS C2 uses customized beaconing formats with three-letter prefixes (like `xds`) to indicate query function, resolving to attacker IPs with XOR-encoded commands. Detectable through query entropy, length, and frequency analysis
- **Visual Studio Code tunnel abuse** — Attackers are now hiding C2 communications inside VS Code dev tunnels, which blend into trusted Azure infrastructure and bypass perimeter defenses entirely. Novel and almost undetected by existing tools
- **QUIC/HTTP3 evasion** — attackers migrating C2 to QUIC to bypass TCP-based detection
- **Trusted platform abuse** — C2 over legitimate services (Slack, Discord, GitHub, OneDrive) that have whitelisted reputations

---

## 2. The Core Insight: Three-Layer Detection Stack

The best network analysis tools operate across three layers simultaneously:

```
Layer 1: PACKET LAYER       → Scapy/pyshark — what's in each packet
Layer 2: FLOW LAYER         → dpkt/pyflow — conversation-level patterns  
Layer 3: BEHAVIORAL LAYER   → ML + statistics — temporal patterns over time
```

Most Python PCAP tools only do Layer 1. Your tool does all three. That's the architecture story.

---

## 3. Core Architecture

```
INPUT
  ├── .pcap / .pcapng files (offline forensics)
  ├── Live capture (Scapy + libpcap)
  └── Zeek logs (JSON) — ecosystem integration
           │
           ▼
┌──────────────────────────┐
│    PACKET PARSER         │  Scapy/dpkt — normalize to flow records
│                          │  TCP reassembly, UDP flow tracking
└──────────┬───────────────┘
           │
           ▼
┌──────────────────────────┐
│    PROTOCOL ANALYZERS    │  DNS, HTTP/S, TLS, SMB, ICMP, ARP
│                          │  Extract metadata per protocol
└──────────┬───────────────┘
           │
           ▼
┌──────────────────────────┐
│    ETA ENGINE            │  JA3/JA4 TLS fingerprinting
│                          │  HASSH SSH fingerprinting  
│                          │  Encrypted traffic metadata analysis
└──────────┬───────────────┘
           │
           ▼
┌──────────────────────────┐
│    THREAT DETECTION      │  Beaconing detector, DNS tunnel detector,
│                          │  Port scan detector, ARP spoofing,
│                          │  LOLBin network indicators, exfiltration
└──────────┬───────────────┘
           │
           ▼
┌──────────────────────────┐
│    IOC ENRICHMENT        │  VirusTotal, AbuseIPDB, Shodan, OTX
│                          │  GeoIP, ASN lookup, WHOIS
└──────────┬───────────────┘
           │
           ▼
┌──────────────────────────┐
│    ML ANOMALY ENGINE     │  IsolationForest, flow clustering,
│                          │  DGA detection, beaconing scoring
└──────────┬───────────────┘
           │
           ▼
┌──────────────────────────┐
│    REPORTER              │  JSON, HTML (network graph), SARIF, MITRE map
└──────────────────────────┘
```

---

## 4. Libraries — The Complete Stack

### PCAP Parsing
| Library | Purpose | Notes |
|---------|---------|-------|
| `scapy` | Gold standard — packet parsing, crafting, analysis | Use `PcapReader` (generator, not memory-loading) for large files |
| `dpkt` | Fast, lightweight PCAP parsing | Better performance than Scapy for large files |
| `pyshark` | TShark wrapper — access to all Wireshark dissectors | Best for complex protocol dissection |
| `python-pcapng` | pcapng format support (newer standard) | Supplements Scapy for pcapng |

**Performance note:** For files >1GB, use dpkt or process with TShark subprocess. Scapy's `PcapReader` is a generator and handles memory well, but dpkt is 5-10x faster for bulk processing.

### TLS / Encrypted Traffic
| Library | Purpose | Notes |
|---------|---------|-------|
| `ja3` (salesforce) | JA3 TLS client fingerprinting | Classic, widely deployed |
| `jarm` (salesforce) | JARM active server fingerprinting | Identifies C2 server TLS stacks |
| `ja4` (FoxIO) | JA4+ next-gen fingerprinting | More stable than JA3, 2026 standard |
| `tlsfuzzer` | TLS protocol testing + analysis | |
| `cryptography` | Certificate parsing, X.509 analysis | |

### DNS Analysis
| Library | Purpose | Notes |
|---------|---------|-------|
| `dnspython` | DNS query construction + parsing | Essential |
| `dnslib` | Lightweight DNS packet parsing | Good for PCAP DNS extraction |
| `tldextract` | Accurate TLD/domain parsing | Better than manual regex |

### Network Flow & Statistics
| Library | Purpose | Notes |
|---------|---------|-------|
| `pandas` | Flow record dataframes, time-series | Core data manipulation |
| `numpy` | Statistical analysis (entropy, FFT beaconing) | |
| `networkx` | Network graph construction + analysis | Visualize host relationships |
| `scipy` | FFT for beaconing periodicity detection | |
| `nfstream` | High-performance network flow meter | Best for flow-level features |

### ML / Anomaly Detection
| Library | Purpose | Notes |
|---------|---------|-------|
| `scikit-learn` | IsolationForest, DBSCAN clustering | Anomaly detection + flow clustering |
| `hdbscan` | Better clustering than DBSCAN for network flows | |
| `statsmodels` | Statistical process control, time-series | |

### Visualization
| Library | Purpose | Notes |
|---------|---------|-------|
| `pyvis` | Interactive network graphs (HTML) | Best for host relationship viz |
| `plotly` | Time-series charts, traffic timelines | |
| `matplotlib` | Static charts for reports | |
| `jinja2` | HTML report templating | Consistent with your toolchain |

### Enrichment & GeoIP
| Library | Purpose | Notes |
|---------|---------|-------|
| `geoip2` | MaxMind GeoIP2 — IP → country/city/ASN | Free MaxMind DB available |
| `pyasn` | Fast ASN lookup from PCAP IPs | |
| `ipwhois` | WHOIS data for IPs | |
| `requests` | API calls to threat intel feeds | |

---

## 5. Top GitHub Repos to Study

| Repo | Stars | What to Learn |
|------|-------|---------------|
| **caesar0301/awesome-pcaptools** | 3k+ | Complete catalog of the space — read before building anything |
| **Srinivas11789/PcapXray** | ~1k | Network diagram visualization from PCAP — study their graph rendering approach |
| **certego/PcapMonkey** | ~400 | Zeek + Suricata + ELK integration in Docker — study the pipeline architecture |
| **kylecui/NetForensicMCP** | — | MCP server for PCAP analysis — highly relevant, just built (2025) |
| **secureworks/dalton** | ~600 | Suricata/Zeek rule testing against PCAPs — study rule application workflow |
| **salesforce/ja3** | 2.5k | JA3 implementation reference — use directly or port logic |
| **FoxIO-LLC/ja4** | ~800 | JA4+ implementation — the 2026 standard, study thoroughly |
| **BruteShark** | ~2.5k | Cross-platform NFAT — password extraction, TCP session reconstruction, network maps. Study their protocol parsing |
| **caesar0301/awesome-pcaptools** | 3k+ | Curated list of everything in the space |
| **thongsia/Public-Pcaps** | — | Curated list of public PCAP datasets — your testing corpus |

**Most important for your positioning:** PCAP Hunter is an AI threat hunting workbench that uses Zeek and TShark to analyze PCAPs enriched by OSINT, featuring a world map, JA3 forensics, and C2 detection with LLM-generated security reports. This is the closest thing to what you're building — study it carefully and differentiate.

---

## 6. The Encrypted Traffic Analysis (ETA) Module — Your 2026 Differentiator

This is the most important module. With TLS 1.3 making passive decryption nearly impossible, forensics is shifting toward Encrypted Traffic Analysis, analyzing unencrypted metadata like handshake timing and packet sizes to fingerprint malicious traffic without seeing the payload.

### JA3 / JA4 TLS Fingerprinting

JA3 is a much more effective way to detect malicious activity over SSL than IP or domain-based IOCs. Since JA3 detects the client application, it doesn't matter if malware uses DGA, different IPs for each C2 host, or even if the malware uses Twitter for C2 — JA3 can detect the malware itself based on how it communicates rather than what it communicates to.

JA4 is the next-generation TLS fingerprinting method developed by FoxIO (the creator of JA3). It was designed to address JA3's instability caused by TLS extension permutation, and it handles permutation natively while including cipher/extension counts, ALPN, and signature algorithms.

JA4 fingerprints can identify offensive tools — certain JA4 signatures are unique to frameworks like Cobalt Strike, Metasploit, or common implants. These fingerprints become IOCs in themselves. Encrypted C2 communications can be identified by TLS or HTTP behavior using JA4 and JA4H segments without decryption.

**Known malicious JA3 hashes to bundle (hardcoded detection):**
```python
KNOWN_MALICIOUS_JA3 = {
    "6734f37431670b3ab4292b8f60f29984": "Trickbot C2 client",
    "4d7a28d6f2263ed61de88ca66eb011e3": "Emotet C2 client",
    "72a589da586844d7f0818ce684948eea": "Metasploit Meterpreter (Windows 10, IP target)",
    "a0e9f5d64349fb13191bc781f81f42e1": "Metasploit Meterpreter (Windows 10, domain target)",
    "51c64c77e60f3980eea90869b68c58a8": "Cobalt Strike Beacon",
    "fc54e0d16d9764783542f0146a98b300": "Dridex",
    "a17b151a0e4ca1064c7d83d01d0a0b24": "Formbook/XLoader"
}

KNOWN_MALICIOUS_JA4 = {
    # FoxIO JA4 database — pull on startup from FoxIO's threat intel feed
}
```

**JARM server fingerprinting:**
JARM actively probes server TLS implementations to fingerprint the server stack — great for identifying C2 infrastructure. Known JARM hashes for Cobalt Strike, Metasploit, Covenant are publicly documented.

### HASSH SSH Fingerprinting
HASSH is the SSH equivalent of JA3 — fingerprints SSH client/server implementations.
```python
# HASSH fingerprints known malicious SSH clients
KNOWN_MALICIOUS_HASSH = {
    "92674389fa1e47a27ddd8d9b63ecd42b": "Metasploit SSH scanner",
    "b12d2871a1189eff20364cf5333619ee": "Nmap SSH scanner"
}
```

---

## 7. DNS Analysis Module — Deep Detection

DNS is the richest signal source in most PCAPs. Build a dedicated DNS analysis module covering:

### DNS Tunneling Detection

DNS tunneling inserts data into DNS queries and responses, leveraging the fact that DNS must be allowed through firewalls. Non-DNS data is embedded in queries and can carry encrypted commands, stolen data, or session tokens — opening a two-way communication channel that most security systems ignore.

**Statistical indicators to measure per domain:**
```python
DNS_TUNNEL_INDICATORS = {
    "query_entropy": {
        "description": "Shannon entropy of subdomain string",
        "threshold": 3.5,  # High entropy = random/encoded data
        "weight": 0.35
    },
    "query_length": {
        "description": "Average length of subdomain portion",
        "threshold": 30,   # >30 chars suggests encoded payload
        "weight": 0.25
    },
    "unique_subdomain_ratio": {
        "description": "Ratio of unique subdomains to total queries",
        "threshold": 0.9,  # Near 1.0 = each query carries unique data
        "weight": 0.20
    },
    "query_frequency": {
        "description": "Queries per minute to same base domain",
        "threshold": 10,   # High freq = active tunnel
        "weight": 0.10
    },
    "record_type_distribution": {
        "description": "TXT/NULL records heavily weighted",
        "note": "Tunnels abuse TXT, MX, CNAME record types",
        "weight": 0.10
    }
}
```

**Known DNS tunneling tools to detect by signature:**
- `dnscat2` — unique query format with session ID prefix
- `iodine` — uses NULL record type heavily
- `dns2tcp` — characteristic TXT record response pattern
- `Cobalt Strike DNS C2` — uses customized three-letter prefixes (e.g., `xds`) to indicate query function
- `DNSExfiltrator` — base32/base64 encoded subdomains with consistent length

### DGA (Domain Generation Algorithm) Detection

DGA domains are algorithmically generated by malware to find live C2 servers. Detectable because they have high entropy and no legitimate history.

```python
def score_dga(domain: str, query_history: dict) -> float:
    features = {
        "entropy": shannon_entropy(domain.split('.')[0]),
        "consonant_ratio": consonant_to_vowel_ratio(domain),
        "digit_ratio": digit_ratio(domain),
        "known_alexa": domain in alexa_top_1m,  # Pre-load top 1M
        "first_seen": query_history.get(domain, {}).get("first_seen"),
        "ngram_score": trigram_model_score(domain)  # Train on legit domains
    }
    # Weighted scoring → DGA probability 0.0 to 1.0
```

**Known DGA families and their characteristics:**
- Conficker: 250 domains/day, dictionary words + numbers
- Zeus: High entropy, 12-16 char
- Cryptolocker: Base32 encoded, consistent length
- Suppobox: Dictionary-based but unusual combinations

---

## 8. C2 Beaconing Detection

This is the hardest and most valuable detection. C2 frameworks are highly configurable via malleable profiles and can vary timing, frequency, destination IPs/domains, user agents, HTTP headers, verbs, URIs, SSL/TLS certificates, and beaconing delay with random jitter — making C2 communication very difficult to detect.

### Temporal Analysis (FFT-based)

```python
import numpy as np
from scipy import signal
from scipy.fft import fft

def detect_beaconing(flow_timestamps: list) -> BeaconingResult:
    """
    Convert packet timestamps to inter-arrival times (IAT).
    Apply FFT to find dominant frequency (= beacon interval).
    Low spectral entropy + dominant frequency = beaconing.
    """
    iats = np.diff(sorted(flow_timestamps))
    
    # FFT to find periodicity
    fft_result = fft(iats)
    freqs = np.abs(fft_result)
    dominant_freq = np.argmax(freqs[1:]) + 1  # Skip DC component
    
    # Spectral entropy — low entropy = regular pattern
    spectral_entropy = -np.sum((freqs/freqs.sum()) * np.log2(freqs/freqs.sum() + 1e-10))
    
    # Jitter coefficient — how much variation around the interval
    mean_iat = np.mean(iats)
    jitter = np.std(iats) / mean_iat  # Cobalt Strike adds ±jitter%
    
    beacon_interval = 1.0 / (dominant_freq / len(iats))
    
    return BeaconingResult(
        is_beaconing=spectral_entropy < 3.5 and dominant_freq > 0,
        interval_seconds=beacon_interval,
        jitter_percent=jitter * 100,
        confidence=1.0 - (spectral_entropy / 8.0),
        mitre_technique="T1071.001"  # Web Protocols C2
    )
```

### HTTP/S Beaconing Indicators
Even without decrypting HTTPS, metadata signals are visible:
- Fixed packet sizes at regular intervals
- Regular User-Agent strings that never change
- Same URI path repeated with POST requests
- Low content-entropy responses (small encrypted command chunks)
- Consistent byte counts per connection

### Known C2 Framework Behavioral Signatures

| Framework | Default Interval | Jitter | Protocol | Detection Signal |
|-----------|-----------------|--------|----------|-----------------|
| Cobalt Strike | 60s | configurable | HTTP/S/DNS | Beacon interval + JA3 hash |
| Metasploit Meterpreter | varies | low | HTTP/S/TCP | JA3 + callback structure |
| Sliver | 60s | built-in | HTTP/S/mTLS | Certificate patterns |
| Brute Ratel | 60s | configurable | HTTP/S | Header patterns |
| Havoc | varies | configurable | HTTP/S | Certificate + interval |
| Mythic | configurable | configurable | HTTP/S/DNS | Profile-dependent |

---

## 9. Protocol Analysis Modules

### ARP Spoofing / Poisoning Detection
```python
def detect_arp_spoofing(packets) -> list[Finding]:
    """
    Track IP→MAC mappings. Flag when same IP
    appears with different MAC addresses (classic MITM setup).
    Also detect ARP broadcast floods (ARP scan).
    """
    ip_mac_map = defaultdict(set)
    for pkt in packets:
        if pkt.haslayer(ARP) and pkt[ARP].op == 2:  # ARP reply
            ip_mac_map[pkt[ARP].psrc].add(pkt[ARP].hwsrc)
    
    conflicts = {ip: macs for ip, macs in ip_mac_map.items() if len(macs) > 1}
    # Multiple MACs for same IP = spoofing → T1557.002
```

### Port Scan Detection
```python
SCAN_PATTERNS = {
    "syn_scan": {
        "indicator": "SYN packets to many ports, no established connections",
        "threshold": 15,  # unique ports in 10s window
        "mitre": "T1046"
    },
    "null_scan": {
        "indicator": "TCP packets with no flags set",
        "mitre": "T1046"
    },
    "xmas_scan": {
        "indicator": "TCP FIN+PSH+URG flags",
        "mitre": "T1046"
    },
    "udp_scan": {
        "indicator": "UDP probes to many ports",
        "mitre": "T1046"
    },
    "os_fingerprint": {
        "indicator": "Nmap-style TTL/window size probing sequences",
        "mitre": "T1082"
    }
}
```

### SMB Analysis (Lateral Movement Detection)

```python
SMB_THREAT_INDICATORS = {
    "psexec_pattern": {
        "description": "SMB write to ADMIN$ followed by service creation",
        "mitre": "T1021.002 + T1543.003"
    },
    "pass_the_hash": {
        "description": "NTLM auth without prior Kerberos → suspicious lateral movement",
        "mitre": "T1550.002"
    },
    "smb_spray": {
        "description": "Authentication attempts to many hosts in short window",
        "mitre": "T1110.003"
    },
    "wannacry_lateral": {
        "description": "SMB probes to port 445 in sequential IP range",
        "mitre": "T1210"
    }
}
```

### HTTP/S Metadata Analysis
Even with encrypted HTTPS, extract:
- Hostname (SNI from TLS ClientHello — visible before encryption)
- Request frequency per host
- User-Agent strings (visible in HTTP, fingerprint in HTTPS metadata)
- Response size distribution (unusual uniformity = C2)
- Content-type anomalies

---

## 10. IOC Enrichment Pipeline

Reuse your existing enrichment architecture from Shadow Hunter and Restless:

```python
ENRICHMENT_APIS = {
    "virustotal": {
        "endpoint": "https://www.virustotal.com/api/v3/ip_addresses/{ip}",
        "types": ["ip", "domain", "hash"],
        "rate_limit": "4/min free tier",
        "priority": 1
    },
    "abuseipdb": {
        "endpoint": "https://api.abuseipdb.com/api/v2/check",
        "types": ["ip"],
        "rate_limit": "1000/day free",
        "priority": 1
    },
    "shodan": {
        "endpoint": "https://api.shodan.io/shodan/host/{ip}",
        "types": ["ip"],
        "note": "you already use this in Shadow Hunter",
        "priority": 2
    },
    "otx_alienvault": {
        "endpoint": "https://otx.alienvault.com/api/v1/indicators/IPv4/{ip}",
        "types": ["ip", "domain", "hash"],
        "free": True,
        "priority": 2
    },
    "maxmind_geoip": {
        "type": "local_db",
        "note": "Free GeoLite2 DB, no API call needed",
        "provides": ["country", "city", "ASN", "organization"]
    },
    "threatfox": {
        "endpoint": "https://threatfox-api.abuse.ch/api/v1/",
        "note": "abuse.ch ecosystem — free",
        "priority": 2
    }
}
```

**Critical architecture decision:** Cache all enrichment results locally in SQLite. Network PCAP analysis often involves the same IPs appearing thousands of times — without caching, you'll hit API rate limits immediately and analysis will be painfully slow.

---

## 11. Network Graph Visualization

This is your most demo-able feature. PcapXray plots a network diagram displaying hosts in the network, traffic patterns, and highlights important communication including Tor traffic and potential malicious traffic. Yours should go further.

**What your network graph shows:**
- Nodes: hosts (IP) sized by traffic volume
- Edges: connections colored by protocol
- Red nodes/edges: hosts/connections flagged by threat detection
- Gold nodes: external IPs with GeoIP markers
- Cluster visualization: internal vs external traffic

**Using pyvis for interactive HTML graph:**
```python
from pyvis.network import Network

def build_network_graph(flows: list, findings: list) -> str:
    net = Network(height="750px", width="100%", bgcolor="#1a1a2e")
    
    for flow in flows:
        # Add nodes with metadata
        net.add_node(flow.src_ip, 
                     title=f"{flow.src_ip}\n{geoip(flow.src_ip)}\nASN: {asn(flow.src_ip)}",
                     color=node_color(flow.src_ip, findings),
                     size=traffic_volume(flow.src_ip))
        
        # Add edges with protocol labels
        net.add_edge(flow.src_ip, flow.dst_ip,
                     title=f"{flow.protocol} | {flow.bytes} bytes",
                     color=edge_color(flow, findings),
                     width=log_scale(flow.bytes))
    
    return net.generate_html()
```

---

## 12. Data Exfiltration Detection

```python
EXFILTRATION_INDICATORS = {
    "large_outbound": {
        "threshold_mb": 100,
        "description": "Unusually large outbound transfer to single external IP",
        "mitre": "T1041"
    },
    "off_hours_transfer": {
        "description": "Large transfers between 11pm-5am",
        "mitre": "T1029"
    },
    "uncommon_protocol": {
        "ports": [21, 22, 53, 443, 8080, 8443],
        "description": "Data transfer over FTP, DNS, or non-standard HTTPS ports",
        "mitre": "T1048"
    },
    "slow_exfil": {
        "description": "Small regular transfers to same external IP over extended period",
        "mitre": "T1030"
    },
    "icmp_tunneling": {
        "description": "Large ICMP packets or unusual payload in ICMP",
        "mitre": "T1095"
    }
}
```

---

## 13. MITRE ATT&CK Network Technique Coverage

Your tool should map all detections to these techniques:

| Category | Techniques |
|---------|-----------|
| **Reconnaissance** | T1046 Network Service Scanning, T1595 Active Scanning |
| **C2** | T1071.001 Web, T1071.004 DNS, T1095 Non-Standard Port, T1572 Protocol Tunneling |
| **Exfiltration** | T1041 Exfil over C2, T1048 Exfil over Alt Protocol, T1030 Data Transfer Size Limits |
| **Lateral Movement** | T1021.001 RDP, T1021.002 SMB, T1210 Exploit Remote Services |
| **Credential Access** | T1557.002 ARP Cache Poisoning, T1550.002 Pass-the-Hash |
| **Defense Evasion** | T1071 App Layer Protocol, T1573 Encrypted Channel |

---

## 14. Top GitHub Repos for Test PCAPs

You need real malicious traffic to test against. These sources are gold:

| Source | Contents |
|--------|---------|
| **malware-traffic-analysis.net** | Weekly real malware PCAPs with analysis |
| **Netresec Public PCAPs** | Curated collection including CDX competitions |
| **PCAP Hunter GitHub** | Attack simulation captures |
| **PacketTotal** | Community uploaded PCAPs |
| **VirusTotal PCAP sandbox** | Malware execution captures |
| **Stratosphere IPS** | Academic ML-labeled malware PCAP datasets |
| **CTF writeup PCAPs** | HackTheBox, TryHackMe competition PCAPs |

---

## 15. CLI Design

```bash
# Core analysis
netwatch analyze -f capture.pcap
netwatch analyze -f capture.pcap --output report.html
netwatch analyze -f *.pcap --enrich          # With VT/AbuseIPDB enrichment

# Live capture
netwatch capture -i eth0 --duration 60        # 60 second live capture
netwatch capture -i eth0 --filter "port 53"   # BPF filter support

# Specific hunt modules  
netwatch hunt --module beaconing -f capture.pcap
netwatch hunt --module dns-tunnel -f capture.pcap
netwatch hunt --module c2 -f capture.pcap --ja4-db ./ja4_hashes.json

# TLS fingerprinting
netwatch tls -f capture.pcap                  # Extract all JA3/JA4 hashes
netwatch tls -f capture.pcap --lookup         # Cross-reference against threat DB

# Network graph
netwatch graph -f capture.pcap -o network.html

# IOC extraction
netwatch iocs -f capture.pcap                 # Extract all IPs, domains, hashes
netwatch iocs -f capture.pcap --enrich        # Enrich with threat intel

# Output formats (consistent across all commands)
--format json|html|sarif|csv
--severity critical|high|medium|info
--output / -o <filepath>
```

---

## 16. Differentiators vs Existing Tools

| Feature | Wireshark | NetworkMiner | PcapXray | Your Tool |
|---------|---------|-------------|---------|-----------|
| PCAP parsing | ✅ | ✅ | ✅ | ✅ |
| CLI-first | ❌ | ❌ | ❌ | ✅ |
| JA4 fingerprinting | ❌ | ❌ | JA3 only | ✅ Both |
| C2 beaconing detection | ❌ | ❌ | ❌ | ✅ FFT-based |
| DNS tunneling ML | ❌ | ❌ | ❌ | ✅ |
| DGA detection | ❌ | ❌ | ❌ | ✅ |
| MITRE ATT&CK mapping | ❌ | ❌ | ❌ | ✅ |
| IOC enrichment | ❌ | Partial | Partial | ✅ Full pipeline |
| ML anomaly detection | ❌ | ❌ | ❌ | ✅ |
| Network graph | ❌ | ❌ | ✅ Basic | ✅ Interactive |
| SARIF output | ❌ | ❌ | ❌ | ✅ |
| Jira/Slack integration | ❌ | ❌ | ❌ | ✅ Port from Prizm |
| Open source, Python | ❌ | ❌ | ✅ | ✅ |

---

## 17. Build Phases

| Phase | Scope | Timeline |
|-------|-------|---------|
| 1 | PCAP parser + flow extractor + protocol breakdown + JSON output | Week 1 |
| 2 | JA3/JA4 TLS fingerprinting + known hash lookup | Week 2 |
| 3 | DNS analysis: tunneling, DGA, query analytics | Week 3 |
| 4 | C2 beaconing detection (FFT-based) + HTTP metadata analysis | Week 4 |
| 5 | ARP spoofing + port scan + SMB lateral movement detection | Week 5 |
| 6 | IOC enrichment pipeline (VT, AbuseIPDB, GeoIP, Shodan) | Week 6 |
| 7 | ML anomaly detection + flow clustering | Week 7 |
| 8 | Network graph visualization (pyvis) + HTML report | Week 8 |
| 9 | MITRE ATT&CK mapper + SARIF output | Week 9 |
| 10 | Testing against malware PCAPs + README + demo GIF | Week 10 |

**Total: 10 weeks** — this is your most complex tool yet given the breadth of detection modules. Phases 1-4 give you a presentable tool. Phases 5-10 make it exceptional.

---

## 18. Name Suggestions

- **Netwatch** — watching the network, clean and professional
- **Ripley** — network forensics connotation, memorable
- **Wraith** — finds what hides in traffic (pairs well with Vigil)
- **Nautilus** — deep sea / deep packet inspection
- **Current** — flow/network metaphor
- **Flux** — network flow analysis
- **Sinker** — catches what slips through

---

*Research compiled February 2026 | Sources: Salesforce JA3/JA4 research, FoxIO JA4+ documentation, Unit42/Palo Alto Networks, Netskope C2 Beaconing White Paper, Infoblox DNS research, CrowdStrike 2025 GTR, GitHub Topics*
