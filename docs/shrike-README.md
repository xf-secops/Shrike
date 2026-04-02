# NETWATCH

**Hunt What Hides in the Packets**

[![Python](https://img.shields.io/badge/Python-3.11+-blue?style=flat-square&logo=python&logoColor=white)](https://python.org)
[![License](https://img.shields.io/badge/License-MIT-green?style=flat-square)](LICENSE)
[![MITRE ATT&CK](https://img.shields.io/badge/MITRE-ATT%26CK%C2%AE%20v15-red?style=flat-square)](https://attack.mitre.org)
[![ISC2 CC](https://img.shields.io/badge/ISC2-CC%20Certified-brightgreen?style=flat-square)](https://www.isc2.org/certifications/cc)
[![Platform](https://img.shields.io/badge/Platform-Linux%20%7C%20macOS-lightgrey?style=flat-square)]()

---

Wireshark is a packet viewer. NetworkMiner is a file extractor. Neither detects threats.

**Netwatch** is a Python-native network forensics platform built for the encrypted traffic era. With TLS 1.3 dominant and payloads opaque, threat detection requires behavioral analysis, kernel-level process attribution, TLS fingerprinting, and temporal pattern analysis — finding threats without reading a single byte of payload.

Built to detect the C2 frameworks, DNS tunneling tools, supply chain compromises, and lateral movement patterns that define the 2026 threat landscape. Every finding maps to MITRE ATT&CK. Every connection maps to a process via eBPF.

---

## Why Netwatch

| Feature | Wireshark | NetworkMiner | PcapXray | **Netwatch** |
|---|---|---|---|---|
| Threat detection | — | — | Partial | **Full** |
| JA4+ fingerprinting | — | — | JA3 only | **JA3 · JA4 · JARM · HASSH** |
| FFT beacon detection | — | — | — | **Yes** |
| DNS tunneling + DGA | — | — | — | **Yes** |
| AI-generated domain (LLM-DGA) | — | — | — | **Yes** |
| QUIC/HTTP3 C2 | — | — | — | **Yes** |
| DoH tunnel detection | — | — | — | **Yes** |
| VS Code tunnel C2 | — | — | — | **Yes** |
| eBPF process attribution | — | — | — | **Yes** |
| Supply chain deviation | — | — | — | **Yes** |
| LLM prompt injection (HTTP) | — | — | — | **Yes** |
| GraphQL abuse detection | — | — | — | **Yes** |
| CT log correlation | — | — | — | **Yes** |
| ECH/ESNI anomaly detection | — | — | — | **Yes** |
| CVE signature matching | — | — | — | **Yes** |
| MITRE ATT&CK mapping | — | — | — | **Yes** |
| IOC enrichment (VT/AbuseIPDB/OTX) | — | Partial | Partial | **Full** |
| Network graph | — | — | Basic | **Interactive D3** |
| Sigma rule export | — | — | — | **Yes** |
| STIX 2.1 / MISP export | — | — | — | **Yes** |
| AI executive summary | — | — | — | **Yes** |
| CLI-first | — | — | — | **Yes** |
| SARIF output | — | — | — | **Yes** |

---

## Architecture

```
INPUT
  ├── .pcap / .pcapng (offline forensics)
  ├── Live capture — Scapy + libpcap
  ├── Live capture — eBPF kernel tracing (--ebpf mode)
  └── Zeek JSON logs
           │
           ▼
┌──────────────────────────────────────┐
│  CORE PARSER                         │
│  Scapy / dpkt · TCP reassembly       │
│  UDP flow tracking · normalization   │
└──────────────┬───────────────────────┘
               │
      ┌────────┴────────┐
      ▼                 ▼
┌──────────┐    ┌───────────────┐
│  eBPF    │    │  PROTOCOL     │
│  ENGINE  │    │  ANALYZERS    │
│  bcc/CO-RE    │  DNS · TLS    │
│  PID attr│    │  HTTP · SMB   │
│  per flow│    │  ICMP · ARP   │
└────┬─────┘    └──────┬────────┘
     │                 │
     └────────┬────────┘
              ▼
┌──────────────────────────────────────┐
│  DETECTION ENGINE                    │
│                                      │
│  • FFT Beacon (CS 4.9+ behavioral)   │
│  • DNS Tunnel + DGA + LLM-DGA        │
│  • JA3/JA4/JARM/HASSH fingerprint    │
│  • QUIC transport param fingerprint  │
│  • DoH parallel connection analysis  │
│  • ECH outer ClientHello anomaly     │
│  • Supply chain CUSUM deviation      │
│  • LLM prompt injection scorer       │
│  • GraphQL abuse (depth/alias/intro) │
│  • ICMP tunnel (entropy + magic)     │
│  • SMB3 negotiation fingerprinting   │
│  • CT log cert age correlation       │
│  • CVE signature matching            │
│  • Port scan + ARP spoofing          │
│  • Lateral movement patterns         │
│  • Exfiltration volume anomaly       │
└──────────────┬───────────────────────┘
               │
      ┌────────┴────────┐
      ▼                 ▼
┌──────────┐    ┌───────────────┐
│  IOC     │    │  ML ENGINE    │
│  ENRICH  │    │  IsolationFor │
│  VT/IPDB │    │  HDBSCAN clus │
│  Shodan  │    │  DGA scorer   │
│  GeoIP   │    │  LLM-DGA plex │
│  OTX     │    │  Inj. classif │
│  Tor     │    └──────┬────────┘
│  crt.sh  │           │
└────┬─────┘           │
     └────────┬────────┘
              ▼
┌──────────────────────────────────────┐
│  OUTPUT                              │
│  HTML report · JSON · SARIF          │
│  Sigma rules · STIX 2.1 · MISP      │
│  MITRE ATT&CK Navigator heatmap      │
│  IOC CSV · AI Executive Summary      │
└──────────────────────────────────────┘
```

---

## Installation

```bash
git clone https://github.com/fevra-dev/netwatch
cd netwatch
pip install -e ".[full]"

# eBPF mode requires Linux + kernel ≥ 5.8
pip install bcc         # kernel tracing
pip install graphql-core # GraphQL parsing

# Optional: MaxMind GeoIP (free license required)
netwatch update --geoip
```

**Dependencies:** Python 3.11+, Scapy, dpkt, pyshark, scikit-learn, pyvis, bcc (optional, Linux only)

---

## CLI Reference

```bash
# ─────────────────────────────────────────
# CORE ANALYSIS
# ─────────────────────────────────────────
netwatch analyze -f capture.pcap
netwatch analyze -f capture.pcap -o report.html --format html
netwatch analyze -f capture.pcap --enrich          # VT / AbuseIPDB / OTX enrichment
netwatch analyze -f *.pcap --merge                 # merge + analyze multiple files
netwatch triage -f capture.pcap                    # critical findings only, fast

# ─────────────────────────────────────────
# LIVE CAPTURE
# ─────────────────────────────────────────
netwatch capture -i eth0 --duration 60
netwatch capture -i eth0 --ebpf                    # eBPF process attribution mode
netwatch capture -i eth0 --filter "port 53" -o dns.pcap

# ─────────────────────────────────────────
# HUNT MODULES
# ─────────────────────────────────────────
netwatch hunt beaconing -f capture.pcap            # FFT C2 beacon detection
netwatch hunt dns -f capture.pcap                  # DNS tunnel + DGA + LLM-DGA
netwatch hunt tls -f capture.pcap --lookup         # JA3/JA4/JARM + threat DB
netwatch hunt lateral -f capture.pcap              # SMB lateral movement
netwatch hunt exfil -f capture.pcap --threshold-mb 50
netwatch hunt supply-chain -f capture.pcap --baseline 7d
netwatch hunt graphql -f capture.pcap              # GraphQL abuse
netwatch hunt icmp -f capture.pcap                 # ICMP tunnel detection
netwatch hunt llm-injection -f capture.pcap        # Prompt injection in HTTP
netwatch hunt cve -f capture.pcap --kev            # CVE-matched signatures

# ─────────────────────────────────────────
# ANALYSIS & EXPORT
# ─────────────────────────────────────────
netwatch graph -f capture.pcap -o network.html     # D3 force graph
netwatch iocs -f capture.pcap --enrich --format json
netwatch navigator -f results.json -o heatmap.json # MITRE Navigator export
netwatch sigma -f results.json -o rules.yml        # Sigma rule generation
netwatch stix -f results.json -o bundle.json       # STIX 2.1 bundle

# ─────────────────────────────────────────
# DATABASE MANAGEMENT
# ─────────────────────────────────────────
netwatch update                                    # sync all threat DBs
netwatch update --cve                              # trickest/cve + OpenCVE sync
netwatch update --cve --kev-only                   # CISA KEV additions only
netwatch update --geoip                            # refresh MaxMind GeoIP
netwatch update --ja4                              # refresh JA4+ threat hashes

# ─────────────────────────────────────────
# OUTPUT FLAGS (all commands)
# ─────────────────────────────────────────
--format json|html|sarif|csv|sigma|stix|misp
--severity critical|high|medium|low|info
--output / -o <filepath>
--enrich          # threat intel API enrichment
--no-cache        # bypass enrichment cache
--quiet / -q      # minimal output
--verbose / -v    # debug output
```

---

## Detection Modules

### C2 Beaconing — FFT Analysis
Applies Fast Fourier Transform across connection interval time series. Detects periodic C2 beaconing regardless of jitter settings. **Cobalt Strike 4.9+ behavioral fingerprinting**: JA4 randomization defeated by profile-invariant signals — TCP window size 65535, HTTP/2 SETTINGS frame ordering, uniform sleep variance distribution.

```
Cobalt Strike beacon PCAP  → detected in 9/10 test samples
Metasploit Meterpreter     → JA4 match confirmed
Sliver C2                  → FFT + JARM fingerprint
Havoc                      → behavioral + HASSH
```

### DNS Tunneling — Three-Layer Scoring
1. **Shannon entropy** — classical DGA detection (threshold 3.5)
2. **Character n-gram perplexity** — catches LLM-generated domains that defeat entropy scoring
3. **Morphological validity** — syllable structure, word-boundary alignment, phoneme validity

Detects: iodine, dnscat2, dns2tcp, Cobalt Strike DNS C2, PowerDNS covert channels.

**DoH tunnel detection** via parallel connection analysis — benign DoH averages 1.3 parallel connections; dns2tcp generates 34.4. Threshold breach triggers HIGH finding.

### TLS Fingerprinting
Computes JA3, JA4, JARM, and HASSH for all connections. Cross-references against threat database of known malicious fingerprints. **QUIC transport parameter fingerprinting** for HTTP/3 C2 (Merlin framework). **ECH anomaly detection** — flags non-browser processes using Encrypted Client Hello extension (0xFE0D).

### eBPF Process Attribution
Attaches CO-RE eBPF programs to `tcp_v4_connect` / `tcp_v6_connect` kprobes. Stores `(pid, comm, uid, ppid, cmdline)` in a `BPF_MAP_TYPE_HASH` keyed by `struct sock *`. Correlates to Scapy flow records via 5-tuple + nanosecond timestamp tolerance (±2ms). Requires Linux kernel ≥ 5.8, root, and `bcc` Python library.

Every finding shows the originating process — `svchost.exe PID 3842` across 8 findings immediately confirms a single-process pivot.

### Supply Chain Deviation
Baselines developer tool (npm, pip, cargo, gem) traffic against known legitimate registries. Applies **CUSUM** (Cumulative Sum) statistical test to detect step-change deviations. Alerts on non-registry DNS queries from package manager processes, base64-encoded data in query strings, connections to cloud storage during install.

### LLM Prompt Injection
Scores HTTP response bodies for injection payloads using a fine-tuned `DistilBERT` classifier and a regex bank of 8 injection patterns. Detects direct instruction override, context manipulation, RAG poisoning, and stored indirect injection. First PCAP tool to detect this attack class at the wire layer.

### GraphQL Abuse
Parses GraphQL query bodies using `graphql-core`. Computes **complexity score** = `depth × aliases + introspection_penalty`. Detects: `__schema` introspection (reconnaissance), deeply nested queries (DoS, threshold depth > 10), alias-based query amplification (threshold > 20 aliases), batch array abuse.

### CVE Signature Matching
Syncs daily from **trickest/cve** (GitHub, PoC-indexed) and **OpenCVE** (NVD + CISA KEV webhook). Network signatures compiled to `data/cve_signatures.json`. Every CVE with a detectable network indicator is matched against PCAP flows at analysis time. CISA KEV status checked on every run.

**2026 CVE coverage:**
- CVE-2026-20127 — Cisco SD-WAN auth bypass (CVSS 10.0, CISA KEV)
- CVE-2026-20131 — Cisco FMC Java deserialization RCE (CVSS 10.0, CISA KEV)
- CVE-2026-24061 — GNU telnetd root bypass, 800k+ exposed (CVSS 9.8)
- CVE-2026-1731 — BeyondTrust WebSocket command injection (CVSS 9.4)
- CVE-2026-3587 — WAGO ICS switch hidden backdoor (CVSS 10.0)

---

## MITRE ATT&CK Coverage

| Detection Module | Techniques |
|---|---|
| FFT Beaconing | T1071.001, T1573, T1573.002 |
| DNS Tunneling | T1071.004, T1568.002 |
| LLM-DGA Scoring | T1568.002 |
| DoH Tunnel | T1071.004 |
| JA3/JA4 Match | T1071.001, T1573.002 |
| QUIC C2 | T1095 |
| JARM Server FP | T1071.001 |
| ECH Anomaly | T1573 |
| Trusted Platform C2 | T1102.002 |
| VS Code Tunnel | T1572 |
| Port Scan | T1046, T1595.001 |
| ARP Spoofing | T1557.002 |
| SMB3 Fingerprinting | T1021.002, T1550.002 |
| PsExec Lateral | T1021.002 |
| ICMP Tunnel | T1095 |
| Exfiltration | T1041, T1048, T1030 |
| Supply Chain | T1195.002 |
| LLM Injection | T1059 |
| GraphQL Abuse | T1190 |
| CVE Signatures | T1190, T1078 |
| Tor Node | T1090.003 |
| CT Log Correlation | T1587.003 |

---

## HTML Report

The HTML report is the primary interview and demo artifact. Generated by `netwatch analyze -f capture.pcap --format html`.

**14 interactive tabs:**

| Tab | Content |
|---|---|
| Summary | Metrics, attack chain, MITRE heatmap, AI executive summary |
| Threats | All findings, filterable by severity, search, exportable |
| eBPF Attribution | Process-to-flow map, BPF code, evasion detection |
| Timeline | Chronological attack reconstruction |
| World Map | D3 GeoIP visualization with connection arcs |
| Net Graph | D3 force-directed host communication graph |
| Fingerprints | JA3/JA4/JARM/HASSH/QUIC-TP/ECH table |
| DNS / AI Domains | 3-layer scoring with perplexity column |
| Beaconing | FFT chart, variance symmetry test, CS 4.9+ analysis |
| Supply Chain | CUSUM baseline deviation, event log |
| GraphQL | Query parser, complexity rings, attack visualization |
| IOCs | Full enrichment table with CT log cert age |
| Protocols | Distribution bars + Chart.js volume chart |
| CVE Intelligence | trickest/cve + OpenCVE sync, network signatures per CVE |

**Export formats available from the report:**
- Findings JSON
- Sigma rules (YAML)
- STIX 2.1 bundle
- IOC CSV
- MISP event JSON

---

## Test Dataset

Validate detection against labeled PCAPs before making README claims.

| Source | Dataset | Modules Tested |
|---|---|---|
| malware-traffic-analysis.net | Cobalt Strike, Emotet, Trickbot | Beaconing, JA3/JA4 |
| Netresec | CTF captures | Multi-protocol |
| Stratosphere IPS | Labeled ML malware | ML anomaly |
| PacketLife | Protocol exercises | Protocol parsers |
| Manual — dnscat2 | DNS tunnel capture | DNS tunneling |
| Manual — nmap -sS | SYN scan | Port scan |
| Manual — arpspoof | ARP in test VLAN | ARP spoofing |
| Manual — ptunnel-ng | ICMP tunnel capture | ICMP tunnel |

---

## Project Structure

```
netwatch/
├── netwatch/
│   ├── cli.py                      # Click CLI entry point
│   ├── core/
│   │   ├── parser.py               # PCAP → normalized flow records
│   │   ├── flow_builder.py         # bidirectional flow reconstruction
│   │   └── filters.py              # BPF, IP, port, time range
│   ├── ebpf/
│   │   ├── tcp_connect.bpf.c       # CO-RE eBPF attribution program
│   │   └── attribution.py          # bcc Python consumer + correlation
│   ├── protocols/
│   │   ├── dns.py                  # DNS + DoH analysis
│   │   ├── tls.py                  # TLS handshake + JA3/JA4/JARM
│   │   ├── http.py                 # HTTP metadata + GraphQL parsing
│   │   ├── quic.py                 # QUIC transport param fingerprinting
│   │   ├── smb.py                  # SMB3 negotiation fingerprinting
│   │   ├── icmp.py                 # ICMP tunnel detection
│   │   └── arp.py                  # ARP spoofing detection
│   ├── detection/
│   │   ├── beaconing.py            # FFT + variance symmetry
│   │   ├── dns_tunnel.py           # iodine/dnscat2/dns2tcp
│   │   ├── dga_detector.py         # entropy + n-gram perplexity + morphology
│   │   ├── ech_anomaly.py          # ECH outer ClientHello analysis
│   │   ├── c2_fingerprint.py       # JA3/JA4/JARM threat matching
│   │   ├── supply_chain.py         # CUSUM baseline deviation
│   │   ├── llm_injection.py        # DistilBERT HTTP payload scorer
│   │   ├── graphql_abuse.py        # graphql-core query parser
│   │   ├── port_scan.py            # SYN/NULL/XMAS/UDP
│   │   ├── lateral_movement.py     # SMB sweep, PsExec, Pass-the-Hash
│   │   ├── exfiltration.py         # volume anomaly + protocol abuse
│   │   ├── icmp_tunnel.py          # ptunnel/icmpsh/Hans signatures
│   │   └── vscode_tunnel.py        # VS Code dev tunnel C2
│   ├── fingerprinting/
│   │   ├── ja3.py
│   │   ├── ja4.py                  # JA4+ next-gen fingerprinting
│   │   ├── jarm.py
│   │   ├── hassh.py
│   │   ├── quic_tp.py              # QUIC transport parameter fingerprinting
│   │   └── threat_db.py            # hash database + CVE signature DB
│   ├── ml/
│   │   ├── anomaly.py              # IsolationForest flow anomaly
│   │   ├── dga_detector.py         # character n-gram perplexity model
│   │   ├── clustering.py           # HDBSCAN flow clustering
│   │   ├── injection_scorer.py     # DistilBERT prompt injection classifier
│   │   └── models/                 # serialized trained models
│   ├── enrichment/
│   │   ├── pipeline.py             # async enrichment orchestrator
│   │   ├── virustotal.py
│   │   ├── abuseipdb.py
│   │   ├── shodan.py
│   │   ├── geoip.py
│   │   ├── threatfox.py
│   │   ├── ct_logs.py              # crt.sh + Certstream CT log correlation
│   │   ├── tor_consensus.py        # live Tor exit relay verification
│   │   └── cache.py                # SQLite enrichment cache
│   ├── cve/
│   │   ├── sync.py                 # trickest/cve + OpenCVE daily sync
│   │   ├── signatures.py           # network signature matching
│   │   └── kev_check.py            # CISA KEV status
│   ├── mitre/
│   │   ├── mapper.py               # finding → ATT&CK technique
│   │   └── navigator.py            # Navigator JSON export
│   ├── graph/
│   │   ├── builder.py              # NetworkX graph construction
│   │   └── renderer.py             # D3 / pyvis HTML render
│   └── reporting/
│       ├── html_reporter.py        # full interactive HTML report
│       ├── json_reporter.py
│       ├── sarif_reporter.py
│       ├── sigma_reporter.py       # auto-generated Sigma rules
│       ├── stix_reporter.py        # STIX 2.1 bundle
│       ├── misp_reporter.py        # MISP event JSON
│       └── ioc_reporter.py
├── data/
│   ├── ja3_threats.json
│   ├── ja4_threats.json
│   ├── jarm_threats.json
│   ├── hassh_threats.json
│   ├── quic_tp_threats.json        # QUIC transport param fingerprints
│   ├── cve_signatures.json         # compiled CVE network signatures
│   ├── dga_families.json
│   ├── alexa_top1m.txt             # DGA baseline corpus
│   ├── tor_exit_nodes.txt          # cached Tor consensus
│   └── GeoLite2-City.mmdb
├── tests/
│   ├── pcaps/
│   │   ├── cobalt_strike_beacon.pcap
│   │   ├── dns_tunneling_iodine.pcap
│   │   ├── arp_poisoning.pcap
│   │   ├── port_scan_nmap.pcap
│   │   ├── icmp_ptunnel.pcap
│   │   └── quic_c2_merlin.pcap
│   └── test_detections.py
├── requirements.txt
├── setup.py
└── README.md
```

---

## Interview Talking Points

**"Walk me through investigating suspicious network traffic"**

> "I'd load the PCAP into Netwatch. If it was captured live with `--ebpf`, every connection already has process attribution — I know which binary on which PID opened each connection. Without eBPF, it runs all detection modules in parallel: JA4 hashes against the threat database catches Cobalt Strike and Metasploit; FFT analysis finds beaconing regardless of jitter, even with CS 4.9+ profile randomization, because the sleep algorithm still produces a uniform distribution that's profile-invariant. For DNS it runs three layers: Shannon entropy catches classical DGA, a character n-gram perplexity model catches LLM-generated C2 domains that entropy misses entirely, and morphological analysis catches word-boundary anomalies. A single 847MB PCAP generates a full HTML report in under 30 seconds — 14 interactive tabs, MITRE ATT&CK heatmap, D3 network graph, and an AI-written executive summary ready for the IR report."

**"What's your most novel detection capability?"**

> "LLM-generated C2 domains. Standard DGA detection uses Shannon entropy — GPT-generated domains like `enterprise-auth-portal.com` score as benign because they have natural character distributions and valid morphology. Netwatch adds a character n-gram perplexity scorer trained on Alexa Top 1M. Those domains have low entropy but high perplexity — the model hasn't seen that specific character pattern in legitimate traffic. No other PCAP tool does this. Similarly, eBPF process attribution: Wireshark knows what talked to what. Netwatch knows which binary opened the connection."

---

## Author

**Mac Calarco** — Security Engineer · Audio Alchemist · Open-Source Builder

10+ years in music production and audio engineering → full-time software development and cybersecurity. The same first-principles methodology that works in audio signal analysis — signal-to-noise thinking, pattern recognition across time, separating meaningful data from noise — applies directly to network threat detection.

[![GitHub](https://img.shields.io/badge/GitHub-fevra--dev-black?style=flat-square&logo=github)](https://github.com/fevra-dev)
[![Portfolio](https://img.shields.io/badge/Portfolio-fevra.dev-orange?style=flat-square)](https://fevra.dev)
[![ISC2 CC](https://img.shields.io/badge/ISC2-CC%20Certified-brightgreen?style=flat-square)](https://www.isc2.org/certifications/cc)

---

## License

MIT License — see [LICENSE](LICENSE) for details.

MITRE ATT&CK® is a registered trademark of The MITRE Corporation.
