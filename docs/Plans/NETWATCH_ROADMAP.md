# NETWATCH — Research Tracker & Gap Roadmap

> Last updated: 2026-03-28 · netwatch v5.0.0

This document tracks every research finding from our deep research sessions, its implementation status in the HTML report and Python modules, and the next frontier of gaps to explore.

---

## Implementation Status

### ✅ Fully Implemented — HTML Report + Python Module Spec

| ID | Feature | Report Tab | Python Module | Notes |
|---|---|---|---|---|
| ✅ | FFT Beacon Detection | Beaconing | `detection/beaconing.py` | CS 4.9+ behavioral FP via variance symmetry |
| ✅ | DNS Tunneling (iodine/dnscat2) | DNS / AI Domains | `detection/dns_tunnel.py` | Entropy + subdomain length + unique ratio |
| ✅ | DoH Parallel Connection Detector | DNS / AI Domains | `detection/dns_tunnel.py` | 28.7 vs 1.3 benign baseline |
| ✅ | JA3 / JA4 Fingerprinting | Fingerprints | `fingerprinting/ja4.py` | Threat DB matching |
| ✅ | JARM Server Fingerprinting | Fingerprints | `fingerprinting/jarm.py` | C2 server detection |
| ✅ | HASSH SSH Fingerprinting | Fingerprints | `fingerprinting/hassh.py` | SSH client attribution |
| ✅ | QUIC Transport Parameter FP | Fingerprints | `fingerprinting/quic_tp.py` | Merlin C2 detection, non-browser params |
| ✅ | ECH Outer ClientHello Anomaly | Fingerprints | `detection/ech_anomaly.py` | Non-browser ECH = suspicious |
| ✅ | Cobalt Strike 4.9+ Behavioral FP | Beaconing | `detection/beaconing.py` | TCP window, HTTP/2 SETTINGS, uniform sleep |
| ✅ | DGA Detection — Shannon Entropy | DNS / AI Domains | `ml/dga_detector.py` | Classical DGA baseline |
| ✅ | LLM-DGA — N-gram Perplexity Scorer | DNS / AI Domains | `ml/dga_detector.py` | Character n-gram model on Alexa Top 1M |
| ✅ | LLM-DGA — Morphological Validity | DNS / AI Domains | `ml/dga_detector.py` | Syllable + word-boundary + phoneme |
| ✅ | ARP Spoofing Detection | Threats | `protocols/arp.py` | Rate analysis + unsolicited replies |
| ✅ | SYN Port Scan Detection | Threats | `detection/port_scan.py` | nmap -sS pattern |
| ✅ | SMB3 Negotiation Fingerprinting | Threats | `protocols/smb.py` | Impacket zero-GUID, dialect omission |
| ✅ | SMB PsExec Detection | Threats | `detection/lateral_movement.py` | ADMIN$ + \\PSEXESVC named pipe |
| ✅ | Pass-the-Hash Indicator | Threats | `detection/lateral_movement.py` | LmChallengeResponseLen=0 |
| ✅ | ICMP Tunnel — ptunnel-ng | Threats | `detection/icmp_tunnel.py` | PTUN magic bytes, entropy, size |
| ✅ | VS Code Dev Tunnel C2 | Threats | `detection/vscode_tunnel.py` | devtunnels.ms pattern |
| ✅ | Slack Webhook C2 | Threats | `detection/beaconing.py` | Trusted platform C2 |
| ✅ | QUIC/HTTP3 C2 (Merlin) | Threats | `protocols/quic.py` | CID=20, non-browser params |
| ✅ | Data Exfiltration Volume Anomaly | Threats | `detection/exfiltration.py` | Upload:download ratio |
| ✅ | Tor Exit Node Correlation | IOCs | `enrichment/tor_consensus.py` | Live consensus verification |
| ✅ | eBPF Process Attribution | eBPF Attribution | `ebpf/attribution.py` | CO-RE, tcp_v4_connect kprobe |
| ✅ | eBPF Evasion Detection | eBPF Attribution | `ebpf/attribution.py` | BPF map tampering, prctl spoofing |
| ✅ | Supply Chain CUSUM Deviation | Supply Chain | `detection/supply_chain.py` | npm/pip/cargo registry baseline |
| ✅ | LLM Prompt Injection Scorer | Threats | `ml/injection_scorer.py` | DistilBERT + regex bank |
| ✅ | GraphQL Abuse — Depth/Alias/Intro | GraphQL | `detection/graphql_abuse.py` | graphql-core parser, complexity score |
| ✅ | CT Log Certificate Correlation | IOCs | `enrichment/ct_logs.py` | crt.sh API, cert age flagging |
| ✅ | IOC Enrichment (VT/AbuseIPDB/OTX) | IOCs | `enrichment/pipeline.py` | Async batch enrichment |
| ✅ | GeoIP Correlation | World Map | `enrichment/geoip.py` | MaxMind GeoLite2 |
| ✅ | MITRE ATT&CK Mapping | Summary | `mitre/mapper.py` | 16 techniques across 23 modules |
| ✅ | CVE Signature Matching | CVE Intel | `cve/signatures.py` | trickest/cve + OpenCVE sync |
| ✅ | CISA KEV Status Check | CVE Intel | `cve/kev_check.py` | Live KEV feed |
| ✅ | Sigma Rule Auto-Generation | Threats | `reporting/sigma_reporter.py` | YAML per CVE finding |
| ✅ | STIX 2.1 Bundle Export | Threats | `reporting/stix_reporter.py` | IOC + indicator objects |
| ✅ | MISP Event Export | IOCs | `reporting/misp_reporter.py` | Attribute-level mapping |
| ✅ | D3 Force Network Graph | Net Graph | `graph/renderer.py` | Drag, zoom, hover tooltips |
| ✅ | D3 World Map (GeoIP arcs) | World Map | `graph/renderer.py` | NaturalEarth projection |
| ✅ | Attack Chain Visualization | Summary | `reporting/html_reporter.py` | Kill chain correlation strip |
| ✅ | Chronological Timeline | Timeline | `reporting/html_reporter.py` | Full event reconstruction |
| ✅ | AI Executive Summary | Summary | `reporting/html_reporter.py` | Claude-in-Claude IR narrative |
| ✅ | Findings Filter + Search | Threats | `reporting/html_reporter.py` | By severity, free text |
| ✅ | Top Talkers Analysis | (Threats) | `core/flow_builder.py` | Top 10 hosts by bytes |

---

### 🔧 Specced — HTML Demo Complete, Python Module Pending

These features are fully visualized in the interactive HTML report with realistic data. The detection logic and module architecture are designed. Implementation is the next phase.

| ID | Feature | Status | Python Module | Priority |
|---|---|---|---|---|
| 🔧 | eBPF Live Capture mode (bcc runtime) | Module designed | `ebpf/attribution.py` | P0 — highest impact |
| 🔧 | N-gram perplexity model training | Design complete | `ml/dga_detector.py` | P0 — novel capability |
| 🔧 | DistilBERT injection scorer (acuvity/prompt-injection) | Design complete | `ml/injection_scorer.py` | P1 |
| 🔧 | graphql-core runtime parser | Design complete | `detection/graphql_abuse.py` | P1 |
| 🔧 | crt.sh CT log API integration | Design complete | `enrichment/ct_logs.py` | P1 |
| 🔧 | trickest/cve daily sync (GitHub atom) | Design complete | `cve/sync.py` | P1 |
| 🔧 | OpenCVE webhook consumer | Design complete | `cve/sync.py` | P1 |
| 🔧 | CUSUM supply chain baseline engine | Design complete | `detection/supply_chain.py` | P2 |
| 🔧 | QUIC transport param fingerprint DB | Design complete | `fingerprinting/quic_tp.py` | P2 |
| 🔧 | Tor consensus live fetch | Design complete | `enrichment/tor_consensus.py` | P2 |
| 🔧 | SARIF output format | Design complete | `reporting/sarif_reporter.py` | P2 |
| 🔧 | IsolationForest flow anomaly | Design complete | `ml/anomaly.py` | P2 |
| 🔧 | HDBSCAN flow clustering | Design complete | `ml/clustering.py` | P3 |
| 🔧 | Certstream real-time CT monitoring | Design complete | `enrichment/ct_logs.py` | P3 |

---

### ❌ Not Yet Started

| Feature | Research Complete | Design | Python Module |
|---|---|---|---|
| Live capture mode (`netwatch capture`) | ✅ | Partial | — |
| Zeek log ingestion | ✅ | — | — |
| Multi-PCAP merge analysis | ✅ | — | — |
| MITRE Navigator JSON export | ✅ | — | — |
| pyvis network graph (HTML embedded) | ✅ | — | — |
| SQLite enrichment cache | ✅ | — | — |
| API rate limiter with backoff | ✅ | — | — |
| Test suite against malware PCAPs | Partial | — | — |

---

## Next Research Frontiers

The following areas have been **identified as gaps** but not yet researched in depth. Each represents either a novel detection capability or a known gap in the current PCAP tooling landscape. Ranked by estimated signal value × competitive differentiation.

---

### 🔴 Tier 1 — Highest Signal, No Existing Tools

**1. HTTP/2 Multiplexing Attack Detection**

HTTP/2's stream multiplexing enables rapid-fire request attacks that HTTP/1.1 detection misses entirely. Tools haven't caught up. C2 frameworks increasingly use HTTP/2 for faster beaconing and to evade per-connection rate limits.

- Research: What stream ID patterns, SETTINGS frame values, and window size sequences distinguish C2 HTTP/2 from legitimate browser HTTP/2?
- Research: Do any C2 frameworks (CS, Havoc, Sliver) have detectable HTTP/2 stream ordering patterns that malleable profiles can't randomize?
- Research: What does HTTP/2 rapid reset attack (CVE-2023-44487) look like in PCAP vs legitimate RST_STREAM usage?
- Implementation path: Scapy has partial HTTP/2 support; `hyper-h2` library parses HTTP/2 frames natively in Python
- **Competitive gap:** Zero PCAP tools analyze HTTP/2 stream-level behavior for C2 patterns

**2. Kerberoasting & LDAP Enumeration via Network Analysis**

Active Directory attacks are almost entirely host-based in detection tooling. But LDAP queries and Kerberos ticket requests are network-visible and carry strong attack signatures.

- Research: What Kerberos AS-REQ / TGS-REQ patterns distinguish Kerberoasting (RC4 cipher request for service tickets) from legitimate auth?
- Research: LDAP enumeration via network — what query patterns distinguish BloodHound/SharpHound from legitimate LDAP clients? (query frequency, objectClass filters, attribute lists)
- Research: DCSync attack network pattern — what DRSUAPI replication traffic looks like vs legitimate DC sync?
- Implementation path: impacket's Kerberos parsing + dpkt LDAP decoder
- **Why now:** Active Directory is in every enterprise environment and detection is almost entirely EDR-side. A PCAP tool that catches Kerberoasting would be a unique SOC capability.

**3. 5G/LTE Private Network Slice Attack Detection**

Enterprise private 5G deployments are accelerating and the attack surface is new. No security tooling targets private 5G PCAP analysis.

- Research: What GTP-U (GPRS Tunnel Protocol) patterns indicate lateral movement across 5G network slices?
- Research: What are the PFCP (Packet Forwarding Control Protocol) exploitation signatures for UPF bypass attacks?
- Research: What existing research covers 5G SA (Standalone) core attack surfaces — N2/N4/N6 interfaces?
- **Competitive gap:** Completely virgin territory for PCAP tooling

---

### 🟡 Tier 2 — Strong Differentiators, Research Needed

**4. AI/LLM Agent Traffic Profiling**

As LLM agents (AutoGPT, LangChain, Claude tooling, custom MCP agents) proliferate in enterprise environments, their traffic patterns are increasingly indistinguishable from human browsing — and increasingly targeted by attackers.

- Research: What network signatures distinguish LLM agent traffic from human browsing? (API call batching, Anthropic/OpenAI endpoint patterns, systematic URL traversal, no referrer headers)
- Research: What does a compromised LLM agent look like at the network layer? (unusual API targets, exfiltration via tool calls, C2-controlled tool invocations)
- Research: MCP (Model Context Protocol) traffic — what does server-to-client tool call traffic look like? Can you detect MCP server compromise via network analysis?
- Research: Do AI coding agents (Claude Code, Copilot, Cursor) have detectable telemetry patterns that a malicious extension could abuse?
- **Why it matters:** MCPAUDIT is in the Netwatch portfolio — the network layer component of MCP security is a natural extension

**5. WebAssembly (WASM) Malware Detection in HTTP**

WASM is increasingly used as a malware delivery vehicle and for in-browser cryptomining, obfuscated shellcode loading, and evasion of static analysis.

- Research: What HTTP response signatures identify WASM payloads? (Content-Type: application/wasm, magic bytes 00 61 73 6D)
- Research: Do malicious WASM payloads (cryptominers, browser C2 loaders) differ in size distribution, entropy, or delivery pattern from legitimate WASM (game engines, performance libraries)?
- Research: What network behavior follows WASM execution — cryptomining pool connections, WebSocket C2 establishment?
- Implementation: Score WASM payloads for entropy anomalies and cross-reference delivery domains against threat intel

**6. Bluetooth/BLE and OT Protocol Analysis**

Wireshark handles these protocols but no tool does threat-focused analysis of BLE captures or OT protocol (Modbus, DNP3, IEC 61850) anomalies.

- Research: What BLE advertisement and connection parameter anomalies indicate Bluetooth proximity attacks (BIAS, BLUR, BlueFrag)?
- Research: What Modbus/DNP3 command sequences indicate reconnaissance vs. control plane manipulation in ICS environments?
- Research: What is the network footprint of WAGO CVE-2026-3587 exploitation beyond the initial backdoor — what do attackers do post-access in OT environments?
- **Why it matters:** Netwatch already has CVE-2026-3587 (WAGO ICS) in its database — OT protocol analysis is a natural extension for the ICS-adjacent CVE coverage

**7. Adversarial ML — Model Poisoning via Network**

Federated learning and distributed ML training increasingly happens over networks in enterprise AI deployments. Model poisoning attacks have detectable network signatures.

- Research: What does federated learning gradient aggregation traffic look like vs poisoned gradients? (gradient magnitude anomalies, outlier update patterns)
- Research: What network signatures indicate model extraction attacks against production ML APIs? (systematic boundary probing, high-frequency sampling)
- Research: Can training data poisoning via API be detected at the network layer? (query pattern analysis, response timing anomalies)
- **Status:** Frontier research — no published detection work exists at the network layer

---

### 🟢 Tier 3 — Portfolio Completeness, Build Next

**8. DNS-over-HTTPS Provider Fingerprinting**

Beyond detecting tunnels, can you fingerprint *which* DoH provider a host is using and flag unusual providers?

- Known legitimate providers: Cloudflare (1.1.1.1), Google (8.8.8.8), Quad9 (9.9.9.9)
- C2 DoH infrastructure uses *attacker-controlled* DoH servers
- Detection: DoH connections to IPs not matching known provider CIDR blocks
- Implementation: 2-day effort, high interview value

**9. Multicast / mDNS Lateral Movement Recon**

mDNS (Bonjour/Avahi) and SSDP traffic is present in almost every enterprise network. Attackers use it for internal service discovery without generating DNS queries.

- Research: What mDNS query patterns distinguish BloodHound-style enumeration from legitimate Apple/Linux device discovery?
- Research: Do any offensive frameworks query mDNS for lateral movement target identification?

**10. SMB over QUIC Detection**

Windows 11 ships SMB over QUIC as a VPN-less remote access feature. This creates a new attack surface that completely changes the SMB detection picture.

- Research: What QUIC transport parameters distinguish SMB-over-QUIC from web QUIC? (ALPN: "smb")
- Research: How do Impacket and CrackMapExec plan to implement SMB-over-QUIC? What fingerprints will they carry?
- Research: Does SMB signing negotiation survive the QUIC encapsulation and remain fingerprint-able?

**11. Firmware Update Traffic Analysis**

IoT and OT devices perform firmware updates over the network. Supply chain attacks increasingly target firmware update channels.

- Research: What network signatures distinguish legitimate firmware updates (vendor HTTPS, code-signed binaries) from malicious firmware delivery?
- Research: Do any firmware update protocols (TFTP, CoAP, custom UDP) have detectable downgrade attack signatures?
- Research: What does the Cyclops Blink malware (WatchGuard firmware) network traffic look like vs legitimate WatchGuard update traffic?

---

## Research Questions for Next Deep Dive

The following specific questions should drive the next research prompt:

**HTTP/2 C2:**
- What H2 SETTINGS frame values do Chrome/Firefox send vs. CS/Havoc/Sliver?
- Can HPACK header table state be fingerprinted across multiple requests in the same connection?
- Does HTTP/2 server push create detectable patterns in C2 frameworks that misuse it?

**Active Directory Network Forensics:**
- Complete Kerberos AS-REQ/TGS-REQ packet structure for Kerberoasting signature
- BloodHound vs. legitimate LDAP: specific objectClass, attributeList, and searchFilter patterns
- DCSync DRSUAPI replication traffic vs. legitimate multi-DC sync — is source IP the only differentiator or are there protocol-level signals?

**AI Agent/MCP Traffic:**
- Full MCP protocol wire format documentation and what tool calls look like in HTTP
- Claude Code / Cursor / Copilot telemetry endpoint enumeration
- LangChain agent traffic patterns — what does systematic tool invocation look like vs. human API use?

**WASM Malware:**
- Size distribution of malicious vs. legitimate WASM in the wild (2024–2026 dataset)
- Do Wasm-based cryptominer distributions have detectable delivery patterns distinct from CDN-delivered Wasm?

---

## Version History

| Version | Date | Key Additions |
|---|---|---|
| v1.0 | 2026-02-01 | Core PCAP parser, flow builder, JSON output |
| v2.0 | 2026-02-14 | JA4/JARM/HASSH, FFT beaconing, DNS tunnel, HTML report |
| v3.0 | 2026-02-28 | QUIC/ECH, DoH parallel, Tor consensus, world map, AI summary |
| v4.0 | 2026-03-10 | CVE Intel (trickest/OpenCVE), 3 new CVE-correlated findings |
| v5.0 | 2026-03-28 | eBPF attribution, supply chain, LLM injection, GraphQL, ICMP, SMB3 FP, LLM-DGA perplexity, CT logs, 6 new findings |

---

## Interview Readiness Checklist

- [ ] Can explain FFT beacon detection and why CS 4.9+ profile randomization doesn't defeat it
- [ ] Can explain eBPF attribution architecture (kprobe → BPF_MAP_TYPE_HASH → 5-tuple correlation)
- [ ] Can explain why Shannon entropy misses LLM-DGA domains and what perplexity scoring catches instead
- [ ] Can explain DoH tunnel detection via parallel connection analysis (1.3 benign vs. 34.4 dns2tcp)
- [ ] Can explain QUIC transport parameter fingerprinting for Merlin C2
- [ ] Can explain ECH anomaly detection (non-browser JA4 outer ClientHello)
- [ ] Can explain SMB3 Impacket zero-GUID detection and Pass-the-Hash NTLM indicator
- [ ] Can explain supply chain CUSUM detection and the September 2025 chalk attack pattern
- [ ] Can explain the GraphQL complexity scoring formula: `depth × aliases + introspection_penalty`
- [ ] Can explain CT log cert age correlation and why same-day certs are suspicious
- [ ] Can articulate CVE-2026-20131 network indicator: Java magic bytes `AC ED 00 05` in FMC POST
- [ ] Can name 5 detection capabilities Netwatch has that Wireshark/NetworkMiner do not
- [ ] Demo the HTML report live in an interview — open it in browser, navigate all 14 tabs
