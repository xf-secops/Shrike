"""
netwatch/reporting/sarif_reporter.py

SARIF 2.1.0 Output Reporter.

Generates Static Analysis Results Interchange Format (SARIF) output
from Netwatch findings. SARIF is the standard format for security
tool output — supported by GitHub Advanced Security, Azure DevOps,
VS Code, and most CI/CD security scanning pipelines.

Specification: https://docs.oasis-open.org/sarif/sarif/v2.1.0/

SARIF structure:
    Run
    ├── Tool (netwatch driver + rules)
    ├── Results[] (one per Finding)
    │   ├── ruleId (MITRE technique or NW-XXX)
    │   ├── level (error/warning/note)
    │   ├── message
    │   ├── locations[] (network location extension)
    │   └── properties (evidence, enrichment)
    └── Artifacts[] (PCAP file analyzed)

Usage:
    from netwatch.reporting.sarif_reporter import SARIFReporter

    reporter = SARIFReporter(pcap_path="capture.pcap", tool_version="5.0.0")
    sarif    = reporter.generate(findings)
    reporter.write(sarif, output_path="results.sarif")

    # GitHub Advanced Security integration:
    # Upload results.sarif as a SARIF artifact in your CI pipeline
    # or use: gh code-scanning upload-results --sarif results.sarif
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional


# ── Severity mapping ───────────────────────────────────────────────────────────

_SARIF_LEVEL: dict[str, str] = {
    "CRITICAL": "error",
    "HIGH":     "error",
    "MEDIUM":   "warning",
    "LOW":      "note",
    "INFO":     "none",
}

_SARIF_RANK: dict[str, float] = {
    "CRITICAL": 100.0,
    "HIGH":     75.0,
    "MEDIUM":   50.0,
    "LOW":      25.0,
    "INFO":     1.0,
}

# MITRE ATT&CK technique → CWE-style short description
_TECHNIQUE_NAMES: dict[str, str] = {
    "T1071.001": "C2 over Web Protocols",
    "T1071.004": "C2 over DNS",
    "T1095":     "Non-Application Layer Protocol",
    "T1102.002": "Bidirectional Communication",
    "T1572":     "Protocol Tunneling",
    "T1573":     "Encrypted Channel",
    "T1573.002": "Encrypted Channel — Asymmetric Cryptography",
    "T1090.003": "Multi-hop Proxy",
    "T1557.002": "ARP Cache Poisoning",
    "T1021.002": "Remote Services — SMB/Windows Admin Shares",
    "T1041":     "Exfiltration over C2 Channel",
    "T1190":     "Exploit Public-Facing Application",
    "T1195.002": "Supply Chain Compromise — Software Supply Chain",
    "T1059":     "Command and Scripting Interpreter",
    "T1587.003": "Develop Capabilities — Digital Certificates",
    "T1046":     "Network Service Discovery",
    "T1595.001": "Active Scanning — Scanning IP Blocks",
    "T1568.002": "Dynamic Resolution — Domain Generation Algorithms",
}


# ── Dataclasses for the SARIF document ────────────────────────────────────────

@dataclass
class SARIFRule:
    """Corresponds to a SARIF reportingDescriptor (tool rule)."""
    rule_id:       str
    name:          str
    short_desc:    str
    full_desc:     str
    help_uri:      str = ""
    tags:          list[str] = field(default_factory=list)
    severity:      str = "warning"

    def to_dict(self) -> dict:
        return {
            "id":               self.rule_id,
            "name":             self.name,
            "shortDescription": {"text": self.short_desc},
            "fullDescription":  {"text": self.full_desc},
            "helpUri":          self.help_uri or f"https://attack.mitre.org/techniques/{self.rule_id.replace('.', '/')}/",
            "properties": {
                "tags":         self.tags,
                "severity":     self.severity,
            },
        }


# ── Reporter class ─────────────────────────────────────────────────────────────

class SARIFReporter:
    """
    Generates SARIF 2.1.0 output from Netwatch findings.

    SARIF is the standard format for integrating security tool output
    into developer workflows:
        - GitHub Advanced Security code scanning
        - Azure DevOps security extensions
        - VS Code SARIF Viewer extension
        - DefectDojo / ThreadFix
        - Most SIEM SOAR platforms

    Each Netwatch finding maps to one SARIF Result with:
        - ruleId:    MITRE technique ID (e.g. "T1071.001")
        - level:     error (CRITICAL/HIGH) | warning (MEDIUM) | note (LOW)
        - rank:      0–100 severity score
        - message:   human-readable finding description
        - locations: network source/destination via SARIF logical location
        - properties: all finding evidence fields
    """

    SARIF_VERSION  = "2.1.0"
    SCHEMA_URL     = "https://json.schemastore.org/sarif-2.1.0.json"
    TOOL_NAME      = "netwatch"
    TOOL_ORG       = "fevra-dev"
    TOOL_INFO_URI  = "https://github.com/fevra-dev/netwatch"

    def __init__(
        self,
        pcap_path:    str  = "",
        tool_version: str  = "5.0.0",
    ):
        self.pcap_path    = pcap_path
        self.tool_version = tool_version

    # ── Public API ─────────────────────────────────────────────────────────────

    def generate(self, findings: list[dict]) -> dict:
        """
        Generate a complete SARIF document from a list of finding dicts.

        Each finding dict should have at minimum:
            id, sv (severity str), svl (severity label), title, tech,
            tactic, src, dst, desc, ev (list of [key, val] pairs)

        Returns a SARIF 2.1.0 dict ready for json.dumps().
        """
        rules   = self._build_rules(findings)
        results = [self._finding_to_result(f) for f in findings]

        sarif = {
            "$schema": self.SCHEMA_URL,
            "version": self.SARIF_VERSION,
            "runs": [
                {
                    "tool": self._build_tool(rules),
                    "artifacts": self._build_artifacts(),
                    "results": results,
                    "automationDetails": {
                        "id": f"netwatch/{datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')}",
                        "description": {"text": "Netwatch network forensics analysis"},
                    },
                    "invocations": [
                        {
                            "executionSuccessful": True,
                            "startTimeUtc": datetime.now(timezone.utc).isoformat(),
                            "toolExecutionNotices": [],
                        }
                    ],
                    "properties": {
                        "pcap_file":      self.pcap_path,
                        "total_findings": len(findings),
                        "critical":       sum(1 for f in findings if f.get("sv") == "cr"),
                        "high":           sum(1 for f in findings if f.get("sv") == "hi"),
                        "medium":         sum(1 for f in findings if f.get("sv") == "me"),
                    },
                }
            ],
        }
        return sarif

    def write(self, sarif: dict, output_path: str | Path) -> Path:
        """Write SARIF document to file."""
        path = Path(output_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            json.dump(sarif, f, indent=2, ensure_ascii=False)
        return path

    def generate_and_write(
        self,
        findings:    list[dict],
        output_path: str | Path,
    ) -> Path:
        """Convenience: generate + write in one call."""
        sarif = self.generate(findings)
        return self.write(sarif, output_path)

    # ── Internal builders ──────────────────────────────────────────────────────

    def _build_tool(self, rules: list[dict]) -> dict:
        return {
            "driver": {
                "name":            self.TOOL_NAME,
                "version":         self.tool_version,
                "organization":    self.TOOL_ORG,
                "informationUri":  self.TOOL_INFO_URI,
                "semanticVersion": self.tool_version,
                "rules":           rules,
                "properties": {
                    "description": (
                        "Network forensics platform for the encrypted traffic era. "
                        "Detects C2 beaconing, DNS tunneling, TLS fingerprinting, "
                        "lateral movement, supply chain compromise, and more."
                    ),
                    "tags": [
                        "network-security", "threat-detection", "dfir",
                        "mitre-attack", "ja4", "ebpf",
                    ],
                },
            }
        }

    def _build_rules(self, findings: list[dict]) -> list[dict]:
        """Build the rules table from all unique techniques in findings."""
        seen:  set[str]  = set()
        rules: list[dict] = []

        for finding in findings:
            tech = finding.get("tech", "UNKNOWN")
            if tech in seen:
                continue
            seen.add(tech)

            name     = _TECHNIQUE_NAMES.get(tech, tech)
            severity = _SARIF_LEVEL.get(finding.get("svl", "MEDIUM").upper(), "warning")

            rule = SARIFRule(
                rule_id=tech,
                name=f"mitre-{tech.replace('.', '-').lower()}",
                short_desc=name,
                full_desc=(
                    f"MITRE ATT&CK technique {tech}: {name}. "
                    f"Detected by Netwatch network forensics analysis."
                ),
                help_uri=(
                    f"https://attack.mitre.org/techniques/"
                    f"{tech.replace('.', '/')}"
                ),
                tags=["mitre-attack", finding.get("tactic", "").lower().replace(" ", "-")],
                severity=severity,
            )
            rules.append(rule.to_dict())

        return rules

    def _finding_to_result(self, finding: dict) -> dict:
        """Convert a single finding dict to a SARIF Result object."""
        sv_label = finding.get("svl", "MEDIUM").upper()
        level    = _SARIF_LEVEL.get(sv_label, "warning")
        rank     = _SARIF_RANK.get(sv_label, 50.0)
        tech     = finding.get("tech", "UNKNOWN")

        # Build evidence properties from ev list
        ev_dict: dict[str, Any] = {}
        for item in finding.get("ev", []):
            if isinstance(item, (list, tuple)) and len(item) == 2:
                ev_dict[item[0]] = item[1]

        # Main message
        message = (
            f"[{finding.get('id', '')}] {finding.get('title', 'Unknown')} — "
            f"{finding.get('desc', finding.get('description', ''))}"
        )

        result: dict = {
            "ruleId":  tech,
            "level":   level,
            "rank":    rank,
            "message": {"text": message},

            # Network location (SARIF logical location extension)
            "locations": [
                self._build_location(
                    src_ip=finding.get("src", ""),
                    dst_ip=finding.get("dst", ""),
                )
            ],

            # Fingerprints for deduplication
            "fingerprints": {
                "netwatch/v1": finding.get("id", ""),
            },

            # Full evidence in properties
            "properties": {
                "netwatch.finding_id":  finding.get("id", ""),
                "netwatch.severity":    sv_label,
                "netwatch.tactic":      finding.get("tactic", ""),
                "netwatch.technique":   tech,
                "netwatch.src_ip":      finding.get("src", ""),
                "netwatch.dst_ip":      finding.get("dst", ""),
                "netwatch.geo":         finding.get("geo", ""),
                "netwatch.process":     finding.get("proc", ""),
                "netwatch.evidence":    ev_dict,
                "mitre.attack.url": (
                    f"https://attack.mitre.org/techniques/"
                    f"{tech.replace('.', '/')}"
                ),
            },
        }

        # Add CVE reference if present in evidence
        cve_id = ev_dict.get("CVE") or ev_dict.get("cve")
        if cve_id:
            result["taxa"] = [
                {
                    "toolComponent": {
                        "name": "NVD",
                        "guid": "a0b4e5c6-7d8f-9012-abcd-ef0123456789",
                    },
                    "id":   cve_id,
                    "name": cve_id,
                }
            ]

        return result

    def _build_location(self, src_ip: str, dst_ip: str) -> dict:
        """
        Build a SARIF location object for a network finding.

        SARIF's location model is designed for source code, but we use
        logicalLocations to represent network endpoints.
        """
        return {
            "logicalLocations": [
                {
                    "name":               src_ip,
                    "fullyQualifiedName": f"network://{src_ip}",
                    "kind":               "networkSource",
                    "decoratedName":      f"{src_ip} → {dst_ip}",
                },
                {
                    "name":               dst_ip,
                    "fullyQualifiedName": f"network://{dst_ip}",
                    "kind":               "networkDestination",
                },
            ],
            "properties": {
                "src_ip": src_ip,
                "dst_ip": dst_ip,
            },
        }

    def _build_artifacts(self) -> list[dict]:
        """Build the SARIF artifacts array (the analyzed PCAP file)."""
        if not self.pcap_path:
            return []
        return [
            {
                "location": {
                    "uri":         Path(self.pcap_path).name,
                    "description": {"text": "PCAP file analyzed by Netwatch"},
                },
                "mimeType": "application/vnd.tcpdump.pcap",
                "roles":    ["analysisTarget"],
                "properties": {
                    "full_path": str(self.pcap_path),
                },
            }
        ]


# ── Convenience functions ──────────────────────────────────────────────────────

def findings_to_sarif(
    findings:     list[dict],
    output_path:  str | Path,
    pcap_path:    str = "",
    tool_version: str = "5.0.0",
) -> Path:
    """
    One-call helper: convert findings list to a SARIF file.

    Args:
        findings:    list of Netwatch finding dicts
        output_path: where to write the .sarif file
        pcap_path:   source PCAP filename (for artifact reference)
        tool_version: Netwatch version string

    Returns:
        Path to the written SARIF file.

    Example:
        path = findings_to_sarif(
            findings=all_findings,
            output_path="results/netwatch.sarif",
            pcap_path="corp-2026-03-15.pcap",
        )
        # Upload to GitHub: gh code-scanning upload-results --sarif results/netwatch.sarif
    """
    reporter = SARIFReporter(pcap_path=pcap_path, tool_version=tool_version)
    return reporter.generate_and_write(findings, output_path)


def sarif_summary(sarif: dict) -> dict:
    """Return a summary dict from a generated SARIF document."""
    runs = sarif.get("runs", [{}])
    if not runs:
        return {}
    run     = runs[0]
    results = run.get("results", [])
    return {
        "total_results":  len(results),
        "errors":         sum(1 for r in results if r.get("level") == "error"),
        "warnings":       sum(1 for r in results if r.get("level") == "warning"),
        "notes":          sum(1 for r in results if r.get("level") == "note"),
        "unique_rules":   len(run.get("tool", {}).get("driver", {}).get("rules", [])),
        "tool_version":   run.get("tool", {}).get("driver", {}).get("version", ""),
    }
