"""MITRE ATT&CK technique lookup and finding enrichment."""

from __future__ import annotations

TECHNIQUES: dict[str, dict] = {
    # Reconnaissance
    "T1046": {"name": "Network Service Discovery", "tactic": "Discovery"},
    # Initial Access
    "T1190": {"name": "Exploit Public-Facing Application", "tactic": "Initial Access"},
    "T1195.002": {"name": "Compromise Software Supply Chain", "tactic": "Initial Access"},
    # Execution
    "T1059": {"name": "Command and Scripting Interpreter", "tactic": "Execution"},
    # Persistence
    "T1546": {"name": "Event Triggered Execution", "tactic": "Persistence"},
    # Defense Evasion
    "T1090.003": {"name": "Multi-hop Proxy", "tactic": "Defense Evasion"},
    # Credential Access
    "T1557.002": {"name": "ARP Cache Poisoning", "tactic": "Credential Access"},
    "T1557.001": {"name": "LLMNR/NBT-NS Poisoning and SMB Relay", "tactic": "Credential Access"},
    # Lateral Movement
    "T1021.002": {"name": "Remote Services: SMB/Windows Admin Shares", "tactic": "Lateral Movement"},
    "T1021.004": {"name": "Remote Services: SSH", "tactic": "Lateral Movement"},
    # Command and Control
    "T1071.001": {"name": "Application Layer Protocol: Web Protocols", "tactic": "Command and Control"},
    "T1071.004": {"name": "Application Layer Protocol: DNS", "tactic": "Command and Control"},
    "T1095": {"name": "Non-Application Layer Protocol", "tactic": "Command and Control"},
    "T1102.002": {"name": "Web Service: Bidirectional Communication", "tactic": "Command and Control"},
    "T1572": {"name": "Protocol Tunneling", "tactic": "Command and Control"},
    "T1573": {"name": "Encrypted Channel", "tactic": "Command and Control"},
    "T1573.002": {"name": "Encrypted Channel: Asymmetric Cryptography", "tactic": "Command and Control"},
    "T1568.002": {"name": "Dynamic Resolution: Domain Generation Algorithms", "tactic": "Command and Control"},
    # Exfiltration
    "T1041": {"name": "Exfiltration Over C2 Channel", "tactic": "Exfiltration"},
    "T1048": {"name": "Exfiltration Over Alternative Protocol", "tactic": "Exfiltration"},
    # Resource Development
    "T1587.003": {"name": "Develop Capabilities: Digital Certificates", "tactic": "Resource Development"},
    # Impact
    "T1565.002": {"name": "Data Manipulation: Transmitted Data", "tactic": "Impact"},
    # Collection
    "T1552.007": {"name": "Unsecured Credentials: Container API", "tactic": "Credential Access"},
    "T1609": {"name": "Container Administration Command", "tactic": "Execution"},
    "T1078.004": {"name": "Valid Accounts: Cloud Accounts", "tactic": "Defense Evasion"},
    "T1205": {"name": "Traffic Signaling", "tactic": "Defense Evasion"},
    "T1068": {"name": "Exploitation for Privilege Escalation", "tactic": "Privilege Escalation"},
    "T1059.004": {"name": "Unix Shell", "tactic": "Execution"},
    "T1059.007": {"name": "JavaScript", "tactic": "Execution"},
    "T1098": {"name": "Account Manipulation", "tactic": "Persistence"},
}


def lookup(technique_id: str) -> dict | None:
    """Look up a MITRE ATT&CK technique by ID.

    Returns dict with 'name' and 'tactic', or None if unknown.
    """
    return TECHNIQUES.get(technique_id)


def enrich_findings(findings: list) -> list:
    """Add tactic names to findings based on their mitre_ids."""
    for f in findings:
        if hasattr(f, "mitre_ids") and f.mitre_ids:
            for tid in f.mitre_ids:
                info = lookup(tid)
                if info:
                    if hasattr(f, "evidence") and isinstance(f.evidence, dict):
                        f.evidence.setdefault("mitre_tactics", [])
                        tactic = info["tactic"]
                        if tactic not in f.evidence["mitre_tactics"]:
                            f.evidence["mitre_tactics"].append(tactic)
    return findings
