"""Generate interactive HTML reports from Shrike analysis results."""

from __future__ import annotations

import json
import logging
from datetime import datetime
from pathlib import Path

from jinja2 import Environment, FileSystemLoader

from shrike import __version__
from shrike.models import Finding, FlowRecord

log = logging.getLogger("shrike.reporting.html")

TEMPLATE_DIR = Path(__file__).resolve().parent.parent / "templates"


def _severity_code(sev_name: str) -> str:
    """Map severity name to the template's short code."""
    return {"CRITICAL": "cr", "HIGH": "hi", "MEDIUM": "me", "LOW": "lo", "INFO": "info"}.get(sev_name, "info")


def _finding_to_template(f: Finding, idx: int) -> dict:
    """Convert a Finding to the template's FINDINGS array format."""
    return {
        "id": f"SH-{idx + 1:03d}",
        "sv": _severity_code(f.severity.name),
        "svl": f.severity.name,
        "title": f.finding_type.replace("_", " ").title(),
        "tech": ",".join(f.mitre_ids) if f.mitre_ids else "",
        "tactic": "",
        "src": f.src_ip,
        "dst": f"{f.dst_ip}:{f.dst_port}" if f.dst_port else f.dst_ip,
        "geo": "",
        "proc": "",
        "desc": f.description,
        "ev": [[k, str(v)] for k, v in f.evidence.items()] if f.evidence else [],
    }


def _build_timeline(findings: list[Finding]) -> list[dict]:
    """Build timeline entries from findings with timestamps."""
    entries = []
    for f in sorted(findings, key=lambda x: x.timestamp):
        ts = datetime.fromtimestamp(f.timestamp).strftime("%H:%M:%S") if f.timestamp else "00:00:00"
        entries.append({
            "t": ts,
            "sv": _severity_code(f.severity.name),
            "title": f.finding_type.replace("_", " ").title(),
            "detail": f.description[:120],
            "tags": f.mitre_ids or [],
        })
    return entries


def _build_mitre(findings: list[Finding]) -> list[dict]:
    """Aggregate MITRE technique hit counts from findings."""
    counts: dict[str, int] = {}
    for f in findings:
        for tid in (f.mitre_ids or []):
            counts[tid] = counts.get(tid, 0) + 1
    return [{"id": tid, "n": tid, "tac": "", "hit": count} for tid, count in sorted(counts.items())]


def _build_protocols(flows: list[FlowRecord]) -> list[dict]:
    """Build protocol distribution from flows."""
    proto_bytes: dict[str, int] = {}
    total = 0
    for flow in flows:
        proto_bytes[flow.protocol] = proto_bytes.get(flow.protocol, 0) + flow.total_bytes
        total += flow.total_bytes
    if total == 0:
        return []
    return [{"n": proto, "p": round(b / total * 100, 1), "flag": None}
            for proto, b in sorted(proto_bytes.items(), key=lambda x: -x[1])]


def _build_graph(flows: list[FlowRecord], findings: list[Finding]) -> tuple[list[dict], list[dict]]:
    """Build network graph nodes and edges from flows."""
    flagged_ips = {f.src_ip for f in findings} | {f.dst_ip for f in findings}
    node_bytes: dict[str, int] = {}
    edges = []

    for flow in flows:
        node_bytes[flow.src_ip] = node_bytes.get(flow.src_ip, 0) + flow.total_bytes
        node_bytes[flow.dst_ip] = node_bytes.get(flow.dst_ip, 0) + flow.total_bytes
        edges.append({
            "source": flow.src_ip,
            "target": flow.dst_ip,
            "bytes": flow.total_bytes,
            "flag": flow.src_ip in flagged_ips or flow.dst_ip in flagged_ips,
        })

    nodes = []
    for ip, total in sorted(node_bytes.items(), key=lambda x: -x[1]):
        ntype = "suspicious" if ip in flagged_ips else "internal"
        nodes.append({
            "id": ip,
            "type": ntype,
            "bytes": total,
            "info": {"geo": "", "status": ntype.upper(), "finding": ""},
        })

    return nodes, edges


def generate_html_report(results: dict, output_path: str | Path) -> Path:
    """Render the Shrike HTML report from analysis results.

    Args:
        results: Dict returned by ShrikeEngine.analyze()
        output_path: Where to write the HTML file.

    Returns:
        Path to the generated report.
    """
    output_path = Path(output_path)
    findings: list[Finding] = results.get("findings", [])
    flows: list[FlowRecord] = results.get("flows", [])

    template_findings = [_finding_to_template(f, i) for i, f in enumerate(findings)]
    timeline = _build_timeline(findings)
    mitre = _build_mitre(findings)
    protocols = _build_protocols(flows)
    graph_nodes, graph_edges = _build_graph(flows, findings)

    env = Environment(loader=FileSystemLoader(str(TEMPLATE_DIR)), autoescape=False)
    template = env.get_template("report.html")

    html = template.render(
        version=__version__,
        findings_json=json.dumps(template_findings),
        chain_json=json.dumps([]),
        timeline_json=json.dumps(timeline),
        mitre_json=json.dumps(mitre),
        fingerprints_json=json.dumps([]),
        dns_json=json.dumps([]),
        ioc_json=json.dumps([]),
        protocols_json=json.dumps(protocols),
        ebpf_json=json.dumps([]),
        geo_json=json.dumps([]),
        graph_nodes_json=json.dumps(graph_nodes),
        graph_edges_json=json.dumps(graph_edges),
        beacon_labels_json=json.dumps([]),
        beacon_values_json=json.dumps([]),
        cve_json=json.dumps([]),
    )

    output_path.write_text(html)
    log.info("HTML report written to %s", output_path)
    return output_path
