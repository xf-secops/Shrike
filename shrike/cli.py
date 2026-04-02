"""Shrike CLI — Hunt What Hides in the Packets."""

from __future__ import annotations

import json
import logging
from pathlib import Path

import click

from shrike import __version__


@click.group()
@click.version_option(__version__, prog_name="shrike")
@click.option("-v", "--verbose", is_flag=True, help="Enable debug logging")
def main(verbose: bool):
    """Shrike — Network forensics for the encrypted traffic era."""
    level = logging.DEBUG if verbose else logging.WARNING
    logging.basicConfig(
        level=level,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        datefmt="%H:%M:%S",
    )


@main.command()
@click.argument("pcap", type=click.Path(exists=True))
@click.option("-o", "--output", type=click.Path(), help="Output report path (HTML or JSON)")
@click.option("--json-out", is_flag=True, help="Output JSON instead of HTML")
def analyze(pcap: str, output: str | None, json_out: bool):
    """Analyze a PCAP file for threats."""
    from shrike.engine import ShrikeEngine

    click.echo(f"[*] Analyzing {pcap}...")

    engine = ShrikeEngine(pcap)
    results = engine.analyze()

    click.echo(f"[+] {results['packet_count']} packets, {results['flow_count']} flows")
    click.echo(f"[+] {len(results['findings'])} findings ({results['elapsed_seconds']}s)")
    click.echo(f"[+] Detectors: {', '.join(results['detectors'])}")

    if results["findings"]:
        click.echo()
        click.echo("── Findings ─────────────────────────────────────")
        for f in results["findings"]:
            sev_colors = {"CRITICAL": "red", "HIGH": "yellow", "MEDIUM": "cyan", "LOW": "white", "INFO": "white"}
            sev = f.severity.name
            click.echo(click.style(f"  [{sev}]", fg=sev_colors.get(sev, "white")) +
                       f" {f.finding_type} — {f.description}")

    if json_out:
        out_path = output or str(Path(pcap).with_suffix(".json"))
        with open(out_path, "w") as fp:
            json.dump({
                "pcap": results["pcap_path"],
                "packets": results["packet_count"],
                "flows": results["flow_count"],
                "findings": [f.to_dict() for f in results["findings"]],
            }, fp, indent=2)
        click.echo(f"\n[+] JSON report saved to {out_path}")
    elif output:
        try:
            from shrike.reporting.html_reporter import generate_html_report
            generate_html_report(results, output)
            click.echo(f"\n[+] HTML report saved to {output}")
        except ImportError:
            click.echo("\n[!] HTML reporter not yet available. Use --json-out for now.")


if __name__ == "__main__":
    main()
