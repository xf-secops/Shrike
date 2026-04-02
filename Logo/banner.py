# banner.py — Shrike CLI branding
# pip install art rich
# Usage: from banner import print_startup

import sys
from art import text2art
from rich.console import Console
from rich.text import Text
from rich.panel import Panel
from rich.columns import Columns
from rich import box

console = Console()

# ─────────────────────────────────────────────────────────
#  SHRIKE ASCII LOGO
#  Hand-crafted to match the flat red-on-black vector badge:
#  hooked beak, masked eye, perched on branch, facing right.
# ─────────────────────────────────────────────────────────

SHRIKE_BIRD = r"""
          ___
        _/,  \__
      _/ /  ◉  \>─
     / \/________\
    /   |    \    \
   /    |     \    \──╮
  /     /      \__/   │
        \      /  \───╯
         \____/
          /  \
    ──────╯   ╰──────
"""

# Compact single-line variant for narrow terminals
SHRIKE_BIRD_SM = r"""
       __
     _( '>
    /◉  /──
    \__/ \
    /|    \──╮
    \╯      ╯
"""

# ─────────────────────────────────────────────────────────
#  TOOL CONSTANTS  (edit these)
# ─────────────────────────────────────────────────────────

TOOL_NAME    = "SHRIKE"
TOOL_VERSION = "1.0.0"
TOOL_TAGLINE = "Impale threats before they move."
TOOL_AUTHOR  = "Mac Calarco · fevra.dev"
TOOL_FONT    = "doom"      # alternatives: lean | slant | speed | cybermedium

# Rich color tokens
C_BRAND  = "bold red"
C_ACCENT = "red"
C_DATA   = "cyan"
C_DIM    = "dim"
C_MUTED  = "dim white"


# ─────────────────────────────────────────────────────────
#  FULL STARTUP BANNER
# ─────────────────────────────────────────────────────────

def print_startup(version: str = TOOL_VERSION, quiet: bool = False) -> None:
    """
    Print the Shrike startup banner.
    Suppressed automatically when stdout is not a TTY (pipes, scripts).

    Usage:
        from banner import print_startup
        print_startup()
        print_startup(version="2.1.0", quiet=args.quiet)
    """
    if quiet or not sys.stdout.isatty():
        return

    logo_text = text2art(TOOL_NAME, font=TOOL_FONT)

    # Left column — ASCII bird
    bird = Text(SHRIKE_BIRD, style=C_ACCENT)

    # Right column — tool name + tagline
    title = Text()
    title.append(logo_text, style=C_BRAND)
    title.append(f"\n  {TOOL_TAGLINE}\n", style="italic dim white")
    title.append(f"\n  v{version}", style=C_DATA)
    title.append(f"  ·  {TOOL_AUTHOR}", style=C_DIM)
    title.append("\n")

    console.print()
    console.print(Panel(
        Columns([bird, title], equal=False, padding=(0, 2)),
        box=box.DOUBLE_EDGE,
        border_style=C_ACCENT,
        padding=(0, 1),
    ))
    console.print()


# ─────────────────────────────────────────────────────────
#  MINIMAL BANNER  (no bird, fits narrow terminals)
# ─────────────────────────────────────────────────────────

def print_banner_minimal(version: str = TOOL_VERSION, quiet: bool = False) -> None:
    """Compact banner — title + tagline only, no bird art."""
    if quiet or not sys.stdout.isatty():
        return

    logo = text2art(TOOL_NAME, font="lean")
    console.print()
    console.print(f"[{C_BRAND}]{logo}[/{C_BRAND}]")
    console.rule(f"[{C_DIM}]{TOOL_TAGLINE}[/{C_DIM}]", style="red dim")
    console.print(f"  [{C_DATA}]v{version}[/{C_DATA}]  [{C_DIM}]{TOOL_AUTHOR}[/{C_DIM}]\n")


# ─────────────────────────────────────────────────────────
#  SCAN HEADER  (printed at the start of each analysis run)
# ─────────────────────────────────────────────────────────

def print_scan_header(target: str, mode: str) -> None:
    """
    Print a scan context header.

    Usage:
        print_scan_header("capture.pcap", "full + enrichment")
    """
    from datetime import datetime
    console.rule(f"[{C_BRAND}]▶  ANALYSIS[/{C_BRAND}]", style=C_ACCENT)
    console.print(f"  [{C_DIM}]target [/{C_DIM}]  [{C_DATA}]{target}[/{C_DATA}]")
    console.print(f"  [{C_DIM}]mode   [/{C_DIM}]  [white]{mode}[/white]")
    console.print(f"  [{C_DIM}]started[/{C_DIM}]  [{C_MUTED}]{datetime.now().strftime('%Y-%m-%d  %H:%M:%S')}[/{C_MUTED}]")
    console.rule(style="red dim")
    console.print()


# ─────────────────────────────────────────────────────────
#  PREVIEW  (python banner.py)
# ─────────────────────────────────────────────────────────

if __name__ == "__main__":
    # Force TTY detection to True for preview
    import io
    console = Console(force_terminal=True)

    print_startup.__globals__["console"] = console

    # Re-run with forced terminal
    logo_text = text2art(TOOL_NAME, font=TOOL_FONT)
    bird  = Text(SHRIKE_BIRD, style=C_ACCENT)
    title = Text()
    title.append(logo_text, style=C_BRAND)
    title.append(f"\n  {TOOL_TAGLINE}\n", style="italic dim white")
    title.append(f"\n  v{TOOL_VERSION}", style=C_DATA)
    title.append(f"  ·  {TOOL_AUTHOR}", style=C_DIM)
    title.append("\n")

    console.print()
    console.print(Panel(
        Columns([bird, title], equal=False, padding=(0, 2)),
        box=box.DOUBLE_EDGE,
        border_style=C_ACCENT,
        padding=(0, 1),
    ))
    console.print()

    # Minimal variant
    console.print("[dim]── minimal variant ──[/dim]")
    logo2 = text2art(TOOL_NAME, font="lean")
    console.print(f"\n[{C_BRAND}]{logo2}[/{C_BRAND}]")
    console.rule(f"[{C_DIM}]{TOOL_TAGLINE}[/{C_DIM}]", style="red dim")
    console.print(f"  [{C_DATA}]v{TOOL_VERSION}[/{C_DATA}]  [{C_DIM}]{TOOL_AUTHOR}[/{C_DIM}]\n")

    # Scan header
    console.print("[dim]── scan header ──[/dim]\n")
    print_scan_header("capture.pcap", "full analysis + enrichment")
