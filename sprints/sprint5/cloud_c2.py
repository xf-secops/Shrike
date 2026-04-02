"""
netwatch/detection/cloud_c2.py
─────────────────────────────────────────────────────────────
Cloud API C2 ("Living-off-Trusted-Cloud") detection.

Attackers increasingly use legitimate cloud services as C2 channels
because their traffic is indistinguishable from normal business use
at the network layer — Microsoft Graph, GitHub, Slack, and OneDrive
are all trusted, CDN-fronted, and rarely blocked.

Primary detection signal (requires eBPF process attribution):
    Cloud API called by an unexpected process.
    svchost.exe calling /v1.0/me/mailFolders/drafts is not Teams.exe.

Fallback (no eBPF):
    User-Agent analysis + path pattern matching.
    python-requests/2.28.1 calling Microsoft Graph is suspicious.
    No legitimate Microsoft app has that User-Agent.

Cloud C2 techniques (APT tradecraft):
  - Draft email C2 (HAFNIUM, APT29): POST drafts, read them from another host
  - OneDrive task queue (Emotet-era): drop commands as files, read via API
  - GitHub Gist C2: C2 instructions in private gist, implant polls via API
  - Slack webhook exfil: POST data to incoming webhook, reads in attacker Slack
  - Teams channel C2: POST to Teams channel webhook for bidirectional C2

MITRE:
  T1102     — Web Service
  T1102.002 — Web Service: Bidirectional Communication
  T1567     — Exfiltration Over Web Service
  T1567.002 — Exfiltration Over Web Service: Exfiltration to Cloud Storage

Usage:
    detector = CloudC2Detector(ebpf_available=True)
    finding = detector.on_http_request(
        host, path, method, headers, body,
        src_ip, process_name, timestamp
    )
"""

from __future__ import annotations

import fnmatch
import logging
import re
import time
from dataclasses import dataclass, field
from typing import Optional

log = logging.getLogger("netwatch.detection.cloud_c2")

# ─── Cloud service profiles ───────────────────────────────────────────────────

CLOUD_PROFILES: list[dict] = [
    {
        'id':          'microsoft_graph',
        'hosts':       ['graph.microsoft.com'],
        'name':        'Microsoft Graph API',
        'mitre':       'T1102.002',
        'legit_procs': {'msedge.exe', 'OUTLOOK.EXE', 'Teams.exe', 'onedrive.exe',
                        'WINWORD.EXE', 'EXCEL.EXE', 'POWERPNT.EXE', 'MicrosoftEdge.exe'},
        'legit_ua_fragments': ['Microsoft', 'Edge/', 'Chrome/', 'Mozilla/5.0 (Windows',
                               'Outlook/', 'Teams/', 'OneDrive/'],
        'c2_paths': [
            ('/v1.0/me/mailFolders/drafts',        'DRAFT_EMAIL_C2',       'CRITICAL'),
            ('/v1.0/me/drive/root:/',               'ONEDRIVE_FILE_C2',     'CRITICAL'),
            ('/v1.0/me/drive/items',                'ONEDRIVE_ITEM_C2',     'HIGH'),
            ('/v1.0/groups/',                       'TEAMS_CHANNEL_C2',     'HIGH'),
            ('/v1.0/teams/',                        'TEAMS_CHANNEL_C2',     'HIGH'),
            ('/v1.0/users/',                        'USER_ENUMERATION',     'HIGH'),
            ('/beta/me/mailFolders',                'BETA_API_MAIL',        'HIGH'),
        ],
    },
    {
        'id':          'github',
        'hosts':       ['api.github.com'],
        'name':        'GitHub API',
        'mitre':       'T1102',
        'legit_procs': {'git', 'gh', 'code', 'GitHub Desktop', 'GitHub.exe',
                        'node', 'npm', 'python3'},
        'legit_ua_fragments': ['git/', 'GitHub-', 'go-github/', 'PyGithub/'],
        'c2_paths': [
            ('/repos/',   'GITHUB_REPO_C2',  'HIGH'),
            ('/gists/',   'GITHUB_GIST_C2',  'CRITICAL'),
            ('/user',     'GITHUB_AUTH_TEST', 'MEDIUM'),
        ],
    },
    {
        'id':          'sharepoint',
        'hosts':       ['*.sharepoint.com'],
        'name':        'SharePoint Online',
        'mitre':       'T1102.002',
        'legit_procs': {'OUTLOOK.EXE', 'WINWORD.EXE', 'msedge.exe', 'chrome.exe',
                        'onedrive.exe'},
        'legit_ua_fragments': ['Microsoft', 'Edge/', 'Chrome/', 'Mozilla/5.0'],
        'c2_paths': [
            ('/sites/',     'SHAREPOINT_SITE_C2',  'HIGH'),
            ('/_api/web/',  'SHAREPOINT_API_C2',   'HIGH'),
            ('/_vti_bin/',  'SHAREPOINT_LEGACY',   'MEDIUM'),
        ],
    },
    {
        'id':          'slack',
        'hosts':       ['slack.com', 'hooks.slack.com', 'files.slack.com'],
        'name':        'Slack API',
        'mitre':       'T1102.002',
        'legit_procs': {'slack', 'Slack.exe', 'slack-helper'},
        'legit_ua_fragments': ['Slack/', 'Electron/'],
        'c2_paths': [
            ('/api/chat.postMessage', 'SLACK_OUTBOUND_C2',  'CRITICAL'),
            ('/api/files.upload',     'SLACK_EXFIL',        'CRITICAL'),
            ('/api/conversations.',   'SLACK_CHANNEL_ENUM', 'HIGH'),
        ],
    },
    {
        'id':          'discord',
        'hosts':       ['discord.com', 'discordapp.com', 'canary.discord.com'],
        'name':        'Discord API',
        'mitre':       'T1102.002',
        'legit_procs': {'Discord.exe', 'DiscordPTB.exe', 'DiscordCanary.exe'},
        'legit_ua_fragments': ['Discord/', 'Electron/'],
        'c2_paths': [
            ('/api/webhooks/',  'DISCORD_WEBHOOK_C2',  'CRITICAL'),
            ('/api/channels/',  'DISCORD_CHANNEL_C2',  'HIGH'),
        ],
    },
    {
        'id':          'pastebin',
        'hosts':       ['pastebin.com', 'paste.ee', 'hastebin.com', 'paste.debian.net'],
        'name':        'Paste Service',
        'mitre':       'T1102',
        'legit_procs': set(),  # No legitimate enterprise process uses paste services
        'legit_ua_fragments': ['Mozilla/5.0', 'Chrome/', 'Firefox/'],
        'c2_paths': [
            ('/raw/',    'PASTEBIN_C2_READ',  'HIGH'),
            ('/api/',    'PASTEBIN_C2_POST',  'HIGH'),
            ('/',        'PASTEBIN_ACCESS',   'MEDIUM'),
        ],
    },
]

# Sigma rule template
SIGMA_CLOUD_C2 = """title: Cloud API C2 — Living-off-Trusted-Cloud
id: netwatch-T1102.002-cloud-api-c2
status: experimental
description: >
  Cloud service API (Microsoft Graph, GitHub, Slack, Discord) accessed
  from an unexpected process or with a non-browser User-Agent.
  APT29, HAFNIUM, and numerous criminal groups use legitimate cloud
  services as C2 channels to bypass network-layer filtering.
author: Netwatch / fevra.dev
date: 2026/03/29
logsource:
  category: network
  product: zeek
detection:
  selection:
    ssl.server_name|contains:
      - graph.microsoft.com
      - api.github.com
      - hooks.slack.com
      - discord.com/api/webhooks
  unexpected_process:
    process.name|not in:
      - msedge.exe
      - OUTLOOK.EXE
      - Teams.exe
  condition: selection and unexpected_process
falsepositives:
  - Legitimate automation scripts using cloud APIs
  - Security tools using these APIs
level: high
tags:
  - attack.command_and_control
  - attack.t1102.002
"""


# ─── Finding ──────────────────────────────────────────────────────────────────

@dataclass
class CloudC2Finding:
    finding_type:  str
    severity:      str
    src_ip:        str
    host:          str
    path:          str
    method:        str
    title:         str
    description:   str
    evidence:      dict
    technique:     str
    notes:         list[str]
    sigma_rule:    str = ""
    timestamp:     float = field(default_factory=time.time)

    def __str__(self) -> str:
        return (f"[{self.severity}] {self.finding_type} | "
                f"{self.src_ip} | {self.method} https://{self.host}{self.path[:60]}")

    def to_dict(self) -> dict:
        return {k: v for k, v in self.__dict__.items()}


# ─── Detector ─────────────────────────────────────────────────────────────────

class CloudC2Detector:
    """
    Detects cloud API C2 / living-off-trusted-cloud from HTTP metadata.

    Two detection modes:
      1. With eBPF: cross-reference process name against legitimate process list
      2. Without eBPF: User-Agent analysis + path pattern matching

    Usage:
        detector = CloudC2Detector()
        finding = detector.on_http_request(
            host='graph.microsoft.com',
            path='/v1.0/me/mailFolders/drafts/messages',
            method='GET',
            headers={'user-agent': 'python-requests/2.28.1'},
            src_ip='192.168.1.45',
            process_name='svchost.exe',  # from eBPF, may be None
        )
    """

    def __init__(self, ebpf_available: bool = False) -> None:
        self.ebpf_available = ebpf_available
        self._emitted: dict[str, float] = {}
        self._dedup_window = 120.0
        self.stats: dict[str, int] = {}

    def on_http_request(
        self,
        host:         str,
        path:         str,
        method:       str = 'GET',
        headers:      Optional[dict] = None,
        src_ip:       str = '',
        process_name: Optional[str] = None,
        timestamp:    float = 0.0,
    ) -> Optional[CloudC2Finding]:
        ts      = timestamp or time.time()
        headers = headers or {}
        ua      = headers.get('user-agent', '') or headers.get('User-Agent', '')
        host_lc = host.lower().rstrip('/')

        profile = self._match_profile(host_lc)
        if profile is None:
            return None

        # Match path against C2 patterns
        path_match = None
        for path_prefix, finding_type, severity in profile['c2_paths']:
            if path.startswith(path_prefix):
                path_match = (path_prefix, finding_type, severity)
                break

        if path_match is None:
            return None

        path_prefix, finding_type, severity = path_match

        # ── Determine if this looks like C2 ───────────────────────────────────
        is_c2 = False
        signals: list[str] = []
        confidence = 'SUSPECTED'

        # Signal 1: eBPF process attribution
        if process_name and self.ebpf_available:
            legit_procs = profile['legit_procs']
            if process_name not in legit_procs:
                is_c2 = True
                confidence = 'CONFIRMED'
                signals.append(
                    f"Process '{process_name}' is not a legitimate {profile['name']} client "
                    f"(expected: {', '.join(sorted(legit_procs)[:3])}…)"
                )

        # Signal 2: User-Agent analysis
        if ua:
            legit_ua_frags = profile['legit_ua_fragments']
            ua_is_legit = any(frag.lower() in ua.lower() for frag in legit_ua_frags)
            if not ua_is_legit:
                is_c2 = True
                signals.append(
                    f"Non-legitimate User-Agent for {profile['name']}: '{ua[:80]}' "
                    f"(expected fragments: {legit_ua_frags[:2]})"
                )
                if confidence == 'SUSPECTED':
                    severity = 'HIGH' if severity == 'CRITICAL' else severity
            elif not process_name:
                # Legitimate UA but no process info — low confidence
                confidence = 'POSSIBLE'

        # Signal 3: Dangerous specific paths
        if finding_type in ('DRAFT_EMAIL_C2', 'GITHUB_GIST_C2',
                             'DISCORD_WEBHOOK_C2', 'SLACK_OUTBOUND_C2',
                             'SLACK_EXFIL'):
            if not ua_is_legit if ua else True:
                is_c2 = True
                signals.append(
                    f"High-risk C2 path: {path_prefix} "
                    f"(commonly used for {finding_type.replace('_C2','').replace('_',' ')} C2)"
                )

        if not is_c2 or not signals:
            return None

        # Dedup
        dedup_key = f'CLOUD_{finding_type}_{src_ip}'
        last = self._emitted.get(dedup_key, 0.0)
        if ts - last < self._dedup_window:
            return None
        self._emitted[dedup_key] = ts

        self.stats[finding_type] = self.stats.get(finding_type, 0) + 1

        desc = (
            f"{confidence} cloud API C2: {method} https://{host}{path[:80]}. "
            f"Service: {profile['name']}. "
            + ' '.join(signals)
        )

        title_map = {
            'DRAFT_EMAIL_C2':    f"Draft Email C2 via {profile['name']} (APT29/HAFNIUM technique)",
            'GITHUB_GIST_C2':    'GitHub Gist C2 Channel',
            'DISCORD_WEBHOOK_C2':'Discord Webhook C2 Channel',
            'SLACK_OUTBOUND_C2': 'Slack Message C2 / Exfiltration',
            'ONEDRIVE_FILE_C2':  'OneDrive Task-Queue C2',
            'TEAMS_CHANNEL_C2':  'Microsoft Teams C2 Channel',
        }
        title = title_map.get(finding_type, f'{profile["name"]} {finding_type.replace("_"," ")}')
        if confidence == 'CONFIRMED':
            title += f' — CONFIRMED (eBPF: {process_name})'

        return CloudC2Finding(
            finding_type = f'CLOUD_C2_{finding_type}',
            severity     = severity,
            src_ip       = src_ip,
            host         = host,
            path         = path,
            method       = method,
            title        = title,
            description  = desc,
            evidence = {
                'host':         host,
                'path':         path,
                'method':       method,
                'user_agent':   ua[:100],
                'process':      process_name or '(unknown — eBPF not available)',
                'service':      profile['name'],
                'finding_type': finding_type,
                'confidence':   confidence,
                'signals':      signals,
            },
            technique  = profile['mitre'],
            notes      = signals + [
                f'Confidence: {confidence}',
                f'Path pattern: {path_prefix}',
                f'MITRE: {profile["mitre"]}',
            ],
            sigma_rule = SIGMA_CLOUD_C2,
            timestamp  = ts,
        )

    def _match_profile(self, host: str) -> Optional[dict]:
        """Return the cloud profile matching this hostname, or None."""
        for profile in CLOUD_PROFILES:
            for pattern in profile['hosts']:
                if fnmatch.fnmatch(host, pattern.lower()):
                    return profile
        return None
