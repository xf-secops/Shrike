"""
netwatch/core/zeek_ingester.py + netwatch/mitre/navigator.py
─────────────────────────────────────────────────────────────
Two Sprint 10 deliverables in one file:

S10-1: Zeek Log Ingestion
  Parses Zeek JSON/TSV logs (conn.log, dns.log, http.log, ssl.log,
  kerberos.log, files.log) into normalized dicts for Netwatch detectors.
  CLI: netwatch analyze --zeek /path/to/zeek-logs/

S10-4: MITRE ATT&CK Navigator JSON Export
  Generates an ATT&CK Navigator layer (v4.5 format) from Netwatch findings.
  Each detected technique gets a score (CRITICAL=4, HIGH=3, MEDIUM=2, LOW=1)
  and a color gradient.
  CLI: netwatch navigator -f capture.pcap -o navigator.json
"""

from __future__ import annotations

import json
import logging
import os
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

log = logging.getLogger("netwatch.zeek_navigator")


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# S10-1: Zeek Log Ingester
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

# Zeek log field maps for JSON format
ZEEK_CONN_FIELDS = [
    'ts', 'uid', 'id.orig_h', 'id.orig_p', 'id.resp_h', 'id.resp_p',
    'proto', 'service', 'duration', 'orig_bytes', 'resp_bytes',
    'conn_state', 'orig_pkts', 'resp_pkts', 'orig_ip_bytes', 'resp_ip_bytes',
    'tunnel_parents',
]

ZEEK_DNS_FIELDS = [
    'ts', 'uid', 'id.orig_h', 'id.orig_p', 'id.resp_h', 'id.resp_p',
    'proto', 'trans_id', 'rtt', 'query', 'qclass', 'qtype', 'rcode',
    'answers', 'TTLs', 'rejected',
]

ZEEK_HTTP_FIELDS = [
    'ts', 'uid', 'id.orig_h', 'id.orig_p', 'id.resp_h', 'id.resp_p',
    'trans_depth', 'method', 'host', 'uri', 'referrer', 'version',
    'user_agent', 'request_body_len', 'response_body_len', 'status_code',
    'status_msg', 'resp_mime_types',
]

ZEEK_SSL_FIELDS = [
    'ts', 'uid', 'id.orig_h', 'id.orig_p', 'id.resp_h', 'id.resp_p',
    'version', 'cipher', 'curve', 'server_name', 'resumed',
    'established', 'cert_chain_fuids', 'client_cert_chain_fuids',
    'subject', 'issuer', 'client_subject', 'client_issuer',
    'validation_status',
]

ZEEK_KRB_FIELDS = [
    'ts', 'uid', 'id.orig_h', 'id.orig_p', 'id.resp_h', 'id.resp_p',
    'request_type', 'client', 'service', 'success', 'error_msg',
    'from', 'till', 'cipher', 'forwardable', 'renewable',
]

ZEEK_FILES_FIELDS = [
    'ts', 'fuid', 'tx_hosts', 'rx_hosts', 'conn_uids', 'source',
    'depth', 'analyzers', 'mime_type', 'filename', 'duration',
    'local_orig', 'is_orig', 'seen_bytes', 'total_bytes',
    'missing_bytes', 'overflow_bytes', 'timedout', 'md5', 'sha1', 'sha256',
]


@dataclass
class ZeekFlow:
    """Normalized flow record from Zeek conn.log."""
    ts:          float
    uid:         str
    src_ip:      str
    src_port:    int
    dst_ip:      str
    dst_port:    int
    proto:       str
    service:     str
    duration:    float
    bytes_sent:  int
    bytes_recv:  int
    pkts_sent:   int
    pkts_recv:   int
    conn_state:  str
    raw:         dict = field(default_factory=dict, repr=False)


@dataclass
class ZeekDNS:
    """DNS record from Zeek dns.log."""
    ts:       float
    src_ip:   str
    dst_ip:   str
    query:    str
    qtype:    str
    answers:  list[str]
    ttls:     list[float]
    rcode:    str
    raw:      dict = field(default_factory=dict, repr=False)


@dataclass
class ZeekHTTP:
    """HTTP record from Zeek http.log."""
    ts:           float
    src_ip:       str
    dst_ip:       str
    dst_port:     int
    method:       str
    host:         str
    uri:          str
    user_agent:   str
    status_code:  int
    req_body_len: int
    resp_body_len: int
    mime_types:   list[str]
    raw:          dict = field(default_factory=dict, repr=False)


@dataclass
class ZeekSSL:
    """TLS/SSL record from Zeek ssl.log."""
    ts:           float
    src_ip:       str
    dst_ip:       str
    dst_port:     int
    version:      str
    cipher:       str
    sni:          str
    subject:      str
    issuer:       str
    client_subject: str
    client_issuer:  str
    established:  bool
    raw:          dict = field(default_factory=dict, repr=False)


@dataclass
class ZeekKerberos:
    """Kerberos record from Zeek kerberos.log."""
    ts:           float
    src_ip:       str
    dst_ip:       str
    request_type: str    # 'AS' or 'TGS'
    client:       str
    service:      str
    success:      bool
    error:        str
    till:         str
    cipher:       str
    raw:          dict = field(default_factory=dict, repr=False)


class ZeekIngester:
    """
    Parses Zeek log files (JSON or TSV format) into Netwatch normalized records.

    Supports:
      conn.log     → ZeekFlow objects
      dns.log      → ZeekDNS objects
      http.log     → ZeekHTTP objects
      ssl.log      → ZeekSSL objects
      kerberos.log → ZeekKerberos objects

    Usage:
        ingester = ZeekIngester('/path/to/zeek-logs/')
        flows    = ingester.load_conn()
        dns_recs = ingester.load_dns()
        http_recs = ingester.load_http()
        krb_recs = ingester.load_kerberos()

        # Feed directly to detectors
        for flow in flows:
            findings = k8s_detector.on_http_request(...)
    """

    def __init__(self, log_dir: str) -> None:
        self.log_dir = Path(log_dir)

    def load_conn(self) -> list[ZeekFlow]:
        records = self._load_file('conn.log')
        flows: list[ZeekFlow] = []
        for r in records:
            try:
                flows.append(ZeekFlow(
                    ts         = float(r.get('ts', 0)),
                    uid        = r.get('uid', ''),
                    src_ip     = r.get('id.orig_h', ''),
                    src_port   = int(r.get('id.orig_p', 0)),
                    dst_ip     = r.get('id.resp_h', ''),
                    dst_port   = int(r.get('id.resp_p', 0)),
                    proto      = r.get('proto', ''),
                    service    = r.get('service', ''),
                    duration   = float(r.get('duration', 0) or 0),
                    bytes_sent = int(r.get('orig_bytes', 0) or 0),
                    bytes_recv = int(r.get('resp_bytes', 0) or 0),
                    pkts_sent  = int(r.get('orig_pkts', 0) or 0),
                    pkts_recv  = int(r.get('resp_pkts', 0) or 0),
                    conn_state = r.get('conn_state', ''),
                    raw        = r,
                ))
            except (ValueError, TypeError):
                continue
        log.info("Zeek conn.log: %d flows loaded from %s", len(flows), self.log_dir)
        return flows

    def load_dns(self) -> list[ZeekDNS]:
        records = self._load_file('dns.log')
        dns: list[ZeekDNS] = []
        for r in records:
            try:
                answers = r.get('answers', []) or []
                if isinstance(answers, str):
                    answers = [a.strip() for a in answers.split(',')]
                ttls = r.get('TTLs', []) or []
                if isinstance(ttls, str):
                    try:
                        ttls = [float(t) for t in ttls.split(',')]
                    except ValueError:
                        ttls = []
                dns.append(ZeekDNS(
                    ts      = float(r.get('ts', 0)),
                    src_ip  = r.get('id.orig_h', ''),
                    dst_ip  = r.get('id.resp_h', ''),
                    query   = r.get('query', ''),
                    qtype   = r.get('qtype', ''),
                    answers = answers,
                    ttls    = ttls,
                    rcode   = r.get('rcode', ''),
                    raw     = r,
                ))
            except (ValueError, TypeError):
                continue
        log.info("Zeek dns.log: %d records loaded", len(dns))
        return dns

    def load_http(self) -> list[ZeekHTTP]:
        records = self._load_file('http.log')
        http: list[ZeekHTTP] = []
        for r in records:
            try:
                mimes = r.get('resp_mime_types', []) or []
                if isinstance(mimes, str):
                    mimes = [m.strip() for m in mimes.split(',')]
                http.append(ZeekHTTP(
                    ts            = float(r.get('ts', 0)),
                    src_ip        = r.get('id.orig_h', ''),
                    dst_ip        = r.get('id.resp_h', ''),
                    dst_port      = int(r.get('id.resp_p', 80)),
                    method        = r.get('method', ''),
                    host          = r.get('host', ''),
                    uri           = r.get('uri', ''),
                    user_agent    = r.get('user_agent', ''),
                    status_code   = int(r.get('status_code', 0) or 0),
                    req_body_len  = int(r.get('request_body_len', 0) or 0),
                    resp_body_len = int(r.get('response_body_len', 0) or 0),
                    mime_types    = mimes,
                    raw           = r,
                ))
            except (ValueError, TypeError):
                continue
        log.info("Zeek http.log: %d records loaded", len(http))
        return http

    def load_ssl(self) -> list[ZeekSSL]:
        records = self._load_file('ssl.log')
        ssl_recs: list[ZeekSSL] = []
        for r in records:
            try:
                ssl_recs.append(ZeekSSL(
                    ts             = float(r.get('ts', 0)),
                    src_ip         = r.get('id.orig_h', ''),
                    dst_ip         = r.get('id.resp_h', ''),
                    dst_port       = int(r.get('id.resp_p', 443)),
                    version        = r.get('version', ''),
                    cipher         = r.get('cipher', ''),
                    sni            = r.get('server_name', ''),
                    subject        = r.get('subject', ''),
                    issuer         = r.get('issuer', ''),
                    client_subject = r.get('client_subject', ''),
                    client_issuer  = r.get('client_issuer', ''),
                    established    = bool(r.get('established', False)),
                    raw            = r,
                ))
            except (ValueError, TypeError):
                continue
        log.info("Zeek ssl.log: %d records loaded", len(ssl_recs))
        return ssl_recs

    def load_kerberos(self) -> list[ZeekKerberos]:
        records = self._load_file('kerberos.log')
        krb: list[ZeekKerberos] = []
        for r in records:
            try:
                krb.append(ZeekKerberos(
                    ts           = float(r.get('ts', 0)),
                    src_ip       = r.get('id.orig_h', ''),
                    dst_ip       = r.get('id.resp_h', ''),
                    request_type = r.get('request_type', ''),
                    client       = r.get('client', ''),
                    service      = r.get('service', ''),
                    success      = bool(r.get('success', False)),
                    error        = r.get('error_msg', ''),
                    till         = r.get('till', ''),
                    cipher       = r.get('cipher', ''),
                    raw          = r,
                ))
            except (ValueError, TypeError):
                continue
        log.info("Zeek kerberos.log: %d records loaded", len(krb))
        return krb

    def _load_file(self, filename: str) -> list[dict]:
        """Load a Zeek log file in JSON or TSV format."""
        path = self.log_dir / filename
        if not path.exists():
            # Try .gz variant
            gz_path = self.log_dir / (filename + '.gz')
            if gz_path.exists():
                import gzip
                opener = gzip.open
                path   = gz_path
            else:
                log.debug("Zeek log not found: %s", path)
                return []
        else:
            opener = open  # type: ignore

        records: list[dict] = []
        try:
            with opener(path, 'rt', errors='replace') as f:  # type: ignore
                first_line = f.readline().strip()
                f.seek(0)

                if first_line.startswith('{'):
                    # JSON format (one JSON object per line)
                    for line in f:
                        line = line.strip()
                        if line and not line.startswith('#'):
                            try:
                                records.append(json.loads(line))
                            except json.JSONDecodeError:
                                pass
                else:
                    # TSV format (Zeek default)
                    headers: list[str] = []
                    for line in f:
                        line = line.rstrip('\n')
                        if line.startswith('#fields'):
                            headers = line[8:].split('\t')
                        elif line.startswith('#'):
                            continue
                        elif headers:
                            values = line.split('\t')
                            rec = dict(zip(headers, values))
                            # Handle Zeek's '-' for missing values
                            for k, v in list(rec.items()):
                                if v == '-' or v == '(empty)':
                                    rec[k] = None
                                elif v and v.startswith('[') and v.endswith(']'):
                                    # Array field
                                    try:
                                        rec[k] = json.loads(v)
                                    except json.JSONDecodeError:
                                        rec[k] = [x for x in v[1:-1].split(',') if x]
                            records.append(rec)
        except Exception as e:
            log.warning("Failed to load %s: %s", path, e)
        return records


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# S10-4: MITRE ATT&CK Navigator Export
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

NAVIGATOR_VERSION = "4.5"
ATTACK_VERSION    = "14"

# Severity → score for Navigator gradient
SEVERITY_SCORES = {
    'CRITICAL': 4,
    'HIGH':     3,
    'MEDIUM':   2,
    'LOW':      1,
    'INFO':     0,
}

# Severity → color in Navigator heat map
SEVERITY_COLORS = {
    4: '#bf1b1b',  # CRITICAL — red
    3: '#c94018',  # HIGH    — orange-red
    2: '#d4861a',  # MEDIUM  — amber
    1: '#3a6b1c',  # LOW     — green
    0: '#4a4540',  # INFO    — grey
}


class MITRENavigatorExporter:
    """
    Exports Netwatch findings as an ATT&CK Navigator layer file.

    The resulting JSON can be uploaded to https://mitre-attack.github.io/attack-navigator/
    to visualize detected techniques as a heat map.

    Usage:
        exporter = MITRENavigatorExporter()
        for finding in all_findings:
            exporter.add_finding(finding)
        layer_json = exporter.to_json()
        exporter.write('navigator.json')
    """

    def __init__(
        self,
        name:        str = "Netwatch Detection Results",
        description: str = "",
        pcap_file:   str = "",
    ) -> None:
        self.name        = name
        self.description = description or f"Generated by Netwatch from {pcap_file}"
        self.pcap_file   = pcap_file

        # technique_id → {'score': int, 'comments': [str], 'findings': int}
        self._techniques: dict[str, dict] = {}

    def add_finding(self, finding: Any) -> None:
        """
        Add a finding (any object with .mitre and .severity attributes,
        or a dict with those keys).
        """
        if isinstance(finding, dict):
            technique_id = finding.get('mitre') or finding.get('technique', '')
            severity_str = finding.get('severity', 'LOW')
            title        = finding.get('title', '')
            notes        = finding.get('notes', [])
        else:
            technique_id = getattr(finding, 'mitre', '') or getattr(finding, 'technique', '')
            severity_str = getattr(finding, 'severity', 'LOW')
            if hasattr(severity_str, 'value'):
                severity_str = severity_str.value
            title = getattr(finding, 'title', '')
            notes = getattr(finding, 'notes', [])

        if not technique_id:
            return

        # Normalize: T1558.003 is valid; some finders return just T1558
        technique_id = str(technique_id).strip().upper()
        if not technique_id.startswith('T') and not technique_id.startswith('t'):
            return

        score = SEVERITY_SCORES.get(str(severity_str).upper(), 1)

        if technique_id not in self._techniques:
            self._techniques[technique_id] = {
                'score':    score,
                'comments': [],
                'findings': 0,
            }
        else:
            # Take highest score for this technique
            self._techniques[technique_id]['score'] = max(
                self._techniques[technique_id]['score'], score
            )

        self._techniques[technique_id]['findings'] += 1
        if title:
            self._techniques[technique_id]['comments'].append(title[:120])

    def add_findings_batch(self, findings: list) -> None:
        for f in findings:
            self.add_finding(f)

    def build(self) -> dict:
        """Build the ATT&CK Navigator layer dict."""
        techniques_list = []
        for tid, data in self._techniques.items():
            score    = data['score']
            color    = SEVERITY_COLORS.get(score, '#4a4540')
            comments = '; '.join(dict.fromkeys(data['comments']))[:500]

            techniques_list.append({
                'techniqueID':     tid,
                'tactic':          '',        # Navigator auto-resolves
                'score':           score,
                'color':           color,
                'comment':         comments,
                'enabled':         True,
                'metadata':        [
                    {'name': 'findings', 'value': str(data['findings'])},
                    {'name': 'max_severity',
                     'value': {4:'CRITICAL',3:'HIGH',2:'MEDIUM',1:'LOW',0:'INFO'}.get(score,'')},
                ],
                'showSubtechniques': True,
            })

        # Sort by score descending
        techniques_list.sort(key=lambda t: -t['score'])

        return {
            'name':        self.name,
            'versions': {
                'attack':     ATTACK_VERSION,
                'navigator':  NAVIGATOR_VERSION,
                'layer':      '4.5',
            },
            'domain':      'enterprise-attack',
            'description': self.description,
            'filters': {
                'platforms': [
                    'Windows', 'macOS', 'Linux', 'Network',
                    'Containers', 'IaaS', 'SaaS',
                ],
            },
            'sorting':     3,   # 3 = sort by score descending
            'layout': {
                'layout':          'side',
                'aggregateFunction': 'max',
                'showID':          True,
                'showName':        True,
                'showAggregateScores': True,
                'countUnscored':   False,
                'expandedSubtechniques': 'annotated',
            },
            'hideDisabled': False,
            'techniques':   techniques_list,
            'gradient': {
                'colors': ['#4a4540', '#3a6b1c', '#d4861a', '#c94018', '#bf1b1b'],
                'minValue': 0,
                'maxValue': 4,
            },
            'legendItems': [
                {'label': 'CRITICAL', 'color': '#bf1b1b'},
                {'label': 'HIGH',     'color': '#c94018'},
                {'label': 'MEDIUM',   'color': '#d4861a'},
                {'label': 'LOW',      'color': '#3a6b1c'},
                {'label': 'INFO',     'color': '#4a4540'},
            ],
            'metadata': [
                {'name': 'generated_by',   'value': 'Netwatch / fevra.dev'},
                {'name': 'generated_at',   'value': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())},
                {'name': 'pcap_file',      'value': self.pcap_file},
                {'name': 'techniques_hit', 'value': str(len(self._techniques))},
            ],
            'showTacticRowBackground': True,
            'tacticRowBackground':     '#100e0b',
            'selectTechniquesAcrossTactics': True,
            'selectSubtechniquesWithParent': False,
        }

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.build(), indent=indent)

    def write(self, output_path: str) -> None:
        Path(output_path).write_text(self.to_json())
        log.info("ATT&CK Navigator layer written: %s (%d techniques)",
                 output_path, len(self._techniques))

    @property
    def technique_count(self) -> int:
        return len(self._techniques)

    @property
    def critical_count(self) -> int:
        return sum(1 for t in self._techniques.values() if t['score'] == 4)
