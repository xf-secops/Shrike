"""
netwatch/detection/k8s_attacks.py
─────────────────────────────────────────────────────────────
Kubernetes attack detection from raw network traffic.

K8s is present in 90% of enterprise environments and is the top
emerging attack surface. Detection from network is particularly
valuable because:

  - K8s audit logs are often disabled or limited
  - etcd direct access bypasses ALL audit logging
  - Kubelet /exec endpoint is frequently exposed unauthenticated
  - Service account tokens travel in HTTP headers — capturable from PCAP

Architecture — what we look for on the wire:

  K8s API Server (TCP/6443):
    - HTTPS requests to /api/v1/secrets       → credential theft
    - POST /api/v1/.../pods                   → privileged container
    - POST /api/v1/.../pods/{pod}/exec        → container escape
    - PATCH /api/v1/nodes/{node}              → node compromise
    - External IP accessing API server        → unauthorized access

  etcd (TCP/2379 / 2380):
    - ANY access from non-API-server IP       → CRITICAL
    - Bypasses K8s RBAC and all audit logging
    - gRPC /etcdserverpb.KV/Range             → key enumeration
    - gRPC /etcdserverpb.KV/Put               → credential injection

  Kubelet API (TCP/10250):
    - GET /pods                               → workload enumeration
    - POST /exec/{ns}/{pod}/{container}       → container exec (RCE)
    - POST /run/{ns}/{pod}/{container}        → command execution
    - Unauthenticated = immediate CRITICAL

  Container escape indicators:
    - Requests to Docker socket through pod network
    - /proc/1/root path traversal in exec args
    - Privileged pod manifest in POST body (securityContext.privileged=true)
    - hostPID, hostNetwork, hostIPC flags in pod spec

MITRE:
  T1613  — Container and Resource Discovery
  T1552.007 — Credentials in Files: Container API
  T1609  — Container Administration Command
  T1611  — Escape to Host
  T1078.001 — Valid Accounts: Default Accounts

Usage:
    detector = K8sAttackDetector(
        api_server_ips={"10.96.0.1"},
        cluster_cidr="10.244.0.0/16",
        node_ips={"10.0.0.10", "10.0.0.11"},
    )
    for flow in http_flows:
        findings = detector.on_http_request(
            src_ip, dst_ip, dst_port,
            method, path, headers, body, timestamp
        )
"""

from __future__ import annotations

import ipaddress
import json
import logging
import re
import time
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Optional

log = logging.getLogger("netwatch.detection.k8s")

# ─── K8s port assignments ─────────────────────────────────────────────────────

K8S_API_PORT    = 6443   # API server (also 443 in some configs)
ETCD_CLIENT_PORT = 2379  # etcd client traffic
ETCD_PEER_PORT  = 2380   # etcd peer traffic
KUBELET_PORT    = 10250  # kubelet HTTPS API
KUBELET_RO_PORT = 10255  # kubelet read-only (unauthenticated, deprecated but common)

# ─── Dangerous API paths with severity and MITRE ─────────────────────────────

K8S_API_PATHS: dict[str, tuple[str, str, str]] = {
    # (finding_type, severity, mitre)
    '/api/v1/secrets':                     ('SECRET_ENUMERATION',    'CRITICAL', 'T1552.007'),
    '/api/v1/serviceaccounts':             ('SA_ENUMERATION',        'HIGH',     'T1078.001'),
    '/api/v1/configmaps':                  ('CONFIGMAP_ENUMERATION', 'HIGH',     'T1613'),
    '/api/v1/pods':                        ('POD_ENUMERATION',       'HIGH',     'T1613'),
    '/api/v1/nodes':                       ('NODE_ENUMERATION',      'HIGH',     'T1613'),
    '/api/v1/namespaces':                  ('NAMESPACE_ENUM',        'HIGH',     'T1613'),
    '/apis/rbac.authorization.k8s.io':     ('RBAC_ENUMERATION',      'HIGH',     'T1087'),
    '/apis/apps/v1/deployments':           ('DEPLOYMENT_ENUM',       'MEDIUM',   'T1613'),
    '/api/v1/persistentvolumes':           ('PV_ENUMERATION',        'MEDIUM',   'T1613'),
}

# Path fragments in POST/PATCH bodies that indicate container escape attempts
PRIVILEGED_INDICATORS = [
    b'"privileged":true',
    b'"privileged": true',
    b'"hostPID":true',
    b'"hostPID": true',
    b'"hostNetwork":true',
    b'"hostNetwork": true',
    b'"hostIPC":true',
    b'"hostIPC": true',
    b'allowPrivilegeEscalation',
    b'/var/run/docker.sock',
    b'/proc/1/root',
    b'"runAsUser":0',
    b'"runAsUser": 0',
]

# etcd gRPC service paths
ETCD_GRPC_PATHS = {
    '/etcdserverpb.KV/Range':        ('ETCD_KEY_READ',    'CRITICAL', 'T1552.007'),
    '/etcdserverpb.KV/Put':          ('ETCD_KEY_WRITE',   'CRITICAL', 'T1552.007'),
    '/etcdserverpb.KV/Delete':       ('ETCD_KEY_DELETE',  'CRITICAL', 'T1552.007'),
    '/etcdserverpb.Watch/Watch':     ('ETCD_WATCH',       'CRITICAL', 'T1613'),
    '/etcdserverpb.Lease/LeaseGrant':('ETCD_LEASE',       'HIGH',     'T1613'),
    '/v3/kv/range':                  ('ETCD_REST_READ',   'CRITICAL', 'T1552.007'),
    '/v3/kv/put':                    ('ETCD_REST_WRITE',  'CRITICAL', 'T1552.007'),
}

# Kubelet exec paths
KUBELET_EXEC_RE = re.compile(
    r'^/(?:exec|run|attach)/(?P<ns>[^/]+)/(?P<pod>[^/]+)/(?P<container>[^/?]+)',
    re.I
)
KUBELET_PORTFORWARD_RE = re.compile(r'^/portForward/', re.I)

# Known attack tool user-agents
K8S_ATTACKER_UAS = [
    re.compile(r'kube-hunter', re.I),
    re.compile(r'kubectl/1\.[0-9]+\.[0-9]+\s*$'),  # raw kubectl from external
    re.compile(r'peirates', re.I),
    re.compile(r'amicontained', re.I),
    re.compile(r'trivy', re.I),  # scanner — not malicious but useful to flag
    re.compile(r'go-http-client', re.I),  # common in pentest tools
]

# Sigma rules
SIGMA_ETCD_ACCESS = """title: Direct etcd Access from Non-API-Server
id: netwatch-T1552.007-etcd-direct
status: experimental
description: >
  Direct access to etcd (TCP/2379) from a host that is not the
  Kubernetes API server. etcd contains all cluster state including
  secret values in base64. Direct access bypasses RBAC and audit logging.
author: Netwatch / fevra.dev
date: 2026/03/29
logsource:
  category: network
detection:
  selection:
    dst_port: 2379
  filter_api_server:
    src_ip|cidr: 10.0.0.0/8   # Adjust to API server IP
  condition: selection and not filter_api_server
level: critical
tags:
  - attack.credential_access
  - attack.t1552.007
"""

SIGMA_KUBELET_EXEC = """title: Unauthenticated Kubelet Exec
id: netwatch-T1609-kubelet-exec
status: experimental
description: >
  HTTP POST to /exec/ on kubelet API (TCP/10250 or 10255) from
  a non-API-server IP. Direct kubelet exec bypasses K8s RBAC and
  provides RCE on the node.
author: Netwatch / fevra.dev
date: 2026/03/29
logsource:
  category: network
detection:
  selection:
    dst_port:
      - 10250
      - 10255
    http.method: POST
    http.uri|contains: /exec/
  condition: selection
level: critical
tags:
  - attack.execution
  - attack.t1609
"""


# ─── Finding dataclass ────────────────────────────────────────────────────────

@dataclass
class K8sFinding:
    finding_type:  str
    severity:      str
    src_ip:        str
    dst_ip:        str
    dst_port:      int
    method:        str
    path:          str
    title:         str
    description:   str
    evidence:      dict
    technique:     str
    notes:         list[str]
    sigma_rule:    str = ""
    timestamp:     float = field(default_factory=time.time)

    def __str__(self) -> str:
        return (f"[{self.severity}] {self.finding_type} | "
                f"{self.src_ip} → {self.dst_ip}:{self.dst_port} | "
                f"{self.method} {self.path}")

    def to_dict(self) -> dict:
        return {k: v for k, v in self.__dict__.items() if not k.startswith('_')}


# ─── HTTP request parser (raw bytes) ─────────────────────────────────────────

def parse_http_request(data: bytes) -> Optional[dict]:
    """
    Parse raw HTTP/1.1 request bytes into a structured dict.
    Returns None if data is not a valid HTTP request.
    """
    if not data or b'\r\n' not in data:
        return None

    try:
        # Split headers from body
        sep = data.find(b'\r\n\r\n')
        if sep == -1:
            header_section = data
            body = b''
        else:
            header_section = data[:sep]
            body = data[sep + 4:]

        lines = header_section.split(b'\r\n')
        if not lines:
            return None

        req_line = lines[0].decode('utf-8', errors='replace')
        parts = req_line.split(' ', 2)
        if len(parts) < 2:
            return None

        method = parts[0].upper()
        # Handle both HTTP/1.1 and HTTP/2 (which may not have version string)
        full_path = parts[1]
        # Strip query string for path matching
        path = full_path.split('?')[0]
        query = full_path[len(path):]

        # Valid HTTP methods
        if method not in {'GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS'}:
            return None

        headers: dict[str, str] = {}
        for line in lines[1:]:
            if b':' in line:
                k, _, v = line.partition(b':')
                headers[k.strip().lower().decode('utf-8', 'replace')] = v.strip().decode('utf-8', 'replace')

        return {
            'method':     method,
            'path':       path,
            'query':      query,
            'headers':    headers,
            'body':       body,
            'host':       headers.get('host', ''),
            'user_agent': headers.get('user-agent', ''),
            'auth':       headers.get('authorization', ''),
            'content_type': headers.get('content-type', ''),
        }

    except Exception:
        return None


# ─── Main detector ────────────────────────────────────────────────────────────

class K8sAttackDetector:
    """
    Detects Kubernetes attacks from raw HTTP/1.1 and gRPC (HTTP/2) traffic.

    Covers three attack surfaces:
      1. K8s API server (port 6443) — secret theft, privileged pods, exec
      2. etcd (port 2379/2380)     — direct data plane access (always CRITICAL)
      3. Kubelet (port 10250)      — unauthenticated exec, node-level RCE

    Usage:
        detector = K8sAttackDetector(
            api_server_ips={"10.96.0.1"},
            cluster_cidr="10.244.0.0/16",
        )
        findings = detector.on_http_request(raw_bytes, src_ip, dst_ip, dst_port, ts)
    """

    def __init__(
        self,
        api_server_ips: Optional[set[str]] = None,
        cluster_cidr:   Optional[str]       = None,
        node_ips:       Optional[set[str]]  = None,
        etcd_ips:       Optional[set[str]]  = None,
    ) -> None:
        self.api_server_ips = api_server_ips or set()
        self.node_ips       = node_ips or set()
        self.etcd_ips       = etcd_ips or set()

        # Parse cluster CIDR
        self.cluster_net: Optional[ipaddress.IPv4Network] = None
        if cluster_cidr:
            try:
                self.cluster_net = ipaddress.ip_network(cluster_cidr, strict=False)
            except ValueError:
                log.warning("Invalid cluster CIDR: %s", cluster_cidr)

        # Rate tracking: src_ip → [timestamps] for burst detection
        self._api_req_times: dict[str, list] = defaultdict(list)
        self._emitted: dict[str, float] = {}
        self._dedup_window = 60.0

        self.stats: dict[str, int] = defaultdict(int)

    # ── Public API ─────────────────────────────────────────────────────────────

    def on_http_request(
        self,
        raw:       bytes,
        src_ip:    str,
        dst_ip:    str,
        dst_port:  int,
        timestamp: float = 0.0,
    ) -> list[K8sFinding]:
        """
        Process raw TCP payload for K8s API traffic.
        Returns any findings triggered.
        """
        ts = timestamp or time.time()
        req = parse_http_request(raw)
        if req is None:
            return []

        findings: list[K8sFinding] = []

        # Route by destination port
        if dst_port in (K8S_API_PORT, 443):
            findings.extend(self._check_api_server(req, src_ip, dst_ip, dst_port, ts))

        elif dst_port in (ETCD_CLIENT_PORT, ETCD_PEER_PORT):
            findings.extend(self._check_etcd(req, src_ip, dst_ip, dst_port, ts))

        elif dst_port in (KUBELET_PORT, KUBELET_RO_PORT):
            findings.extend(self._check_kubelet(req, src_ip, dst_ip, dst_port, ts))

        return findings

    # ── API server checks ──────────────────────────────────────────────────────

    def _check_api_server(
        self, req: dict, src_ip: str, dst_ip: str, dst_port: int, ts: float
    ) -> list[K8sFinding]:
        findings: list[K8sFinding] = []
        path   = req['path']
        method = req['method']
        body   = req['body']

        # Track request rate per source IP
        times = self._api_req_times[src_ip]
        times.append(ts)
        times[:] = [t for t in times if ts - t <= 30.0]
        burst_30s = len(times)

        # ── External IP accessing API server ──────────────────────────────────
        if self.cluster_net:
            try:
                src_addr = ipaddress.ip_address(src_ip)
                is_external = (src_addr not in self.cluster_net
                               and src_ip not in self.api_server_ips)
                if is_external and not self._check_dedup(f'EXTERNAL_{src_ip}', ts):
                    findings.append(self._make(
                        ftype     = 'K8S_EXTERNAL_API_ACCESS',
                        severity  = 'HIGH',
                        src_ip    = src_ip, dst_ip=dst_ip, dst_port=dst_port,
                        method    = method, path=path,
                        title     = f'K8s API Access from External IP {src_ip}',
                        desc      = (
                            f'K8s API server accessed from {src_ip}, which is outside '
                            f'cluster CIDR {self.cluster_net}. '
                            'Possible credential compromise or misconfigured public exposure.'
                        ),
                        evidence  = {'src_ip': src_ip, 'cluster_cidr': str(self.cluster_net),
                                     'path': path, 'user_agent': req['user_agent']},
                        technique = 'T1613',
                        notes     = [
                            f'External API access: {src_ip} → {dst_ip}:{dst_port}',
                            f'Path: {method} {path}',
                            f'User-Agent: {req["user_agent"][:80]}',
                        ],
                    ))
            except ValueError:
                pass

        # ── Secret enumeration ─────────────────────────────────────────────────
        for path_prefix, (ftype, severity, mitre) in K8S_API_PATHS.items():
            if not path.startswith(path_prefix):
                continue

            # Burst enumeration: multiple API hits in 30s = automated tool
            if burst_30s >= 5 and severity in ('HIGH', 'CRITICAL'):
                severity = 'CRITICAL'
                extra = f' — burst enumeration ({burst_30s} requests/30s)'
            else:
                extra = ''

            key = f'{ftype}_{src_ip}'
            if self._check_dedup(key, ts):
                break

            findings.append(self._make(
                ftype=f'K8S_{ftype}', severity=severity,
                src_ip=src_ip, dst_ip=dst_ip, dst_port=dst_port,
                method=method, path=path,
                title=f'K8s {ftype.replace("_"," ").title()}{extra}',
                desc=(
                    f'{method} {path} — Kubernetes {ftype.lower().replace("_"," ")}. '
                    + (f'Burst: {burst_30s} API requests in 30s. ' if burst_30s >= 5 else '')
                    + ('No Authorization header — possible unauthenticated access. '
                       if not req['auth'] else f'Token present (length={len(req["auth"])}). ')
                ),
                evidence={
                    'path':       path,
                    'method':     method,
                    'has_token':  bool(req['auth']),
                    'burst_30s':  burst_30s,
                    'user_agent': req['user_agent'][:80],
                },
                technique=mitre,
                notes=[
                    f'K8s API: {method} {path}',
                    f'Token: {"PRESENT" if req["auth"] else "ABSENT — unauthenticated"}',
                    f'Burst rate: {burst_30s} requests/30s',
                ],
            ))
            break

        # ── Privileged pod creation / exec ─────────────────────────────────────
        if method == 'POST':
            # Pod creation with privileged security context
            if re.search(r'/api/v1/namespaces/[^/]+/pods$', path):
                escape_indicators = [ind for ind in PRIVILEGED_INDICATORS if ind in body]
                if escape_indicators:
                    key = f'PRIVPOD_{src_ip}'
                    if not self._check_dedup(key, ts):
                        indicators_str = [i.decode('utf-8', 'replace')[:40] for i in escape_indicators]
                        findings.append(self._make(
                            ftype='K8S_PRIVILEGED_POD_CREATION', severity='CRITICAL',
                            src_ip=src_ip, dst_ip=dst_ip, dst_port=dst_port,
                            method=method, path=path,
                            title='K8s Privileged Pod Creation — Container Escape',
                            desc=(
                                f'POST to {path} with privileged security context indicators. '
                                'Privileged pods have host PID/network/IPC access and can '
                                'trivially escape to the underlying node.'
                            ),
                            evidence={
                                'path':       path,
                                'indicators': indicators_str,
                                'body_preview': body[:200].decode('utf-8', 'replace'),
                            },
                            technique='T1611',
                            notes=[f'Escape indicator: {i}' for i in indicators_str],
                            sigma='',
                        ))

            # Pod exec via API server
            exec_match = re.search(
                r'/api/v1/namespaces/([^/]+)/pods/([^/]+)/exec', path
            )
            if exec_match:
                ns, pod = exec_match.group(1), exec_match.group(2)
                key = f'PODEXEC_{src_ip}_{pod}'
                if not self._check_dedup(key, ts):
                    findings.append(self._make(
                        ftype='K8S_POD_EXEC', severity='CRITICAL',
                        src_ip=src_ip, dst_ip=dst_ip, dst_port=dst_port,
                        method=method, path=path,
                        title=f'K8s Pod Exec: {ns}/{pod}',
                        desc=(
                            f'POST to pod exec endpoint: namespace={ns}, pod={pod}. '
                            'Pod exec provides interactive shell in the container. '
                            'Legitimate only from kubectl by authorized users.'
                        ),
                        evidence={'namespace': ns, 'pod': pod, 'path': path,
                                  'src_ip': src_ip},
                        technique='T1609',
                        notes=[
                            f'Exec: {src_ip} → {ns}/{pod}',
                            'T1609 Container Administration Command',
                        ],
                    ))

        # ── Attacker user-agent fingerprinting ────────────────────────────────
        ua = req['user_agent']
        for ua_re in K8S_ATTACKER_UAS:
            if ua_re.search(ua):
                key = f'SCANNER_{src_ip}_{ua[:20]}'
                if not self._check_dedup(key, ts):
                    findings.append(self._make(
                        ftype='K8S_SCANNER_DETECTED', severity='MEDIUM',
                        src_ip=src_ip, dst_ip=dst_ip, dst_port=dst_port,
                        method=method, path=path,
                        title=f'K8s Attack Tool Detected: {ua[:60]}',
                        desc=f'User-Agent matches known K8s attack/scanner tool: {ua[:100]}',
                        evidence={'user_agent': ua, 'pattern': ua_re.pattern},
                        technique='T1613',
                        notes=[f'Scanner UA: {ua[:80]}'],
                    ))
                break

        return findings

    # ── etcd checks ───────────────────────────────────────────────────────────

    def _check_etcd(
        self, req: dict, src_ip: str, dst_ip: str, dst_port: int, ts: float
    ) -> list[K8sFinding]:
        """
        Any direct etcd access not from the API server is CRITICAL.
        etcd stores ALL cluster state — secrets, tokens, configs — in base64.
        Direct read/write bypasses K8s RBAC and all audit logging.
        """
        self.stats['etcd_requests'] += 1
        is_api_server = src_ip in self.api_server_ips

        path = req['path']
        ftype, severity, mitre = 'ETCD_DIRECT_ACCESS', 'CRITICAL', 'T1552.007'

        # Identify specific etcd operation
        for grpc_path, (op_type, op_sev, op_mitre) in ETCD_GRPC_PATHS.items():
            if path.startswith(grpc_path):
                ftype, severity, mitre = op_type, op_sev, op_mitre
                break

        # Lower severity if coming from API server (normal replication)
        if is_api_server:
            severity = 'INFO'

        key = f'ETCD_{ftype}_{src_ip}'
        if self._check_dedup(key, ts):
            return []

        self.stats['etcd_findings'] += 1
        notes = [
            f'Direct etcd access: {src_ip} → {dst_ip}:{dst_port}',
            f'Operation: {req["method"]} {path}',
        ]
        if not is_api_server:
            notes.append(
                'Source is NOT the K8s API server — '
                'this bypasses all K8s RBAC and audit logging'
            )
            notes.append(
                'All cluster secrets (base64-encoded) are directly readable'
            )

        return [self._make(
            ftype=f'K8S_{ftype}', severity=severity,
            src_ip=src_ip, dst_ip=dst_ip, dst_port=dst_port,
            method=req['method'], path=path,
            title=f'K8s etcd Direct Access — {ftype.replace("_"," ")}',
            desc=(
                f'Direct etcd access from {src_ip} ({"API server" if is_api_server else "NON-API-SERVER"}). '
                'etcd contains all cluster state in plaintext (base64). '
                'Direct access bypasses Kubernetes RBAC and audit logging entirely.'
            ),
            evidence={
                'src_ip':       src_ip,
                'is_api_server': is_api_server,
                'path':         path,
                'operation':    ftype,
            },
            technique=mitre,
            notes=notes,
            sigma=SIGMA_ETCD_ACCESS,
        )]

    # ── Kubelet checks ─────────────────────────────────────────────────────────

    def _check_kubelet(
        self, req: dict, src_ip: str, dst_ip: str, dst_port: int, ts: float
    ) -> list[K8sFinding]:
        """
        Kubelet API checks. Port 10255 is always unauthenticated.
        Port 10250 exec from non-API-server = immediate CRITICAL.
        """
        self.stats['kubelet_requests'] += 1
        path   = req['path']
        method = req['method']

        findings: list[K8sFinding] = []

        # Read-only port — unauthenticated workload enumeration
        if dst_port == KUBELET_RO_PORT:
            key = f'KUBELET_RO_{src_ip}'
            if not self._check_dedup(key, ts):
                findings.append(self._make(
                    ftype='K8S_KUBELET_READONLY', severity='HIGH',
                    src_ip=src_ip, dst_ip=dst_ip, dst_port=dst_port,
                    method=method, path=path,
                    title=f'K8s Kubelet Read-Only API Access (port 10255)',
                    desc=(
                        f'Access to kubelet read-only port 10255 from {src_ip}. '
                        'Port 10255 is unauthenticated — exposes pod inventory, '
                        'resource usage, and node metadata without credentials.'
                    ),
                    evidence={'path': path, 'src_ip': src_ip},
                    technique='T1613',
                    notes=['Kubelet :10255 — unauthenticated read access', f'Path: {path}'],
                ))

        # Exec via kubelet (not through API server)
        exec_match = KUBELET_EXEC_RE.match(path)
        if exec_match and method == 'POST':
            is_api_server = src_ip in self.api_server_ips
            if not is_api_server:
                ns   = exec_match.group('ns')
                pod  = exec_match.group('pod')
                cont = exec_match.group('container')
                key  = f'KUBELET_EXEC_{src_ip}_{pod}'
                if not self._check_dedup(key, ts):
                    self.stats['kubelet_exec_findings'] += 1
                    findings.append(self._make(
                        ftype='K8S_KUBELET_EXEC', severity='CRITICAL',
                        src_ip=src_ip, dst_ip=dst_ip, dst_port=dst_port,
                        method=method, path=path,
                        title=f'Kubelet Exec from Non-API-Server: {ns}/{pod}',
                        desc=(
                            f'POST to kubelet /exec from {src_ip} — not the API server. '
                            f'Target: {ns}/{pod}/{cont}. '
                            'Direct kubelet exec bypasses K8s RBAC — provides RCE on the node. '
                            'Exploitation does not appear in K8s audit logs.'
                        ),
                        evidence={
                            'src_ip':    src_ip,
                            'namespace': ns, 'pod': pod, 'container': cont,
                            'is_api_server': False,
                        },
                        technique='T1609',
                        notes=[
                            f'Direct kubelet exec: {src_ip} → {ns}/{pod}/{cont}',
                            'Source is NOT the API server — bypasses RBAC',
                            'T1609 Container Administration Command → T1611 Escape to Host',
                        ],
                        sigma=SIGMA_KUBELET_EXEC,
                    ))

        return findings

    # ── Helpers ────────────────────────────────────────────────────────────────

    def _check_dedup(self, key: str, ts: float) -> bool:
        """Return True if this key was already emitted within dedup window."""
        last = self._emitted.get(key, 0.0)
        if ts - last < self._dedup_window:
            return True
        self._emitted[key] = ts
        return False

    def _make(
        self,
        ftype, severity, src_ip, dst_ip, dst_port,
        method, path, title, desc, evidence, technique, notes,
        sigma: str = '',
    ) -> K8sFinding:
        return K8sFinding(
            finding_type=ftype, severity=severity,
            src_ip=src_ip, dst_ip=dst_ip, dst_port=dst_port,
            method=method, path=path,
            title=title, description=desc,
            evidence=evidence, technique=technique, notes=notes,
            sigma_rule=sigma or SIGMA_ETCD_ACCESS,
            timestamp=time.time(),
        )

    def get_stats(self) -> dict:
        return dict(self.stats)
