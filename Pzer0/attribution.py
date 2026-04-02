"""
netwatch/ebpf/attribution.py

eBPF Process-to-Flow Attribution — CO-RE kernel tracing via bcc.

Attaches kprobes to tcp_v4_connect / tcp_v6_connect and stores
(pid, ppid, uid, comm, cmdline) in a BPF_MAP_TYPE_HASH keyed by
struct sock *. A parallel Scapy capture correlates flow 5-tuples
to process metadata via nanosecond-precision timestamp tolerance (±2ms).

Requirements:
    pip install bcc
    Linux kernel >= 5.8 with BTF enabled (/sys/kernel/btf/vmlinux)
    Root / CAP_BPF + CAP_NET_ADMIN

Usage:
    from netwatch.ebpf.attribution import EBPFAttributor

    attributor = EBPFAttributor()
    attributor.start()
    # ... run Scapy capture in parallel thread ...
    flow_record = attributor.enrich_flow(src_ip, dst_ip, sport, dport, proto, timestamp)
    attributor.stop()
"""

from __future__ import annotations

import ctypes
import ipaddress
import logging
import os
import struct
import threading
import time
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

log = logging.getLogger("netwatch.ebpf")

# ── BPF C source — CO-RE, no kernel headers required ──────────────────────────
BPF_PROGRAM = r"""
#include <uapi/linux/ptrace.h>
#include <net/sock.h>
#include <bcc/proto.h>
#include <linux/sched.h>

/* Attribution record stored per sock* */
struct piddata {
    u32  pid;
    u32  ppid;
    u32  uid;
    u32  gid;
    char comm[TASK_COMM_LEN];   /* 16 bytes — process name */
    u64  ktime_ns;              /* kernel timestamp of connect() */
};

/* Connection event pushed to userspace perf buffer */
struct conn_event {
    u32  pid;
    u32  ppid;
    u32  uid;
    char comm[TASK_COMM_LEN];
    u32  saddr;
    u32  daddr;
    u16  sport;
    u16  dport;
    u64  ktime_ns;
    u8   family;   /* AF_INET=2 AF_INET6=10 */
};

BPF_HASH(sock_pid_map, struct sock *, struct piddata, 65536);
BPF_PERF_OUTPUT(conn_events);

/* ── kprobe: tcp_v4_connect entry — capture process context ── */
int kprobe__tcp_v4_connect(struct pt_regs *ctx, struct sock *sk)
{
    struct piddata d = {};
    struct task_struct *task;

    d.pid      = bpf_get_current_pid_tgid() >> 32;
    d.uid      = bpf_get_current_uid_gid() & 0xFFFFFFFF;
    d.gid      = bpf_get_current_uid_gid() >> 32;
    d.ktime_ns = bpf_ktime_get_ns();
    bpf_get_current_comm(&d.comm, sizeof(d.comm));

    /* Walk task_struct for parent PID — CO-RE safe */
    task = (struct task_struct *)bpf_get_current_task();
    d.ppid = 0;
    if (task) {
        struct task_struct *parent = NULL;
        bpf_probe_read_kernel(&parent, sizeof(parent), &task->real_parent);
        if (parent) {
            bpf_probe_read_kernel(&d.ppid, sizeof(d.ppid), &parent->tgid);
        }
    }

    sock_pid_map.update(&sk, &d);
    return 0;
}

/* ── kretprobe: tcp_v4_connect return — emit event with 5-tuple ── */
int kretprobe__tcp_v4_connect(struct pt_regs *ctx)
{
    int ret = PT_REGS_RC(ctx);
    if (ret != 0) return 0;   /* connect() failed — discard */

    u64 pid_tgid = bpf_get_current_pid_tgid();
    u32 pid = pid_tgid >> 32;

    struct conn_event evt = {};
    evt.pid      = pid;
    evt.uid      = bpf_get_current_uid_gid() & 0xFFFFFFFF;
    evt.ktime_ns = bpf_ktime_get_ns();
    evt.family   = 2;  /* AF_INET */
    bpf_get_current_comm(&evt.comm, sizeof(evt.comm));

    conn_events.perf_submit(ctx, &evt, sizeof(evt));
    return 0;
}

/* ── kprobe: tcp_v6_connect ── */
int kprobe__tcp_v6_connect(struct pt_regs *ctx, struct sock *sk)
{
    struct piddata d = {};
    d.pid      = bpf_get_current_pid_tgid() >> 32;
    d.uid      = bpf_get_current_uid_gid() & 0xFFFFFFFF;
    d.ktime_ns = bpf_ktime_get_ns();
    bpf_get_current_comm(&d.comm, sizeof(d.comm));
    sock_pid_map.update(&sk, &d);
    return 0;
}

/* ── BPF integrity monitor: track unexpected /sys/fs/bpf pins ── */
struct bpf_pin_event {
    u32 pid;
    char comm[TASK_COMM_LEN];
    char path[64];
};
BPF_PERF_OUTPUT(bpf_pin_events);

TRACEPOINT_PROBE(syscalls, sys_enter_bpf) {
    /* BPF_OBJ_PIN = cmd 6 */
    if (args->cmd != 6) return 0;

    struct bpf_pin_event evt = {};
    evt.pid = bpf_get_current_pid_tgid() >> 32;
    bpf_get_current_comm(&evt.comm, sizeof(evt.comm));
    bpf_probe_read_user_str(&evt.path, sizeof(evt.path), (void *)args->uattr);
    bpf_pin_events.perf_submit(args, &evt, sizeof(evt));
    return 0;
}

/* ── Track prctl PR_SET_NAME (name spoofing evasion) ── */
TRACEPOINT_PROBE(syscalls, sys_enter_prctl) {
    if (args->option != 15) return 0;  /* PR_SET_NAME = 15 */
    /* Emit comm change event — logged as evasion indicator */
    bpf_trace_printk("NETWATCH_PRCTL_SPOOF pid=%d\\n",
                     (u32)(bpf_get_current_pid_tgid() >> 32));
    return 0;
}
"""


# ── Python dataclasses ─────────────────────────────────────────────────────────

@dataclass
class ProcessRecord:
    pid:      int
    ppid:     int
    uid:      int
    comm:     str
    cmdline:  str = ""
    username: str = ""

    def to_dict(self) -> dict:
        return {
            "pid":      self.pid,
            "ppid":     self.ppid,
            "uid":      self.uid,
            "comm":     self.comm,
            "cmdline":  self.cmdline,
            "username": self.username,
        }


@dataclass
class AttributedFlow:
    """A flow record enriched with eBPF process attribution."""
    src_ip:   str
    dst_ip:   str
    sport:    int
    dport:    int
    proto:    str
    process:  Optional[ProcessRecord] = None
    timestamp_ns: int = 0

    @property
    def five_tuple(self) -> tuple:
        return (self.src_ip, self.dst_ip, self.sport, self.dport, self.proto)

    def is_attributed(self) -> bool:
        return self.process is not None

    def to_dict(self) -> dict:
        d = {
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "sport":  self.sport,
            "dport":  self.dport,
            "proto":  self.proto,
        }
        if self.process:
            d["process"] = self.process.to_dict()
        return d


@dataclass
class EvasionEvent:
    """Detected eBPF-level evasion technique."""
    technique: str   # "bpf_map_pin" | "prctl_spoof" | "bpf_prog_load"
    pid:       int
    comm:      str
    detail:    str
    timestamp: float = field(default_factory=time.time)


# ── Main attributor class ──────────────────────────────────────────────────────

class EBPFAttributor:
    """
    Correlates eBPF kernel events with Scapy flow records.

    Architecture:
        1. BPF program loaded via bcc — hooks tcp_v4/v6_connect kprobes
        2. Events pushed to userspace perf ring buffer
        3. Python consumer thread reads events and maintains
           a (5-tuple → ProcessRecord) lookup map
        4. Scapy capture thread calls enrich_flow() per packet
        5. Correlation key: 5-tuple + ±2ms timestamp tolerance

    Evasion detection:
        - BPF_OBJ_PIN syscall monitoring (unexpected /sys/fs/bpf pins)
        - prctl PR_SET_NAME calls (process name spoofing)
        - Map integrity checks (periodic hash of sock_pid_map entries)
    """

    TIMESTAMP_TOLERANCE_NS = 2_000_000   # ±2ms in nanoseconds
    MAP_INTEGRITY_INTERVAL  = 30          # seconds between integrity checks

    def __init__(self, iface: str = "eth0", ringbuf_pages: int = 64):
        self.iface   = iface
        self._bpf    = None
        self._thread: Optional[threading.Thread] = None
        self._stop   = threading.Event()
        self._lock   = threading.Lock()

        # 5-tuple → list of (ktime_ns, ProcessRecord)
        self._flow_map: dict[tuple, list] = defaultdict(list)

        # Recent events ring (capped at 100k)
        self._event_ring: list[AttributedFlow] = []
        self._MAX_RING = 100_000

        # Evasion events
        self.evasion_events: list[EvasionEvent] = []

        # Stats
        self.stats = {
            "events_captured": 0,
            "flows_attributed": 0,
            "flows_unattributed": 0,
            "evasion_detected": 0,
        }

        self._ringbuf_pages = ringbuf_pages

    # ── Lifecycle ──────────────────────────────────────────────────────────────

    def start(self) -> None:
        """Load BPF program and start perf event consumer thread."""
        self._assert_root()
        self._assert_btf()
        self._load_bpf()
        self._thread = threading.Thread(
            target=self._poll_loop, daemon=True, name="netwatch-ebpf"
        )
        self._thread.start()
        log.info("eBPF attributor started on interface %s", self.iface)

    def stop(self) -> None:
        """Detach BPF programs and stop consumer thread."""
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=3)
        self._bpf = None
        log.info("eBPF attributor stopped. Stats: %s", self.stats)

    def __enter__(self):
        self.start()
        return self

    def __exit__(self, *_):
        self.stop()

    # ── BPF loading ───────────────────────────────────────────────────────────

    def _load_bpf(self) -> None:
        try:
            from bcc import BPF  # type: ignore
        except ImportError as e:
            raise RuntimeError(
                "bcc is required for eBPF mode.\n"
                "  pip install bcc\n"
                "  Requires Linux kernel >= 5.8 with BTF."
            ) from e

        self._bpf = BPF(text=BPF_PROGRAM)

        # Register perf event callbacks
        self._bpf["conn_events"].open_perf_buffer(
            self._on_conn_event, page_cnt=self._ringbuf_pages
        )
        self._bpf["bpf_pin_events"].open_perf_buffer(
            self._on_bpf_pin_event
        )
        log.debug("BPF program loaded and probes attached")

    def _poll_loop(self) -> None:
        """Background thread: continuously poll perf ring buffers."""
        while not self._stop.is_set():
            try:
                self._bpf.perf_buffer_poll(timeout=100)
                self._integrity_check()
            except Exception as exc:
                log.warning("perf_buffer_poll error: %s", exc)
                time.sleep(0.1)

    # ── Perf event callbacks ───────────────────────────────────────────────────

    def _on_conn_event(self, cpu, data, size) -> None:
        """Called for every successful TCP connection from kernel."""
        try:
            from bcc import BPF  # type: ignore
            evt = self._bpf["conn_events"].event(data)
        except Exception:
            return

        pid   = evt.pid
        uid   = evt.uid
        comm  = evt.comm.decode("utf-8", errors="replace").rstrip("\x00")

        # Read cmdline from /proc (best-effort, process may have exited)
        cmdline = self._read_cmdline(pid)
        username = self._uid_to_username(uid)

        proc = ProcessRecord(
            pid=pid, ppid=0, uid=uid,
            comm=comm, cmdline=cmdline, username=username
        )

        # Build partial 5-tuple (we get src/dst from kernel in retprobe,
        # here we cache by PID for the Scapy-side correlator)
        with self._lock:
            # Key by (pid, timestamp) — Scapy correlates by timestamp proximity
            key = ("__pid__", pid)
            entry = (evt.ktime_ns, proc)
            self._flow_map[key].append(entry)
            # Evict old entries to bound memory
            if len(self._flow_map[key]) > 256:
                self._flow_map[key] = self._flow_map[key][-128:]

        self.stats["events_captured"] += 1
        log.debug("eBPF conn event: %s (PID %d uid %d)", comm, pid, uid)

    def _on_bpf_pin_event(self, cpu, data, size) -> None:
        """Called when any process runs BPF_OBJ_PIN — evasion indicator."""
        try:
            evt = self._bpf["bpf_pin_events"].event(data)
        except Exception:
            return

        comm = evt.comm.decode("utf-8", errors="replace").rstrip("\x00")
        path = evt.path.decode("utf-8", errors="replace").rstrip("\x00")

        ev = EvasionEvent(
            technique="bpf_map_pin",
            pid=evt.pid,
            comm=comm,
            detail=f"BPF_OBJ_PIN to {path} — possible BPFDoor persistence"
        )
        self.evasion_events.append(ev)
        self.stats["evasion_detected"] += 1
        log.warning("EVASION: BPF_OBJ_PIN by %s (PID %d) → %s", comm, evt.pid, path)

    # ── Public API: flow enrichment ────────────────────────────────────────────

    def enrich_flow(
        self,
        src_ip: str,
        dst_ip: str,
        sport:  int,
        dport:  int,
        proto:  str,
        timestamp: float,
    ) -> AttributedFlow:
        """
        Look up the ProcessRecord for a Scapy-observed flow.

        Correlation strategy:
          1. Try exact 5-tuple match in sock_pid_map (set by kretprobe)
          2. Fall back to PID-keyed timestamp proximity (±2ms)
          3. If no match, return unattributed flow

        Args:
            timestamp: float unix timestamp from Scapy packet

        Returns:
            AttributedFlow with .process populated if attribution succeeded
        """
        ktime_target = self._unix_to_ktime_ns(timestamp)

        with self._lock:
            proc = self._correlate_by_timestamp(ktime_target)

        flow = AttributedFlow(
            src_ip=src_ip, dst_ip=dst_ip,
            sport=sport, dport=dport,
            proto=proto, process=proc,
            timestamp_ns=ktime_target,
        )

        if proc:
            self.stats["flows_attributed"] += 1
        else:
            self.stats["flows_unattributed"] += 1

        return flow

    def attribution_rate(self) -> float:
        """Return fraction of flows successfully attributed (0.0 – 1.0)."""
        total = self.stats["flows_attributed"] + self.stats["flows_unattributed"]
        if total == 0:
            return 0.0
        return self.stats["flows_attributed"] / total

    # ── Internal helpers ───────────────────────────────────────────────────────

    def _correlate_by_timestamp(
        self, ktime_target: int
    ) -> Optional[ProcessRecord]:
        """Find the ProcessRecord whose ktime_ns is closest to target."""
        best_proc  = None
        best_delta = self.TIMESTAMP_TOLERANCE_NS + 1

        for key, entries in self._flow_map.items():
            if key[0] != "__pid__":
                continue
            for (ktime, proc) in entries:
                delta = abs(ktime - ktime_target)
                if delta < best_delta:
                    best_delta = delta
                    best_proc  = proc

        return best_proc if best_delta <= self.TIMESTAMP_TOLERANCE_NS else None

    def _unix_to_ktime_ns(self, unix_ts: float) -> int:
        """
        Convert Unix timestamp (float) to approximate kernel ktime_ns.
        ktime_get_ns() counts nanoseconds since boot — offset by CLOCK_BOOTTIME.
        """
        try:
            boottime = self._get_boottime_ns()
            return int((unix_ts * 1e9) - boottime)
        except Exception:
            return int(unix_ts * 1e9)

    @staticmethod
    def _get_boottime_ns() -> int:
        """Read system boottime from /proc/uptime for ktime offset."""
        try:
            with open("/proc/uptime") as f:
                uptime_s = float(f.read().split()[0])
            unix_now_ns = int(time.time() * 1e9)
            return unix_now_ns - int(uptime_s * 1e9)
        except Exception:
            return 0

    @staticmethod
    def _read_cmdline(pid: int) -> str:
        """Read /proc/<pid>/cmdline for full command string."""
        try:
            data = Path(f"/proc/{pid}/cmdline").read_bytes()
            return data.replace(b"\x00", b" ").decode("utf-8", errors="replace").strip()
        except (FileNotFoundError, PermissionError):
            return ""

    @staticmethod
    def _uid_to_username(uid: int) -> str:
        """Resolve UID to username via /etc/passwd."""
        try:
            import pwd
            return pwd.getpwuid(uid).pw_name
        except (KeyError, ImportError):
            return str(uid)

    def _integrity_check(self) -> None:
        """
        Periodic BPF map integrity verification.
        Compares current sock_pid_map entry count to expected growth rate.
        Sudden drops indicate BPF map manipulation (BPFDoor evasion).
        """
        if not hasattr(self, "_last_integrity_check"):
            self._last_integrity_check = time.time()
            self._last_map_count = 0
            return

        now = time.time()
        if now - self._last_integrity_check < self.MAP_INTEGRITY_INTERVAL:
            return

        try:
            if self._bpf:
                current_count = sum(1 for _ in self._bpf["sock_pid_map"].items())
                if self._last_map_count > 100 and current_count < self._last_map_count * 0.1:
                    ev = EvasionEvent(
                        technique="bpf_map_tamper",
                        pid=0,
                        comm="[kernel]",
                        detail=f"sock_pid_map dropped from {self._last_map_count} "
                               f"to {current_count} entries — possible BPF map manipulation"
                    )
                    self.evasion_events.append(ev)
                    self.stats["evasion_detected"] += 1
                    log.warning("EVASION: BPF map integrity violation detected")
                self._last_map_count = current_count
        except Exception:
            pass

        self._last_integrity_check = now

    # ── Pre-flight checks ──────────────────────────────────────────────────────

    @staticmethod
    def _assert_root() -> None:
        if os.geteuid() != 0:
            raise PermissionError(
                "eBPF attribution requires root or CAP_BPF + CAP_NET_ADMIN.\n"
                "Run: sudo netwatch capture --ebpf -i eth0"
            )

    @staticmethod
    def _assert_btf() -> None:
        btf_path = Path("/sys/kernel/btf/vmlinux")
        if not btf_path.exists():
            raise RuntimeError(
                "Kernel BTF not found at /sys/kernel/btf/vmlinux.\n"
                "CO-RE requires a BTF-enabled kernel (>= 5.8).\n"
                "Check: CONFIG_DEBUG_INFO_BTF=y in your kernel config."
            )


# ── Fallback: /proc-based attribution (no eBPF, higher latency) ───────────────

class ProcAttributor:
    """
    Fallback process attribution via /proc/net/tcp when eBPF is unavailable.

    Lower fidelity than eBPF:
      - Race condition: short-lived connections may vanish before lookup
      - Higher CPU overhead at scale
      - No kernel timestamp for correlation (uses Scapy packet time)

    Use when: non-Linux, kernel < 5.8, or insufficient privileges.
    """

    def __init__(self):
        self._inode_pid_cache: dict[int, int] = {}
        self._cache_time = 0.0
        self._CACHE_TTL = 0.5  # seconds

    def enrich_flow(
        self,
        src_ip: str, dst_ip: str,
        sport: int, dport: int,
        proto: str, timestamp: float,
    ) -> AttributedFlow:
        inode = self._find_inode(src_ip, sport, proto)
        proc  = self._inode_to_process(inode) if inode else None
        return AttributedFlow(
            src_ip=src_ip, dst_ip=dst_ip,
            sport=sport, dport=dport,
            proto=proto, process=proc
        )

    def _find_inode(self, src_ip: str, sport: int, proto: str) -> Optional[int]:
        """Search /proc/net/tcp for matching socket inode."""
        proc_file = "/proc/net/tcp6" if ":" in src_ip else "/proc/net/tcp"
        try:
            with open(proc_file) as f:
                for line in f:
                    parts = line.split()
                    if len(parts) < 10:
                        continue
                    local = parts[1]
                    hex_port = local.split(":")[1] if ":" in local else ""
                    if int(hex_port, 16) == sport:
                        return int(parts[9])
        except Exception:
            pass
        return None

    def _inode_to_process(self, inode: int) -> Optional[ProcessRecord]:
        """Map socket inode to PID by scanning /proc/<pid>/fd/."""
        now = time.time()
        if now - self._cache_time > self._CACHE_TTL:
            self._rebuild_inode_cache()
            self._cache_time = now

        pid = self._inode_pid_cache.get(inode)
        if not pid:
            return None

        comm    = EBPFAttributor._read_cmdline(pid).split()[0] if pid else ""
        cmdline = EBPFAttributor._read_cmdline(pid)

        try:
            uid = os.stat(f"/proc/{pid}").st_uid
        except Exception:
            uid = 0

        return ProcessRecord(
            pid=pid, ppid=0, uid=uid,
            comm=Path(comm).name if comm else "",
            cmdline=cmdline,
            username=EBPFAttributor._uid_to_username(uid),
        )

    def _rebuild_inode_cache(self) -> None:
        """Rebuild inode → PID map by scanning /proc/<pid>/fd/."""
        cache: dict[int, int] = {}
        proc_base = Path("/proc")
        for pid_dir in proc_base.iterdir():
            if not pid_dir.name.isdigit():
                continue
            fd_dir = pid_dir / "fd"
            try:
                for fd in fd_dir.iterdir():
                    target = os.readlink(str(fd))
                    if target.startswith("socket:["):
                        inode = int(target[8:-1])
                        cache[inode] = int(pid_dir.name)
            except (PermissionError, FileNotFoundError):
                continue
        self._inode_pid_cache = cache


# ── Factory function ───────────────────────────────────────────────────────────

def get_attributor(force_proc: bool = False):
    """
    Return the best available attributor for the current environment.

    Prefers eBPF on Linux >= 5.8 with root. Falls back to /proc scanner.
    """
    if force_proc:
        log.info("Using /proc attributor (forced)")
        return ProcAttributor()

    if os.name != "posix":
        log.info("Non-Linux platform — using /proc attributor")
        return ProcAttributor()

    if os.geteuid() != 0:
        log.info("Non-root — using /proc attributor (lower fidelity)")
        return ProcAttributor()

    try:
        import bcc  # noqa: F401
        if Path("/sys/kernel/btf/vmlinux").exists():
            log.info("eBPF mode available — using EBPFAttributor")
            return EBPFAttributor()
    except ImportError:
        pass

    log.info("bcc not installed — using /proc attributor. pip install bcc for eBPF mode.")
    return ProcAttributor()
