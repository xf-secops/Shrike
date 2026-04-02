"""
netwatch/detection/http2_ping_fft.py — S2-3: HTTP/2 PING Beacon Detection
CV-primary + resampled-FFT for HTTP/2 PING inter-arrival analysis.
"""
from __future__ import annotations
import logging, math, time
from collections import deque
from dataclasses import dataclass, field
from typing import Optional

log = logging.getLogger("netwatch.detection.http2_ping_fft")

MIN_PING_SAMPLES    = 8
CV_THRESHOLD        = 0.15
CV_HIGH_CONF        = 0.07
BEACON_PERIOD_MIN_S = 2.0
BEACON_PERIOD_MAX_S = 3600.0
PING_ACK_FLAG       = 0x1

@dataclass
class PINGState:
    ping_times:     deque = field(default_factory=lambda: deque(maxlen=500))
    intervals:      list  = field(default_factory=list)
    last_ts:        float = 0.0
    beacon_emitted: bool  = False

    def record(self, ts: float) -> None:
        if self.last_ts > 0:
            gap = ts - self.last_ts
            if BEACON_PERIOD_MIN_S * 0.5 < gap < BEACON_PERIOD_MAX_S * 2:
                self.intervals.append(gap)
        self.ping_times.append(ts)
        self.last_ts = ts

def detect_ping_beacon(intervals: list) -> tuple:
    """CV-primary beacon detection. Returns (score, period_s, description)."""
    n = len(intervals)
    if n < MIN_PING_SAMPLES:
        return 0.0, 0.0, f"Insufficient samples ({n})"
    mean = sum(intervals) / n
    if mean < BEACON_PERIOD_MIN_S:
        return 0.0, 0.0, "Mean interval too short"
    variance = sum((x - mean) ** 2 for x in intervals) / n
    std  = math.sqrt(variance)
    cv   = std / mean
    if cv >= CV_THRESHOLD:
        return 0.0, 0.0, f"CV={cv:.3f} ≥ {CV_THRESHOLD} (irregular)"
    # Low CV → machine-regular; score linearly from threshold to high-conf
    cv_score = 0.4 + 0.6 * max(0.0, min(1.0,
        (CV_THRESHOLD - cv) / max(CV_THRESHOLD - CV_HIGH_CONF, 1e-9)))
    detected_period = mean
    fft_period = 0.0
    try:
        import numpy as np
        total = sum(intervals)
        sr = max(10, int(mean / 2))
        n_bins = min(int(total * sr / mean) + 1, 4096)
        events = np.zeros(n_bins)
        t = 0.0
        for gap in intervals:
            t += gap
            idx = min(int(t * sr / mean), n_bins - 1)
            events[idx] = 1.0
        ev = events - events.mean()
        N2 = 1
        while N2 < len(ev): N2 <<= 1
        spec = np.abs(np.fft.rfft(ev, n=N2)) ** 2
        freqs = np.fft.rfftfreq(N2)
        lo = max(1, int(N2 / (n + 2)))
        spec[:lo] = 0
        tot = spec.sum()
        if tot > 0:
            di = int(np.argmax(spec))
            if spec[di] / tot > 0.25 and di > 0 and freqs[di] > 0:
                fft_period = (1.0 / freqs[di]) * (mean / sr)
                if BEACON_PERIOD_MIN_S <= fft_period <= BEACON_PERIOD_MAX_S:
                    cv_score = min(cv_score + 0.1, 1.0)
                    detected_period = fft_period
    except Exception:
        pass
    desc = (f"CV={cv:.3f}, period≈{detected_period:.1f}s, n={n}"
            + (f", FFT≈{fft_period:.1f}s" if fft_period > 0 else ""))
    return cv_score, detected_period, desc

def _severity(s: float) -> str:
    return "HIGH" if s >= 0.70 else ("MEDIUM" if s >= 0.45 else "LOW")

def _make_finding(src_ip, dst_ip, dport, score, period_s, description, n, mean, cv):
    p = (f"{period_s:.0f}s" if period_s < 60 else f"{period_s/60:.1f}min") if period_s > 0 else "unknown"
    return {
        "finding_type": "H2_PING_BEACON_FFT",
        "severity":     _severity(score),
        "src_ip": src_ip, "dst_ip": dst_ip, "dport": dport,
        "title": f"HTTP/2 PING Heartbeat Beacon (period≈{p})",
        "description": (
            f"HTTP/2 PING analysis: {n} frames, mean={mean:.1f}s, CV={cv:.4f} "
            f"(threshold {CV_THRESHOLD}). {description}. "
            "Machine-regular PING intervals indicate C2 heartbeat over persistent HTTP/2. "
            "TLS-transparent: detectable from packet metadata alone."
        ),
        "evidence": {
            "beacon_score": round(score, 3), "detected_period_s": round(period_s, 2),
            "ping_count": n, "mean_interval_s": round(mean, 2), "cv": round(cv, 4),
        },
        "technique": "T1071.001", "timestamp": time.time(),
    }

class PINGBeaconAnalyzer:
    def __init__(self, score_threshold=0.40):
        self.threshold = score_threshold
        self._states: dict = {}

    def feed(self, src_ip, dst_ip, dport, ts):
        key = (src_ip, dst_ip, dport)
        if key not in self._states:
            self._states[key] = PINGState()
        st = self._states[key]
        st.record(ts)
        if st.beacon_emitted or len(st.intervals) < MIN_PING_SAMPLES:
            return None
        n = len(st.intervals)
        mean = sum(st.intervals) / n
        var = sum((x - mean)**2 for x in st.intervals) / n
        cv = math.sqrt(var) / (mean + 1e-9)
        score, period, desc = detect_ping_beacon(st.intervals)
        if score < self.threshold:
            return None
        st.beacon_emitted = True
        return _make_finding(src_ip, dst_ip, dport, score, period, desc, n, mean, cv)

    def summary(self, src_ip, dst_ip, dport):
        st = self._states.get((src_ip, dst_ip, dport))
        if not st or not st.intervals:
            return None
        n = len(st.intervals); mean = sum(st.intervals)/n
        var = sum((x-mean)**2 for x in st.intervals)/n; cv = math.sqrt(var)/(mean+1e-9)
        return {"ping_count": n, "mean_s": round(mean,2), "cv": round(cv,4), "emitted": st.beacon_emitted}

def patch_analyzer(HTTP2Analyzer_class) -> None:
    if getattr(HTTP2Analyzer_class, '_ping_fft_patched', False):
        return
    try:
        from http2_c2 import ConnectionState, H2Finding
    except ImportError:
        try:
            from netwatch.detection.http2_c2 import ConnectionState, H2Finding
        except ImportError:
            log.warning("Cannot import http2_c2"); return

    _orig_init = ConnectionState.__init__
    def _new_init(self, *a, **kw):
        _orig_init(self, *a, **kw)
        if not hasattr(self, '_ping_state'):
            self._ping_state = PINGState()
    ConnectionState.__init__ = _new_init

    _orig = HTTP2Analyzer_class._process_frame
    def _new_process(self, frame, conn, ts):
        findings = _orig(self, frame, conn, ts)
        if (frame.frame_type == 0x6 and frame.stream_id == 0
                and not (frame.flags & PING_ACK_FLAG)):
            if not hasattr(conn, '_ping_state'):
                conn._ping_state = PINGState()
            conn._ping_state.record(ts)
            ivs = conn._ping_state.intervals
            if (len(ivs) >= MIN_PING_SAMPLES
                    and not conn._ping_state.beacon_emitted
                    and "H2_PING_BEACON" not in conn.findings_emitted):
                n = len(ivs); mean = sum(ivs)/n
                var = sum((x-mean)**2 for x in ivs)/n; cv = math.sqrt(var)/(mean+1e-9)
                if cv < CV_THRESHOLD:
                    score, period, desc = detect_ping_beacon(ivs)
                    if score >= 0.40:
                        conn._ping_state.beacon_emitted = True
                        conn.findings_emitted.add("H2_PING_BEACON")
                        d = _make_finding(conn.src_ip, conn.dst_ip, conn.dport,
                                          score, period, desc, n, mean, cv)
                        findings.append(H2Finding(
                            finding_type=d["finding_type"], severity=d["severity"],
                            src_ip=d["src_ip"], dst_ip=d["dst_ip"], dport=d["dport"],
                            title=d["title"], description=d["description"],
                            evidence=d["evidence"], technique=d["technique"],
                            timestamp=d["timestamp"],
                        ))
        return findings
    HTTP2Analyzer_class._process_frame   = _new_process
    HTTP2Analyzer_class._ping_fft_patched = True
