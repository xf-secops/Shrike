"""
netwatch/ml/anomaly.py

IsolationForest Flow Anomaly Detection.

Detects statistically anomalous network flows using scikit-learn's
IsolationForest — an unsupervised anomaly detection algorithm that
isolates outliers rather than profiling normal behavior.

Why IsolationForest for network flows:
    - No labeled attack data required (unsupervised)
    - Handles high-dimensional flow feature vectors efficiently
    - Computationally cheap at inference time (~0.1ms per flow)
    - Naturally handles mixed feature types (continuous + categorical)
    - Effective for both volume anomalies (exfil) and behavioral anomalies (C2)

Feature engineering:
    Per-flow features extracted from packet-level data:
        duration_s          — flow duration in seconds
        bytes_per_s         — throughput (bytes_total / duration)
        packets_per_s       — packet rate
        bytes_per_packet    — average packet size
        upload_ratio        — fraction of bytes going outbound
        iat_mean            — mean inter-arrival time
        iat_std             — std dev of inter-arrival times (jitter)
        iat_cv              — coefficient of variation (iat_std/iat_mean)
        dst_port_entropy    — entropy of dst port distribution per src IP
        unique_dst_ratio    — unique destinations / total flows per src
        payload_entropy     — mean Shannon entropy of packet payloads
        tcp_flag_diversity  — number of unique TCP flag combinations

Reference:
    Liu, Ting, Zhou (2008) — "Isolation Forest"
    https://cs.nju.edu.cn/zhouzh/zhouzh.files/publication/icdm08b.pdf

Usage:
    from netwatch.ml.anomaly import FlowAnomalyDetector

    detector = FlowAnomalyDetector()
    detector.fit(baseline_flows)      # train on normal traffic
    detector.save("data/iforest.pkl")

    anomalies = detector.predict(new_flows)
    for flow in anomalies:
        print(flow)  # AnomalousFlow(score=-0.31, features=..., reason=...)
"""

from __future__ import annotations

import logging
import math
import pickle
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

import numpy as np

log = logging.getLogger("netwatch.ml.anomaly")

_DATA_DIR   = Path(__file__).parent.parent.parent / "data"
_MODEL_PATH = _DATA_DIR / "iforest.pkl"

# ── Feature names (must match featurize() output order) ────────────────────────
FEATURE_NAMES = [
    "duration_s",
    "bytes_per_s",
    "pkts_per_s",
    "bytes_per_pkt",
    "upload_ratio",
    "iat_mean",
    "iat_std",
    "iat_cv",
    "payload_entropy",
    "tcp_flag_diversity",
    "dst_port_norm",        # normalized dst port (0–1 over 0–65535)
    "is_well_known_port",   # 1 if dst port < 1024
    "pkt_size_cv",          # coefficient of variation of packet sizes
]


# ── Result dataclass ───────────────────────────────────────────────────────────

@dataclass
class AnomalousFlow:
    """A network flow flagged as anomalous by IsolationForest."""
    src_ip:      str
    dst_ip:      str
    sport:       int
    dport:       int
    proto:       str
    anomaly_score: float     # IsolationForest score: < 0 = anomalous, range ~ -1 to +0.5
    percentile:    float     # how anomalous vs training set (0 = most anomalous)
    features:      dict      # feature name → value
    top_features:  list[str] # features most responsible for anomaly (heuristic)
    severity:      str       # HIGH | MEDIUM | LOW
    reason:        str       # human-readable explanation
    process:       Optional[str] = None

    def to_dict(self) -> dict:
        return {
            "src_ip":        self.src_ip,
            "dst_ip":        self.dst_ip,
            "dport":         self.dport,
            "proto":         self.proto,
            "anomaly_score": round(self.anomaly_score, 4),
            "severity":      self.severity,
            "reason":        self.reason,
            "top_features":  self.top_features,
        }

    def __str__(self) -> str:
        return (
            f"AnomalousFlow({self.src_ip}→{self.dst_ip}:{self.dport}) "
            f"score={self.anomaly_score:.3f} [{self.severity}] {self.reason[:60]}"
        )


# ── Feature engineering ────────────────────────────────────────────────────────

def featurize(flow: dict) -> Optional[np.ndarray]:
    """
    Extract a numeric feature vector from a flow record dict.

    Expected flow dict keys (all optional with fallbacks):
        src_ip, dst_ip, sport, dport, proto
        bytes_fwd, bytes_rev, pkts_fwd, pkts_rev
        duration_s
        iat_list         (list of inter-arrival times in seconds)
        pkt_sizes        (list of packet sizes in bytes)
        payload_entropies (list of per-packet Shannon entropy values)
        tcp_flags        (list of TCP flag byte values)

    Returns numpy array of shape (len(FEATURE_NAMES),) or None on error.
    """
    try:
        bytes_fwd  = float(flow.get("bytes_fwd",  0) or 0)
        bytes_rev  = float(flow.get("bytes_rev",  0) or 0)
        pkts_fwd   = float(flow.get("pkts_fwd",   1) or 1)
        pkts_rev   = float(flow.get("pkts_rev",   0) or 0)
        duration_s = float(flow.get("duration_s", 0.001) or 0.001)
        dport      = int(flow.get("dport", 0) or 0)

        bytes_total = bytes_fwd + bytes_rev
        pkts_total  = pkts_fwd  + pkts_rev

        # Throughput features
        bytes_per_s   = bytes_total / max(duration_s, 0.001)
        pkts_per_s    = pkts_total  / max(duration_s, 0.001)
        bytes_per_pkt = bytes_total / max(pkts_total, 1)
        upload_ratio  = bytes_fwd / max(bytes_total, 1)

        # Inter-arrival time features
        iat_list = flow.get("iat_list") or []
        if iat_list and len(iat_list) > 1:
            iat_arr  = np.array(iat_list, dtype=float)
            iat_mean = float(np.mean(iat_arr))
            iat_std  = float(np.std(iat_arr))
            iat_cv   = iat_std / max(iat_mean, 1e-9)
        else:
            iat_mean = duration_s / max(pkts_total - 1, 1)
            iat_std  = 0.0
            iat_cv   = 0.0

        # Payload entropy features
        entropies = flow.get("payload_entropies") or []
        if entropies:
            payload_entropy = float(np.mean(entropies))
        else:
            payload_entropy = 4.0  # neutral default

        # TCP flag diversity (number of unique flag combos)
        tcp_flags = flow.get("tcp_flags") or []
        tcp_flag_diversity = float(len(set(tcp_flags)))

        # Packet size variance
        pkt_sizes = flow.get("pkt_sizes") or []
        if pkt_sizes and len(pkt_sizes) > 1:
            pkt_arr  = np.array(pkt_sizes, dtype=float)
            pkt_mean = float(np.mean(pkt_arr))
            pkt_std  = float(np.std(pkt_arr))
            pkt_size_cv = pkt_std / max(pkt_mean, 1)
        else:
            pkt_size_cv = 0.0

        # Port features
        dst_port_norm     = dport / 65535.0
        is_well_known     = 1.0 if dport < 1024 else 0.0

        vector = np.array([
            min(duration_s, 3600),       # cap at 1 hour
            min(math.log1p(bytes_per_s), 20),
            min(math.log1p(pkts_per_s), 15),
            min(math.log1p(bytes_per_pkt), 10),
            upload_ratio,
            min(iat_mean, 300),
            min(iat_std, 100),
            min(iat_cv, 10),
            payload_entropy,
            min(tcp_flag_diversity, 10),
            dst_port_norm,
            is_well_known,
            min(pkt_size_cv, 5),
        ], dtype=np.float32)

        # Replace NaN/inf with 0
        vector = np.nan_to_num(vector, nan=0.0, posinf=20.0, neginf=0.0)
        return vector

    except Exception as e:
        log.debug("Feature extraction failed: %s", e)
        return None


def featurize_batch(flows: list[dict]) -> tuple[np.ndarray, list[int]]:
    """
    Featurize a list of flow records.

    Returns:
        (X, valid_indices) where X is shape (n_valid, n_features)
        and valid_indices maps X rows back to original flow indices.
    """
    vectors      = []
    valid_indices = []
    for i, flow in enumerate(flows):
        v = featurize(flow)
        if v is not None:
            vectors.append(v)
            valid_indices.append(i)

    if not vectors:
        return np.empty((0, len(FEATURE_NAMES)), dtype=np.float32), []

    return np.array(vectors, dtype=np.float32), valid_indices


# ── Anomaly explanation heuristic ─────────────────────────────────────────────

def _explain_anomaly(features: dict) -> tuple[list[str], str]:
    """
    Heuristic: identify which features most likely explain the anomaly.

    Returns (top_feature_names, human_readable_reason).
    """
    explanations: list[tuple[float, str, str]] = []

    # Upload ratio extremes
    ur = features.get("upload_ratio", 0.5)
    if ur > 0.90:
        explanations.append((ur, "upload_ratio", f"Upload ratio {ur:.0%} — possible exfiltration"))
    elif ur < 0.05:
        explanations.append((1 - ur, "upload_ratio", f"Download ratio {(1-ur):.0%} — unusual inbound volume"))

    # Very regular IAT (beaconing)
    iat_cv = features.get("iat_cv", 1.0)
    if iat_cv < 0.15 and features.get("iat_mean", 0) > 5:
        explanations.append((1 - iat_cv, "iat_cv",
            f"IAT CV {iat_cv:.3f} — highly regular interval (C2 beaconing pattern)"))

    # High payload entropy (encrypted tunnel)
    pe = features.get("payload_entropy", 4.0)
    if pe > 7.2:
        explanations.append((pe / 8, "payload_entropy",
            f"Payload entropy {pe:.2f} — encrypted/compressed data (tunnel indicator)"))

    # High bytes/s (exfil throughput)
    bps = features.get("bytes_per_s", 0)
    if bps > 1e6:   # > 1 MB/s sustained
        explanations.append((min(bps / 1e7, 1.0), "bytes_per_s",
            f"Throughput {bps/1e6:.1f} MB/s — volume anomaly"))

    # Very large or very small average packet size
    bpp = features.get("bytes_per_pkt", 500)
    if bpp > 1400:
        explanations.append((bpp / 1500, "bytes_per_pkt",
            f"Avg packet {bpp:.0f}B — near MTU (bulk transfer)"))
    elif bpp < 40 and features.get("pkts_per_s", 0) > 10:
        explanations.append((1 - bpp/40, "bytes_per_pkt",
            f"Avg packet {bpp:.0f}B — very small, high rate (covert channel)"))

    # Sort by weight descending
    explanations.sort(key=lambda x: x[0], reverse=True)

    top_features = [e[1] for e in explanations[:3]]
    reason       = " · ".join(e[2] for e in explanations[:2]) or "Statistical outlier in flow feature space"

    return top_features, reason


# ── Scaler (simple StandardScaler replacement) ────────────────────────────────

class _SimpleScaler:
    """Lightweight StandardScaler: z = (x - mean) / std."""

    def __init__(self):
        self.mean_: Optional[np.ndarray] = None
        self.std_:  Optional[np.ndarray] = None

    def fit(self, X: np.ndarray) -> "_SimpleScaler":
        self.mean_ = np.mean(X, axis=0)
        self.std_  = np.std(X, axis=0)
        self.std_[self.std_ == 0] = 1.0  # avoid div-by-zero
        return self

    def transform(self, X: np.ndarray) -> np.ndarray:
        return (X - self.mean_) / self.std_

    def fit_transform(self, X: np.ndarray) -> np.ndarray:
        return self.fit(X).transform(X)


# ── Main detector ──────────────────────────────────────────────────────────────

class FlowAnomalyDetector:
    """
    IsolationForest-based network flow anomaly detector.

    Training:
        Fit on a representative sample of NORMAL traffic (not labeled).
        IsolationForest learns the density of the feature space and
        assigns low anomaly scores to rare, isolated points.

        Recommended training set: 10k–100k flows from baseline capture.
        Training time: ~2s for 50k flows on a modern CPU.

    Inference:
        Per-flow scoring at ~0.1ms per flow.
        Threshold: score < -0.05 = anomalous (tunable).

    Contamination:
        The contamination parameter controls the expected fraction of
        anomalies. Default 0.05 = assume 5% of baseline flows are
        anomalous. Set lower (0.01) for cleaner baselines.
    """

    # IsolationForest anomaly score threshold
    # Scores range roughly -0.5 (most anomalous) to +0.5 (most normal)
    THRESHOLD_HIGH   = -0.15   # HIGH confidence anomaly
    THRESHOLD_MEDIUM = -0.05   # MEDIUM confidence anomaly

    def __init__(
        self,
        contamination:    float = 0.05,
        n_estimators:     int   = 100,
        max_samples:      int   = 256,
        random_state:     int   = 42,
    ):
        self.contamination = contamination
        self.n_estimators  = n_estimators
        self.max_samples   = max_samples
        self.random_state  = random_state
        self._model        = None
        self._scaler       = _SimpleScaler()
        self._fitted       = False
        self._train_scores: Optional[np.ndarray] = None

    # ── Training ───────────────────────────────────────────────────────────────

    def fit(self, flows: list[dict]) -> "FlowAnomalyDetector":
        """
        Train IsolationForest on a baseline flow dataset.

        Args:
            flows: list of flow dicts (normal traffic — no attacks)

        Returns:
            self (for chaining)
        """
        try:
            from sklearn.ensemble import IsolationForest  # type: ignore
        except ImportError:
            raise RuntimeError(
                "scikit-learn required for anomaly detection.\n"
                "  pip install scikit-learn"
            )

        log.info("Fitting IsolationForest on %d flows...", len(flows))
        t0 = time.monotonic()

        X, _ = featurize_batch(flows)
        if X.shape[0] < 10:
            raise ValueError(f"Need at least 10 flows for training, got {X.shape[0]}")

        X_scaled = self._scaler.fit_transform(X)

        self._model = IsolationForest(
            n_estimators=self.n_estimators,
            max_samples=min(self.max_samples, X_scaled.shape[0]),
            contamination=self.contamination,
            random_state=self.random_state,
            n_jobs=-1,
        )
        self._model.fit(X_scaled)
        self._fitted = True

        # Store training scores to compute percentiles at inference
        self._train_scores = self._model.score_samples(X_scaled)

        elapsed = (time.monotonic() - t0) * 1000
        log.info(
            "IsolationForest fitted on %d flows in %.0fms. "
            "Mean score: %.3f, std: %.3f",
            X.shape[0], elapsed,
            float(np.mean(self._train_scores)),
            float(np.std(self._train_scores)),
        )
        return self

    # ── Inference ──────────────────────────────────────────────────────────────

    def predict(
        self,
        flows:     list[dict],
        threshold: Optional[float] = None,
    ) -> list[AnomalousFlow]:
        """
        Score flows and return only anomalous ones.

        Args:
            flows:     list of flow dicts to analyze
            threshold: override the default anomaly threshold

        Returns:
            List of AnomalousFlow objects, sorted by anomaly score ascending
            (most anomalous first).
        """
        if not self._fitted:
            raise RuntimeError("Model not fitted. Call fit() or load() first.")

        thresh = threshold if threshold is not None else self.THRESHOLD_MEDIUM

        X, valid_idx = featurize_batch(flows)
        if X.shape[0] == 0:
            return []

        X_scaled = self._scaler.transform(X)
        scores   = self._model.score_samples(X_scaled)

        anomalies: list[AnomalousFlow] = []

        for i, (idx, score) in enumerate(zip(valid_idx, scores)):
            score = float(score)
            if score >= thresh:
                continue

            flow     = flows[idx]
            features = dict(zip(FEATURE_NAMES, X[i].tolist()))
            top_feat, reason = _explain_anomaly(features)

            # Compute percentile against training distribution
            if self._train_scores is not None:
                pct = float(np.mean(self._train_scores <= score))
            else:
                pct = 0.5

            severity = (
                "HIGH"   if score < self.THRESHOLD_HIGH
                else "MEDIUM"
            )

            anomaly = AnomalousFlow(
                src_ip=flow.get("src_ip", ""),
                dst_ip=flow.get("dst_ip", ""),
                sport=flow.get("sport", 0),
                dport=flow.get("dport", 0),
                proto=flow.get("proto", ""),
                anomaly_score=round(score, 4),
                percentile=round(pct, 3),
                features=features,
                top_features=top_feat,
                severity=severity,
                reason=reason,
                process=flow.get("process"),
            )
            anomalies.append(anomaly)

        anomalies.sort(key=lambda a: a.anomaly_score)
        log.info(
            "Anomaly detection: %d/%d flows flagged (threshold=%.3f)",
            len(anomalies), len(flows), thresh,
        )
        return anomalies

    def score_flow(self, flow: dict) -> Optional[float]:
        """Score a single flow. Returns anomaly score or None if unparseable."""
        if not self._fitted:
            return None
        v = featurize(flow)
        if v is None:
            return None
        v_scaled = self._scaler.transform(v.reshape(1, -1))
        return float(self._model.score_samples(v_scaled)[0])

    # ── Persistence ────────────────────────────────────────────────────────────

    def save(self, path: Path = _MODEL_PATH) -> None:
        """Serialize fitted model and scaler to disk."""
        if not self._fitted:
            raise RuntimeError("Cannot save unfitted model")
        path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "model":         self._model,
            "scaler_mean":   self._scaler.mean_,
            "scaler_std":    self._scaler.std_,
            "train_scores":  self._train_scores,
            "contamination": self.contamination,
            "feature_names": FEATURE_NAMES,
        }
        with open(path, "wb") as f:
            pickle.dump(payload, f)
        log.info("IsolationForest model saved to %s", path)

    @classmethod
    def load(cls, path: Path = _MODEL_PATH) -> "FlowAnomalyDetector":
        """Load a previously saved model."""
        with open(path, "rb") as f:
            payload = pickle.load(f)

        detector = cls(contamination=payload.get("contamination", 0.05))
        detector._model   = payload["model"]
        detector._scaler.mean_ = payload["scaler_mean"]
        detector._scaler.std_  = payload["scaler_std"]
        detector._train_scores = payload.get("train_scores")
        detector._fitted  = True

        log.info("IsolationForest model loaded from %s", path)
        return detector

    @property
    def is_fitted(self) -> bool:
        return self._fitted

    def summary(self) -> dict:
        if not self._fitted or self._train_scores is None:
            return {"fitted": False}
        return {
            "fitted":              True,
            "n_estimators":        self.n_estimators,
            "contamination":       self.contamination,
            "feature_count":       len(FEATURE_NAMES),
            "train_score_mean":    round(float(np.mean(self._train_scores)), 4),
            "train_score_p05":     round(float(np.percentile(self._train_scores, 5)), 4),
            "threshold_high":      self.THRESHOLD_HIGH,
            "threshold_medium":    self.THRESHOLD_MEDIUM,
        }
