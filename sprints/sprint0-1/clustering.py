"""
netwatch/ml/clustering.py

HDBSCAN Flow Clustering.

Groups network flows into behaviorally similar clusters using
HDBSCAN (Hierarchical Density-Based Spatial Clustering of Applications
with Noise). Unlike k-means, HDBSCAN:

    - Does not require pre-specifying the number of clusters
    - Handles variable-density clusters
    - Labels noise points as cluster -1 (outliers — most interesting)
    - Works well on high-dimensional, irregularly shaped flow data

Primary use cases in Netwatch:
    1. Cluster flows to identify C2 families in unlabeled PCAP
       (all Cobalt Strike beacons cluster together despite different IPs)
    2. Identify "noise" flows — connections that don't fit any cluster
       (single-flow exfil, one-shot exploit, reconnaissance)
    3. Group similar DGA-resolved domains across multiple PCAPs
    4. Detect lateral movement clusters (same tool, many hosts)

Algorithm sketch:
    For each pair of flows, compute distance in feature space.
    HDBSCAN finds cores of high density connected by density bridges.
    Flows far from any core become noise (label = -1).

Reference:
    Campello, Moulavi, Sander (2013) — "Density-Based Clustering Based on
    Hierarchical Density Estimates"
    McInnes, Healy, Astels (2017) — hdbscan Python library

Usage:
    from netwatch.ml.clustering import FlowClusterer

    clusterer = FlowClusterer()
    result    = clusterer.fit_predict(flows)

    print(result.summary())
    for cluster in result.clusters:
        print(cluster)  # FlowCluster(id=0, size=42, label="C2 Beacon Family")

    # Noise flows are often the most interesting
    for flow in result.noise_flows:
        print(flow)  # single-shot exploit / one-time exfil
"""

from __future__ import annotations

import logging
import time
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

import numpy as np

from netwatch.ml.anomaly import featurize_batch, FEATURE_NAMES

log = logging.getLogger("netwatch.ml.clustering")


# ── Cluster labeling heuristics ────────────────────────────────────────────────

def _label_cluster(
    flows: list[dict],
    feature_centroid: np.ndarray,
) -> str:
    """
    Heuristically label a cluster based on its member flows and centroid.

    Returns a short descriptive label like "C2 Beacon Family" or
    "Bulk Transfer" or "DNS Tunnel Group".
    """
    dports = Counter(f.get("dport", 0) for f in flows)
    protos = Counter(f.get("proto", "") for f in flows)

    # Feature indices by name
    feat = dict(zip(FEATURE_NAMES, feature_centroid.tolist()))

    iat_cv   = feat.get("iat_cv",       1.0)
    ur       = feat.get("upload_ratio", 0.5)
    bps      = feat.get("bytes_per_s",  0.0)
    pe       = feat.get("payload_entropy", 4.0)
    bpp      = feat.get("bytes_per_pkt", 500.0)

    top_port = dports.most_common(1)[0][0] if dports else 0
    top_proto = protos.most_common(1)[0][0] if protos else ""

    # C2 beacon: regular interval, low volume, HTTPS
    if iat_cv < 0.25 and bps < 100_000 and top_port in (80, 443, 8080, 8443):
        return "C2 Beacon Family"

    # DNS tunnel: mostly DNS port, moderate entropy
    if top_port == 53 or top_proto.lower() == "dns":
        if pe > 3.5:
            return "DNS Tunnel Group"
        return "DNS Traffic"

    # Bulk exfil: high upload ratio, high throughput
    if ur > 0.80 and bps > 500_000:
        return "Bulk Exfiltration"

    # Port scan: small packets, many dst ports
    if bpp < 100 and len(dports) > 20:
        return "Port Scan Group"

    # SMB lateral movement
    if top_port in (445, 139) and ur > 0.3:
        return "SMB Lateral Movement"

    # ICMP tunnel
    if top_proto.lower() == "icmp" and pe > 6.5:
        return "ICMP Covert Channel"

    # Normal HTTPS
    if top_port in (443, 8443) and 0.3 < ur < 0.7:
        return "Normal HTTPS"

    # Catch-all
    return f"Cluster (port {top_port}, proto {top_proto or '?'})"


# ── Result dataclasses ─────────────────────────────────────────────────────────

@dataclass
class FlowCluster:
    cluster_id:   int
    label:        str
    size:         int
    flows:        list[dict]
    centroid:     np.ndarray
    feature_means: dict

    # Representative flow (closest to centroid)
    representative: Optional[dict] = None

    # Risk indicators
    is_suspicious: bool  = False
    risk_reason:   str   = ""

    def __str__(self) -> str:
        flag = " ⚠" if self.is_suspicious else ""
        return (
            f"FlowCluster(id={self.cluster_id}, n={self.size}, "
            f"label='{self.label}'{flag})"
        )

    def to_dict(self) -> dict:
        return {
            "cluster_id":     self.cluster_id,
            "label":          self.label,
            "size":           self.size,
            "is_suspicious":  self.is_suspicious,
            "risk_reason":    self.risk_reason,
            "feature_means":  {k: round(v, 3) for k, v in self.feature_means.items()},
        }


@dataclass
class ClusteringResult:
    clusters:         list[FlowCluster]
    noise_flows:      list[dict]           # cluster label = -1
    noise_count:      int
    total_flows:      int
    n_clusters:       int
    noise_fraction:   float
    fit_time_ms:      float
    algorithm:        str = "HDBSCAN"

    def summary(self) -> dict:
        return {
            "total_flows":     self.total_flows,
            "n_clusters":      self.n_clusters,
            "noise_count":     self.noise_count,
            "noise_fraction":  round(self.noise_fraction, 3),
            "suspicious":      sum(1 for c in self.clusters if c.is_suspicious),
            "fit_time_ms":     round(self.fit_time_ms, 1),
        }

    def suspicious_clusters(self) -> list[FlowCluster]:
        return [c for c in self.clusters if c.is_suspicious]

    def __str__(self) -> str:
        return (
            f"ClusteringResult: {self.n_clusters} clusters, "
            f"{self.noise_count} noise flows "
            f"({self.noise_fraction:.1%}), "
            f"{sum(1 for c in self.clusters if c.is_suspicious)} suspicious"
        )


# ── Main clusterer ─────────────────────────────────────────────────────────────

class FlowClusterer:
    """
    HDBSCAN flow clustering for network forensics.

    Identifies behavioral families in PCAP traffic without requiring
    labeled training data or pre-specified cluster counts.

    The noise cluster (label = -1) is often the most forensically
    interesting: it contains flows that are unlike any group —
    single-shot exploits, unique C2 channels, one-time exfiltration.

    Algorithm parameters:
        min_cluster_size: minimum flows to form a cluster (default 5).
                          Lower = more granular clusters, more noise.
        min_samples:      controls density requirement (default 3).
                          Lower = more permissive cluster membership.
        metric:           distance metric. 'euclidean' works well for
                          normalized flow features.

    Fallback to DBSCAN (sklearn) if hdbscan not installed:
        pip install hdbscan        # preferred — faster, better
        pip install scikit-learn   # fallback — DBSCAN
    """

    def __init__(
        self,
        min_cluster_size: int   = 5,
        min_samples:      int   = 3,
        metric:           str   = "euclidean",
    ):
        self.min_cluster_size = min_cluster_size
        self.min_samples      = min_samples
        self.metric           = metric
        self._fitted_labels:  Optional[np.ndarray] = None

    def fit_predict(self, flows: list[dict]) -> ClusteringResult:
        """
        Cluster a list of flow records.

        Args:
            flows: list of flow dicts (same format as anomaly.py)

        Returns:
            ClusteringResult with clusters, noise flows, and summary.
        """
        t0 = time.monotonic()

        X, valid_idx = featurize_batch(flows)
        if X.shape[0] < self.min_cluster_size:
            log.warning("Too few flows (%d) for clustering", X.shape[0])
            return ClusteringResult(
                clusters=[], noise_flows=flows,
                noise_count=len(flows), total_flows=len(flows),
                n_clusters=0, noise_fraction=1.0, fit_time_ms=0.0,
            )

        # Normalize features
        X_norm = self._normalize(X)

        # Run clustering
        labels = self._cluster(X_norm)
        self._fitted_labels = labels

        fit_time_ms = (time.monotonic() - t0) * 1000

        # Build result
        return self._build_result(flows, valid_idx, X, X_norm, labels, fit_time_ms)

    def _cluster(self, X: np.ndarray) -> np.ndarray:
        """Run HDBSCAN or DBSCAN fallback. Returns label array."""
        try:
            import hdbscan  # type: ignore
            clusterer = hdbscan.HDBSCAN(
                min_cluster_size=self.min_cluster_size,
                min_samples=self.min_samples,
                metric=self.metric,
                core_dist_n_jobs=-1,
            )
            labels = clusterer.fit_predict(X)
            log.info("HDBSCAN: %d clusters + noise on %d flows",
                     len(set(labels)) - (1 if -1 in labels else 0), X.shape[0])
            return labels

        except ImportError:
            log.info("hdbscan not installed — falling back to DBSCAN. pip install hdbscan")
            return self._dbscan_fallback(X)

    def _dbscan_fallback(self, X: np.ndarray) -> np.ndarray:
        """DBSCAN fallback using scikit-learn."""
        try:
            from sklearn.cluster import DBSCAN  # type: ignore
            eps    = self._estimate_eps(X)
            dbscan = DBSCAN(
                eps=eps,
                min_samples=self.min_samples,
                metric=self.metric,
                n_jobs=-1,
            )
            labels = dbscan.fit_predict(X)
            log.info("DBSCAN (fallback): %d clusters + noise on %d flows",
                     len(set(labels)) - (1 if -1 in labels else 0), X.shape[0])
            return labels
        except ImportError:
            log.error("Neither hdbscan nor scikit-learn available. pip install hdbscan")
            return np.zeros(X.shape[0], dtype=int) - 1  # all noise

    @staticmethod
    def _estimate_eps(X: np.ndarray) -> float:
        """Estimate DBSCAN eps from nearest-neighbor distances (k-distance heuristic)."""
        from sklearn.neighbors import NearestNeighbors  # type: ignore
        k = min(5, X.shape[0] - 1)
        nn = NearestNeighbors(n_neighbors=k).fit(X)
        distances, _ = nn.kneighbors(X)
        kth_distances = np.sort(distances[:, -1])
        # Use the 90th percentile of kth distances as eps
        return float(np.percentile(kth_distances, 90))

    def _build_result(
        self,
        flows:      list[dict],
        valid_idx:  list[int],
        X:          np.ndarray,   # original (unscaled) features
        X_norm:     np.ndarray,   # normalized features
        labels:     np.ndarray,
        fit_time_ms: float,
    ) -> ClusteringResult:
        """Build ClusteringResult from clustering output."""

        # Group flow indices by cluster label
        label_to_indices: dict[int, list[int]] = defaultdict(list)
        for arr_i, flow_idx in enumerate(valid_idx):
            label_to_indices[int(labels[arr_i])].append((arr_i, flow_idx))

        clusters:    list[FlowCluster] = []
        noise_flows: list[dict]        = []

        for label, idx_pairs in sorted(label_to_indices.items()):
            arr_indices  = [p[0] for p in idx_pairs]
            flow_indices = [p[1] for p in idx_pairs]
            cluster_flows = [flows[i] for i in flow_indices]

            if label == -1:
                noise_flows = cluster_flows
                continue

            # Compute centroid in original feature space
            cluster_X   = X[arr_indices]
            centroid     = np.mean(cluster_X, axis=0)
            feature_means = dict(zip(FEATURE_NAMES, centroid.tolist()))

            # Find representative flow (closest to centroid)
            dists = np.linalg.norm(cluster_X - centroid, axis=1)
            rep_local_idx = int(np.argmin(dists))
            representative = cluster_flows[rep_local_idx]

            label_str = _label_cluster(cluster_flows, centroid)

            # Risk assessment
            is_suspicious, risk_reason = self._assess_risk(
                label_str, feature_means, cluster_flows
            )

            cluster = FlowCluster(
                cluster_id=label,
                label=label_str,
                size=len(cluster_flows),
                flows=cluster_flows,
                centroid=centroid,
                feature_means=feature_means,
                representative=representative,
                is_suspicious=is_suspicious,
                risk_reason=risk_reason,
            )
            clusters.append(cluster)

        n_valid = len(valid_idx)
        noise_count = len(noise_flows)

        return ClusteringResult(
            clusters=clusters,
            noise_flows=noise_flows,
            noise_count=noise_count,
            total_flows=len(flows),
            n_clusters=len(clusters),
            noise_fraction=noise_count / max(n_valid, 1),
            fit_time_ms=fit_time_ms,
        )

    @staticmethod
    def _assess_risk(
        label:         str,
        feature_means: dict,
        flows:         list[dict],
    ) -> tuple[bool, str]:
        """Determine if a cluster is suspicious based on its label and features."""
        suspicious_labels = {
            "C2 Beacon Family",
            "DNS Tunnel Group",
            "Bulk Exfiltration",
            "ICMP Covert Channel",
            "SMB Lateral Movement",
        }

        if label in suspicious_labels:
            return True, f"Cluster matches suspicious pattern: {label}"

        # Check for anomalous feature values in cluster
        ur  = feature_means.get("upload_ratio", 0.5)
        iac = feature_means.get("iat_cv", 1.0)
        pe  = feature_means.get("payload_entropy", 4.0)

        reasons = []
        if ur > 0.85:
            reasons.append(f"upload ratio {ur:.0%}")
        if iac < 0.20:
            reasons.append(f"regular intervals (iat_cv={iac:.2f})")
        if pe > 7.0:
            reasons.append(f"high entropy payload ({pe:.1f})")

        if reasons:
            return True, "Suspicious cluster features: " + ", ".join(reasons)

        return False, ""

    @staticmethod
    def _normalize(X: np.ndarray) -> np.ndarray:
        """Min-max normalize each feature to [0, 1]."""
        X_min = np.min(X, axis=0)
        X_max = np.max(X, axis=0)
        denom = X_max - X_min
        denom[denom == 0] = 1.0
        return (X - X_min) / denom

    # ── Noise flow analysis ────────────────────────────────────────────────────

    def analyze_noise(
        self,
        result: ClusteringResult,
        top_n:  int = 20,
    ) -> list[dict]:
        """
        Analyze noise flows (cluster = -1) for forensic interest.

        Noise flows are flows that don't fit any cluster — often the
        most interesting from a security perspective:
            - One-shot exploit connections
            - Unique C2 channels
            - Single-session data exfiltration
            - Reconnaissance probes

        Returns top_n noise flows with anomaly indicators.
        """
        if not result.noise_flows:
            return []

        scored = []
        for flow in result.noise_flows:
            score = self._noise_interest_score(flow)
            scored.append((score, flow))

        scored.sort(reverse=True)
        top = scored[:top_n]

        return [
            {
                "interest_score": round(s, 3),
                "src_ip":  f.get("src_ip", ""),
                "dst_ip":  f.get("dst_ip", ""),
                "dport":   f.get("dport", 0),
                "proto":   f.get("proto", ""),
                "process": f.get("process", ""),
                "bytes":   f.get("bytes_fwd", 0) + f.get("bytes_rev", 0),
            }
            for s, f in top
        ]

    @staticmethod
    def _noise_interest_score(flow: dict) -> float:
        """Score a noise flow by forensic interest (higher = more interesting)."""
        score = 0.0

        # Large data transfer in a single noise flow
        total_bytes = float(flow.get("bytes_fwd", 0) + flow.get("bytes_rev", 0))
        if total_bytes > 1_000_000:
            score += min(total_bytes / 10_000_000, 1.0) * 3.0

        # High upload ratio (exfil)
        bfwd = float(flow.get("bytes_fwd", 0))
        if total_bytes > 0:
            ur = bfwd / total_bytes
            if ur > 0.8:
                score += 2.0

        # Unusual destination port
        dport = flow.get("dport", 0)
        if dport not in (80, 443, 53, 22, 25, 465, 587, 8080, 8443):
            score += 1.0

        # Very short duration (one-shot)
        dur = float(flow.get("duration_s", 1.0))
        if dur < 0.5:
            score += 1.5

        # External destination
        dst = flow.get("dst_ip", "")
        if dst and not (dst.startswith("10.") or dst.startswith("192.168.")
                        or dst.startswith("172.")):
            score += 0.5

        return score
