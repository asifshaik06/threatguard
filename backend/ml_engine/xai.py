"""
File: backend/ml_engine/xai.py

Purpose:
Computes Explainable AI (XAI) feature attributions for Isolation Forest anomalies
using custom Tree-Path Information Gain Attribution (and standardized Z-score fallback).

Why this file is used:
Black-box anomaly scores do not tell SOC analysts *why* an IAM key was flagged.
Instead of adding heavy third-party attribution libraries (e.g., SHAP), ThreatGuard
walks each of the 200 decision trees in the Isolation Forest directly and attributes
the drop in sample density (`log2(n_parent) - log2(n_child + 1)`) to the feature
responsible for each split.

Project module:
Machine Learning & Explainable AI Layer (`backend.ml_engine`)

Interactions with other modules:
- `backend/ml_engine/pipeline.py`: Imports `FEATURES` for default feature order.
- `backend/ml_engine/detector.py`: Calls `explain_isolation_forest_sample(...)` inside `score_window`.
"""

# Standard library typing annotations.
from typing import Any, Dict, List, Optional, Sequence, Tuple

# Third-party NumPy import for fast attribution accumulation and sorting.
import numpy as np

# Internal canonical 12-feature and log1p-feature lists.
from backend.ml_engine.pipeline import FEATURES, LOG_FEATURES

# Plain-English labels displayed in Findings, Alerts, and the Investigation Drawer.
FEATURE_LABELS: Dict[str, str] = {
    "call_count": "API Call Burst",
    "call_velocity": "Call Velocity Spike",
    "error_ratio": "High Error Ratio",
    "unique_services": "Service Diversity",
    "unique_events": "Event Diversity",
    "enumeration_ratio": "Enumeration / Reconnaissance Ratio",
    "sensitive_count": "Sensitive / Critical Actions",
    "iam_change_count": "IAM Privilege Modifications",
    "first_service_ratio": "Unseen AWS Services",
    "first_ip": "New / First-Time Source IP",
    "off_hours": "Off-Hours Activity",
    "event_entropy": "Unusual Event Randomness",
}


def _apply_log1p(
    x_raw: np.ndarray,
    feature_names: Sequence[str] = FEATURES,
    log_features: Sequence[str] = LOG_FEATURES,
) -> np.ndarray:
    """Transform raw features onto the same log1p space used by StandardScaler."""
    raw_row = x_raw.flatten().astype(float) if x_raw.ndim > 1 else x_raw.astype(float)
    x_log = raw_row.copy()
    log_set = set(log_features)
    for idx, feat in enumerate(feature_names):
        if feat in log_set:
            x_log[idx] = np.log1p(max(0.0, float(x_log[idx])))
    return x_log


def _format_top_k(
    shares: np.ndarray,
    raw_row: np.ndarray,
    feature_names: Sequence[str] = FEATURES,
    top_k: int = 5,
) -> List[List[Any]]:
    """Format top-k attribution shares as plain-English [label: value, weight] pairs."""
    sorted_indices = np.argsort(-shares)
    results: List[List[Any]] = []
    for idx in sorted_indices[:top_k]:
        feat = feature_names[idx]
        label = FEATURE_LABELS.get(feat, feat)
        val = float(raw_row[idx])
        val_str = (
            f"{val:.2f}"
            if not val.is_integer()
            else f"{int(val)}"
        )
        if feat == "error_ratio":
            val_str = f"{round(val * 100)}%"
        elif feat == "enumeration_ratio":
            val_str = f"{round(val * 100)}%"
        elif feat == "first_ip":
            val_str = "Yes (New IP)" if val > 0.5 else "Known IP"
        elif feat == "off_hours":
            val_str = "Yes (Odd Hour)" if val > 0.5 else "Normal Business Hours"

        results.append([f"{label}: {val_str}", round(float(shares[idx]), 3)])
    return results


def compute_isolation_forest_shares(
    model: Any,
    scaler: Any,
    x_raw: np.ndarray,
    x_transformed: np.ndarray,
    feature_names: Sequence[str] = FEATURES,
    log_features: Sequence[str] = LOG_FEATURES,
) -> Optional[np.ndarray]:
    """Compute normalized per-feature Tree-Path Information Gain shares (or None on fallback)."""
    n_features = len(feature_names)
    attributions = np.zeros(n_features, dtype=float)
    x_row = x_transformed.reshape(1, -1) if x_transformed.ndim == 1 else x_transformed

    estimators = getattr(model, "estimators_", [])
    if not estimators:
        return None

    for tree_estimator in estimators:
        tree = tree_estimator.tree_
        node = 0
        while tree.children_left[node] != tree.children_right[node]:
            feat_idx = tree.feature[node]
            thresh = tree.threshold[node]
            n_parent = float(tree.n_node_samples[node])

            if x_row[0, feat_idx] <= thresh:
                next_node = tree.children_left[node]
            else:
                next_node = tree.children_right[node]

            n_child = float(tree.n_node_samples[next_node])
            gain = max(0.0, np.log2(n_parent) - np.log2(n_child + 1.0))
            attributions[feat_idx] += gain
            node = next_node

    if attributions.sum() <= 1e-9:
        return None

    return attributions / attributions.sum()


def compute_zscore_shares(
    scaler: Any,
    x_raw: np.ndarray,
    feature_names: Sequence[str] = FEATURES,
    log_features: Sequence[str] = LOG_FEATURES,
    x_log: Optional[np.ndarray] = None,
) -> np.ndarray:
    """Compute normalized per-feature |z| shares on log1p-transformed features."""
    log_row = (
        x_log.flatten().astype(float)
        if x_log is not None
        else _apply_log1p(x_raw, feature_names, log_features)
    )
    mean = getattr(scaler, "mean_", np.zeros(len(feature_names)))
    var = getattr(scaler, "var_", np.ones(len(feature_names)))
    std = np.maximum(np.sqrt(var), 0.1)

    z = np.abs((log_row - mean) / std)
    z_sum = float(z.sum()) if float(z.sum()) > 1e-12 else 1.0
    if float(z.sum()) <= 1e-12:
        return np.full(len(feature_names), 1.0 / len(feature_names), dtype=float)
    return z / z_sum


def explain_isolation_forest_sample(
    model: Any,
    scaler: Any,
    x_raw: np.ndarray,
    x_transformed: np.ndarray,
    feature_names: List[str] = FEATURES,
    top_k: int = 5,
    log_features: Sequence[str] = LOG_FEATURES,
) -> List[Tuple[str, float]]:
    """
    Compute Tree-Path Information Gain feature attributions across an Isolation Forest.
    Falls back to standardized log1p Z-score shares if estimators are unavailable.
    """
    raw_row = x_raw.flatten() if x_raw.ndim == 1 else x_raw[0]
    shares = compute_isolation_forest_shares(
        model,
        scaler,
        x_raw,
        x_transformed,
        feature_names=feature_names,
        log_features=log_features,
    )
    if shares is None:
        return explain_zscore_sample(
            scaler,
            x_raw,
            feature_names,
            top_k,
            log_features=log_features,
        )
    return _format_top_k(shares, raw_row, feature_names, top_k=top_k)


def explain_zscore_sample(
    scaler: Any,
    x_raw: np.ndarray,
    feature_names: List[str] = FEATURES,
    top_k: int = 5,
    log_features: Sequence[str] = LOG_FEATURES,
    x_log: Optional[np.ndarray] = None,
) -> List[Tuple[str, float]]:
    """
    Compute feature attribution using standardized Z-score deviation on log1p(x),
    matching how the training StandardScaler was fitted.
    """
    raw_row = x_raw.flatten() if x_raw.ndim == 1 else x_raw[0]
    shares = compute_zscore_shares(
        scaler,
        x_raw,
        feature_names=feature_names,
        log_features=log_features,
        x_log=x_log,
    )
    return _format_top_k(shares, raw_row, feature_names, top_k=top_k)


def explain_ensemble_sample(
    iso_model: Any,
    scaler: Any,
    x_raw: np.ndarray,
    x_transformed: np.ndarray,
    triggered_by: Optional[str],
    feature_names: List[str] = FEATURES,
    top_k: int = 5,
    log_features: Sequence[str] = LOG_FEATURES,
    x_log: Optional[np.ndarray] = None,
) -> Tuple[List[List[Any]], str]:
    """
    Build unified OR-ensemble explanation matching whichever detector(s) triggered:
    - `isolation_forest` -> Tree-Path Information Gain shares (`tree_path`)
    - `zscore` -> Standardized log1p Z-score shares (`zscore_standardized`)
    - `both` -> Equal-weighted average of Tree-Path and Z-score shares (`unified_tree_path_and_zscore`)
    """
    raw_row = x_raw.flatten() if x_raw.ndim == 1 else x_raw[0]
    tp_shares = (
        compute_isolation_forest_shares(
            iso_model,
            scaler,
            x_raw,
            x_transformed,
            feature_names=feature_names,
            log_features=log_features,
        )
        if triggered_by in ("isolation_forest", "both")
        else None
    )
    zs_shares = (
        compute_zscore_shares(
            scaler,
            x_raw,
            feature_names=feature_names,
            log_features=log_features,
            x_log=x_log,
        )
        if triggered_by in ("zscore", "both")
        else None
    )

    if triggered_by == "both" and tp_shares is not None and zs_shares is not None:
        combined = 0.5 * tp_shares + 0.5 * zs_shares
        tot = float(combined.sum())
        shares = combined / tot if tot > 1e-12 else zs_shares
        return _format_top_k(shares, raw_row, feature_names, top_k=top_k), "unified_tree_path_and_zscore"

    if triggered_by == "zscore" and zs_shares is not None:
        return _format_top_k(zs_shares, raw_row, feature_names, top_k=top_k), "zscore_standardized"

    if tp_shares is not None:
        return _format_top_k(tp_shares, raw_row, feature_names, top_k=top_k), "tree_path"

    fallback = compute_zscore_shares(
        scaler,
        x_raw,
        feature_names=feature_names,
        log_features=log_features,
        x_log=x_log,
    )
    return _format_top_k(fallback, raw_row, feature_names, top_k=top_k), "zscore_standardized"
