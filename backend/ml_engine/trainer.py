"""
File: backend/ml_engine/trainer.py

Purpose:
Provides the complete, readable, and reproducible Python ML training, preprocessing,
threshold calibration, evaluation, and model-serialization pipeline for ThreatGuard.

Why this file is used:
Previously, the training and evaluation workflow that produced `models/baseline_v1.joblib`
lived inside CLI script helper functions (`scripts/train_eval.py`). Separating the core
ML functions into `backend/ml_engine/trainer.py` makes every step—from dataset split and
`StandardScaler` preprocessing to `IsolationForest`, `LocalOutlierFactor`, `OneClassSVM`,
threshold calibration, and `joblib` export—importable, inspectable, and testable.

Project module:
Machine Learning & Behavioral Feature Engineering Engine (`backend.ml_engine`)

Interactions with other modules:
- `backend/ml_engine/pipeline.py`: Supplies `FEATURES`, `LOG_FEATURES`, `START`,
  `gen_benign`, `gen_attacks`, `read_records`, `to_frame`, and `windows`.
- `scripts/train_eval.py`: CLI entry point delegating dataset loading, training,
  evaluation, verification, and `models/baseline_v1.joblib` export to this module.
- `scripts/multi_seed.py`: Uses the shared preprocessing, fitting, and scoring
  functions to measure stability across 20 random seeds.
- `backend/ml_engine/detector.py`: Loads the serialized bundle produced by this module
  at Flask startup to score live CloudTrail events.
"""

# ============================================================================
# 1. Model, Data, and Persistence Imports
# ============================================================================
from datetime import datetime, timezone
import glob
import hashlib
import os
import platform
from typing import Any, Dict, List, Optional, Tuple

import joblib
import numpy as np
import pandas as pd
import sklearn

# Unsupervised scikit-learn anomaly detection algorithms and standardization scaler.
from sklearn.ensemble import IsolationForest
from sklearn.metrics import (
    average_precision_score,
    precision_recall_fscore_support,
    roc_auc_score,
)
from sklearn.neighbors import LocalOutlierFactor
from sklearn.preprocessing import StandardScaler
from sklearn.svm import OneClassSVM

# Shared ThreatGuard dataset generators and 12-feature window builders.
from backend.ml_engine.pipeline import (
    FEATURES,
    LOG_FEATURES,
    MIN_ERROR_RATIO_CALLS,
    START,
    gen_attacks,
    gen_benign,
    read_records,
    to_frame,
    windows,
)

# ============================================================================
# 2. Training, Scaling, Algorithm, and Threshold Configuration Constants
# ============================================================================
# Human-readable labels for the detectors benchmarked in ThreatGuard.
DETECTOR_NAMES: Dict[str, str] = {
    "or_ensemble": "OR Ensemble (IF+Z)",
    "zscore": "Z-score",
    "isolation_forest": "Isolation Forest",
    "lof": "LocalOutlierFactor",
    "ocsvm": "OneClassSVM",
}

# Temporal dataset boundaries (matching the 21-day synthetic simulation horizon):
# - Days 0 to 9   -> Benign training windows (used to fit scaler and ML models)
# - Days 10 to 13 -> Benign validation windows (used only to set thresholds)
# - Days 14 to 20 -> Held-out benign + injected attack test windows
TRAIN_END: pd.Timestamp = START + pd.Timedelta(days=10)
VAL_END: pd.Timestamp = START + pd.Timedelta(days=14)

# Variance floor applied to Z-score standardization so near-constant benign features
# (e.g., `sensitive_count = 0` in training) cannot divide by near-zero std.
ZSCORE_VARIANCE_FLOOR: float = 0.1

# Quantiles on benign validation windows: 0.99 for individual models, 0.995 per detector in OR ensemble.
CALIBRATION_QUANTILE: float = 0.99
CALIBRATION_QUANTILE_ENSEMBLE: float = 0.995

# Runtime detector modes selectable via DETECTOR_MODE.
DETECTOR_MODES: Tuple[str, str] = ("ensemble", "isolation_forest")
DEFAULT_DETECTOR_MODE: str = "ensemble"

# Provenance metadata stored inside `models/baseline_v2.joblib`.
WINDOW_SIZE: str = "5min"
THRESHOLD_RULE: str = "99th percentile of benign validation scores"
ENSEMBLE_THRESHOLD_RULE: str = (
    "99.5th percentile per detector (Isolation Forest OR Z-score) on benign validation scores"
)
DEFAULT_MODEL_PATH: str = "models/baseline_v2.joblib"

# Exact hyperparameters used to build the three scikit-learn estimators.
ISOLATION_FOREST_PARAMS: Dict[str, Any] = {
    "n_estimators": 200,
    "random_state": 0,
}
LOF_PARAMS: Dict[str, Any] = {
    "n_neighbors": 20,
    "novelty": True,  # Required so LOF can call score_samples() on unseen test windows.
}
OCSVM_PARAMS: Dict[str, Any] = {
    "nu": 0.01,
    "gamma": "scale",
}


# ============================================================================
# 3. Dataset Loading & Leakage-Free Split Preparation
# ============================================================================
# Stateful History Policy:
# - In `split_mode="time"`, per-principal causal history (`hist[p]`) is fitted ONLY on
#   `train_benign` (Days 0-9) and frozen read-only (`freeze_history=True`) when scoring
#   `val_benign` and `test` windows. Neither validation nor test windows (benign or attack)
#   can mutate `train_history` or contaminate subsequent benign windows.
# - In `split_mode="identity"`, `train`, `val`, and `test` contain disjoint sets of IAM
#   principals. Each split starts with empty history and updates per-principal history ONLY
#   on benign windows (`update_on_attack=False`); attack windows never modify `hist[p]`.
SPLIT_MODES = ("time", "identity", "legacy")


def _tag_post_attack_benign(
    test_benign: pd.DataFrame,
    test_attacks: pd.DataFrame,
) -> pd.DataFrame:
    """Label benign windows occurring strictly after an attack on the same principal."""
    tagged = test_benign.copy()
    if tagged.empty or test_attacks.empty:
        tagged["post_attack"] = False
        return tagged
    first_attack = test_attacks.groupby("principal")["win"].min()
    first_map = first_attack.to_dict()
    tagged["post_attack"] = [
        (p in first_map) and (w > first_map[p])
        for p, w in zip(tagged["principal"], tagged["win"])
    ]
    return tagged


def prepare_controlled_splits(
    benign_seed: int = 0,
    attack_seed: int = 1,
    days: int = 21,
    users: int = 25,
    split_mode: str = "time",
    attack_difficulty: str = "easy",
    return_history: bool = False,
) -> Any:
    """
    Generate controlled synthetic CloudTrail data and split without cross-split leakage.

    Args:
        benign_seed: Random seed for weekday benign traffic (`gen_benign`).
        attack_seed: Random seed for injected attacks (`gen_attacks`).
        days: Total simulated calendar days (default: 21).
        users: Number of synthetic IAM identities (default: 25).
        split_mode:
            - `"time"`: Chronological train/val/test split computed per split with frozen
              train-derived `hist[p]` for val/test and `update_on_attack=False`.
            - `"identity"`: Disjoint user holdout (60% train / 20% val / 20% test, with both
              attacked and purely benign users in test); each split builds benign-only history.
            - `"legacy"`: Original single-pass concatenated split kept only for `--verify-only`
              reproducibility checks against `models/baseline_v1.joblib`.
        attack_difficulty: `"easy"` (original bursts at 03:00 UTC) or `"hard"` (mixed hours,
            mixed known/new IPs, slow-and-low variants).
        return_history: If True, also return `(train_history, split_metadata)` as 5th/6th items.

    Returns:
        `(train_benign, val_benign, test_benign, test_attacks)` (or with `train_history, meta`
        when `return_history=True`).
    """
    if split_mode not in SPLIT_MODES:
        raise ValueError(f"Unsupported split_mode '{split_mode}'. Expected one of {SPLIT_MODES}.")

    raw_benign = gen_benign(days=days, users=users, seed=benign_seed)
    known_ips = dict(zip(raw_benign["principal"], raw_benign["ip"]))

    if split_mode == "legacy":
        raw_attacks = gen_attacks(
            seed=attack_seed,
            days=days,
            users=users,
            difficulty=attack_difficulty,
            known_ips=known_ips,
        )
        raw_events = pd.concat([raw_benign, raw_attacks]).sort_values("time")
        all_windows = windows(raw_events)
        benign = all_windows[all_windows.label == 0]
        attacks = all_windows[all_windows.label == 1]
        train_benign = benign[benign.win < TRAIN_END]
        val_benign = benign[(benign.win >= TRAIN_END) & (benign.win < VAL_END)]
        test_benign = _tag_post_attack_benign(benign[benign.win >= VAL_END], attacks)
        if return_history:
            return train_benign, val_benign, test_benign, attacks, {}, {"split_mode": "legacy"}
        return train_benign, val_benign, test_benign, attacks

    if split_mode == "time":
        raw_attacks = gen_attacks(
            seed=attack_seed,
            days=days,
            users=users,
            difficulty=attack_difficulty,
            min_day=14,
            known_ips=known_ips,
        )
        raw_train = raw_benign[raw_benign["time"] < TRAIN_END].sort_values("time")
        raw_val = raw_benign[
            (raw_benign["time"] >= TRAIN_END) & (raw_benign["time"] < VAL_END)
        ].sort_values("time")
        raw_test_benign = raw_benign[raw_benign["time"] >= VAL_END]
        raw_test_attacks = raw_attacks[raw_attacks["time"] >= VAL_END]
        raw_test = pd.concat([raw_test_benign, raw_test_attacks]).sort_values("time")

        train_benign, train_history = windows(
            raw_train,
            initial_history=None,
            freeze_history=False,
            update_on_attack=False,
            return_history=True,
        )
        val_benign = windows(
            raw_val,
            initial_history=train_history,
            freeze_history=True,
            update_on_attack=False,
        )
        test_all = windows(
            raw_test,
            initial_history=train_history,
            freeze_history=True,
            update_on_attack=False,
        )
        test_benign = _tag_post_attack_benign(
            test_all[test_all.label == 0],
            test_all[test_all.label == 1],
        )
        test_attacks = test_all[test_all.label == 1].copy()
        meta = {
            "split_mode": "time",
            "attack_difficulty": attack_difficulty,
            "history_policy": "fit on train only; frozen read-only for val and test",
        }
        if return_history:
            return train_benign, val_benign, test_benign, test_attacks, train_history, meta
        return train_benign, val_benign, test_benign, test_attacks

    # split_mode == "identity"
    all_users = sorted(raw_benign["principal"].unique().tolist())
    rng = np.random.default_rng(benign_seed)
    perm = list(rng.permutation(all_users))
    n_total = len(perm)
    n_val = max(1, round(n_total * 0.2))
    n_test = max(1, round(n_total * 0.2))
    n_train = max(1, n_total - n_val - n_test)
    train_users = sorted(perm[:n_train])
    val_users = sorted(perm[n_train : n_train + n_val])
    test_users = sorted(perm[n_train + n_val :])

    # Keep at least one purely benign user in test alongside attacked users.
    n_attacked = max(1, len(test_users) - max(1, len(test_users) // 3))
    attacked_test_users = sorted(test_users[:n_attacked])
    benign_only_test_users = sorted(test_users[n_attacked:])

    raw_attacks = gen_attacks(
        seed=attack_seed,
        days=days,
        users=users,
        target_users=attacked_test_users,
        difficulty=attack_difficulty,
        min_day=14,
        known_ips=known_ips,
    )

    raw_train = raw_benign[raw_benign["principal"].isin(train_users)].sort_values("time")
    raw_val = raw_benign[raw_benign["principal"].isin(val_users)].sort_values("time")
    raw_test_benign = raw_benign[raw_benign["principal"].isin(test_users)]
    raw_test = pd.concat([raw_test_benign, raw_attacks]).sort_values("time")

    train_benign, train_history = windows(
        raw_train,
        initial_history=None,
        freeze_history=False,
        update_on_attack=False,
        return_history=True,
    )
    val_benign = windows(
        raw_val,
        initial_history=None,
        freeze_history=False,
        update_on_attack=False,
    )
    test_all = windows(
        raw_test,
        initial_history=None,
        freeze_history=False,
        update_on_attack=False,
    )
    test_benign = _tag_post_attack_benign(
        test_all[test_all.label == 0],
        test_all[test_all.label == 1],
    )
    test_attacks = test_all[test_all.label == 1].copy()
    meta = {
        "split_mode": "identity",
        "attack_difficulty": attack_difficulty,
        "history_policy": "disjoint users per split; causal benign-only warmup per split",
        "train_users": train_users,
        "val_users": val_users,
        "test_users": test_users,
        "attacked_test_users": attacked_test_users,
        "benign_only_test_users": benign_only_test_users,
    }
    if return_history:
        return train_benign, val_benign, test_benign, test_attacks, train_history, meta
    return train_benign, val_benign, test_benign, test_attacks


def prepare_validation_with_attacks(
    benign_seed: int = 0,
    val_attack_seed: int = 501,
    days: int = 21,
    users: int = 25,
    split_mode: str = "time",
    attack_difficulty: str = "easy",
    train_history: Optional[Dict[str, Dict[str, Any]]] = None,
    meta: Optional[Dict[str, Any]] = None,
) -> Tuple[pd.DataFrame, pd.DataFrame]:
    """
    Build a leakage-free validation set containing both benign and attack windows
    for validation PR-curve threshold selection (never touches test data or train_history).
    """
    raw_benign = gen_benign(days=days, users=users, seed=benign_seed)
    known_ips = dict(zip(raw_benign["principal"], raw_benign["ip"]))

    if split_mode == "time":
        raw_val_ben = raw_benign[
            (raw_benign["time"] >= TRAIN_END) & (raw_benign["time"] < VAL_END)
        ]
        raw_val_att = gen_attacks(
            seed=val_attack_seed,
            days=14,
            users=users,
            difficulty=attack_difficulty,
            min_day=10,
            max_day=14,
            known_ips=known_ips,
        )
        raw_val_att = raw_val_att[
            (raw_val_att["time"] >= TRAIN_END) & (raw_val_att["time"] < VAL_END)
        ]
        raw_val = pd.concat([raw_val_ben, raw_val_att]).sort_values("time")
        val_all = windows(
            raw_val,
            initial_history=train_history,
            freeze_history=True,
            update_on_attack=False,
        )
        return val_all[val_all.label == 0].copy(), val_all[val_all.label == 1].copy()

    if split_mode == "identity":
        val_users = (meta or {}).get("val_users")
        if not val_users:
            all_users = sorted(raw_benign["principal"].unique().tolist())
            rng = np.random.default_rng(benign_seed)
            perm = list(rng.permutation(all_users))
            n_val = max(1, round(len(perm) * 0.2))
            n_test = max(1, round(len(perm) * 0.2))
            n_train = max(1, len(perm) - n_val - n_test)
            val_users = sorted(perm[n_train : n_train + n_val])
        n_att = max(1, len(val_users) - max(1, len(val_users) // 3))
        val_attacked = sorted(val_users[:n_att])
        raw_val_ben = raw_benign[raw_benign["principal"].isin(val_users)]
        raw_val_att = gen_attacks(
            seed=val_attack_seed,
            days=days,
            users=users,
            target_users=val_attacked,
            difficulty=attack_difficulty,
            min_day=14,
            known_ips=known_ips,
        )
        raw_val = pd.concat([raw_val_ben, raw_val_att]).sort_values("time")
        val_all = windows(
            raw_val,
            initial_history=None,
            freeze_history=False,
            update_on_attack=False,
        )
        return val_all[val_all.label == 0].copy(), val_all[val_all.label == 1].copy()

    raise ValueError(f"Validation attack generation only supports 'time' or 'identity', got '{split_mode}'.")


def discover_cloudtrail_files(
    folder: str,
    limit: Optional[int] = None,
) -> List[Tuple[str, str]]:
    """
    Recursively discover `.json` or `.json.gz` CloudTrail log files under `folder`.

    Args:
        folder: Root directory containing CloudTrail JSON/GZ log files.
        limit: Optional slice limit (`None` loads all matching files sorted by path).

    Returns:
        List of `(filename, full_path)` tuples.
    """
    files = sorted(glob.glob(os.path.join(folder, "**", "*.json*"), recursive=True))
    return [(os.path.basename(path), path) for path in files[:limit]]


# ============================================================================
# 4. Feature Selection & Log1p Preprocessing
# ============================================================================
def preprocess_window_features(window_df: pd.DataFrame) -> np.ndarray:
    """
    Select the canonical 12 `FEATURES` columns and apply `log1p` to skewed counts.

    Why `np.log1p(x)` (`ln(1 + x)`) is applied:
    Cloud API call counts and velocity spikes vary by orders of magnitude (e.g., 1 call vs
    450 calls). Log compression tames extreme variance before fitting `StandardScaler`,
    while leaving bounded ratios (`error_ratio`, `enumeration_ratio`) and binary flags
    (`first_ip`, `off_hours`) on their original linear scale.

    Args:
        window_df: Window DataFrame returned by `backend.ml_engine.pipeline.windows`.

    Returns:
        2D NumPy float matrix of shape `(n_windows, 12)` ready for scaling/inference.
    """
    matrix = window_df[FEATURES].copy()
    matrix[LOG_FEATURES] = np.log1p(matrix[LOG_FEATURES])
    return matrix.to_numpy(float)


# ============================================================================
# 5. StandardScaler & Unsupervised Algorithm Initialization / Training
# ============================================================================
def build_standard_scaler() -> StandardScaler:
    """Instantiate scikit-learn's `StandardScaler` with ThreatGuard defaults."""
    return StandardScaler()


def build_unsupervised_detectors() -> Dict[str, Any]:
    """
    Instantiate the three scikit-learn anomaly detection algorithms.

    Why each algorithm is included:
    - `isolation_forest` (`n_estimators=200`, `random_state=0`): Primary runtime detector;
      isolates anomalies cleanly in high-dimensional behavioral feature spaces and scales
      deterministically for Tree-Path XAI (`backend/ml_engine/xai.py`).
    - `lof` (`n_neighbors=20`, `novelty=True`): Density-based benchmark comparing local
      neighborhood density against the training manifold.
    - `ocsvm` (`nu=0.01`, `gamma="scale"`): Kernel boundary benchmark wrapping normal
      behavior inside a smooth RBF margin.

    Returns:
        Dictionary of unfitted scikit-learn estimator instances.
    """
    return {
        "isolation_forest": IsolationForest(**ISOLATION_FOREST_PARAMS),
        "lof": LocalOutlierFactor(**LOF_PARAMS),
        "ocsvm": OneClassSVM(**OCSVM_PARAMS),
    }


def fit_scaler_and_detectors(
    X_train: np.ndarray,
) -> Tuple[StandardScaler, Dict[str, Any]]:
    """
    Fit `StandardScaler` and all three unsupervised detectors on benign training windows.

    Why only benign training data is used:
    Anomaly detectors learn a baseline model of normal cloud usage so novel attacks can
    be flagged without depending on pre-labeled attack signatures.

    Args:
        X_train: Preprocessed 2D matrix from `preprocess_window_features(train_benign)`.

    Returns:
        Tuple `(fitted_scaler, fitted_models_dict)`.
    """
    scaler = build_standard_scaler().fit(X_train)
    X_scaled = scaler.transform(X_train)

    detectors = build_unsupervised_detectors()
    fitted_models = {
        name: estimator.fit(X_scaled) for name, estimator in detectors.items()
    }
    return scaler, fitted_models


# ============================================================================
# 6. Anomaly Scoring & Threshold Calibration
# ============================================================================
def compute_or_ensemble_scores(
    scores_if: np.ndarray,
    scores_z: np.ndarray,
    ensemble_thresholds: Dict[str, float],
) -> np.ndarray:
    """Compute normalized OR-ensemble scores where values > 1.0 trigger an alert."""
    thr_if = max(float(ensemble_thresholds["isolation_forest"]), 1e-9)
    thr_z = max(float(ensemble_thresholds["zscore"]), 1e-9)
    return np.maximum(scores_if / thr_if, scores_z / thr_z)


def score_all_detectors(
    scaler: StandardScaler,
    models: Dict[str, Any],
    X_preprocessed: np.ndarray,
    ensemble_thresholds: Optional[Dict[str, float]] = None,
) -> Dict[str, np.ndarray]:
    """
    Compute continuous anomaly scores for Z-score, Isolation Forest, LOF, and One-Class SVM
    (and `or_ensemble` when `ensemble_thresholds` is supplied).
    """
    X_scaled = scaler.transform(X_preprocessed)

    # Apply the 0.1 variance floor on raw std so sparse features (std ~ 0) stay stable.
    std_floored = np.maximum(np.sqrt(scaler.var_), ZSCORE_VARIANCE_FLOOR)
    z_matrix = (X_preprocessed - scaler.mean_) / std_floored
    scores: Dict[str, np.ndarray] = {"zscore": np.abs(z_matrix).max(axis=1)}

    for name, estimator in models.items():
        scores[name] = -estimator.score_samples(X_scaled)

    if ensemble_thresholds and "isolation_forest" in scores and "zscore" in scores:
        scores["or_ensemble"] = compute_or_ensemble_scores(
            scores["isolation_forest"],
            scores["zscore"],
            ensemble_thresholds,
        )
    return scores


def calibrate_ensemble_thresholds(
    scaler: StandardScaler,
    models: Dict[str, Any],
    X_val_benign: np.ndarray,
    quantile: float = CALIBRATION_QUANTILE_ENSEMBLE,
) -> Dict[str, float]:
    """
    Calibrate per-detector thresholds at the 99.5th percentile of benign validation scores
    for the OR ensemble (Isolation Forest OR Z-score).
    """
    val_scores = score_all_detectors(scaler, models, X_val_benign)
    return {
        name: float(np.quantile(val_scores[name], quantile))
        for name in ("isolation_forest", "zscore")
        if name in val_scores
    }


def calibrate_thresholds(
    scaler: StandardScaler,
    models: Dict[str, Any],
    X_val_benign: np.ndarray,
    quantile: float = CALIBRATION_QUANTILE,
) -> Dict[str, float]:
    """
    Calibrate per-detector alert thresholds at the 99th percentile of benign validation scores.

    Args:
        scaler: Fitted `StandardScaler`.
        models: Fitted unsupervised models dict.
        X_val_benign: Held-out benign validation feature matrix (Days 10-13).
        quantile: Calibration quantile (default: `0.99` targeting ~1% benign alert rate).

    Returns:
        Dictionary mapping each detector name to its float decision threshold.
    """
    val_scores = score_all_detectors(scaler, models, X_val_benign)
    return {
        name: float(np.quantile(values, quantile))
        for name, values in val_scores.items()
    }


def classify_scores(
    scores: np.ndarray,
    threshold: float,
) -> np.ndarray:
    """Classify each window score strictly as anomalous (`1`) if `score > threshold` else `0`."""
    return (scores > threshold).astype(int)


# ============================================================================
# 7. Multi-Tier Benchmark Evaluation (Synthetic, Splunk Attacks, flaws.cloud)
# ============================================================================
def _compute_binary_metrics(
    s_ben: np.ndarray,
    s_att: np.ndarray,
    tau: float,
    duration_hours: float,
) -> Dict[str, Any]:
    """Compute controlled binary metrics for a single benign/attack score pair."""
    y_true = np.r_[np.zeros(len(s_ben)), np.ones(len(s_att))]
    combined_scores = np.r_[s_ben, s_att]
    y_pred = classify_scores(combined_scores, tau)
    precision, recall, f1, _ = precision_recall_fscore_support(
        y_true,
        y_pred,
        average="binary",
        zero_division=0,
    )
    ben_pred = classify_scores(s_ben, tau)
    roc = float(roc_auc_score(y_true, combined_scores)) if len(np.unique(y_true)) == 2 else 0.0
    return dict(
        precision=round(float(precision), 3),
        recall=round(float(recall), 3),
        f1=round(float(f1), 3),
        pr_auc=round(float(average_precision_score(y_true, combined_scores)), 3),
        roc_auc=round(roc, 3),
        benign_fpr=round(float(ben_pred.mean()), 4) if len(s_ben) else 0.0,
        false_alarms_per_hour=round(float(ben_pred.sum() / duration_hours), 3),
        benign_windows=int(len(s_ben)),
        attack_windows=int(len(s_att)),
    )


def evaluate_controlled_benchmark(
    test_benign: pd.DataFrame,
    test_attacks: pd.DataFrame,
    scaler: StandardScaler,
    models: Dict[str, Any],
    thresholds: Dict[str, float],
    ensemble_thresholds: Optional[Dict[str, float]] = None,
) -> Dict[str, Dict[str, Any]]:
    """
    Evaluate all detectors on unseen held-out synthetic benign + attack windows.

    Computes Precision, Recall, F1, PR-AUC, ROC-AUC, benign false-positive rate, and
    false alarms per simulated hour, plus a slice excluding post-attack benign windows
    when `post_attack` tagging is present.
    """
    s_benign = score_all_detectors(
        scaler, models, preprocess_window_features(test_benign), ensemble_thresholds
    )
    s_attack = score_all_detectors(
        scaler, models, preprocess_window_features(test_attacks), ensemble_thresholds
    )
    eval_thresholds = dict(thresholds)
    if ensemble_thresholds and "or_ensemble" in s_benign:
        eval_thresholds["or_ensemble"] = 1.0

    duration_hours = max(
        (test_benign.win.max() - test_benign.win.min()).total_seconds() / 3600,
        1.0,
    )

    has_post_attack = "post_attack" in test_benign.columns
    clean_mask = (~test_benign["post_attack"].to_numpy(dtype=bool)) if has_post_attack else None
    if clean_mask is not None and clean_mask.any():
        clean_ben = test_benign[clean_mask]
        clean_duration_hours = max(
            (clean_ben.win.max() - clean_ben.win.min()).total_seconds() / 3600,
            1.0,
        )
    else:
        clean_duration_hours = duration_hours

    results: Dict[str, Dict[str, Any]] = {k: {} for k in eval_thresholds}
    for name, tau in eval_thresholds.items():
        results[name]["controlled"] = _compute_binary_metrics(
            s_benign[name],
            s_attack[name],
            tau,
            duration_hours,
        )
        if clean_mask is not None and clean_mask.any():
            results[name]["controlled_excluding_post_attack"] = _compute_binary_metrics(
                s_benign[name][clean_mask],
                s_attack[name],
                tau,
                clean_duration_hours,
            )
            results[name]["controlled"]["post_attack_benign_windows"] = int((~clean_mask).sum())
    return results


def evaluate_real_attack_datasets(
    attack_folder: str,
    scaler: StandardScaler,
    models: Dict[str, Any],
    thresholds: Dict[str, float],
    results: Dict[str, Dict[str, Any]],
    ensemble_thresholds: Optional[Dict[str, float]] = None,
) -> None:
    """Measure per-file detection recall across Splunk CloudTrail development cases."""
    if not attack_folder or not os.path.isdir(attack_folder):
        return
    eval_thresholds = dict(thresholds)
    if ensemble_thresholds:
        eval_thresholds["or_ensemble"] = 1.0
    for name, path in discover_cloudtrail_files(attack_folder):
        w = windows(to_frame(read_records(path), name, 1))
        if w.empty:
            continue
        scores = score_all_detectors(
            scaler, models, preprocess_window_features(w), ensemble_thresholds
        )
        for detector_key, tau in eval_thresholds.items():
            if detector_key not in scores:
                continue
            results.setdefault(detector_key, {}).setdefault("new_real_recall", {})[name] = dict(
                windows=len(w),
                recall=round(float(classify_scores(scores[detector_key], tau).mean()), 3),
            )


def evaluate_unlabelled_flaws_logs(
    flaws_folder: str,
    file_limit: Optional[int],
    scaler: StandardScaler,
    models: Dict[str, Any],
    thresholds: Dict[str, float],
    results: Dict[str, Dict[str, Any]],
    ensemble_thresholds: Optional[Dict[str, float]] = None,
) -> Optional[pd.DataFrame]:
    """
    Evaluate real unlabelled flaws.cloud chunks and return top-50 OR-ensemble/IF windows.
    """
    if not flaws_folder or not os.path.isdir(flaws_folder):
        return None
    chunks = []
    for name, path in discover_cloudtrail_files(flaws_folder, limit=file_limit):
        print("reading", name)
        chunks.append(to_frame(read_records(path), "flaws", -1))
    if not chunks:
        return None

    w = windows(pd.concat(chunks).sort_values("time"))
    scores = score_all_detectors(
        scaler, models, preprocess_window_features(w), ensemble_thresholds
    )
    eval_thresholds = dict(thresholds)
    if ensemble_thresholds and "or_ensemble" in scores:
        eval_thresholds["or_ensemble"] = 1.0
    for detector_key, tau in eval_thresholds.items():
        if detector_key not in scores:
            continue
        results.setdefault(detector_key, {})["old_real_unlabelled"] = dict(
            windows=len(w),
            alert_rate=round(
                float(classify_scores(scores[detector_key], tau).mean()), 4
            ),
        )
    sort_col = scores.get("or_ensemble", scores["isolation_forest"])
    return (
        w.assign(score=sort_col)
        .sort_values("score", ascending=False)
        .head(50)
    )


# ============================================================================
# 8. Model Bundle Packaging, Serialization, Loading, and Comparison
# ============================================================================
def compute_training_data_hash(train_df: pd.DataFrame) -> str:
    """Compute a deterministic SHA-256 hash over training principal, window, and 12 features."""
    cols = [c for c in ("principal", "win", *FEATURES) if c in train_df.columns]
    canonical = train_df[cols].sort_values([c for c in ("principal", "win") if c in cols]).reset_index(drop=True)
    csv_bytes = canonical.to_csv(index=False).encode("utf-8")
    return hashlib.sha256(csv_bytes).hexdigest()


def build_model_bundle(
    scaler: StandardScaler,
    models: Dict[str, Any],
    thresholds: Dict[str, float],
    ensemble_thresholds: Optional[Dict[str, float]] = None,
    training_metadata: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Assemble the ThreatGuard `.joblib` model card, statistics, thresholds, and provenance."""
    std_floored = np.maximum(np.sqrt(scaler.var_), ZSCORE_VARIANCE_FLOOR)
    zscore_stats = {
        "mean": scaler.mean_.tolist(),
        "var": scaler.var_.tolist(),
        "std_floored": std_floored.tolist(),
        "variance_floor": ZSCORE_VARIANCE_FLOOR,
        "features": list(FEATURES),
        "log_features": list(LOG_FEATURES),
    }
    ens_thr = dict(ensemble_thresholds or {})
    metadata = {
        "artifact_version": "v2" if ens_thr else "v1",
        "created_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "error_ratio_definition": f"min_calls_guard_{MIN_ERROR_RATIO_CALLS} (0.0 when call_count < {MIN_ERROR_RATIO_CALLS})",
        "package_versions": {
            "python": platform.python_version(),
            "numpy": np.__version__,
            "pandas": pd.__version__,
            "scikit_learn": sklearn.__version__,
            "joblib": joblib.__version__,
        },
        "thresholds": dict(thresholds),
        "ensemble_thresholds": ens_thr,
    }
    if training_metadata:
        metadata.update(training_metadata)

    return dict(
        scaler=scaler,
        models=models,
        thresholds=thresholds,
        ensemble_thresholds=ens_thr,
        zscore_stats=zscore_stats,
        features=FEATURES,
        log_features=LOG_FEATURES,
        window=WINDOW_SIZE,
        threshold_rule=THRESHOLD_RULE,
        ensemble_threshold_rule=ENSEMBLE_THRESHOLD_RULE,
        detector_modes=list(DETECTOR_MODES),
        default_detector_mode=DEFAULT_DETECTOR_MODE,
        metadata=metadata,
    )


def save_model_bundle(
    bundle: Dict[str, Any],
    output_path: str = DEFAULT_MODEL_PATH,
) -> str:
    """Persist a model bundle dictionary safely to disk with `joblib.dump()`."""
    parent = os.path.dirname(output_path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    joblib.dump(bundle, output_path)
    return output_path


def load_model_bundle(model_path: str = DEFAULT_MODEL_PATH) -> Dict[str, Any]:
    """
    Load a trusted local `.joblib` bundle generated inside this repository.

    Security note: `joblib.load()` uses pickle deserialization internally; never call
    this on untrusted external files.
    """
    return joblib.load(model_path)


def compare_bundles(
    reference_bundle: Dict[str, Any],
    candidate_bundle: Dict[str, Any],
    evaluation_windows: pd.DataFrame,
) -> Dict[str, Any]:
    """
    Verify prediction, threshold, feature, and score parity between two model bundles.
    """
    X_eval = preprocess_window_features(evaluation_windows)
    ref_ens = reference_bundle.get("ensemble_thresholds") or None
    cand_ens = candidate_bundle.get("ensemble_thresholds") or None
    scores_ref = score_all_detectors(
        reference_bundle["scaler"], reference_bundle["models"], X_eval, ref_ens
    )
    scores_cand = score_all_detectors(
        candidate_bundle["scaler"], candidate_bundle["models"], X_eval, cand_ens
    )

    threshold_diffs = {
        k: abs(
            float(reference_bundle["thresholds"][k])
            - float(candidate_bundle["thresholds"][k])
        )
        for k in reference_bundle["thresholds"]
        if k in candidate_bundle["thresholds"]
    }
    ensemble_threshold_diffs = (
        {
            k: abs(float(ref_ens[k]) - float(cand_ens[k]))
            for k in ref_ens
            if cand_ens and k in cand_ens
        }
        if ref_ens and cand_ens
        else {}
    )
    detector_diffs: Dict[str, Dict[str, Any]] = {}
    for k in reference_bundle["thresholds"]:
        if k not in scores_cand:
            continue
        pred_ref = classify_scores(scores_ref[k], reference_bundle["thresholds"][k])
        pred_cand = classify_scores(scores_cand[k], candidate_bundle["thresholds"][k])
        detector_diffs[k] = {
            "max_score_diff": float(np.max(np.abs(scores_ref[k] - scores_cand[k]))),
            "prediction_mismatches": int(np.sum(pred_ref != pred_cand)),
            "total_windows": int(len(pred_ref)),
        }
    if "or_ensemble" in scores_ref and "or_ensemble" in scores_cand:
        pred_ref = classify_scores(scores_ref["or_ensemble"], 1.0)
        pred_cand = classify_scores(scores_cand["or_ensemble"], 1.0)
        detector_diffs["or_ensemble"] = {
            "max_score_diff": float(
                np.max(np.abs(scores_ref["or_ensemble"] - scores_cand["or_ensemble"]))
            ),
            "prediction_mismatches": int(np.sum(pred_ref != pred_cand)),
            "total_windows": int(len(pred_ref)),
        }

    ref_hash = (reference_bundle.get("metadata") or {}).get("training_data_hash")
    cand_hash = (candidate_bundle.get("metadata") or {}).get("training_data_hash")

    return {
        "features_identical": (
            list(reference_bundle.get("features", []))
            == list(candidate_bundle.get("features", []))
        ),
        "log_features_identical": (
            list(reference_bundle.get("log_features", []))
            == list(candidate_bundle.get("log_features", []))
        ),
        "training_data_hash_identical": (ref_hash == cand_hash) if (ref_hash and cand_hash) else None,
        "threshold_diffs": threshold_diffs,
        "ensemble_threshold_diffs": ensemble_threshold_diffs,
        "detector_diffs": detector_diffs,
    }
