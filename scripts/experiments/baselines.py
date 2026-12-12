"""
Experimental Phase 3 baselines and diagnostic candidates.

Kept strictly outside `backend/` so production behavior, `models/baseline_v1.joblib`,
and production `tau = 0.610` remain completely untouched.
"""

from typing import Any, Dict, List, Optional, Tuple

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.preprocessing import StandardScaler

from backend.ml_engine.pipeline import (
    FEATURES,
    START,
    gen_attacks,
    gen_benign,
    windows,
)
from backend.ml_engine.trainer import (
    ISOLATION_FOREST_PARAMS,
    TRAIN_END,
    VAL_END,
    ZSCORE_VARIANCE_FLOOR,
    preprocess_window_features,
    score_all_detectors,
)


# ============================================================================
# 1. Simple Rule Baseline (Validation-Chosen Error Cutoff)
# ============================================================================
class RuleBaseline:
    """
    Simple interpretable rule baseline:
        alert if (iam_change_count > 0) OR (sensitive_count > 0) OR (error_ratio > error_cutoff)
    where `error_cutoff` is selected strictly on the validation set.
    """

    def __init__(self, error_cutoff: float = 0.5) -> None:
        self.error_cutoff = error_cutoff
        self._idx_iam = FEATURES.index("iam_change_count")
        self._idx_sens = FEATURES.index("sensitive_count")
        self._idx_err = FEATURES.index("error_ratio")

    def score_raw(self, df: pd.DataFrame) -> np.ndarray:
        """Continuous score so PR-AUC/ROC-AUC can be computed cleanly.

        Any window matching `iam_change_count > 0` or `sensitive_count > 0` receives
        score `2.0 + error_ratio` (strictly above all pure `error_ratio <= 1.0` values),
        while other windows receive `error_ratio`. Decision threshold is `self.error_cutoff`.
        """
        iam_hit = (df["iam_change_count"].to_numpy(float) > 0).astype(float)
        sens_hit = (df["sensitive_count"].to_numpy(float) > 0).astype(float)
        err = df["error_ratio"].to_numpy(float)
        rule_hit = np.maximum(iam_hit, sens_hit)
        return rule_hit * 2.0 + err

    def fit_cutoff_on_val(
        self,
        val_benign: pd.DataFrame,
        val_attacks: pd.DataFrame,
    ) -> float:
        """Choose `error_cutoff` maximizing validation F1 (never touches test)."""
        y_val = np.r_[np.zeros(len(val_benign)), np.ones(len(val_attacks))]
        scores_val = np.r_[self.score_raw(val_benign), self.score_raw(val_attacks)]
        candidates = [0.15, 0.20, 0.25, 0.30, 0.35, 0.40, 0.50, 0.60, 0.75, 1.01]
        best_f1 = -1.0
        best_c = 0.50
        for c in candidates:
            pred = (scores_val > c).astype(int)
            tp = float(((pred == 1) & (y_val == 1)).sum())
            fp = float(((pred == 1) & (y_val == 0)).sum())
            fn = float(((pred == 0) & (y_val == 1)).sum())
            denom = 2 * tp + fp + fn
            f1 = (2 * tp / denom) if denom > 0 else 0.0
            if f1 > best_f1:
                best_f1 = f1
                best_c = c
        self.error_cutoff = float(best_c)
        return self.error_cutoff


# ============================================================================
# 2. Supervised Random Forest Upper Bound (Disjoint Training Attacks)
# ============================================================================
def prepare_disjoint_train_attacks(
    benign_seed: int,
    split_mode: str,
    attack_difficulty: str,
    train_users: Optional[List[str]] = None,
    days: int = 21,
    users: int = 25,
) -> pd.DataFrame:
    """
    Generate labelled attacks inside the TRAINING partition only (never overlapping
    validation or test in time or identity) to train the supervised RF upper bound.
    """
    raw_benign = gen_benign(days=days, users=users, seed=benign_seed)
    known_ips = dict(zip(raw_benign["principal"], raw_benign["ip"]))
    train_att_seed = benign_seed + 7000

    if split_mode == "time":
        raw_tr_ben = raw_benign[raw_benign["time"] < TRAIN_END]
        raw_tr_att = gen_attacks(
            seed=train_att_seed,
            days=10,
            users=users,
            difficulty=attack_difficulty,
            min_day=1,
            max_day=10,
            known_ips=known_ips,
        )
        raw_tr_att = raw_tr_att[raw_tr_att["time"] < TRAIN_END]
        raw_tr = pd.concat([raw_tr_ben, raw_tr_att]).sort_values("time")
        tr_all = windows(raw_tr, initial_history=None, freeze_history=False, update_on_attack=False)
        return tr_all[tr_all["label"] == 1].copy()

    if split_mode == "identity":
        if not train_users:
            raise ValueError("train_users must be provided for identity split RF training.")
        n_att = max(1, len(train_users) // 2)
        att_users = sorted(train_users[:n_att])
        raw_tr_ben = raw_benign[raw_benign["principal"].isin(train_users)]
        raw_tr_att = gen_attacks(
            seed=train_att_seed,
            days=days,
            users=users,
            target_users=att_users,
            difficulty=attack_difficulty,
            min_day=14,
            known_ips=known_ips,
        )
        raw_tr = pd.concat([raw_tr_ben, raw_tr_att]).sort_values("time")
        tr_all = windows(raw_tr, initial_history=None, freeze_history=False, update_on_attack=False)
        return tr_all[tr_all["label"] == 1].copy()

    raise ValueError(f"Unsupported split_mode: {split_mode}")


def fit_random_forest_upper_bound(
    train_benign: pd.DataFrame,
    train_attacks: pd.DataFrame,
    seed: int = 0,
) -> RandomForestClassifier:
    """Fit a supervised RandomForestClassifier on benign + disjoint training attacks."""
    X_ben = preprocess_window_features(train_benign)
    X_att = preprocess_window_features(train_attacks)
    X = np.vstack([X_ben, X_att])
    y = np.r_[np.zeros(len(X_ben)), np.ones(len(X_att))]
    rf = RandomForestClassifier(
        n_estimators=200,
        random_state=seed,
        class_weight="balanced",
    )
    rf.fit(X, y)
    return rf


# ============================================================================
# 3. Validation Diagnostics: Feature Sparsity, Per-Identity IF, Ensembles
# ============================================================================
def audit_feature_sparsity(train_benign: pd.DataFrame) -> List[Dict[str, Any]]:
    """Measure zero fraction, variance, and constant flags on benign training windows."""
    X_raw = train_benign[FEATURES].to_numpy(float)
    rows: List[Dict[str, Any]] = []
    for idx, fname in enumerate(FEATURES):
        col = X_raw[:, idx]
        std_val = float(np.std(col))
        rows.append(
            {
                "feature": fname,
                "zero_fraction": round(float((col == 0.0).mean()), 4),
                "mean": round(float(np.mean(col)), 4),
                "std": round(std_val, 4),
                "is_constant": bool(std_val < 1e-12),
                "is_always_zero": bool(np.all(col == 0.0)),
            }
        )
    return rows


class PerIdentityIsolationForest:
    """
    Experimental Isolation Forest trained on per-identity z-scored features.

    - When an identity exists in `train_benign`, each feature is standardized by that
      identity's own training `(mean_u, max(std_u, 0.1))`.
    - For unseen identities (e.g. in `identity` split), uses expanding causal
      per-identity benign stats once >= 3 prior windows exist, falling back to global
      training stats during cold start.
    """

    def __init__(self, variance_floor: float = ZSCORE_VARIANCE_FLOOR) -> None:
        self.variance_floor = variance_floor
        self.global_mean: np.ndarray = np.zeros(len(FEATURES))
        self.global_std: np.ndarray = np.ones(len(FEATURES))
        self.user_stats: Dict[str, Tuple[np.ndarray, np.ndarray]] = {}
        self.model = IsolationForest(**ISOLATION_FOREST_PARAMS)

    def _transform_df(self, df: pd.DataFrame, fit_users: bool = False) -> np.ndarray:
        X = preprocess_window_features(df)
        if fit_users:
            self.global_mean = X.mean(axis=0)
            self.global_std = np.maximum(X.std(axis=0), self.variance_floor)
            for p, idxs in df.groupby("principal").indices.items():
                Xp = X[list(idxs)]
                self.user_stats[str(p)] = (
                    Xp.mean(axis=0),
                    np.maximum(Xp.std(axis=0), self.variance_floor),
                )

        Z = np.zeros_like(X)
        # If unseen user (identity split), accumulate causal benign-only stats per user.
        causal_buf: Dict[str, List[np.ndarray]] = {}
        ordered_indices = np.argsort(df["win"].to_numpy())
        labels = df["label"].to_numpy() if "label" in df.columns else np.zeros(len(df))
        principals = df["principal"].astype(str).to_numpy()

        for i in ordered_indices:
            p = principals[i]
            if p in self.user_stats:
                mu, sd = self.user_stats[p]
            else:
                hist = causal_buf.get(p, [])
                if len(hist) >= 3:
                    arr = np.vstack(hist)
                    mu = arr.mean(axis=0)
                    sd = np.maximum(arr.std(axis=0), self.variance_floor)
                else:
                    mu, sd = self.global_mean, self.global_std
                if labels[i] == 0:
                    causal_buf.setdefault(p, []).append(X[i])
            Z[i] = (X[i] - mu) / sd
        return Z

    def fit(self, train_benign: pd.DataFrame) -> "PerIdentityIsolationForest":
        Z_tr = self._transform_df(train_benign, fit_users=True)
        self.model.fit(Z_tr)
        return self

    def score(self, df: pd.DataFrame) -> np.ndarray:
        Z = self._transform_df(df, fit_users=False)
        return -self.model.score_samples(Z)


class RankAvgIFZEnsemble:
    """
    Experimental rank-average ensemble combining Isolation Forest and Z-score.
    Converts each detector's raw score into empirical CDF percentile rank relative to
    benign validation scores (or training scores), then averages `(rank_if + rank_z) / 2`.
    """

    def __init__(self) -> None:
        self.ref_if: np.ndarray = np.array([])
        self.ref_z: np.ndarray = np.array([])

    def fit_reference(self, ref_if_scores: np.ndarray, ref_z_scores: np.ndarray) -> "RankAvgIFZEnsemble":
        self.ref_if = np.sort(np.asarray(ref_if_scores, dtype=float))
        self.ref_z = np.sort(np.asarray(ref_z_scores, dtype=float))
        return self

    def score(self, if_scores: np.ndarray, z_scores: np.ndarray) -> np.ndarray:
        r_if = np.searchsorted(self.ref_if, if_scores, side="right") / max(len(self.ref_if), 1)
        r_z = np.searchsorted(self.ref_z, z_scores, side="right") / max(len(self.ref_z), 1)
        return 0.5 * (r_if + r_z)


class OrIFZEnsemble:
    """
    Experimental OR ensemble combining Isolation Forest and Z-score:
        score = max(s_if / tau_if, s_z / tau_z)
    where `tau_if` and `tau_z` are calibrated on benign validation data (e.g. 99.5th pct
    so the logical union targets ~1% combined benign FPR, or 99th pct).
    Alert fires iff `score > 1.0`.
    """

    def __init__(self, tau_if: float, tau_z: float) -> None:
        self.tau_if = max(float(tau_if), 1e-9)
        self.tau_z = max(float(tau_z), 1e-9)

    def score(self, if_scores: np.ndarray, z_scores: np.ndarray) -> np.ndarray:
        return np.maximum(if_scores / self.tau_if, z_scores / self.tau_z)


# ============================================================================
# 4. Mixed Easy+Hard Validation Set Helper (Disjoint From Test)
# ============================================================================
def prepare_mixed_validation(
    benign_seed: int,
    val_attack_seed: int,
    split_mode: str,
    train_history: Optional[Dict[str, Dict[str, Any]]] = None,
    meta: Optional[Dict[str, Any]] = None,
    days: int = 21,
    users: int = 25,
) -> Tuple[pd.DataFrame, pd.DataFrame]:
    """
    Create a leakage-free validation set mixing 50% easy and 50% hard attacks,
    completely disjoint from the test set.
    """
    raw_benign = gen_benign(days=days, users=users, seed=benign_seed)
    known_ips = dict(zip(raw_benign["principal"], raw_benign["ip"]))

    if split_mode == "time":
        raw_val_ben = raw_benign[
            (raw_benign["time"] >= TRAIN_END) & (raw_benign["time"] < VAL_END)
        ]
        att_easy = gen_attacks(
            seed=val_attack_seed,
            days=14,
            users=users,
            difficulty="easy",
            min_day=10,
            max_day=14,
            known_ips=known_ips,
        )
        att_hard = gen_attacks(
            seed=val_attack_seed + 11,
            days=14,
            users=users,
            difficulty="hard",
            min_day=10,
            max_day=14,
            known_ips=known_ips,
        )
        easy_runs = att_easy[
            att_easy["source"].str.endswith(tuple(f":{i:02d}" for i in range(0, 16, 2)))
        ]
        hard_runs = att_hard[
            att_hard["source"].str.endswith(tuple(f":{i:02d}" for i in range(1, 16, 2)))
        ]
        raw_att = pd.concat([easy_runs, hard_runs])
        raw_att = raw_att[(raw_att["time"] >= TRAIN_END) & (raw_att["time"] < VAL_END)]
        raw_val = pd.concat([raw_val_ben, raw_att]).sort_values("time")
        val_all = windows(
            raw_val,
            initial_history=train_history,
            freeze_history=True,
            update_on_attack=False,
        )
        return val_all[val_all.label == 0].copy(), val_all[val_all.label == 1].copy()

    if split_mode == "identity":
        val_users = (meta or {}).get("val_users", [])
        n_att = max(1, len(val_users) - max(1, len(val_users) // 3))
        val_attacked = sorted(val_users[:n_att])
        raw_val_ben = raw_benign[raw_benign["principal"].isin(val_users)]
        att_easy = gen_attacks(
            seed=val_attack_seed,
            days=days,
            users=users,
            target_users=val_attacked,
            difficulty="easy",
            min_day=14,
            known_ips=known_ips,
        )
        att_hard = gen_attacks(
            seed=val_attack_seed + 11,
            days=days,
            users=users,
            target_users=val_attacked,
            difficulty="hard",
            min_day=14,
            known_ips=known_ips,
        )
        # Keep alternating runs (8 easy runs + 8 hard runs) so total attack count matches 16 runs.
        att_easy_runs = att_easy[
            att_easy["source"].str.endswith(tuple(f":{i:02d}" for i in range(0, 16, 2)))
        ]
        att_hard_runs = att_hard[
            att_hard["source"].str.endswith(tuple(f":{i:02d}" for i in range(1, 16, 2)))
        ]
        raw_val = pd.concat([raw_val_ben, att_easy_runs, att_hard_runs]).sort_values("time")
        val_all = windows(
            raw_val,
            initial_history=None,
            freeze_history=False,
            update_on_attack=False,
        )
        return val_all[val_all.label == 0].copy(), val_all[val_all.label == 1].copy()

    raise ValueError(f"Unsupported split_mode: {split_mode}")
