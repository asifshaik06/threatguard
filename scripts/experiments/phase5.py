"""
File: scripts/experiments/phase5.py

Purpose:
Experimental Phase 5 XAI validation, full-mimicry stress test, and validation-only
`error_ratio` follow-up kept strictly under `scripts/experiments/` so `backend/`,
`models/baseline_v1.joblib`, and `tau = 0.610` remain completely untouched.
"""

from typing import Any, Dict, List, Optional, Sequence, Tuple

import numpy as np
import pandas as pd
from scipy.stats import spearmanr
import shap
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler
from sklearn.svm import OneClassSVM

from backend.ml_engine.eval_metrics import compute_binary_metrics
from backend.ml_engine.pipeline import (
    COLS,
    EVENTS,
    FEATURES,
    LOG_FEATURES,
    START,
    gen_attacks,
    gen_benign,
    windows,
)
from backend.ml_engine.trainer import (
    ISOLATION_FOREST_PARAMS,
    OCSVM_PARAMS,
    TRAIN_END,
    VAL_END,
    ZSCORE_VARIANCE_FLOOR,
    calibrate_thresholds,
    fit_scaler_and_detectors,
    prepare_controlled_splits,
    prepare_validation_with_attacks,
    preprocess_window_features,
    score_all_detectors,
)
from backend.ml_engine.xai import FEATURE_LABELS, explain_isolation_forest_sample
from scripts.experiments.baselines import RuleBaseline

# Reverse lookup from human-readable label prefix in `xai.py` back to canonical feature name.
LABEL_TO_FEATURE: Dict[str, str] = {v: k for k, v in FEATURE_LABELS.items()}

# Causal feature mapping derived directly from `gen_attacks(..., difficulty="hard")` in
# `backend/ml_engine/pipeline.py`:
# - recon: sprays all 5 EVENTS services with Describe->List renames and 15-25% errors
#          -> core: enumeration_ratio, unique_events, unique_services, error_ratio, call_count, call_velocity
# - exfil: repeats ("GetObject", "s3") 8-45 times (note: GetObject is NOT in SENSITIVE)
#          -> core: call_count, call_velocity, enumeration_ratio, first_service_ratio
# - privesc: calls CreateUser/AttachUserPolicy/CreateAccessKey/PutUserPolicy (iam writes in SENSITIVE)
#          -> core: iam_change_count, sensitive_count, first_service_ratio
# - evasion: calls StopLogging/DeleteTrail/DeleteFlowLogs/PutBucketPolicy/DescribeTrails
#          (4 in SENSITIVE, plus unseen `cloudtrail` service)
#          -> core: sensitive_count, first_service_ratio, unique_services
CORE_CAUSAL_MAP: Dict[str, set] = {
    "recon": {
        "enumeration_ratio",
        "unique_events",
        "unique_services",
        "error_ratio",
        "call_count",
        "call_velocity",
    },
    "exfil": {
        "call_count",
        "call_velocity",
        "enumeration_ratio",
        "first_service_ratio",
    },
    "privesc": {
        "iam_change_count",
        "sensitive_count",
        "first_service_ratio",
    },
    "evasion": {
        "sensitive_count",
        "first_service_ratio",
        "unique_services",
    },
}


# ============================================================================
# 1-4. XAI Attributions: Tree-Path, SHAP, Z-Score, Unified OR, Deletion & Hit Rate
# ============================================================================
def _extract_treepath_vector(
    iso_model: Any,
    scaler: Any,
    x_raw_row: np.ndarray,
    x_scaled_row: np.ndarray,
) -> np.ndarray:
    """Invoke `backend/ml_engine/xai.py` with `top_k=12` and map back to `FEATURES` order."""
    pairs = explain_isolation_forest_sample(
        iso_model,
        scaler,
        x_raw_row.reshape(1, -1),
        x_scaled_row.reshape(1, -1),
        FEATURES,
        top_k=len(FEATURES),
    )
    vec = np.zeros(len(FEATURES), dtype=float)
    for label_val, share in pairs:
        label_name = str(label_val).split(":", 1)[0].strip()
        fname = LABEL_TO_FEATURE.get(label_name)
        if fname is not None:
            vec[FEATURES.index(fname)] = float(share)
    return vec


def explain_zscore_standardized(
    scaler: StandardScaler,
    x_log_row: np.ndarray,
) -> np.ndarray:
    """
    Per-feature standardized deviation shares for Z-score alerts (normalized to sum to 1).
    Operates on `x_log_row` (matching `score_all_detectors`'s actual Z-score input).
    """
    std_floored = np.maximum(np.sqrt(scaler.var_), ZSCORE_VARIANCE_FLOOR)
    z_dev = np.abs((x_log_row - scaler.mean_) / std_floored)
    total = float(z_dev.sum())
    return (z_dev / total) if total > 1e-12 else np.full(len(FEATURES), 1.0 / len(FEATURES))


def explain_or_unified(
    if_triggered: bool,
    z_triggered: bool,
    treepath_vec: np.ndarray,
    zscore_vec: np.ndarray,
) -> np.ndarray:
    """
    Unified OR-ensemble attribution:
    - IF only -> Tree-Path shares
    - Z-score only -> Standardized Z-score shares
    - Both -> equal-weighted average of Tree-Path and Z-score shares
    """
    if if_triggered and z_triggered:
        combined = 0.5 * treepath_vec + 0.5 * zscore_vec
        tot = float(combined.sum())
        return combined / tot if tot > 1e-12 else combined
    if if_triggered:
        return treepath_vec
    if z_triggered:
        return zscore_vec
    return np.zeros(len(FEATURES), dtype=float)


def _causal_set_for_row(kind: str, row_raw: np.ndarray) -> set:
    """Return known causal feature set for a synthetic attack window."""
    base = set(CORE_CAUSAL_MAP.get(kind, set()))
    if float(row_raw[FEATURES.index("first_ip")]) > 0.5:
        base.add("first_ip")
    if float(row_raw[FEATURES.index("off_hours")]) > 0.5:
        base.add("off_hours")
    return base


def _hit_at_k(attr_vec: np.ndarray, causal_set: set, k: int) -> float:
    if not causal_set or float(attr_vec.sum()) <= 0.0:
        return 0.0
    top_idx = np.argsort(-attr_vec)[:k]
    return float(any(FEATURES[i] in causal_set for i in top_idx))


def _bootstrap_mean_ci95(
    vals: Sequence[float],
    n_boot: int = 1000,
    seed: int = 42,
) -> Dict[str, Any]:
    arr = np.asarray(vals, dtype=float)
    if len(arr) == 0:
        return {"mean": 0.0, "std": 0.0, "ci95": [0.0, 0.0], "n": 0}
    rng = np.random.default_rng(seed)
    means = [float(arr[rng.integers(0, len(arr), size=len(arr))].mean()) for _ in range(n_boot)]
    return {
        "mean": round(float(arr.mean()), 4),
        "std": round(float(arr.std()), 4),
        "ci95": [
            round(float(np.quantile(means, 0.025)), 4),
            round(float(np.quantile(means, 0.975)), 4),
        ],
        "n": int(len(arr)),
    }


def run_xai_validation(seeds: int = 20, n_boot: int = 1000) -> Dict[str, Any]:
    """
    Parts 1-4: Compare Tree-Path XAI vs shap.TreeExplainer on IF alerts (`synthetic hard`),
    run top-1 deletion tests with bootstrap CIs, measure ground-truth causal hit rates,
    and evaluate Z-score + unified OR-ensemble explanations.
    """
    rng = np.random.default_rng(123)
    out: Dict[str, Any] = {}

    for split_mode in ("time", "identity"):
        spearman_corrs: List[float] = []
        top1_overlaps: List[float] = []
        top3_overlaps: List[float] = []
        rank_diffs = np.zeros(len(FEATURES), dtype=float)
        disagree_count = 0

        # Deletion drops on IF alerts.
        if_drop_treepath: List[float] = []
        if_drop_shap: List[float] = []
        if_drop_random: List[float] = []

        # Deletion drops on Z-score alerts.
        z_drop_zattr: List[float] = []
        z_drop_random: List[float] = []

        # Ground-truth causal hit rates on IF-alerted true attacks.
        gt_if_alerts = {
            m: {"top1": [], "top3": []} for m in ("treepath", "shap", "random")
        }
        # Ground-truth causal hit rates on Z-score-alerted true attacks.
        gt_z_alerts = {
            m: {"top1": [], "top3": []} for m in ("z_attr", "random")
        }
        # Ground-truth & coverage on OR-ensemble-alerted true attacks.
        or_tp_total = 0
        or_tp_explained = 0
        or_tp_gt = {"top1": [], "top3": []}

        for seed in range(seeds):
            tr, va, te, att = prepare_controlled_splits(
                benign_seed=seed,
                attack_seed=seed + 1000,
                split_mode=split_mode,
                attack_difficulty="hard",
            )
            sc, models = fit_scaler_and_detectors(preprocess_window_features(tr))
            thr_p99 = calibrate_thresholds(sc, models, preprocess_window_features(va))
            thr_p995 = calibrate_thresholds(
                sc, models, preprocess_window_features(va), quantile=0.995
            )
            iso = models["isolation_forest"]
            std_fl = np.maximum(np.sqrt(sc.var_), ZSCORE_VARIANCE_FLOOR)

            X_tr_log = preprocess_window_features(tr)
            Z_tr = sc.transform(X_tr_log)
            z_median = np.median(Z_tr, axis=0)
            xlog_median = np.median(X_tr_log, axis=0)

            explainer = shap.TreeExplainer(iso)

            # Evaluate across all test windows (benign + attacks).
            comb_df = pd.concat([te, att], ignore_index=True)
            X_raw = comb_df[FEATURES].to_numpy(float)
            X_log = preprocess_window_features(comb_df)
            Z_comb = sc.transform(X_log)
            labels = comb_df["label"].to_numpy(int)
            sources = comb_df["source"].astype(str).to_numpy()

            s_if = -iso.score_samples(Z_comb)
            s_z = np.abs((X_log - sc.mean_) / std_fl).max(axis=1)

            if_alert_mask = s_if > thr_p99["isolation_forest"]
            z_alert_mask = s_z > thr_p99["zscore"]

            if_indices = np.where(if_alert_mask)[0]
            if len(if_indices) > 0:
                sv_all = np.asarray(explainer.shap_values(Z_comb[if_indices]))
                for pos, idx in enumerate(if_indices):
                    tp_vec = _extract_treepath_vector(iso, sc, X_raw[idx], Z_comb[idx])
                    # Negative SHAP values correspond to shorter isolation paths (higher anomaly).
                    sh_raw = -sv_all[pos]
                    sh_pos = np.maximum(0.0, sh_raw)
                    if sh_pos.sum() <= 1e-12:
                        sh_pos = np.abs(sh_raw)

                    corr = float(spearmanr(tp_vec, sh_raw).statistic)
                    if not np.isnan(corr):
                        spearman_corrs.append(corr)

                    tp_top1 = int(np.argmax(tp_vec))
                    sh_top1 = int(np.argmax(sh_raw))
                    top1_overlaps.append(float(tp_top1 == sh_top1))
                    tp_top3 = set(np.argsort(-tp_vec)[:3].tolist())
                    sh_top3 = set(np.argsort(-sh_raw)[:3].tolist())
                    top3_overlaps.append(len(tp_top3 & sh_top3) / 3.0)

                    # Rank difference (1 = highest rank).
                    r_tp = np.argsort(np.argsort(-tp_vec)) + 1
                    r_sh = np.argsort(np.argsort(-sh_raw)) + 1
                    rank_diffs += (r_tp - r_sh)
                    disagree_count += 1

                    # Deletion test (neutralize top-1 feature to training median).
                    s0 = float(s_if[idx])
                    rand_feat = int(rng.integers(0, len(FEATURES)))
                    z_batch = np.repeat(Z_comb[idx : idx + 1], 3, axis=0)
                    z_batch[0, tp_top1] = z_median[tp_top1]
                    z_batch[1, sh_top1] = z_median[sh_top1]
                    z_batch[2, rand_feat] = z_median[rand_feat]
                    s_new = -iso.score_samples(z_batch)
                    if_drop_treepath.append(s0 - float(s_new[0]))
                    if_drop_shap.append(s0 - float(s_new[1]))
                    if_drop_random.append(s0 - float(s_new[2]))

                    if labels[idx] == 1:
                        kind = sources[idx].split(":")[1] if ":" in sources[idx] else "recon"
                        cset = _causal_set_for_row(kind, X_raw[idx])
                        gt_if_alerts["treepath"]["top1"].append(_hit_at_k(tp_vec, cset, 1))
                        gt_if_alerts["treepath"]["top3"].append(_hit_at_k(tp_vec, cset, 3))
                        gt_if_alerts["shap"]["top1"].append(_hit_at_k(sh_pos, cset, 1))
                        gt_if_alerts["shap"]["top3"].append(_hit_at_k(sh_pos, cset, 3))
                        rand_vec = np.zeros(len(FEATURES))
                        perm = rng.permutation(len(FEATURES))
                        for rank_pos, fi in enumerate(perm):
                            rand_vec[fi] = float(len(FEATURES) - rank_pos)
                        gt_if_alerts["random"]["top1"].append(_hit_at_k(rand_vec, cset, 1))
                        gt_if_alerts["random"]["top3"].append(_hit_at_k(rand_vec, cset, 3))

            # Z-score alerts deletion & causal check.
            for idx in np.where(z_alert_mask)[0]:
                z_vec = explain_zscore_standardized(sc, X_log[idx])
                z_top1 = int(np.argmax(z_vec))
                rand_feat = int(rng.integers(0, len(FEATURES)))
                z0 = float(s_z[idx])
                xl_top = X_log[idx].copy()
                xl_top[z_top1] = xlog_median[z_top1]
                xl_rnd = X_log[idx].copy()
                xl_rnd[rand_feat] = xlog_median[rand_feat]
                z_new_top = float(np.abs((xl_top - sc.mean_) / std_fl).max())
                z_new_rnd = float(np.abs((xl_rnd - sc.mean_) / std_fl).max())
                z_drop_zattr.append(z0 - z_new_top)
                z_drop_random.append(z0 - z_new_rnd)

                if labels[idx] == 1:
                    kind = sources[idx].split(":")[1] if ":" in sources[idx] else "recon"
                    cset = _causal_set_for_row(kind, X_raw[idx])
                    gt_z_alerts["z_attr"]["top1"].append(_hit_at_k(z_vec, cset, 1))
                    gt_z_alerts["z_attr"]["top3"].append(_hit_at_k(z_vec, cset, 3))
                    rand_vec = np.zeros(len(FEATURES))
                    perm = rng.permutation(len(FEATURES))
                    for rank_pos, fi in enumerate(perm):
                        rand_vec[fi] = float(len(FEATURES) - rank_pos)
                    gt_z_alerts["random"]["top1"].append(_hit_at_k(rand_vec, cset, 1))
                    gt_z_alerts["random"]["top3"].append(_hit_at_k(rand_vec, cset, 3))

            # Unified OR ensemble explanations on true-attack alerts (`q=0.995`).
            or_if_hit = s_if > thr_p995["isolation_forest"]
            or_z_hit = s_z > thr_p995["zscore"]
            or_tp_indices = np.where((labels == 1) & (or_if_hit | or_z_hit))[0]
            for idx in or_tp_indices:
                or_tp_total += 1
                tp_vec = (
                    _extract_treepath_vector(iso, sc, X_raw[idx], Z_comb[idx])
                    if or_if_hit[idx]
                    else np.zeros(len(FEATURES))
                )
                z_vec = (
                    explain_zscore_standardized(sc, X_log[idx])
                    if or_z_hit[idx]
                    else np.zeros(len(FEATURES))
                )
                uni = explain_or_unified(
                    bool(or_if_hit[idx]), bool(or_z_hit[idx]), tp_vec, z_vec
                )
                if float(uni.sum()) > 1e-6:
                    or_tp_explained += 1
                kind = sources[idx].split(":")[1] if ":" in sources[idx] else "recon"
                cset = _causal_set_for_row(kind, X_raw[idx])
                or_tp_gt["top1"].append(_hit_at_k(uni, cset, 1))
                or_tp_gt["top3"].append(_hit_at_k(uni, cset, 3))

        mean_rank_diff = (rank_diffs / max(disagree_count, 1)).tolist()
        disagreement_by_feat = sorted(
            [
                {"feature": f, "mean_rank_diff_tp_minus_shap": round(float(d), 3)}
                for f, d in zip(FEATURES, mean_rank_diff)
            ],
            key=lambda x: abs(x["mean_rank_diff_tp_minus_shap"]),
            reverse=True,
        )

        out[split_mode] = {
            "if_alerts_count": int(disagree_count),
            "treepath_vs_shap": {
                "spearman_mean": round(float(np.mean(spearman_corrs)), 4),
                "spearman_std": round(float(np.std(spearman_corrs)), 4),
                "top1_overlap_mean": round(float(np.mean(top1_overlaps)), 4),
                "top1_overlap_std": round(float(np.std(top1_overlaps)), 4),
                "top3_overlap_mean": round(float(np.mean(top3_overlaps)), 4),
                "top3_overlap_std": round(float(np.std(top3_overlaps)), 4),
                "top_rank_disagreements": disagreement_by_feat[:5],
            },
            "if_deletion_test": {
                "treepath_top1_drop": _bootstrap_mean_ci95(if_drop_treepath, n_boot=n_boot),
                "shap_top1_drop": _bootstrap_mean_ci95(if_drop_shap, n_boot=n_boot),
                "random_drop": _bootstrap_mean_ci95(if_drop_random, n_boot=n_boot),
            },
            "if_ground_truth_hit_rate": {
                m: {
                    "top1": round(float(np.mean(gt_if_alerts[m]["top1"])), 4)
                    if gt_if_alerts[m]["top1"]
                    else 0.0,
                    "top3": round(float(np.mean(gt_if_alerts[m]["top3"])), 4)
                    if gt_if_alerts[m]["top3"]
                    else 0.0,
                    "n_alerts": len(gt_if_alerts[m]["top1"]),
                }
                for m in ("treepath", "shap", "random")
            },
            "zscore_deletion_test": {
                "z_attr_top1_drop": _bootstrap_mean_ci95(z_drop_zattr, n_boot=n_boot),
                "random_drop": _bootstrap_mean_ci95(z_drop_random, n_boot=n_boot),
            },
            "zscore_ground_truth_hit_rate": {
                m: {
                    "top1": round(float(np.mean(gt_z_alerts[m]["top1"])), 4)
                    if gt_z_alerts[m]["top1"]
                    else 0.0,
                    "top3": round(float(np.mean(gt_z_alerts[m]["top3"])), 4)
                    if gt_z_alerts[m]["top3"]
                    else 0.0,
                    "n_alerts": len(gt_z_alerts[m]["top1"]),
                }
                for m in ("z_attr", "random")
            },
            "or_unified_explanation": {
                "true_attack_alerts": or_tp_total,
                "explained_share": round(or_tp_explained / max(or_tp_total, 1), 4),
                "top1_hit_rate": round(float(np.mean(or_tp_gt["top1"])), 4)
                if or_tp_gt["top1"]
                else 0.0,
                "top3_hit_rate": round(float(np.mean(or_tp_gt["top3"])), 4)
                if or_tp_gt["top3"]
                else 0.0,
            },
        }
    return out


# ============================================================================
# 5. Full-Mimicry Stress Test
# ============================================================================
def gen_attacks_full_mimicry(
    benign_df: pd.DataFrame,
    seed: int = 8888,
    target_users: Optional[List[str]] = None,
    min_day: int = 14,
    days: int = 21,
) -> pd.DataFrame:
    """
    Generate full-mimicry attacks where the adversary strictly uses ONLY services,
    IPs, business hours, and call counts already observed in each target user's
    benign baseline (no unseen services, no new IPs, no off-hours, no bursts).
    """
    rng = np.random.default_rng(seed)
    pre_att = benign_df[benign_df["time"] < START + pd.Timedelta(days=min_day)]
    users_pool = target_users or sorted(pre_att["principal"].unique().tolist())

    rows = []
    for i in range(16):
        user = users_pool[int(rng.integers(0, len(users_pool)))]
        u_df = pre_att[pre_att["principal"] == user]
        if u_df.empty:
            u_df = benign_df[benign_df["principal"] == user]

        seen_services = sorted(u_df["service"].unique().tolist())
        seen_ips = sorted(u_df["ip"].unique().tolist())
        seen_hours = sorted(u_df["time"].dt.hour.unique().tolist())
        # Match median call count per 5-minute window of this user's benign baseline.
        u_win_counts = u_df.groupby(u_df["time"].dt.floor("5min")).size()
        n_calls = int(np.median(u_win_counts)) if len(u_win_counts) > 0 else 4
        n_calls = max(2, min(8, n_calls))

        hour = seen_hours[int(rng.integers(0, len(seen_hours)))]
        ip = seen_ips[int(rng.integers(0, len(seen_ips)))]
        t0 = START + pd.Timedelta(
            days=int(rng.integers(min_day, days)),
            hours=hour,
            minutes=int(rng.integers(0, 50)),
        )
        # Emit benign-looking read/invoke events purely within the user's seen services.
        for _ in range(n_calls):
            svc = seen_services[int(rng.integers(0, len(seen_services)))]
            ev = EVENTS[svc][int(rng.integers(0, len(EVENTS[svc])))]
            rows.append(
                (
                    t0 + pd.Timedelta(seconds=int(rng.integers(0, 240))),
                    user,
                    ev,
                    svc,
                    ip,
                    int(rng.random() < 0.03),
                    f"synthetic_attack:mimicry:{i:02d}",
                    1,
                )
            )
    return pd.DataFrame(rows, columns=COLS)


def run_full_mimicry_stress_test(seeds: int = 20) -> Dict[str, Any]:
    """Evaluate IF, Z-score, OCSVM, OR-ensemble, and RuleBaseline under full mimicry."""
    out: Dict[str, Any] = {}
    det_keys = ("isolation_forest", "zscore", "ocsvm", "or_if_z_q995", "rule")

    for split_mode in ("time", "identity"):
        rows: Dict[str, List[Dict[str, float]]] = {k: [] for k in det_keys}
        for seed in range(seeds):
            tr, va, te_base, _, train_hist, meta = prepare_controlled_splits(
                benign_seed=seed,
                attack_seed=seed + 1000,
                split_mode=split_mode,
                attack_difficulty="hard",
                return_history=True,
            )
            va_mix, va_att = prepare_validation_with_attacks(
                benign_seed=seed,
                val_attack_seed=seed + 5500,
                split_mode=split_mode,
                attack_difficulty="hard",
                train_history=train_hist,
                meta=meta,
            )
            raw_ben = gen_benign(days=21, users=25, seed=seed)
            att_mimic = gen_attacks_full_mimicry(
                raw_ben,
                seed=seed + 8888,
                target_users=meta.get("attacked_test_users") if split_mode == "identity" else None,
            )
            if split_mode == "time":
                raw_te = pd.concat(
                    [raw_ben[raw_ben["time"] >= VAL_END], att_mimic[att_mimic["time"] >= VAL_END]]
                ).sort_values("time")
                te_all = windows(
                    raw_te, initial_history=train_hist, freeze_history=True, update_on_attack=False
                )
            else:
                raw_te = pd.concat(
                    [raw_ben[raw_ben["principal"].isin(meta["test_users"])], att_mimic]
                ).sort_values("time")
                te_all = windows(
                    raw_te, initial_history=None, freeze_history=False, update_on_attack=False
                )

            te = te_all[te_all.label == 0].copy()
            att = te_all[te_all.label == 1].copy()

            sc, models = fit_scaler_and_detectors(preprocess_window_features(tr))
            thr_p99 = calibrate_thresholds(sc, models, preprocess_window_features(va))
            thr_p995 = calibrate_thresholds(
                sc, models, preprocess_window_features(va), quantile=0.995
            )
            rule = RuleBaseline()
            rule_cutoff = rule.fit_cutoff_on_val(va_mix, va_att)

            s_te = score_all_detectors(sc, models, preprocess_window_features(te))
            s_att = score_all_detectors(sc, models, preprocess_window_features(att))
            t_if = max(thr_p995["isolation_forest"], 1e-9)
            t_z = max(thr_p995["zscore"], 1e-9)
            s_te["or_if_z_q995"] = np.maximum(s_te["isolation_forest"] / t_if, s_te["zscore"] / t_z)
            s_att["or_if_z_q995"] = np.maximum(s_att["isolation_forest"] / t_if, s_att["zscore"] / t_z)
            s_te["rule"] = rule.score_raw(te)
            s_att["rule"] = rule.score_raw(att)

            taus = {**thr_p99, "or_if_z_q995": 1.0, "rule": rule_cutoff}
            y = np.r_[np.zeros(len(te)), np.ones(len(att))]
            for k in det_keys:
                rows[k].append(compute_binary_metrics(y, np.r_[s_te[k], s_att[k]], taus[k]))

        out[split_mode] = {
            k: {
                m: {
                    "mean": round(float(np.mean([r[m] for r in rows[k]])), 4),
                    "std": round(float(np.std([r[m] for r in rows[k]])), 4),
                }
                for m in ("precision", "recall", "f1", "pr_auc", "roc_auc", "benign_fpr")
            }
            for k in det_keys
        }
    return out


# ============================================================================
# 6. error_ratio Follow-Up (Validation-First Selection -> One-Shot hard-v3)
# ============================================================================
def _apply_error_variant(df: pd.DataFrame, variant: str) -> pd.DataFrame:
    out = df.copy()
    if variant == "baseline_error_ratio":
        return out
    if variant == "min_calls_guard_5":
        out["error_ratio"] = np.where(
            out["call_count"] >= 5, out["error_ratio"], 0.0
        )
        return out
    if variant == "error_count_log":
        # Replace error_ratio with log1p(error_count) = log1p(round(error_ratio * call_count)).
        err_cnt = np.round(out["error_ratio"].to_numpy(float) * out["call_count"].to_numpy(float))
        out["error_ratio"] = np.log1p(np.maximum(0.0, err_cnt))
        return out
    raise ValueError(f"Unknown error variant: {variant}")


def _eval_error_variant_on_pair(
    tr: pd.DataFrame,
    va_pure: pd.DataFrame,
    eval_ben: pd.DataFrame,
    eval_att: pd.DataFrame,
    variant: str,
) -> Dict[str, Dict[str, float]]:
    tr_v = _apply_error_variant(tr, variant)
    va_v = _apply_error_variant(va_pure, variant)
    eb_v = _apply_error_variant(eval_ben, variant)
    ea_v = _apply_error_variant(eval_att, variant)

    sc, models = fit_scaler_and_detectors(preprocess_window_features(tr_v))
    thr_p99 = calibrate_thresholds(sc, models, preprocess_window_features(va_v))
    thr_p995 = calibrate_thresholds(
        sc, models, preprocess_window_features(va_v), quantile=0.995
    )

    s_b = score_all_detectors(sc, models, preprocess_window_features(eb_v))
    s_a = score_all_detectors(sc, models, preprocess_window_features(ea_v))
    t_if = max(thr_p995["isolation_forest"], 1e-9)
    t_z = max(thr_p995["zscore"], 1e-9)
    s_b["or_if_z_q995"] = np.maximum(s_b["isolation_forest"] / t_if, s_b["zscore"] / t_z)
    s_a["or_if_z_q995"] = np.maximum(s_a["isolation_forest"] / t_if, s_a["zscore"] / t_z)
    taus = {**thr_p99, "or_if_z_q995": 1.0}
    y = np.r_[np.zeros(len(eb_v)), np.ones(len(ea_v))]

    return {
        k: compute_binary_metrics(y, np.r_[s_b[k], s_a[k]], taus[k])
        for k in ("isolation_forest", "zscore", "ocsvm", "or_if_z_q995")
    }


def run_error_ratio_followup(seeds: int = 20) -> Dict[str, Any]:
    """
    Evaluate `baseline_error_ratio`, `min_calls_guard_5`, and `error_count_log`
    strictly on VALIDATION data first. If an alternative beats baseline on validation
    OR-ensemble/IF F1, evaluate it once on a freshly seeded `hard-v3` set (`seed=12345`).
    """
    variants = ("baseline_error_ratio", "min_calls_guard_5", "error_count_log")
    val_summary: Dict[str, Any] = {}
    chosen_by_split: Dict[str, str] = {}

    for split_mode in ("time", "identity"):
        per_var: Dict[str, Dict[str, List[Dict[str, float]]]] = {
            v: {d: [] for d in ("isolation_forest", "zscore", "ocsvm", "or_if_z_q995")}
            for v in variants
        }
        for seed in range(seeds):
            tr, va_pure, _, _, train_hist, meta = prepare_controlled_splits(
                benign_seed=seed,
                attack_seed=seed + 1000,
                split_mode=split_mode,
                attack_difficulty="hard",
                return_history=True,
            )
            va_ben_mix, va_att = prepare_validation_with_attacks(
                benign_seed=seed,
                val_attack_seed=seed + 5500,
                split_mode=split_mode,
                attack_difficulty="hard",
                train_history=train_hist,
                meta=meta,
            )
            for v in variants:
                res_v = _eval_error_variant_on_pair(tr, va_pure, va_ben_mix, va_att, v)
                for d, m in res_v.items():
                    per_var[v][d].append(m)

        val_summary[split_mode] = {
            v: {
                d: {
                    metric: {
                        "mean": round(float(np.mean([r[metric] for r in per_var[v][d]])), 4),
                        "std": round(float(np.std([r[metric] for r in per_var[v][d]])), 4),
                    }
                    for metric in ("precision", "recall", "f1", "pr_auc", "benign_fpr")
                }
                for d in ("isolation_forest", "zscore", "ocsvm", "or_if_z_q995")
            }
            for v in variants
        }
        # Select winner strictly on validation OR-ensemble mean F1.
        best_v = max(
            variants,
            key=lambda v: val_summary[split_mode][v]["or_if_z_q995"]["f1"]["mean"],
        )
        chosen_by_split[split_mode] = best_v

    # One-shot evaluation on fresh `hard-v3` (benign_seed=123, attack_seed=12345).
    hard_v3_eval: Dict[str, Any] = {}
    for split_mode in ("time", "identity"):
        tr, va_pure, te_v3, att_v3 = prepare_controlled_splits(
            benign_seed=123,
            attack_seed=12345,
            split_mode=split_mode,
            attack_difficulty="hard",
        )
        winner = chosen_by_split[split_mode]
        hard_v3_eval[split_mode] = {
            "val_selected_variant": winner,
            "baseline_error_ratio": {
                d: {k: round(val, 4) for k, val in m.items()}
                for d, m in _eval_error_variant_on_pair(
                    tr, va_pure, te_v3, att_v3, "baseline_error_ratio"
                ).items()
            },
            "selected_variant": {
                d: {k: round(val, 4) for k, val in m.items()}
                for d, m in _eval_error_variant_on_pair(
                    tr, va_pure, te_v3, att_v3, winner
                ).items()
            },
        }

    return {
        "validation_comparison": val_summary,
        "val_selected_by_split": chosen_by_split,
        "hard_v3_once": hard_v3_eval,
    }
