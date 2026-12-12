"""
File: scripts/experiments/phase4.py

Purpose:
Experimental Phase 4 ablations and robustness evaluations kept strictly under
`scripts/experiments/` so `backend/`, `models/baseline_v1.joblib`, and `tau = 0.610`
remain completely untouched:
1. Single-feature & feature-group ablations (re-fit & re-calibrated on validation).
2. Window-size sensitivity (1, 5, 15 minutes) with latency in minutes.
3. Isolation Forest hyperparameter & scaling sensitivity (`n_estimators`, `max_samples`, scaling).
4. Slow-and-low evasion sweep (call-rate scales x window spreads) + PNG plots.
5. OR ensemble explanation-coverage breakdown (`if_only`, `z_only`, `both`).
"""

from collections import Counter
import math
import os
from typing import Any, Dict, List, Optional, Sequence, Tuple

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import RobustScaler, StandardScaler
from sklearn.svm import OneClassSVM

from backend.ml_engine.eval_metrics import (
    _draw_line,
    _draw_text,
    _write_png_rgb,
    bootstrap_user_cluster_cis,
    bootstrap_window_cis,
    compute_binary_metrics,
)
from backend.ml_engine.pipeline import (
    COLS,
    EVENTS,
    FEATURES,
    LOG_FEATURES,
    READ,
    SENSITIVE,
    START,
    clone_history,
    gen_attacks,
    gen_benign,
)
from backend.ml_engine.trainer import (
    ISOLATION_FOREST_PARAMS,
    OCSVM_PARAMS,
    TRAIN_END,
    VAL_END,
    ZSCORE_VARIANCE_FLOOR,
    prepare_controlled_splits,
)

CANDIDATES = ("isolation_forest", "zscore", "ocsvm", "or_if_z_q995")
CANDIDATE_LABELS = {
    "isolation_forest": "Isolation Forest",
    "zscore": "Z-score",
    "ocsvm": "OneClassSVM",
    "or_if_z_q995": "OR Ensemble (IF+Z, q=0.995)",
}

FEATURE_GROUPS: Dict[str, List[str]] = {
    "group:volume": ["call_count", "call_velocity", "unique_services", "unique_events"],
    "group:error": ["error_ratio"],
    "group:novelty": ["first_service_ratio", "first_ip", "off_hours"],
    "group:iam_sensitive": ["sensitive_count", "iam_change_count"],
    "group:entropy": ["event_entropy"],
}


# ============================================================================
# Shared Subset Fitting & Scoring Helpers (Never Reuses Full-Model Threshold)
# ============================================================================
def _preprocess_subset(
    df: pd.DataFrame,
    active_features: Sequence[str],
    use_log1p: bool = True,
) -> np.ndarray:
    mat = df[list(active_features)].copy()
    if use_log1p:
        log_cols = [f for f in LOG_FEATURES if f in active_features]
        if log_cols:
            mat[log_cols] = np.log1p(np.maximum(0.0, mat[log_cols]))
    return mat.to_numpy(float)


def _fit_and_score_subset(
    tr: pd.DataFrame,
    va: pd.DataFrame,
    te: pd.DataFrame,
    att: pd.DataFrame,
    active_features: Sequence[str],
    if_params: Optional[Dict[str, Any]] = None,
    scaler_kind: str = "standard_log1p",
) -> Tuple[Dict[str, np.ndarray], Dict[str, np.ndarray], Dict[str, float], Dict[str, float]]:
    """
    Fit scaler, IF, Z-score, and OCSVM on `tr` using `active_features`, calibrate
    thresholds on `va`, and score `te` and `att`.
    """
    use_log1p = scaler_kind != "raw_unscaled"
    X_tr = _preprocess_subset(tr, active_features, use_log1p=use_log1p)
    X_va = _preprocess_subset(va, active_features, use_log1p=use_log1p)
    X_te = _preprocess_subset(te, active_features, use_log1p=use_log1p)
    X_att = _preprocess_subset(att, active_features, use_log1p=use_log1p)

    # Fit standard scaler always for Z-score reference; choose IF/OCSVM scaler by variant.
    z_scaler = StandardScaler().fit(X_tr)
    if scaler_kind == "standard_log1p":
        m_scaler = z_scaler
        Z_tr = m_scaler.transform(X_tr)
        Z_va = m_scaler.transform(X_va)
        Z_te = m_scaler.transform(X_te)
        Z_att = m_scaler.transform(X_att)
    elif scaler_kind == "robust_log1p":
        m_scaler = RobustScaler().fit(X_tr)
        Z_tr = m_scaler.transform(X_tr)
        Z_va = m_scaler.transform(X_va)
        Z_te = m_scaler.transform(X_te)
        Z_att = m_scaler.transform(X_att)
    elif scaler_kind == "raw_unscaled":
        Z_tr, Z_va, Z_te, Z_att = X_tr, X_va, X_te, X_att
    else:
        raise ValueError(f"Unsupported scaler_kind: {scaler_kind}")

    params = dict(ISOLATION_FOREST_PARAMS)
    if if_params:
        params.update(if_params)
    iso = IsolationForest(**params).fit(Z_tr)
    ocsvm = OneClassSVM(**OCSVM_PARAMS).fit(Z_tr)

    std_floored = np.maximum(np.sqrt(z_scaler.var_), ZSCORE_VARIANCE_FLOOR)

    def _scores(X_raw_proc: np.ndarray, Z_mat: np.ndarray) -> Dict[str, np.ndarray]:
        z_mat = (X_raw_proc - z_scaler.mean_) / std_floored
        return {
            "isolation_forest": -iso.score_samples(Z_mat),
            "zscore": np.abs(z_mat).max(axis=1),
            "ocsvm": -ocsvm.score_samples(Z_mat),
        }

    s_va = _scores(X_va, Z_va)
    s_te = _scores(X_te, Z_te)
    s_att = _scores(X_att, Z_att)

    thr_p99 = {k: float(np.quantile(v, 0.99)) for k, v in s_va.items()}
    thr_p995 = {k: float(np.quantile(v, 0.995)) for k, v in s_va.items()}

    # Add OR ensemble (IF + Z, q=0.995 per component, threshold = 1.0).
    tau_if_995 = max(thr_p995["isolation_forest"], 1e-9)
    tau_z_995 = max(thr_p995["zscore"], 1e-9)
    s_te["or_if_z_q995"] = np.maximum(
        s_te["isolation_forest"] / tau_if_995,
        s_te["zscore"] / tau_z_995,
    )
    s_att["or_if_z_q995"] = np.maximum(
        s_att["isolation_forest"] / tau_if_995,
        s_att["zscore"] / tau_z_995,
    )
    thr_p99["or_if_z_q995"] = 1.0
    return s_te, s_att, thr_p99, thr_p995


# ============================================================================
# 1. Feature & Feature-Group Ablation
# ============================================================================
def run_feature_ablation(seeds: int = 20) -> Dict[str, Any]:
    """
    Drop each of the 12 features and each named feature group (`synthetic hard`,
    `time` & `identity` splits, `seeds` seeds). Re-fit and re-calibrate on validation.
    """
    ablation_specs: List[Tuple[str, List[str]]] = [("full_12", list(FEATURES))]
    for f in FEATURES:
        ablation_specs.append((f"drop:{f}", [c for c in FEATURES if c != f]))
    for gname, gcols in FEATURE_GROUPS.items():
        ablation_specs.append((gname, [c for c in FEATURES if c not in gcols]))

    out: Dict[str, Any] = {}
    for split_mode in ("time", "identity"):
        # Precompute leakage-free splits once per seed.
        cached_splits = [
            prepare_controlled_splits(
                benign_seed=seed,
                attack_seed=seed + 1000,
                split_mode=split_mode,
                attack_difficulty="hard",
            )
            for seed in range(seeds)
        ]

        raw_metrics: Dict[str, Dict[str, List[Dict[str, float]]]] = {
            name: {c: [] for c in CANDIDATES} for name, _ in ablation_specs
        }
        for name, cols in ablation_specs:
            for tr, va, te, att in cached_splits:
                s_te, s_att, thr_p99, _ = _fit_and_score_subset(tr, va, te, att, cols)
                y_te = np.r_[np.zeros(len(te)), np.ones(len(att))]
                for cand in CANDIDATES:
                    m = compute_binary_metrics(
                        y_te, np.r_[s_te[cand], s_att[cand]], thr_p99[cand]
                    )
                    raw_metrics[name][cand].append(m)

        # Summarize relative to full_12 baseline.
        split_summary: Dict[str, Any] = {}
        full_means = {
            cand: {
                metric: float(np.mean([r[metric] for r in raw_metrics["full_12"][cand]]))
                for metric in ("pr_auc", "f1", "roc_auc", "recall", "precision", "benign_fpr")
            }
            for cand in CANDIDATES
        }
        for name, _ in ablation_specs:
            split_summary[name] = {}
            for cand in CANDIDATES:
                rows = raw_metrics[name][cand]
                pr_vals = np.array([r["pr_auc"] for r in rows])
                f1_vals = np.array([r["f1"] for r in rows])
                roc_vals = np.array([r["roc_auc"] for r in rows])
                split_summary[name][cand] = {
                    "pr_auc_mean": round(float(pr_vals.mean()), 4),
                    "pr_auc_std": round(float(pr_vals.std()), 4),
                    "delta_pr_auc": round(float(pr_vals.mean() - full_means[cand]["pr_auc"]), 4),
                    "f1_mean": round(float(f1_vals.mean()), 4),
                    "f1_std": round(float(f1_vals.std()), 4),
                    "delta_f1": round(float(f1_vals.mean() - full_means[cand]["f1"]), 4),
                    "roc_auc_mean": round(float(roc_vals.mean()), 4),
                }
        out[split_mode] = split_summary
    return out


# ============================================================================
# 2. Window-Size Sensitivity (1, 5, 15 minutes) with Latency in Minutes
# ============================================================================
def windows_custom_size(
    df: pd.DataFrame,
    window_minutes: int = 5,
    initial_history: Optional[Dict[str, Dict[str, Any]]] = None,
    freeze_history: bool = False,
    update_on_attack: bool = False,
    return_history: bool = False,
) -> Any:
    """Custom-duration tumbling window aggregator mirroring `pipeline.windows()`."""
    hist: Dict[str, Dict[str, Any]] = clone_history(initial_history)
    if df.empty:
        empty_df = pd.DataFrame(columns=["principal", "win", "source", "label"] + FEATURES)
        return (empty_df, hist) if return_history else empty_df

    df = df.assign(win=df["time"].dt.floor(f"{window_minutes}min"))
    ev, svc, ip = df["event"].to_numpy(), df["service"].to_numpy(), df["ip"].to_numpy()
    err, lab, src = df["error"].to_numpy(), df["label"].to_numpy(), df["source"].to_numpy()
    groups = df.groupby(["principal", "win"]).indices
    out = []

    for p, w in sorted(groups):
        idx = groups[(p, w)]
        if freeze_history:
            h = hist.get(p) or dict(svc=set(), ips=set(), hours=Counter(), counts=[])
        else:
            h = hist.setdefault(p, dict(svc=set(), ips=set(), hours=Counter(), counts=[]))

        names, n = ev[idx], len(idx)
        cnt = Counter(names)
        services = set(svc[idx])
        ips = {x for x in ip[idx] if x is not None and x == x}
        warm = len(h["counts"]) >= 3
        prev = float(np.mean(h["counts"])) if h["counts"] else float(n)
        win_label = int(lab[idx].max())

        out.append(
            dict(
                principal=p,
                win=w,
                source=src[idx[0]],
                label=win_label,
                call_count=n,
                call_velocity=(n / (prev + 1.0)) if warm else 1.0,
                error_ratio=float(err[idx].mean()),
                unique_services=len(services),
                unique_events=len(cnt),
                enumeration_ratio=sum(1 for x in names if x.startswith(READ)) / n,
                sensitive_count=sum(1 for x in names if x in SENSITIVE),
                iam_change_count=sum(
                    1
                    for x, s in zip(names, svc[idx])
                    if s == "iam" and not x.startswith(READ)
                ),
                first_service_ratio=(
                    (len(services - h["svc"]) / max(len(services), 1)) if warm else 0.0
                ),
                first_ip=float(bool(ips - h["ips"])) if warm else 0.0,
                off_hours=float(h["hours"][w.hour] == 0) if warm else 0.0,
                event_entropy=-sum(c / n * math.log2(c / n) for c in cnt.values()),
            )
        )
        if not freeze_history and (update_on_attack or win_label != 1):
            h["svc"] |= services
            h["ips"] |= ips
            h["hours"][w.hour] += 1
            h["counts"].append(n)

    res_df = pd.DataFrame(out)
    return (res_df, hist) if return_history else res_df


def _build_splits_for_window_size(
    benign_seed: int,
    attack_seed: int,
    split_mode: str,
    window_minutes: int,
    attack_difficulty: str = "hard",
) -> Tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame, pd.DataFrame]:
    raw_benign = gen_benign(days=21, users=25, seed=benign_seed)
    known_ips = dict(zip(raw_benign["principal"], raw_benign["ip"]))

    if split_mode == "time":
        raw_att = gen_attacks(
            seed=attack_seed, days=21, users=25, difficulty=attack_difficulty, min_day=14, known_ips=known_ips
        )
        tr, train_hist = windows_custom_size(
            raw_benign[raw_benign["time"] < TRAIN_END].sort_values("time"),
            window_minutes=window_minutes,
            update_on_attack=False,
            return_history=True,
        )
        va = windows_custom_size(
            raw_benign[(raw_benign["time"] >= TRAIN_END) & (raw_benign["time"] < VAL_END)].sort_values("time"),
            window_minutes=window_minutes,
            initial_history=train_hist,
            freeze_history=True,
            update_on_attack=False,
        )
        raw_te = pd.concat(
            [raw_benign[raw_benign["time"] >= VAL_END], raw_att[raw_att["time"] >= VAL_END]]
        ).sort_values("time")
        te_all = windows_custom_size(
            raw_te,
            window_minutes=window_minutes,
            initial_history=train_hist,
            freeze_history=True,
            update_on_attack=False,
        )
        return tr, va, te_all[te_all.label == 0].copy(), te_all[te_all.label == 1].copy()

    all_users = sorted(raw_benign["principal"].unique().tolist())
    rng = np.random.default_rng(benign_seed)
    perm = list(rng.permutation(all_users))
    n_val = max(1, round(len(perm) * 0.2))
    n_test = max(1, round(len(perm) * 0.2))
    n_train = max(1, len(perm) - n_val - n_test)
    train_u = sorted(perm[:n_train])
    val_u = sorted(perm[n_train : n_train + n_val])
    test_u = sorted(perm[n_train + n_val :])
    n_att = max(1, len(test_u) - max(1, len(test_u) // 3))
    att_u = sorted(test_u[:n_att])

    raw_att = gen_attacks(
        seed=attack_seed,
        days=21,
        users=25,
        target_users=att_u,
        difficulty=attack_difficulty,
        min_day=14,
        known_ips=known_ips,
    )
    tr = windows_custom_size(
        raw_benign[raw_benign["principal"].isin(train_u)].sort_values("time"),
        window_minutes=window_minutes,
        update_on_attack=False,
    )
    va = windows_custom_size(
        raw_benign[raw_benign["principal"].isin(val_u)].sort_values("time"),
        window_minutes=window_minutes,
        update_on_attack=False,
    )
    raw_te = pd.concat([raw_benign[raw_benign["principal"].isin(test_u)], raw_att]).sort_values("time")
    te_all = windows_custom_size(raw_te, window_minutes=window_minutes, update_on_attack=False)
    return tr, va, te_all[te_all.label == 0].copy(), te_all[te_all.label == 1].copy()


def _latency_in_minutes(att_df: pd.DataFrame, s_att: np.ndarray, tau: float) -> Dict[str, Any]:
    if att_df.empty:
        return {"run_detection_rate": 0.0, "latency_median_min": None, "latency_p90_min": None}
    df = att_df[["win", "source"]].copy()
    df["run_id"] = [str(s).split(":")[-1] for s in df["source"]]
    df["hit"] = s_att > tau
    lat_mins: List[float] = []
    runs_total = 0
    runs_det = 0
    for _, grp in df.groupby("run_id"):
        runs_total += 1
        start_win = grp["win"].min()
        hits = grp[grp["hit"]]
        if not hits.empty:
            runs_det += 1
            first_hit = hits["win"].min()
            lat_mins.append(max(0.0, (first_hit - start_win).total_seconds() / 60.0))
    return {
        "run_detection_rate": runs_det / max(runs_total, 1),
        "latency_median_min": float(np.median(lat_mins)) if lat_mins else None,
        "latency_p90_min": float(np.quantile(lat_mins, 0.90)) if lat_mins else None,
    }


def run_window_size_sensitivity(seeds: int = 20) -> Dict[str, Any]:
    """Evaluate 1, 5, and 15 minute tumbling windows across 20 seeds (synthetic hard)."""
    out: Dict[str, Any] = {}
    for split_mode in ("time", "identity"):
        out[split_mode] = {}
        for wmin in (1, 5, 15):
            per_cand: Dict[str, List[Dict[str, Any]]] = {c: [] for c in CANDIDATES}
            for seed in range(seeds):
                tr, va, te, att = _build_splits_for_window_size(
                    seed, seed + 1000, split_mode, wmin, attack_difficulty="hard"
                )
                s_te, s_att, thr_p99, _ = _fit_and_score_subset(tr, va, te, att, FEATURES)
                y_te = np.r_[np.zeros(len(te)), np.ones(len(att))]
                for cand in CANDIDATES:
                    m = compute_binary_metrics(y_te, np.r_[s_te[cand], s_att[cand]], thr_p99[cand])
                    lat = _latency_in_minutes(att, s_att[cand], thr_p99[cand])
                    m.update(lat)
                    per_cand[cand].append(m)

            w_summary: Dict[str, Any] = {}
            for cand in CANDIDATES:
                rows = per_cand[cand]
                stat: Dict[str, Any] = {}
                for metric in (
                    "precision",
                    "recall",
                    "f1",
                    "pr_auc",
                    "roc_auc",
                    "benign_fpr",
                    "run_detection_rate",
                    "latency_median_min",
                    "latency_p90_min",
                ):
                    vals = [r[metric] for r in rows if r.get(metric) is not None]
                    if vals:
                        arr = np.asarray(vals, dtype=float)
                        stat[metric] = {
                            "mean": round(float(arr.mean()), 4),
                            "std": round(float(arr.std()), 4),
                        }
                w_summary[cand] = stat
            out[split_mode][f"{wmin}min"] = w_summary
    return out


# ============================================================================
# 3. Isolation Forest Hyperparameter & Scaling Sensitivity
# ============================================================================
def run_if_hyperparam_sensitivity(seeds: int = 20) -> Dict[str, Any]:
    """
    Evaluate Isolation Forest across n_estimators, max_samples, and feature scaling
    (`synthetic hard`, `time` & `identity`, 20 seeds). Never picks parameters on test.
    """
    configs: List[Tuple[str, Dict[str, Any], str]] = []
    for n_est in (50, 100, 200, 400):
        configs.append((f"n_est={n_est},max_samples=auto,standard_log1p", {"n_estimators": n_est, "max_samples": "auto"}, "standard_log1p"))
    for ms in (64, 256):
        configs.append((f"n_est=200,max_samples={ms},standard_log1p", {"n_estimators": 200, "max_samples": ms}, "standard_log1p"))
    configs.append(("n_est=200,max_samples=auto,robust_log1p", {"n_estimators": 200, "max_samples": "auto"}, "robust_log1p"))
    configs.append(("n_est=200,max_samples=auto,raw_unscaled", {"n_estimators": 200, "max_samples": "auto"}, "raw_unscaled"))

    out: Dict[str, Any] = {}
    for split_mode in ("time", "identity"):
        cached = [
            prepare_controlled_splits(
                benign_seed=seed, attack_seed=seed + 1000, split_mode=split_mode, attack_difficulty="hard"
            )
            for seed in range(seeds)
        ]
        split_res: Dict[str, Any] = {}
        for label, if_p, sc_kind in configs:
            rows = []
            for tr, va, te, att in cached:
                s_te, s_att, thr_p99, _ = _fit_and_score_subset(
                    tr, va, te, att, FEATURES, if_params=if_p, scaler_kind=sc_kind
                )
                y_te = np.r_[np.zeros(len(te)), np.ones(len(att))]
                rows.append(
                    compute_binary_metrics(
                        y_te,
                        np.r_[s_te["isolation_forest"], s_att["isolation_forest"]],
                        thr_p99["isolation_forest"],
                    )
                )
            split_res[label] = {
                m: {
                    "mean": round(float(np.mean([r[m] for r in rows])), 4),
                    "std": round(float(np.std([r[m] for r in rows])), 4),
                }
                for m in ("precision", "recall", "f1", "pr_auc", "roc_auc", "benign_fpr")
            }
        out[split_mode] = split_res
    return out


# ============================================================================
# 4. Slow-and-Low Evasion Sweep + PNG Plots
# ============================================================================
def gen_evasion_sweep_attacks(
    seed: int,
    rate_scale: float,
    spread_windows: int,
    target_users: Optional[List[str]] = None,
    known_ips: Optional[Dict[str, str]] = None,
) -> pd.DataFrame:
    """
    Generate freshly seeded hard-style attacks scaled by `rate_scale` and spread
    across `spread_windows` 5-minute buckets (`span_sec = spread_windows * 300 - 1`).
    """
    rng = np.random.default_rng(seed)
    rows = []
    off_hours_pool = [0, 1, 2, 3, 4, 5, 6, 7, 18, 19, 20, 21, 22, 23]
    span_sec = max(60, spread_windows * 300 - 1)

    for i in range(16):
        if target_users:
            user = target_users[int(rng.integers(0, len(target_users)))]
        else:
            user = f"user-{int(rng.integers(0, 25)):03d}"

        kind = ["recon", "exfil", "privesc", "evasion"][i % 4]
        hour = (
            int(rng.integers(8, 18))
            if rng.random() < 0.65
            else off_hours_pool[int(rng.integers(0, len(off_hours_pool)))]
        )
        t0 = START + pd.Timedelta(
            days=int(rng.integers(14, 21)),
            hours=hour,
            minutes=int(rng.integers(0, 30)),
        )
        known_ip = known_ips.get(user) if known_ips else None
        use_known = bool(known_ip) and (rng.random() < 0.5)
        ip = known_ip if use_known else f"203.0.113.{i + 1}"

        if kind == "recon":
            base_n = int(rng.integers(20, 36))
            n_calls = max(1, int(round(base_n * rate_scale)))
            svc_keys = list(EVENTS)
            ev = []
            for _ in range(n_calls):
                s = svc_keys[int(rng.integers(len(svc_keys)))]
                e = EVENTS[s][int(rng.integers(len(EVENTS[s])))]
                if e.startswith("Describe"):
                    e = "List" + e[4:]
                ev.append((e, s))
            errp = 0.20
        elif kind == "exfil":
            base_n = int(rng.integers(25, 46))
            n_calls = max(1, int(round(base_n * rate_scale)))
            ev, errp = [("GetObject", "s3")] * n_calls, 0.02
        elif kind == "privesc":
            priv_pool = [
                ("CreateUser", "iam"),
                ("AttachUserPolicy", "iam"),
                ("CreateAccessKey", "iam"),
                ("PutUserPolicy", "iam"),
            ]
            noise_pool = [("ListUsers", "iam"), ("GetUser", "iam")]
            n_priv = max(1, int(round(4 * rate_scale)))
            n_noise = max(0, int(round(4 * rate_scale)))
            ev = [priv_pool[int(rng.integers(len(priv_pool)))] for _ in range(n_priv)]
            ev += [noise_pool[int(rng.integers(len(noise_pool)))] for _ in range(n_noise)]
            errp = 0.06
        else:
            evasion_pool = [
                ("StopLogging", "cloudtrail"),
                ("DeleteTrail", "cloudtrail"),
                ("DeleteFlowLogs", "ec2"),
                ("PutBucketPolicy", "s3"),
                ("DescribeTrails", "cloudtrail"),
            ]
            n_ev = max(1, int(round(4 * rate_scale)))
            ev = [evasion_pool[int(rng.integers(len(evasion_pool)))] for _ in range(n_ev)]
            errp = 0.06

        for idx_call, (e, s) in enumerate(ev):
            # Spread calls uniformly across `span_sec` so `spread_windows` truly takes effect.
            offset = int((idx_call / max(len(ev), 1)) * span_sec)
            rows.append(
                (
                    t0 + pd.Timedelta(seconds=offset),
                    user,
                    e,
                    s,
                    ip,
                    int(rng.random() < errp),
                    f"synthetic_attack:{kind}:{i:02d}",
                    1,
                )
            )
    return pd.DataFrame(rows, columns=COLS)


def _save_evasion_plot_png(
    sweep_data: Dict[str, Any],
    split_mode: str,
    spread_windows: int,
    output_path: str,
) -> str:
    """Plot recall vs rate_scale for all 4 candidates at a given spread."""
    colors = {
        "isolation_forest": (29, 78, 216),
        "zscore": (220, 38, 38),
        "ocsvm": (5, 150, 105),
        "or_if_z_q995": (124, 58, 237),
    }
    short_names = {
        "isolation_forest": "ISOLATION FOREST",
        "zscore": "Z-SCORE",
        "ocsvm": "ONECLASSSVM",
        "or_if_z_q995": "OR ENSEMBLE",
    }
    scales = [1.0, 0.5, 0.25, 0.1, 0.05]
    w, h = 920, 620
    left, right, top, bottom = 100, 880, 75, 535
    canvas = np.full((h, w, 3), 255, dtype=np.uint8)

    for tick in [0.0, 0.2, 0.4, 0.6, 0.8, 1.0]:
        gy = int(bottom - tick * (bottom - top))
        _draw_line(canvas, left, gy, right, gy, (226, 232, 240), thickness=1)
        _draw_text(canvas, left - 52, gy - 7, f"{tick:.1f}", (71, 85, 105), scale=2)

    # Dashed/solid reference line at Recall = 0.50.
    y_half = int(bottom - 0.5 * (bottom - top))
    _draw_line(canvas, left, y_half, right, y_half, (148, 163, 184), thickness=2)
    _draw_text(canvas, right - 185, y_half - 18, "RECALL = 0.50", (100, 116, 139), scale=2)

    xs = [int(left + (i / (len(scales) - 1)) * (right - left)) for i in range(len(scales))]
    for gx, sc in zip(xs, scales):
        _draw_line(canvas, gx, top, gx, bottom, (226, 232, 240), thickness=1)
        _draw_text(canvas, gx - 20, bottom + 12, f"{sc:.2f}", (71, 85, 105), scale=2)

    _draw_line(canvas, left, top, left, bottom, (30, 41, 59), thickness=2)
    _draw_line(canvas, left, bottom, right, bottom, (30, 41, 59), thickness=2)
    _draw_text(
        canvas,
        35,
        28,
        f"EVASION SWEEP: {split_mode.upper()} / {spread_windows} WIN SPREAD (20 SEEDS)",
        (15, 23, 42),
        scale=2,
    )
    _draw_text(canvas, (left + right) // 2 - 110, bottom + 42, "CALL RATE SCALE FACTOR", (15, 23, 42), scale=2)
    _draw_text(canvas, 15, top - 28, "RECALL", (15, 23, 42), scale=2)

    legend_x, legend_y = right - 295, y_half + 14
    canvas[legend_y - 8 : legend_y + 102, legend_x - 8 : legend_x + 280] = (248, 250, 252)

    for idx, cand in enumerate(CANDIDATES):
        col = colors[cand]
        pts = []
        for gx, sc in zip(xs, scales):
            rec = sweep_data[f"rate={sc}|spread={spread_windows}"][cand]["recall_mean"]
            py = int(bottom - rec * (bottom - top))
            pts.append((gx, py))
            canvas[max(0, py - 4) : min(h, py + 5), max(0, gx - 4) : min(w, gx + 5)] = col
        for (x0, y0), (x1, y1) in zip(pts[:-1], pts[1:]):
            _draw_line(canvas, x0, y0, x1, y1, col, thickness=3)
        ly = legend_y + idx * 24
        _draw_line(canvas, legend_x, ly + 7, legend_x + 28, ly + 7, col, thickness=3)
        _draw_text(canvas, legend_x + 38, ly, short_names[cand], (15, 23, 42), scale=2)

    _write_png_rgb(output_path, canvas)
    return output_path


def run_slow_and_low_evasion_sweep(seeds: int = 20) -> Dict[str, Any]:
    """
    Sweep call-rate scale factors {1.0, 0.5, 0.25, 0.1, 0.05} x spreads {1, 3, 6} windows
    on freshly seeded attacks (seed + 3000), saving PNG plots under `docs/`.
    """
    scales = [1.0, 0.5, 0.25, 0.1, 0.05]
    spreads = [1, 3, 6]
    out: Dict[str, Any] = {"grid": {}, "collapse_below_0_5": {}, "plots": []}

    for split_mode in ("time", "identity"):
        # Fit base models & thresholds on benign train/val once per seed.
        seed_models = []
        for seed in range(seeds):
            tr, va, te_base, _, train_hist, meta = prepare_controlled_splits(
                benign_seed=seed,
                attack_seed=seed + 1000,
                split_mode=split_mode,
                attack_difficulty="hard",
                return_history=True,
            )
            raw_ben = gen_benign(days=21, users=25, seed=seed)
            known_ips = dict(zip(raw_ben["principal"], raw_ben["ip"]))

            # Fit scaler, IF, OCSVM, and calibration thresholds once per seed.
            X_tr = _preprocess_subset(tr, FEATURES, use_log1p=True)
            X_va = _preprocess_subset(va, FEATURES, use_log1p=True)
            sc = StandardScaler().fit(X_tr)
            Z_tr, Z_va = sc.transform(X_tr), sc.transform(X_va)
            iso = IsolationForest(**ISOLATION_FOREST_PARAMS).fit(Z_tr)
            ocsvm = OneClassSVM(**OCSVM_PARAMS).fit(Z_tr)
            std_fl = np.maximum(np.sqrt(sc.var_), ZSCORE_VARIANCE_FLOOR)

            def _score_df(df_in: pd.DataFrame, _sc=sc, _iso=iso, _oc=ocsvm, _sf=std_fl) -> Dict[str, np.ndarray]:
                Xp = _preprocess_subset(df_in, FEATURES, use_log1p=True)
                Zp = _sc.transform(Xp)
                zm = (Xp - _sc.mean_) / _sf
                return {
                    "isolation_forest": -_iso.score_samples(Zp),
                    "zscore": np.abs(zm).max(axis=1),
                    "ocsvm": -_oc.score_samples(Zp),
                }

            s_va = _score_df(va)
            thr_p99 = {k: float(np.quantile(v, 0.99)) for k, v in s_va.items()}
            thr_p99["or_if_z_q995"] = 1.0
            tau_if_995 = max(float(np.quantile(s_va["isolation_forest"], 0.995)), 1e-9)
            tau_z_995 = max(float(np.quantile(s_va["zscore"], 0.995)), 1e-9)

            seed_models.append((seed, train_hist, meta, raw_ben, known_ips, _score_df, thr_p99, tau_if_995, tau_z_995))

        grid_res: Dict[str, Any] = {}
        for spread in spreads:
            for rate in scales:
                cell_key = f"rate={rate}|spread={spread}"
                per_cand: Dict[str, List[float]] = {c: [] for c in CANDIDATES}
                per_cand_run: Dict[str, List[float]] = {c: [] for c in CANDIDATES}
                for seed, train_hist, meta, raw_ben, known_ips, _score_df, thr_p99, tau_if_995, tau_z_995 in seed_models:
                    fresh_att = gen_evasion_sweep_attacks(
                        seed=seed + 3000,
                        rate_scale=rate,
                        spread_windows=spread,
                        target_users=meta.get("attacked_test_users") if split_mode == "identity" else None,
                        known_ips=known_ips,
                    )
                    if split_mode == "time":
                        raw_te = pd.concat(
                            [raw_ben[raw_ben["time"] >= VAL_END], fresh_att[fresh_att["time"] >= VAL_END]]
                        ).sort_values("time")
                        te_all = windows_custom_size(
                            raw_te, window_minutes=5, initial_history=train_hist, freeze_history=True, update_on_attack=False
                        )
                    else:
                        raw_te = pd.concat(
                            [raw_ben[raw_ben["principal"].isin(meta["test_users"])], fresh_att]
                        ).sort_values("time")
                        te_all = windows_custom_size(
                            raw_te, window_minutes=5, initial_history=None, freeze_history=False, update_on_attack=False
                        )
                    att_s = te_all[te_all.label == 1].copy()
                    s_att = _score_df(att_s)
                    s_att["or_if_z_q995"] = np.maximum(
                        s_att["isolation_forest"] / tau_if_995,
                        s_att["zscore"] / tau_z_995,
                    )
                    for cand in CANDIDATES:
                        hits = s_att[cand] > thr_p99[cand]
                        per_cand[cand].append(float(hits.mean()) if len(hits) else 0.0)
                        lat = _latency_in_minutes(att_s, s_att[cand], thr_p99[cand])
                        per_cand_run[cand].append(lat["run_detection_rate"])

                grid_res[cell_key] = {
                    cand: {
                        "recall_mean": round(float(np.mean(per_cand[cand])), 4),
                        "recall_std": round(float(np.std(per_cand[cand])), 4),
                        "run_det_mean": round(float(np.mean(per_cand_run[cand])), 4),
                    }
                    for cand in CANDIDATES
                }

        # Identify first rate_scale where window recall falls below 0.50 per spread.
        collapse: Dict[str, Dict[str, Optional[float]]] = {}
        for spread in spreads:
            collapse[f"spread={spread}"] = {}
            for cand in CANDIDATES:
                first_drop = None
                for rate in scales:
                    if grid_res[f"rate={rate}|spread={spread}"][cand]["recall_mean"] < 0.5:
                        first_drop = rate
                        break
                collapse[f"spread={spread}"][cand] = first_drop

        out["grid"][split_mode] = grid_res
        out["collapse_below_0_5"][split_mode] = collapse

        for spread in (1, 3, 6):
            p_path = f"docs/evasion_sweep_{split_mode}_spread{spread}.png"
            _save_evasion_plot_png(grid_res, split_mode, spread, p_path)
            out["plots"].append(p_path)

    return out


# ============================================================================
# 5. Explanation Coverage for OR Ensemble (`or_if_z_q995`)
# ============================================================================
def run_or_explanation_coverage(seeds: int = 20) -> Dict[str, Any]:
    """
    For alerts raised by `or_if_z_q995`, measure how many were triggered by
    `if_only`, `z_only`, or `both`, so Tree-Path XAI applicability is quantified.
    """
    out: Dict[str, Any] = {}
    for split_mode in ("time", "identity"):
        totals = {"all_alerts": 0, "if_only": 0, "z_only": 0, "both": 0}
        tp_counts = {"all_alerts": 0, "if_only": 0, "z_only": 0, "both": 0}
        fp_counts = {"all_alerts": 0, "if_only": 0, "z_only": 0, "both": 0}

        for seed in range(seeds):
            tr, va, te, att = prepare_controlled_splits(
                benign_seed=seed, attack_seed=seed + 1000, split_mode=split_mode, attack_difficulty="hard"
            )
            s_te, s_att, _, thr_995 = _fit_and_score_subset(tr, va, te, att, FEATURES)
            t_if = thr_995["isolation_forest"]
            t_z = thr_995["zscore"]

            for bucket, s_dict in ((fp_counts, s_te), (tp_counts, s_att)):
                if_hit = s_dict["isolation_forest"] > t_if
                z_hit = s_dict["zscore"] > t_z
                both = if_hit & z_hit
                if_only = if_hit & (~z_hit)
                z_only = z_hit & (~if_hit)
                any_hit = if_hit | z_hit

                n_any = int(any_hit.sum())
                n_if = int(if_only.sum())
                n_z = int(z_only.sum())
                n_both = int(both.sum())

                bucket["all_alerts"] += n_any
                bucket["if_only"] += n_if
                bucket["z_only"] += n_z
                bucket["both"] += n_both

                totals["all_alerts"] += n_any
                totals["if_only"] += n_if
                totals["z_only"] += n_z
                totals["both"] += n_both

        def _pct(d: Dict[str, int]) -> Dict[str, Any]:
            tot = max(d["all_alerts"], 1)
            return {
                **d,
                "if_only_pct": round(d["if_only"] / tot, 4),
                "z_only_pct": round(d["z_only"] / tot, 4),
                "both_pct": round(d["both"] / tot, 4),
                "tree_xai_applicable_pct": round((d["if_only"] + d["both"]) / tot, 4),
            }

        out[split_mode] = {
            "all_or_alerts": _pct(totals),
            "true_positive_attack_alerts": _pct(tp_counts),
            "false_positive_benign_alerts": _pct(fp_counts),
        }
    return out
