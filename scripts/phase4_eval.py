"""
File: scripts/phase4_eval.py

Purpose:
Runs all five Phase 4 ablation and robustness experiments on `synthetic hard` and
freshly seeded evasion sweeps (`time` and `identity` splits, 20 seeds), saves raw JSON
to `docs/evaluation/raw/phase4_results.json`, plots evasion curves under `docs/`, and writes
`docs/evaluation/ml_phase4_report.md`.
"""

import argparse
import json
import os
import sys
from typing import Any, Dict, List

sys.path.insert(0, os.getcwd())

import numpy as np

from backend.ml_engine.eval_metrics import (
    bootstrap_user_cluster_cis,
    bootstrap_window_cis,
    compute_binary_metrics,
)
from backend.ml_engine.pipeline import FEATURES
from backend.ml_engine.trainer import prepare_controlled_splits
from scripts.experiments.phase4 import (
    CANDIDATES,
    CANDIDATE_LABELS,
    _fit_and_score_subset,
    run_feature_ablation,
    run_if_hyperparam_sensitivity,
    run_or_explanation_coverage,
    run_slow_and_low_evasion_sweep,
    run_window_size_sensitivity,
)


def _baseline_bootstrap_cis(n_boot: int) -> Dict[str, Any]:
    """Compute seed=0 synthetic hard bootstrap CIs for the 4 candidates."""
    out: Dict[str, Any] = {}
    for split_mode in ("time", "identity"):
        tr, va, te, att = prepare_controlled_splits(
            benign_seed=0, attack_seed=1000, split_mode=split_mode, attack_difficulty="hard"
        )
        s_te, s_att, thr_p99, _ = _fit_and_score_subset(tr, va, te, att, FEATURES)
        y_te = np.r_[np.zeros(len(te)), np.ones(len(att))]
        principals = np.r_[te["principal"].to_numpy(), att["principal"].to_numpy()]
        split_res: Dict[str, Any] = {}
        for cand in CANDIDATES:
            sc = np.r_[s_te[cand], s_att[cand]]
            pt = compute_binary_metrics(y_te, sc, thr_p99[cand])
            wci = bootstrap_window_cis(y_te, sc, thr_p99[cand], n_boot=n_boot, seed=42)
            uci = (
                bootstrap_user_cluster_cis(
                    principals, y_te, sc, thr_p99[cand], n_boot=n_boot, seed=42
                )
                if split_mode == "identity"
                else None
            )
            split_res[cand] = {
                "point": {k: round(v, 4) for k, v in pt.items()},
                "window_ci95": wci,
                "user_cluster_ci95": uci,
            }
        out[split_mode] = split_res
    return out


def format_phase4_markdown(data: Dict[str, Any]) -> str:
    seeds = data["seeds"]
    lines: List[str] = [
        "# ThreatGuard Phase 4: Ablations and Robustness",
        "",
        "Production `tau = 0.610`, `models/baseline_v1.joblib`, and all files under `backend/` remain untouched.",
        f"All ablation/sensitivity runs use **synthetic hard** data across `{seeds}` seeds (`mean +/- std`).",
        "",
        "## 0. Full-Feature Baseline Bootstrap 95% CIs (synthetic hard, seed=0)",
        "",
        "| Split | Dataset | Candidate | F1 (Window 95% CI) | PR-AUC (Window 95% CI) | User-Cluster F1 95% CI |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for split_mode in ("time", "identity"):
        for cand in CANDIDATES:
            b = data["baseline_cis"][split_mode][cand]
            pt = b["point"]
            w_f1 = b["window_ci95"]["f1"]["ci95"]
            w_pr = b["window_ci95"]["pr_auc"]["ci95"]
            uci = b["user_cluster_ci95"]
            u_str = (
                f"[{uci['f1']['ci95'][0]:.3f}, {uci['f1']['ci95'][1]:.3f}]"
                if uci
                else "n/a (time split)"
            )
            lines.append(
                f"| {split_mode} | synthetic hard | {CANDIDATE_LABELS[cand]} | "
                f"{pt['f1']:.3f} [{w_f1[0]:.3f}, {w_f1[1]:.3f}] | "
                f"{pt['pr_auc']:.3f} [{w_pr[0]:.3f}, {w_pr[1]:.3f}] | {u_str} |"
            )

    lines.extend(
        [
            "",
            f"## 1. Feature & Feature-Group Ablation (synthetic hard, {seeds} seeds, re-fit & re-calibrated on val)",
            "",
            "| Split | Dataset | Ablation | IF PR-AUC (dPR) | IF F1 (dF1) | Z-score PR-AUC (dPR) | OCSVM PR-AUC (dPR) | OR-Ens PR-AUC (dPR) | OR-Ens F1 (dF1) |",
            "| --- | --- | --- | --- | --- | --- | --- | --- | --- |",
        ]
    )
    for split_mode in ("time", "identity"):
        ab = data["feature_ablation"][split_mode]
        for ab_name, row in ab.items():
            i = row["isolation_forest"]
            z = row["zscore"]
            o = row["ocsvm"]
            e = row["or_if_z_q995"]
            lines.append(
                f"| {split_mode} | synthetic hard | `{ab_name}` | "
                f"{i['pr_auc_mean']:.3f} ({i['delta_pr_auc']:+.3f}) | {i['f1_mean']:.3f} ({i['delta_f1']:+.3f}) | "
                f"{z['pr_auc_mean']:.3f} ({z['delta_pr_auc']:+.3f}) | "
                f"{o['pr_auc_mean']:.3f} ({o['delta_pr_auc']:+.3f}) | "
                f"{e['pr_auc_mean']:.3f} ({e['delta_pr_auc']:+.3f}) | {e['f1_mean']:.3f} ({e['delta_f1']:+.3f}) |"
            )

    lines.extend(
        [
            "",
            f"## 2. Window-Size Sensitivity: 1, 5, 15 Minutes (synthetic hard, {seeds} seeds, Latency in Minutes)",
            "",
            "| Split | Dataset | Window | Candidate | Precision | Recall | F1 | PR-AUC | Runs Detected | Lat Median (min) | Lat P90 (min) |",
            "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |",
        ]
    )
    for split_mode in ("time", "identity"):
        for wkey in ("1min", "5min", "15min"):
            ws = data["window_sensitivity"][split_mode][wkey]
            for cand in CANDIDATES:
                m = ws[cand]
                med = (
                    f"{m['latency_median_min']['mean']:.1f} +/- {m['latency_median_min']['std']:.1f}"
                    if "latency_median_min" in m
                    else "n/a"
                )
                p90 = (
                    f"{m['latency_p90_min']['mean']:.1f} +/- {m['latency_p90_min']['std']:.1f}"
                    if "latency_p90_min" in m
                    else "n/a"
                )
                lines.append(
                    f"| {split_mode} | synthetic hard | {wkey} | {CANDIDATE_LABELS[cand]} | "
                    f"{m['precision']['mean']:.3f} +/- {m['precision']['std']:.3f} | "
                    f"{m['recall']['mean']:.3f} +/- {m['recall']['std']:.3f} | "
                    f"{m['f1']['mean']:.3f} +/- {m['f1']['std']:.3f} | "
                    f"{m['pr_auc']['mean']:.3f} +/- {m['pr_auc']['std']:.3f} | "
                    f"{m['run_detection_rate']['mean']:.3f} | {med} | {p90} |"
                )

    lines.extend(
        [
            "",
            f"## 3. Isolation Forest Hyperparameter & Scaling Sensitivity (synthetic hard, {seeds} seeds)",
            "",
            "| Split | Dataset | Config | Precision | Recall | F1 | PR-AUC | ROC-AUC | Benign FPR |",
            "| --- | --- | --- | --- | --- | --- | --- | --- | --- |",
        ]
    )
    for split_mode in ("time", "identity"):
        hp = data["if_hyperparams"][split_mode]
        for cfg, m in hp.items():
            lines.append(
                f"| {split_mode} | synthetic hard | `{cfg}` | "
                f"{m['precision']['mean']:.3f} +/- {m['precision']['std']:.3f} | "
                f"{m['recall']['mean']:.3f} +/- {m['recall']['std']:.3f} | "
                f"{m['f1']['mean']:.3f} +/- {m['f1']['std']:.3f} | "
                f"{m['pr_auc']['mean']:.3f} +/- {m['pr_auc']['std']:.3f} | "
                f"{m['roc_auc']['mean']:.3f} +/- {m['roc_auc']['std']:.3f} | "
                f"{m['benign_fpr']['mean']:.4f} +/- {m['benign_fpr']['std']:.4f} |"
            )

    lines.extend(
        [
            "",
            f"## 4A. Slow-and-Low Evasion Sweep: Recall vs. Rate Scale & Spread (evasion sweep, {seeds} seeds)",
            "",
            "Freshly seeded attacks (`seed + 3000`); `hard-v2` was not touched.",
            "",
            "| Split | Dataset | Spread (win) | Rate Scale | IF Recall | Z-score Recall | OCSVM Recall | OR-Ens Recall |",
            "| --- | --- | --- | --- | --- | --- | --- | --- |",
        ]
    )
    for split_mode in ("time", "identity"):
        gr = data["evasion_sweep"]["grid"][split_mode]
        for spread in (1, 3, 6):
            for rate in (1.0, 0.5, 0.25, 0.1, 0.05):
                cell = gr[f"rate={rate}|spread={spread}"]
                lines.append(
                    f"| {split_mode} | evasion sweep | {spread} | {rate:.2f} | "
                    f"{cell['isolation_forest']['recall_mean']:.3f} +/- {cell['isolation_forest']['recall_std']:.3f} | "
                    f"{cell['zscore']['recall_mean']:.3f} +/- {cell['zscore']['recall_std']:.3f} | "
                    f"{cell['ocsvm']['recall_mean']:.3f} +/- {cell['ocsvm']['recall_std']:.3f} | "
                    f"{cell['or_if_z_q995']['recall_mean']:.3f} +/- {cell['or_if_z_q995']['recall_std']:.3f} |"
                )

    lines.extend(
        [
            "",
            "## 4B. Evasion Collapse Point (First Rate Scale Where Recall < 0.50)",
            "",
            "| Split | Dataset | Spread (win) | Isolation Forest | Z-score | OneClassSVM | OR Ensemble |",
            "| --- | --- | --- | --- | --- | --- | --- |",
        ]
    )
    for split_mode in ("time", "identity"):
        col = data["evasion_sweep"]["collapse_below_0_5"][split_mode]
        for spread in (1, 3, 6):
            row = col[f"spread={spread}"]
            fmt = lambda v: "never (<0.05)" if v is None else f"{v:.2f}"
            lines.append(
                f"| {split_mode} | evasion sweep | {spread} | "
                f"{fmt(row['isolation_forest'])} | {fmt(row['zscore'])} | "
                f"{fmt(row['ocsvm'])} | {fmt(row['or_if_z_q995'])} |"
            )

    lines.extend(
        [
            "",
            f"## 5. OR Ensemble (`or_if_z_q995`) Explanation Coverage (synthetic hard, {seeds} seeds)",
            "",
            "Shows how often alerts are triggered by IF only, Z-score only (where Tree-Path IF XAI does not fire as primary trigger), or both.",
            "",
            "| Split | Dataset | Alert Subset | Total Alerts | IF Only | Z-score Only | Both | Tree-Path XAI Applicable (IF Only + Both) |",
            "| --- | --- | --- | --- | --- | --- | --- | --- |",
        ]
    )
    for split_mode in ("time", "identity"):
        cov = data["or_explanation_coverage"][split_mode]
        for sub_name, sub_label in (
            ("all_or_alerts", "All Alerts"),
            ("true_positive_attack_alerts", "True Positives (Attacks)"),
            ("false_positive_benign_alerts", "False Positives (Benign)"),
        ):
            r = cov[sub_name]
            lines.append(
                f"| {split_mode} | synthetic hard | {sub_label} | {r['all_alerts']} | "
                f"{r['if_only']} ({r['if_only_pct']*100:.1f}%) | "
                f"{r['z_only']} ({r['z_only_pct']*100:.1f}%) | "
                f"{r['both']} ({r['both_pct']*100:.1f}%) | "
                f"{r['tree_xai_applicable_pct']*100:.1f}% |"
            )

    lines.extend(
        [
            "",
            "## 6. What This Does and Does Not Show (Limitations)",
            "",
            "- **Synthetic data:** All controlled precision, recall, F1, ablation, and evasion numbers come from synthetic CloudTrail streams (`gen_benign` and `gen_attacks`), not labelled production cloud breaches.",
            "- **Author-written generator:** Both normal user behavior (`08:00-18:04 UTC`, zero sensitive API calls, fixed user service sets) and attack variants were authored in the same codebase. Detector rankings reflect how well each algorithm separates these synthetic assumptions—for example, `sensitive_count=0` in benign training strongly favors Z-score and `or_if_z_q995` here, whereas real enterprise accounts have occasional admin/IAM changes in benign traffic.",
            "- **Moto fidelity:** Local Moto AWS emulation (`http://127.0.0.1:5000`) reproduces boto3 control-plane structures for IAM/S3/EC2/CloudTrail but does not emulate live multi-tenant CloudTrail delivery delays, STS cross-account federation noise, or realistic background automation.",
            "- **Small identity count:** The synthetic benchmark simulates only `25` users (`5` held-out test users in `identity` split), producing wide user-cluster bootstrap CIs and limiting conclusions about large-fleet false-alarm scaling (`100` or `1,000` identities).",
            "- **What this DOES show cleanly:** Without cross-split leakage, standalone Isolation Forest is sensitive to feature dilution when attacks occur at business hours from known IPs at low call rates, and its recall collapses quickly under slow-and-low dilution unless paired with Z-score or replaced by a density/margin detector.",
        ]
    )
    return "\n".join(lines) + "\n"


def main() -> None:
    ap = argparse.ArgumentParser(description="Run Phase 4 ML ablations and robustness sweeps.")
    ap.add_argument("--seeds", type=int, default=20)
    ap.add_argument("--n-boot", type=int, default=1000)
    ap.add_argument("--json-out", default="docs/evaluation/raw/phase4_results.json")
    ap.add_argument("--md-out", default="docs/evaluation/ml_phase4_report.md")
    args = ap.parse_args()

    print("1/5 Computing baseline bootstrap CIs...", flush=True)
    baseline_cis = _baseline_bootstrap_cis(args.n_boot)
    print("2/5 Running feature & group ablations...", flush=True)
    feature_ablation = run_feature_ablation(seeds=args.seeds)
    print("3/5 Running window-size sensitivity (1, 5, 15 min)...", flush=True)
    window_sensitivity = run_window_size_sensitivity(seeds=args.seeds)
    print("4/5 Running IF hyperparameter & scaling sensitivity...", flush=True)
    if_hyperparams = run_if_hyperparam_sensitivity(seeds=args.seeds)
    print("5/5 Running slow-and-low evasion sweep & OR explanation coverage...", flush=True)
    evasion_sweep = run_slow_and_low_evasion_sweep(seeds=args.seeds)
    or_cov = run_or_explanation_coverage(seeds=args.seeds)

    data = {
        "seeds": args.seeds,
        "n_boot": args.n_boot,
        "baseline_cis": baseline_cis,
        "feature_ablation": feature_ablation,
        "window_sensitivity": window_sensitivity,
        "if_hyperparams": if_hyperparams,
        "evasion_sweep": evasion_sweep,
        "or_explanation_coverage": or_cov,
    }
    os.makedirs(os.path.dirname(args.json_out) or ".", exist_ok=True)
    with open(args.json_out, "w", encoding="utf-8") as fp:
        json.dump(data, fp, indent=2)

    md = format_phase4_markdown(data)
    with open(args.md_out, "w", encoding="utf-8") as fp:
        fp.write(md)
    print(md)


if __name__ == "__main__":
    main()
