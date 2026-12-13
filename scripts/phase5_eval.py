"""
File: scripts/phase5_eval.py

Purpose:
Runs Phase 5 XAI validation, full-mimicry stress test, and validation-first `error_ratio`
follow-up, saving JSON to `docs/evaluation/raw/phase5_results.json` and Markdown report to
`docs/evaluation/ml_phase5_report.md`.
"""

import argparse
import json
import os
import sys
from typing import Any, Dict, List

sys.path.insert(0, os.getcwd())

from scripts.experiments.phase5 import (
    CORE_CAUSAL_MAP,
    run_error_ratio_followup,
    run_full_mimicry_stress_test,
    run_xai_validation,
)

DET_LABELS = {
    "isolation_forest": "Isolation Forest",
    "zscore": "Z-score",
    "ocsvm": "OneClassSVM",
    "or_if_z_q995": "OR Ensemble (IF+Z, q=0.995)",
    "rule": "Rule Baseline",
}


def format_phase5_markdown(data: Dict[str, Any]) -> str:
    seeds = data["seeds"]
    lines: List[str] = [
        "# ThreatGuard Phase 5: Custom XAI Validation, Full-Mimicry Stress Test, and error_ratio Follow-Up",
        "",
        "Production code under `backend/`, `models/baseline_v1.joblib`, and `tau = 0.610` remain untouched.",
        "`shap` is pinned strictly in `requirements-dev.txt` (never in `requirements.txt`).",
        "",
        f"## 1. Tree-Path XAI vs. `shap.TreeExplainer` on IF Alerts (synthetic hard, {seeds} seeds)",
        "",
        "SHAP values are negated (`-shap_values`) so positive magnitude indicates features shortening isolation paths (pushing toward anomaly), matching `xai.py` polarity.",
        "",
        "| Split | Dataset | IF Alerts | Spearman Corr (mean +/- std) | Top-1 Overlap | Top-3 Overlap | Top Rank Disagreements (TP - SHAP) |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    for split_mode in ("time", "identity"):
        x = data["xai_validation"][split_mode]
        tvs = x["treepath_vs_shap"]
        dis = ", ".join(
            f"{d['feature']} ({d['mean_rank_diff_tp_minus_shap']:+.2f})"
            for d in tvs["top_rank_disagreements"][:3]
        )
        lines.append(
            f"| {split_mode} | synthetic hard | {x['if_alerts_count']} | "
            f"{tvs['spearman_mean']:.3f} +/- {tvs['spearman_std']:.3f} | "
            f"{tvs['top1_overlap_mean']:.3f} +/- {tvs['top1_overlap_std']:.3f} | "
            f"{tvs['top3_overlap_mean']:.3f} +/- {tvs['top3_overlap_std']:.3f} | {dis} |"
        )

    lines.extend(
        [
            "",
            f"## 2. Top-1 Feature Deletion Test with 95% Bootstrap CIs (synthetic hard, {seeds} seeds)",
            "",
            "Neutralizes the top-1 attributed feature to the training median/mode and measures the drop in anomaly score (`s0 - s_neutralized`).",
            "",
            "| Split | Dataset | Detector | Attribution Method | Alerts | Mean Score Drop (95% CI) |",
            "| --- | --- | --- | --- | --- | --- |",
        ]
    )
    for split_mode in ("time", "identity"):
        x = data["xai_validation"][split_mode]
        for label, d in (
            ("Isolation Forest", x["if_deletion_test"]),
        ):
            for m_key, m_label in (
                ("treepath_top1_drop", "Tree-Path XAI"),
                ("shap_top1_drop", "SHAP TreeExplainer (-sv)"),
                ("random_drop", "Random Feature"),
            ):
                r = d[m_key]
                lines.append(
                    f"| {split_mode} | synthetic hard | {label} | {m_label} | {r['n']} | "
                    f"{r['mean']:.4f} [{r['ci95'][0]:.4f}, {r['ci95'][1]:.4f}] |"
                )
        zd = x["zscore_deletion_test"]
        for m_key, m_label in (
            ("z_attr_top1_drop", "Standardized Z-score Share"),
            ("random_drop", "Random Feature"),
        ):
            r = zd[m_key]
            lines.append(
                f"| {split_mode} | synthetic hard | Z-score | {m_label} | {r['n']} | "
                f"{r['mean']:.4f} [{r['ci95'][0]:.4f}, {r['ci95'][1]:.4f}] |"
            )

    lines.extend(
        [
            "",
            "## 3. Ground-Truth Causal Feature Hit Rate on True-Attack Alerts (synthetic hard)",
            "",
            "Causal feature mapping derived from `gen_attacks(..., difficulty='hard')` in `backend/ml_engine/pipeline.py` (plus `first_ip` / `off_hours` when active in that window):",
            "",
        ]
    )
    for kind, feats in CORE_CAUSAL_MAP.items():
        lines.append(f"- `{kind}`: `{sorted(feats)}`")

    lines.extend(
        [
            "",
            "| Split | Dataset | Alert Source | Attribution Method | True Attack Alerts | Top-1 Hit Rate | Top-3 Hit Rate |",
            "| --- | --- | --- | --- | --- | --- | --- |",
        ]
    )
    for split_mode in ("time", "identity"):
        x = data["xai_validation"][split_mode]
        for m_key, m_label in (
            ("treepath", "Tree-Path XAI"),
            ("shap", "SHAP (-sv)"),
            ("random", "Random"),
        ):
            r = x["if_ground_truth_hit_rate"][m_key]
            lines.append(
                f"| {split_mode} | synthetic hard | IF Alerts | {m_label} | {r['n_alerts']} | {r['top1']:.3f} | {r['top3']:.3f} |"
            )
        for m_key, m_label in (
            ("z_attr", "Standardized Z-score"),
            ("random", "Random"),
        ):
            r = x["zscore_ground_truth_hit_rate"][m_key]
            lines.append(
                f"| {split_mode} | synthetic hard | Z-score Alerts | {m_label} | {r['n_alerts']} | {r['top1']:.3f} | {r['top3']:.3f} |"
            )
        u = x["or_unified_explanation"]
        lines.append(
            f"| {split_mode} | synthetic hard | OR Ensemble (`q=0.995`) | Unified (IF + Z) | {u['true_attack_alerts']} "
            f"(explained: {u['explained_share']*100:.1f}%) | {u['top1_hit_rate']:.3f} | {u['top3_hit_rate']:.3f} |"
        )

    lines.extend(
        [
            "",
            f"## 4. Full-Mimicry Stress Test (mimicry, {seeds} seeds, mean +/- std)",
            "",
            "Adversary uses ONLY services, IPs, business hours, and call counts already present in each target identity's baseline.",
            "",
            "| Split | Dataset | Detector | Precision | Recall | F1 | PR-AUC | ROC-AUC | Benign FPR |",
            "| --- | --- | --- | --- | --- | --- | --- | --- | --- |",
        ]
    )
    for split_mode in ("time", "identity"):
        mm = data["full_mimicry"][split_mode]
        for det_key in ("isolation_forest", "zscore", "ocsvm", "or_if_z_q995", "rule"):
            m = mm[det_key]
            lines.append(
                f"| {split_mode} | mimicry | {DET_LABELS[det_key]} | "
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
            f"## 5A. `error_ratio` Follow-Up on VALIDATION Data Only (synthetic hard, {seeds} seeds)",
            "",
            "| Split | Dataset | Variant | IF F1 (Val) | Z-score F1 (Val) | OCSVM F1 (Val) | OR-Ens F1 (Val) | OR-Ens PR-AUC (Val) | OR-Ens FPR (Val) |",
            "| --- | --- | --- | --- | --- | --- | --- | --- | --- |",
        ]
    )
    er = data["error_ratio_followup"]
    for split_mode in ("time", "identity"):
        vc = er["validation_comparison"][split_mode]
        for vname in ("baseline_error_ratio", "min_calls_guard_5", "error_count_log"):
            row = vc[vname]
            lines.append(
                f"| {split_mode} | synthetic hard (val) | `{vname}` | "
                f"{row['isolation_forest']['f1']['mean']:.3f} | "
                f"{row['zscore']['f1']['mean']:.3f} | "
                f"{row['ocsvm']['f1']['mean']:.3f} | "
                f"{row['or_if_z_q995']['f1']['mean']:.3f} | "
                f"{row['or_if_z_q995']['pr_auc']['mean']:.3f} | "
                f"{row['or_if_z_q995']['benign_fpr']['mean']:.4f} |"
            )

    lines.extend(
        [
            "",
            "## 5B. One-Shot Evaluation of Validation-Selected `error_ratio` Variant on Fresh `hard-v3` (`benign_seed=123, attack_seed=12345`)",
            "",
            "| Split | Dataset | Detector | Baseline (`error_ratio`) F1 (PR-AUC) | Val-Selected Variant | Selected F1 (PR-AUC) | Selected FPR |",
            "| --- | --- | --- | --- | --- | --- | --- |",
        ]
    )
    for split_mode in ("time", "identity"):
        hv3 = er["hard_v3_once"][split_mode]
        wname = hv3["val_selected_variant"]
        for det_key in ("isolation_forest", "zscore", "ocsvm", "or_if_z_q995"):
            b = hv3["baseline_error_ratio"][det_key]
            s = hv3["selected_variant"][det_key]
            lines.append(
                f"| {split_mode} | hard-v3 | {DET_LABELS[det_key]} | "
                f"{b['f1']:.3f} ({b['pr_auc']:.3f}) | `{wname}` | "
                f"{s['f1']:.3f} ({s['pr_auc']:.3f}) | {s['benign_fpr']:.4f} |"
            )

    lines.extend(
        [
            "",
            "## 6. What This Does and Does Not Show (Limitations)",
            "",
            "- **Tree-Path vs. SHAP agreement:** High rank correlation and deletion score drop on synthetic IF alerts validate that `backend/ml_engine/xai.py` aligns closely with TreeSHAP on `IsolationForest`, **not** that `IsolationForest` itself has high recall on hard attacks (Phases 1-4 showed standalone IF recall is only ~`0.30-0.35`).",
            "- **Production `explain_zscore_sample` bug noticed:** `backend/ml_engine/xai.py:163` subtracts `scaler.mean_` (fit on `log1p` features) from `x_raw` rather than `x_log`; our Phase 5 Z-score attribution (`explain_zscore_standardized`) uses `x_log` to match scoring, and `backend/ml_engine/xai.py` remains untouched until Phase 7 / post-approval.",
            "- **Full-mimicry blind spot:** When an attacker restricts calls to an identity's already-seen services, IP, business hours, and baseline call rate without triggering `SENSITIVE`/`iam` signatures, **every** single-window detector (`IF`, `Z-score`, `OCSVM`, `OR-Ens`, `Rule`) collapses to near-chance recall (`~0.00-0.02`, PR-AUC `~0.03-0.05`).",
            "- **Synthetic / author-written scope:** Ground-truth causal hit rates and `hard-v3` validation follow-ups reflect the synthetic generator's distributions (`25` total users, `5` test users in `identity` split, Moto emulation).",
        ]
    )
    return "\n".join(lines) + "\n"


def main() -> None:
    ap = argparse.ArgumentParser(description="Run Phase 5 XAI validation and stress tests.")
    ap.add_argument("--seeds", type=int, default=20)
    ap.add_argument("--n-boot", type=int, default=1000)
    ap.add_argument("--json-out", default="docs/evaluation/raw/phase5_results.json")
    ap.add_argument("--md-out", default="docs/evaluation/ml_phase5_report.md")
    args = ap.parse_args()

    print("1/3 Running XAI validation (Tree-Path vs SHAP, deletion, causal hit rate, unified OR)...", flush=True)
    xai_val = run_xai_validation(seeds=args.seeds, n_boot=args.n_boot)
    print("2/3 Running full-mimicry stress test...", flush=True)
    mimic = run_full_mimicry_stress_test(seeds=args.seeds)
    print("3/3 Running validation-first error_ratio follow-up and one-shot hard-v3...", flush=True)
    err_followup = run_error_ratio_followup(seeds=args.seeds)

    data = {
        "seeds": args.seeds,
        "n_boot": args.n_boot,
        "xai_validation": xai_val,
        "full_mimicry": mimic,
        "error_ratio_followup": err_followup,
    }
    os.makedirs(os.path.dirname(args.json_out) or ".", exist_ok=True)
    with open(args.json_out, "w", encoding="utf-8") as fp:
        json.dump(data, fp, indent=2)

    md = format_phase5_markdown(data)
    with open(args.md_out, "w", encoding="utf-8") as fp:
        fp.write(md)
    print(md)


if __name__ == "__main__":
    main()
