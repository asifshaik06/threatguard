"""
File: scripts/multi_seed.py

Purpose:
Runs the controlled synthetic ML benchmark across N random seeds (default 20) using
the production v2 feature definition (`min_calls_guard_5`) and OR ensemble
(`Isolation Forest OR Z-score`, q=0.995), plus 95% bootstrap CIs on seed 0.
Writes `docs/multi_seed_results.md` and optional JSON summaries for `make_table.py`.
"""

import argparse
import json
import os
import sys
from typing import Any, Dict, List

sys.path.insert(0, os.getcwd())

import numpy as np
import pandas as pd

from backend.ml_engine.eval_metrics import (
    bootstrap_user_cluster_cis,
    bootstrap_window_cis,
    compute_binary_metrics,
)
from backend.ml_engine.pipeline import gen_attacks_full_mimicry, gen_benign, windows
from backend.ml_engine.trainer import (
    VAL_END,
    calibrate_ensemble_thresholds,
    calibrate_thresholds,
    fit_scaler_and_detectors,
    prepare_controlled_splits,
    preprocess_window_features,
    score_all_detectors,
)

NAMES = {
    "or_ensemble": "OR Ensemble (IF+Z)",
    "zscore": "Z-score",
    "isolation_forest": "Isolation Forest",
    "lof": "LocalOutlierFactor",
    "ocsvm": "OneClassSVM",
}


def _evaluate_split_difficulty(
    split_mode: str,
    attack_mode: str,
    seeds: int,
    n_boot: int = 1000,
) -> Dict[str, Any]:
    """Run `seeds` evaluations and seed-0 95% bootstrap CIs for `(split_mode, attack_mode)`."""
    per_det: Dict[str, List[Dict[str, float]]] = {k: [] for k in NAMES}
    seed0_cis: Dict[str, Any] = {}

    for seed in range(seeds):
        if attack_mode == "mimicry":
            tr, va, _, _, train_hist, meta = prepare_controlled_splits(
                benign_seed=seed,
                attack_seed=seed + 1000,
                split_mode=split_mode,
                attack_difficulty="hard",
                return_history=True,
            )
            raw_ben = gen_benign(days=21, users=25, seed=seed)
            att_mim = gen_attacks_full_mimicry(
                raw_ben,
                seed=seed + 8888,
                target_users=meta.get("attacked_test_users") if split_mode == "identity" else None,
            )
            if split_mode == "time":
                raw_te = pd.concat(
                    [raw_ben[raw_ben["time"] >= VAL_END], att_mim[att_mim["time"] >= VAL_END]]
                ).sort_values("time")
                te_all = windows(
                    raw_te, initial_history=train_hist, freeze_history=True, update_on_attack=False
                )
            else:
                raw_te = pd.concat(
                    [raw_ben[raw_ben["principal"].isin(meta["test_users"])], att_mim]
                ).sort_values("time")
                te_all = windows(
                    raw_te, initial_history=None, freeze_history=False, update_on_attack=False
                )
            te = te_all[te_all.label == 0].copy()
            att = te_all[te_all.label == 1].copy()
        else:
            tr, va, te, att = prepare_controlled_splits(
                benign_seed=seed,
                attack_seed=seed + 1000,
                split_mode=split_mode,
                attack_difficulty=attack_mode,
            )

        sc, models = fit_scaler_and_detectors(preprocess_window_features(tr))
        thr_p99 = calibrate_thresholds(sc, models, preprocess_window_features(va))
        thr_ens = calibrate_ensemble_thresholds(sc, models, preprocess_window_features(va))
        s_te = score_all_detectors(sc, models, preprocess_window_features(te), thr_ens)
        s_att = score_all_detectors(sc, models, preprocess_window_features(att), thr_ens)

        taus = {**thr_p99, "or_ensemble": 1.0}
        y = np.r_[np.zeros(len(te)), np.ones(len(att))]
        principals = np.r_[te["principal"].to_numpy(), att["principal"].to_numpy()]

        for k in NAMES:
            scores = np.r_[s_te[k], s_att[k]]
            m = compute_binary_metrics(y, scores, taus[k])
            per_det[k].append(m)
            if seed == 0:
                wci = bootstrap_window_cis(y, scores, taus[k], n_boot=n_boot, seed=42)
                uci = (
                    bootstrap_user_cluster_cis(principals, y, scores, taus[k], n_boot=n_boot, seed=42)
                    if split_mode == "identity"
                    else None
                )
                seed0_cis[k] = {
                    "window_ci95": {
                        metric: wci[metric]["ci95"] for metric in ("precision", "recall", "f1", "pr_auc", "roc_auc")
                    },
                    "user_cluster_ci95": (
                        {metric: uci[metric]["ci95"] for metric in ("precision", "recall", "f1", "pr_auc", "roc_auc")}
                        if uci is not None
                        else None
                    ),
                }

    summary: Dict[str, Any] = {}
    metrics_keys = ("precision", "recall", "f1", "pr_auc", "roc_auc", "benign_fpr")
    for k in NAMES:
        det_rows = per_det[k]
        agg = {}
        for mk in metrics_keys:
            vals = np.array([row[mk] for row in det_rows], dtype=float)
            agg[mk] = {
                "mean": round(float(vals.mean()), 4),
                "std": round(float(vals.std()), 4),
                "formatted": f"{vals.mean():.3f} +/- {vals.std():.3f}",
            }
        agg["seed0_ci95"] = seed0_cis[k]
        summary[k] = agg
    return summary


def main() -> None:
    ap = argparse.ArgumentParser(description="Multi-seed synthetic ML evaluation with bootstrap CIs.")
    ap.add_argument("seeds", nargs="?", type=int, default=20, help="Number of random seeds.")
    ap.add_argument(
        "--split-mode",
        choices=["time", "identity", "legacy"],
        default="time",
        help="Split policy: time, identity, or legacy.",
    )
    ap.add_argument(
        "--attack-mode",
        choices=["easy", "hard", "mimicry"],
        default="hard",
        help="Synthetic attack difficulty: easy, hard, or mimicry.",
    )
    ap.add_argument(
        "--output",
        default="docs/multi_seed_results.md",
        help="Output Markdown file path (pass empty string to skip writing).",
    )
    ap.add_argument(
        "--json-output",
        default="",
        help="Optional JSON output path storing full 20-seed stats + seed-0 bootstrap CIs.",
    )
    ap.add_argument(
        "--all-benchmarks",
        action="store_true",
        help="Evaluate all 6 combinations (time/identity x easy/hard/mimicry).",
    )
    args = ap.parse_args()

    if args.all_benchmarks:
        all_results: Dict[str, Any] = {"seeds": args.seeds, "benchmarks": {}}
        combos = [
            ("time", "hard"),
            ("time", "easy"),
            ("time", "mimicry"),
            ("identity", "hard"),
            ("identity", "easy"),
            ("identity", "mimicry"),
        ]
        for sp, atk in combos:
            key = f"{sp}_{atk}"
            print(f"Running {key} across {args.seeds} seeds...", flush=True)
            all_results["benchmarks"][key] = _evaluate_split_difficulty(sp, atk, args.seeds)

        if args.json_output:
            out_dir = os.path.dirname(args.json_output)
            if out_dir:
                os.makedirs(out_dir, exist_ok=True)
            with open(args.json_output, "w", encoding="utf-8") as fp:
                json.dump(all_results, fp, indent=2)

        # Format time_hard summary to `docs/multi_seed_results.md`
        target = all_results["benchmarks"]["time_hard"]
        ds_label = "synthetic hard"
        sp_label = "time"
    else:
        target = _evaluate_split_difficulty(args.split_mode, args.attack_mode, args.seeds)
        if args.json_output:
            out_dir = os.path.dirname(args.json_output)
            if out_dir:
                os.makedirs(out_dir, exist_ok=True)
            with open(args.json_output, "w", encoding="utf-8") as fp:
                json.dump(
                    {"seeds": args.seeds, "benchmarks": {f"{args.split_mode}_{args.attack_mode}": target}},
                    fp,
                    indent=2,
                )
        ds_label = "mimicry" if args.attack_mode == "mimicry" else f"synthetic {args.attack_mode}"
        sp_label = args.split_mode

    lines = [
        f"Controlled {ds_label} benchmark ({sp_label} split), {args.seeds} seeds, mean +/- standard deviation (with seed-0 95% window bootstrap CI)",
        "",
        "| Detector | Dataset | Precision | Recall | F1 [Seed-0 95% CI] | PR-AUC [Seed-0 95% CI] | ROC-AUC | Benign FPR |",
        "| --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for k, n in NAMES.items():
        d = target[k]
        ci_f1 = d["seed0_ci95"]["window_ci95"]["f1"]
        ci_pr = d["seed0_ci95"]["window_ci95"]["pr_auc"]
        lines.append(
            f"| {n} | {ds_label} ({sp_label}) | {d['precision']['formatted']} | {d['recall']['formatted']} | "
            f"{d['f1']['formatted']} [{ci_f1[0]:.3f}, {ci_pr_fmt(ci_f1[1])}] | "
            f"{d['pr_auc']['formatted']} [{ci_pr[0]:.3f}, {ci_pr[1]:.3f}] | "
            f"{d['roc_auc']['formatted']} | {d['benign_fpr']['formatted']} |"
        )

    if args.output:
        out_dir = os.path.dirname(args.output)
        if out_dir:
            os.makedirs(out_dir, exist_ok=True)
        with open(args.output, "w", encoding="utf-8") as fp:
            fp.write("\n".join(lines) + "\n")
    print("\n".join(lines))


def ci_pr_fmt(val: float) -> str:
    return f"{val:.3f}"


if __name__ == "__main__":
    main()