"""
File: scripts/phase3_eval.py

Purpose:
Runs Phase 3 ML baseline comparisons and validation-only diagnostics:
1. Full baseline comparison (Isolation Forest, Z-score, OCSVM, LOF, Rule Baseline,
   Supervised Random Forest upper bound) on the 4 split/difficulty combos (20 seeds + CIs).
2. Validation-only diagnosis of why Isolation Forest loses on hard synthetic attacks:
   - Feature sparsity on benign train data
   - Global vs. Per-Identity Isolation Forest
   - Rank-Average (IF + Z) and OR (IF + Z) ensembles
3. Mixed easy+hard validation PR-curve threshold transfer vs single-mode validation.
4. One-shot held-out `hard-v2` evaluation on the top validation-chosen candidates.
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
    select_val_pr_thresholds,
)
from backend.ml_engine.pipeline import gen_benign, windows
from backend.ml_engine.trainer import (
    DETECTOR_NAMES,
    VAL_END,
    calibrate_thresholds,
    evaluate_unlabelled_flaws_logs,
    fit_scaler_and_detectors,
    prepare_controlled_splits,
    prepare_validation_with_attacks,
    preprocess_window_features,
    score_all_detectors,
)
from scripts.experiments.baselines import (
    OrIFZEnsemble,
    PerIdentityIsolationForest,
    RankAvgIFZEnsemble,
    RuleBaseline,
    audit_feature_sparsity,
    fit_random_forest_upper_bound,
    prepare_disjoint_train_attacks,
    prepare_mixed_validation,
)
from scripts.experiments.hard_v2 import gen_attacks_hard_v2

COMBOS = [
    ("time", "easy", "synthetic easy"),
    ("time", "hard", "synthetic hard"),
    ("identity", "easy", "synthetic easy"),
    ("identity", "hard", "synthetic hard"),
]
BASE_LABELS = {
    **DETECTOR_NAMES,
    "rule": "Rule Baseline",
    "rf_upper_p50": "Random Forest (p>0.5, upper)",
    "rf_upper_p99": "Random Forest (val_p99, upper)",
}


def _eval_single_and_multiseed_baselines(seeds: int, n_boot: int) -> Dict[str, Any]:
    """Part 1: Compare all 6 baselines across all 4 combos (single-seed CIs + 20-seed mean/std)."""
    results: Dict[str, Any] = {}
    all_keys = ["isolation_forest", "zscore", "ocsvm", "lof", "rule", "rf_upper_p50", "rf_upper_p99"]

    for split_mode, attack_mode, data_label in COMBOS:
        key = f"{split_mode}_{attack_mode}"
        tr, va_ben, te, att, train_hist, meta = prepare_controlled_splits(
            benign_seed=0,
            attack_seed=1,
            split_mode=split_mode,
            attack_difficulty=attack_mode,
            return_history=True,
        )
        va_ben_mix, va_att = prepare_validation_with_attacks(
            benign_seed=0,
            val_attack_seed=501,
            split_mode=split_mode,
            attack_difficulty=attack_mode,
            train_history=train_hist,
            meta=meta,
        )
        sc, models = fit_scaler_and_detectors(preprocess_window_features(tr))
        thr = calibrate_thresholds(sc, models, preprocess_window_features(va_ben))

        # Rule baseline calibrated on validation only.
        rule = RuleBaseline()
        rule_cutoff = rule.fit_cutoff_on_val(va_ben_mix, va_att)

        # Supervised RF upper bound trained on disjoint training attacks only.
        tr_att = prepare_disjoint_train_attacks(
            benign_seed=0,
            split_mode=split_mode,
            attack_difficulty=attack_mode,
            train_users=meta.get("train_users"),
        )
        rf = fit_random_forest_upper_bound(tr, tr_att, seed=0)
        rf_va_p99 = float(np.quantile(rf.predict_proba(preprocess_window_features(va_ben))[:, 1], 0.99))

        s_te = score_all_detectors(sc, models, preprocess_window_features(te))
        s_att = score_all_detectors(sc, models, preprocess_window_features(att))
        s_te["rule"] = rule.score_raw(te)
        s_att["rule"] = rule.score_raw(att)
        rf_te = rf.predict_proba(preprocess_window_features(te))[:, 1]
        rf_att = rf.predict_proba(preprocess_window_features(att))[:, 1]
        s_te["rf_upper_p50"] = rf_te
        s_att["rf_upper_p50"] = rf_att
        s_te["rf_upper_p99"] = rf_te
        s_att["rf_upper_p99"] = rf_att

        taus = {
            **thr,
            "rule": rule_cutoff,
            "rf_upper_p50": 0.5,
            "rf_upper_p99": rf_va_p99,
        }
        y_te = np.r_[np.zeros(len(te)), np.ones(len(att))]
        principals_te = np.r_[te["principal"].to_numpy(), att["principal"].to_numpy()]

        single_seed: Dict[str, Any] = {}
        for k in all_keys:
            sc_comb = np.r_[s_te[k], s_att[k]]
            pt = compute_binary_metrics(y_te, sc_comb, taus[k])
            wci = bootstrap_window_cis(y_te, sc_comb, taus[k], n_boot=n_boot, seed=42)
            uci = (
                bootstrap_user_cluster_cis(
                    principals_te, y_te, sc_comb, taus[k], n_boot=n_boot, seed=42
                )
                if split_mode == "identity"
                else None
            )
            single_seed[k] = {
                "threshold": round(float(taus[k]), 6),
                "point": {m: round(v, 4) for m, v in pt.items()},
                "window_ci95": wci,
                "user_cluster_ci95": uci,
            }

        # Multi-seed (20 seeds).
        ms_rows: Dict[str, List[Dict[str, float]]] = {k: [] for k in all_keys}
        for seed in range(seeds):
            tr_s, va_s, te_s, att_s, th_s, meta_s = prepare_controlled_splits(
                benign_seed=seed,
                attack_seed=seed + 1000,
                split_mode=split_mode,
                attack_difficulty=attack_mode,
                return_history=True,
            )
            va_mix_s, va_att_s = prepare_validation_with_attacks(
                benign_seed=seed,
                val_attack_seed=seed + 5500,
                split_mode=split_mode,
                attack_difficulty=attack_mode,
                train_history=th_s,
                meta=meta_s,
            )
            sc_s, mod_s = fit_scaler_and_detectors(preprocess_window_features(tr_s))
            thr_s = calibrate_thresholds(sc_s, mod_s, preprocess_window_features(va_s))

            rule_s = RuleBaseline()
            rc_s = rule_s.fit_cutoff_on_val(va_mix_s, va_att_s)

            tr_att_s = prepare_disjoint_train_attacks(
                benign_seed=seed,
                split_mode=split_mode,
                attack_difficulty=attack_mode,
                train_users=meta_s.get("train_users"),
            )
            rf_s = fit_random_forest_upper_bound(tr_s, tr_att_s, seed=seed)
            rf_p99_s = float(
                np.quantile(rf_s.predict_proba(preprocess_window_features(va_s))[:, 1], 0.99)
            )

            ste_s = score_all_detectors(sc_s, mod_s, preprocess_window_features(te_s))
            satt_s = score_all_detectors(sc_s, mod_s, preprocess_window_features(att_s))
            ste_s["rule"] = rule_s.score_raw(te_s)
            satt_s["rule"] = rule_s.score_raw(att_s)
            rft_s = rf_s.predict_proba(preprocess_window_features(te_s))[:, 1]
            rfa_s = rf_s.predict_proba(preprocess_window_features(att_s))[:, 1]
            ste_s["rf_upper_p50"] = rft_s
            satt_s["rf_upper_p50"] = rfa_s
            ste_s["rf_upper_p99"] = rft_s
            satt_s["rf_upper_p99"] = rfa_s

            taus_s = {**thr_s, "rule": rc_s, "rf_upper_p50": 0.5, "rf_upper_p99": rf_p99_s}
            y_s = np.r_[np.zeros(len(te_s)), np.ones(len(att_s))]
            for k in all_keys:
                ms_rows[k].append(
                    compute_binary_metrics(y_s, np.r_[ste_s[k], satt_s[k]], taus_s[k])
                )

        ms_summary: Dict[str, Any] = {}
        for k in all_keys:
            ms_summary[k] = {
                m: {
                    "mean": round(float(np.mean([r[m] for r in ms_rows[k]])), 4),
                    "std": round(float(np.std([r[m] for r in ms_rows[k]])), 4),
                }
                for m in ("precision", "recall", "f1", "pr_auc", "roc_auc", "benign_fpr")
            }

        results[key] = {
            "split_mode": split_mode,
            "attack_mode": attack_mode,
            "dataset_label": data_label,
            "single_seed": single_seed,
            "multi_seed": ms_summary,
        }
        print(f"Completed Phase 3 baseline combo: {key}", flush=True)
    return results


def _diagnose_if_on_validation_only() -> Dict[str, Any]:
    """
    Part 2: Run all IF failure diagnostics strictly on VALIDATION data (never test/hard-v2):
    - Feature sparsity on benign training windows
    - Global IF vs Per-Identity IF
    - Rank-average (IF + Z) and OR (IF + Z) ensembles
    """
    diag: Dict[str, Any] = {"sparsity": {}, "val_comparison": {}}

    for split_mode, attack_mode, data_label in COMBOS:
        key = f"{split_mode}_{attack_mode}"
        tr, va_ben, _, _, train_hist, meta = prepare_controlled_splits(
            benign_seed=0,
            attack_seed=1,
            split_mode=split_mode,
            attack_difficulty=attack_mode,
            return_history=True,
        )
        if attack_mode == "easy":
            diag["sparsity"][split_mode] = audit_feature_sparsity(tr)

        va_ben_mix, va_att = prepare_validation_with_attacks(
            benign_seed=0,
            val_attack_seed=501,
            split_mode=split_mode,
            attack_difficulty=attack_mode,
            train_history=train_hist,
            meta=meta,
        )
        sc, models = fit_scaler_and_detectors(preprocess_window_features(tr))
        thr_p99 = calibrate_thresholds(sc, models, preprocess_window_features(va_ben))
        thr_p995 = calibrate_thresholds(
            sc, models, preprocess_window_features(va_ben), quantile=0.995
        )

        # Fit Per-Identity IF on train_benign only.
        per_id_if = PerIdentityIsolationForest().fit(tr)
        tau_per_id = float(np.quantile(per_id_if.score(va_ben), 0.99))

        # Validation scores.
        s_va_ben_pure = score_all_detectors(sc, models, preprocess_window_features(va_ben))
        s_va_ben = score_all_detectors(sc, models, preprocess_window_features(va_ben_mix))
        s_va_att = score_all_detectors(sc, models, preprocess_window_features(va_att))
        y_va = np.r_[np.zeros(len(va_ben_mix)), np.ones(len(va_att))]

        # Rank-average IF + Z (reference = benign train/val_benign).
        rank_ens = RankAvgIFZEnsemble().fit_reference(
            s_va_ben_pure["isolation_forest"], s_va_ben_pure["zscore"]
        )
        tau_rank = float(
            np.quantile(
                rank_ens.score(s_va_ben_pure["isolation_forest"], s_va_ben_pure["zscore"]),
                0.99,
            )
        )

        # OR ensemble (IF + Z) with q=0.995 per component (union ~1% FPR) and q=0.99.
        or_ens_995 = OrIFZEnsemble(
            thr_p995["isolation_forest"], thr_p995["zscore"]
        )
        or_ens_990 = OrIFZEnsemble(
            thr_p99["isolation_forest"], thr_p99["zscore"]
        )

        candidates = {
            "global_if": (
                np.r_[s_va_ben["isolation_forest"], s_va_att["isolation_forest"]],
                thr_p99["isolation_forest"],
            ),
            "per_identity_if": (
                np.r_[per_id_if.score(va_ben_mix), per_id_if.score(va_att)],
                tau_per_id,
            ),
            "zscore": (
                np.r_[s_va_ben["zscore"], s_va_att["zscore"]],
                thr_p99["zscore"],
            ),
            "rank_avg_if_z": (
                np.r_[
                    rank_ens.score(s_va_ben["isolation_forest"], s_va_ben["zscore"]),
                    rank_ens.score(s_va_att["isolation_forest"], s_va_att["zscore"]),
                ],
                tau_rank,
            ),
            "or_if_z_q995": (
                np.r_[
                    or_ens_995.score(s_va_ben["isolation_forest"], s_va_ben["zscore"]),
                    or_ens_995.score(s_va_att["isolation_forest"], s_va_att["zscore"]),
                ],
                1.0,
            ),
            "or_if_z_q990": (
                np.r_[
                    or_ens_990.score(s_va_ben["isolation_forest"], s_va_ben["zscore"]),
                    or_ens_990.score(s_va_att["isolation_forest"], s_va_att["zscore"]),
                ],
                1.0,
            ),
        }
        diag["val_comparison"][key] = {
            "dataset_label": data_label,
            "val_counts": {"benign": int(len(va_ben_mix)), "attack": int(len(va_att))},
            "candidates": {
                cname: {
                    k: round(v, 4)
                    for k, v in compute_binary_metrics(y_va, cscores, ctau).items()
                }
                for cname, (cscores, ctau) in candidates.items()
            },
        }
    return diag


def _eval_mixed_val_threshold_transfer() -> Dict[str, Any]:
    """Part 3: Compare matched-difficulty val PR selection vs mixed easy+hard val PR selection."""
    out: Dict[str, Any] = {}
    for split_mode in ("time", "identity"):
        tr, va_ben, _, _, train_hist, meta = prepare_controlled_splits(
            benign_seed=0,
            attack_seed=1,
            split_mode=split_mode,
            attack_difficulty="easy",
            return_history=True,
        )
        sc, models = fit_scaler_and_detectors(preprocess_window_features(tr))
        s_va_pure = score_all_detectors(sc, models, preprocess_window_features(va_ben))

        # Validation sets: easy-only, hard-only, mixed (easy+hard).
        va_easy_b, va_easy_a = prepare_validation_with_attacks(
            0, 501, split_mode=split_mode, attack_difficulty="easy", train_history=train_hist, meta=meta
        )
        va_hard_b, va_hard_a = prepare_validation_with_attacks(
            0, 501, split_mode=split_mode, attack_difficulty="hard", train_history=train_hist, meta=meta
        )
        va_mix_b, va_mix_a = prepare_mixed_validation(
            0, 501, split_mode=split_mode, train_history=train_hist, meta=meta
        )

        val_sources = {
            "easy_val": (va_easy_b, va_easy_a),
            "hard_val": (va_hard_b, va_hard_a),
            "mixed_val": (va_mix_b, va_mix_a),
        }

        split_res: Dict[str, Any] = {}
        for test_diff, test_label in (("easy", "synthetic easy"), ("hard", "synthetic hard")):
            _, _, te, att = prepare_controlled_splits(
                benign_seed=0,
                attack_seed=1,
                split_mode=split_mode,
                attack_difficulty=test_diff,
            )
            s_te = score_all_detectors(sc, models, preprocess_window_features(te))
            s_att = score_all_detectors(sc, models, preprocess_window_features(att))
            y_te = np.r_[np.zeros(len(te)), np.ones(len(att))]
            s_test_if = np.r_[s_te["isolation_forest"], s_att["isolation_forest"]]

            rows = {}
            for vname, (vb, va) in val_sources.items():
                sb = score_all_detectors(sc, models, preprocess_window_features(vb))
                sa = score_all_detectors(sc, models, preprocess_window_features(va))
                yv = np.r_[np.zeros(len(vb)), np.ones(len(va))]
                sv = np.r_[sb["isolation_forest"], sa["isolation_forest"]]
                cands = select_val_pr_thresholds(
                    yv, sv, s_va_pure["isolation_forest"], fixed_precision=0.90
                )
                rows[vname] = {}
                for rule_name in ("val_max_f1", "val_prec90"):
                    m = compute_binary_metrics(y_te, s_test_if, cands[rule_name])
                    m["threshold"] = round(float(cands[rule_name]), 6)
                    rows[vname][rule_name] = {
                        k: round(v, 4) if k != "threshold" else v for k, v in m.items()
                    }
            split_res[f"{test_diff}_test ({test_label})"] = rows
        out[split_mode] = split_res
    return out


def _eval_once_on_hard_v2(n_boot: int) -> Dict[str, Any]:
    """
    Part 4: Single-shot final evaluation on held-out `hard-v2` (NEVER tuned on).
    Tests top validation candidates:
    - OR Ensemble (IF + Z-score, q=0.995 per component)
    - Rank-Average Ensemble (IF + Z-score, q=0.99)
    - OneClassSVM (val_p99)
    Plus Isolation Forest (baseline) and Random Forest (upper bound, trained on hard train attacks)
    for reference.
    """
    out: Dict[str, Any] = {}
    for split_mode in ("time", "identity"):
        # Fit purely on benign train + calibrate purely on benign val (zero hard-v2 leakage).
        tr, va_ben, te_base, _, train_hist, meta = prepare_controlled_splits(
            benign_seed=0,
            attack_seed=1,
            split_mode=split_mode,
            attack_difficulty="hard",
            return_history=True,
        )
        sc, models = fit_scaler_and_detectors(preprocess_window_features(tr))
        thr_p99 = calibrate_thresholds(sc, models, preprocess_window_features(va_ben))
        thr_p995 = calibrate_thresholds(
            sc, models, preprocess_window_features(va_ben), quantile=0.995
        )
        s_va_pure = score_all_detectors(sc, models, preprocess_window_features(va_ben))

        rank_ens = RankAvgIFZEnsemble().fit_reference(
            s_va_pure["isolation_forest"], s_va_pure["zscore"]
        )
        tau_rank = float(
            np.quantile(
                rank_ens.score(s_va_pure["isolation_forest"], s_va_pure["zscore"]),
                0.99,
            )
        )
        or_ens = OrIFZEnsemble(thr_p995["isolation_forest"], thr_p995["zscore"])

        # RF upper bound trained on disjoint hard training attacks (never hard-v2).
        tr_att = prepare_disjoint_train_attacks(
            benign_seed=0,
            split_mode=split_mode,
            attack_difficulty="hard",
            train_users=meta.get("train_users"),
        )
        rf = fit_random_forest_upper_bound(tr, tr_att, seed=0)

        # Construct held-out hard-v2 test set ONCE.
        raw_ben = gen_benign(days=21, users=25, seed=0)
        known_ips = dict(zip(raw_ben["principal"], raw_ben["ip"]))
        if split_mode == "time":
            raw_att_v2 = gen_attacks_hard_v2(
                seed=9999, days=21, users=25, min_day=14, known_ips=known_ips
            )
            raw_te = pd.concat(
                [raw_ben[raw_ben["time"] >= VAL_END], raw_att_v2[raw_att_v2["time"] >= VAL_END]]
            ).sort_values("time")
            te_all = windows(
                raw_te, initial_history=train_hist, freeze_history=True, update_on_attack=False
            )
        else:
            raw_att_v2 = gen_attacks_hard_v2(
                seed=9999,
                days=21,
                users=25,
                target_users=meta["attacked_test_users"],
                min_day=14,
                known_ips=known_ips,
            )
            raw_te = pd.concat(
                [raw_ben[raw_ben["principal"].isin(meta["test_users"])], raw_att_v2]
            ).sort_values("time")
            te_all = windows(
                raw_te, initial_history=None, freeze_history=False, update_on_attack=False
            )

        te = te_all[te_all["label"] == 0].copy()
        att = te_all[te_all["label"] == 1].copy()
        s_te = score_all_detectors(sc, models, preprocess_window_features(te))
        s_att = score_all_detectors(sc, models, preprocess_window_features(att))
        y_te = np.r_[np.zeros(len(te)), np.ones(len(att))]
        principals_te = np.r_[te["principal"].to_numpy(), att["principal"].to_numpy()]

        cand_map = {
            "isolation_forest_baseline": (
                np.r_[s_te["isolation_forest"], s_att["isolation_forest"]],
                thr_p99["isolation_forest"],
            ),
            "or_if_z_q995": (
                np.r_[
                    or_ens.score(s_te["isolation_forest"], s_te["zscore"]),
                    or_ens.score(s_att["isolation_forest"], s_att["zscore"]),
                ],
                1.0,
            ),
            "rank_avg_if_z": (
                np.r_[
                    rank_ens.score(s_te["isolation_forest"], s_te["zscore"]),
                    rank_ens.score(s_att["isolation_forest"], s_att["zscore"]),
                ],
                tau_rank,
            ),
            "ocsvm": (np.r_[s_te["ocsvm"], s_att["ocsvm"]], thr_p99["ocsvm"]),
            "zscore": (np.r_[s_te["zscore"], s_att["zscore"]], thr_p99["zscore"]),
            "rf_upper_p50": (
                np.r_[
                    rf.predict_proba(preprocess_window_features(te))[:, 1],
                    rf.predict_proba(preprocess_window_features(att))[:, 1],
                ],
                0.5,
            ),
        }

        res_split: Dict[str, Any] = {
            "counts": {"benign": int(len(te)), "attack": int(len(att))},
            "candidates": {},
        }
        for cname, (cscores, ctau) in cand_map.items():
            pt = compute_binary_metrics(y_te, cscores, ctau)
            wci = bootstrap_window_cis(y_te, cscores, ctau, n_boot=n_boot, seed=42)
            uci = (
                bootstrap_user_cluster_cis(principals_te, y_te, cscores, ctau, n_boot=n_boot, seed=42)
                if split_mode == "identity"
                else None
            )
            res_split["candidates"][cname] = {
                "threshold": round(float(ctau), 6),
                "point": {k: round(v, 4) for k, v in pt.items()},
                "window_ci95": wci,
                "user_cluster_ci95": uci,
            }
        out[split_mode] = res_split
    return out


def format_phase3_markdown(data: Dict[str, Any]) -> str:
    lines: List[str] = [
        "# ThreatGuard Phase 3: Baselines, IF Failure Diagnosis, Mixed Validation, and Held-Out hard-v2",
        "",
        "All synthetic benchmarks are explicitly labelled **synthetic easy**, **synthetic hard**, or **hard-v2**.",
        "Nothing under `backend/`, `models/baseline_v1.joblib`, or production `tau = 0.610` was modified.",
        "",
        f"## 1. Baselines Comparison ({data['seeds']} seeds, mean +/- std, Test Set Only)",
        "",
        "| Split | Dataset | Model | Precision | Recall | F1 | PR-AUC | ROC-AUC | Benign FPR |",
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for split_mode, attack_mode, data_label in COMBOS:
        ms = data["part1_baselines"][f"{split_mode}_{attack_mode}"]["multi_seed"]
        for k in ("isolation_forest", "zscore", "ocsvm", "lof", "rule", "rf_upper_p50", "rf_upper_p99"):
            cells = [
                f"{ms[k][m]['mean']:.3f} +/- {ms[k][m]['std']:.3f}"
                for m in ("precision", "recall", "f1", "pr_auc", "roc_auc", "benign_fpr")
            ]
            lines.append(
                f"| {split_mode} | {data_label} | {BASE_LABELS[k]} | " + " | ".join(cells) + " |"
            )

    lines.extend(
        [
            "",
            "## 2A. Diagnostic: Benign Training Feature Sparsity (`train_benign`, seed=0)",
            "",
            "| Split | Feature | Zero Fraction | Mean | Std | Constant | Always Zero |",
            "| --- | --- | --- | --- | --- | --- | --- |",
        ]
    )
    for split_mode in ("time", "identity"):
        for r in data["part2_diagnosis"]["sparsity"][split_mode]:
            lines.append(
                f"| {split_mode} | `{r['feature']}` | {r['zero_fraction']:.4f} | {r['mean']:.4f} | "
                f"{r['std']:.4f} | {r['is_constant']} | {r['is_always_zero']} |"
            )

    lines.extend(
        [
            "",
            "## 2B. Diagnostic: Global vs. Per-Identity IF & Ensembles (VALIDATION Set Only, seed=0)",
            "",
            "| Split | Dataset | Candidate | Precision | Recall | F1 | PR-AUC | ROC-AUC | Benign FPR |",
            "| --- | --- | --- | --- | --- | --- | --- | --- | --- |",
        ]
    )
    for split_mode, attack_mode, data_label in COMBOS:
        vc = data["part2_diagnosis"]["val_comparison"][f"{split_mode}_{attack_mode}"]["candidates"]
        for cname, cm in vc.items():
            lines.append(
                f"| {split_mode} | {data_label} | {cname} | "
                f"{cm['precision']:.3f} | {cm['recall']:.3f} | {cm['f1']:.3f} | "
                f"{cm['pr_auc']:.3f} | {cm['roc_auc']:.3f} | {cm['benign_fpr']:.4f} |"
            )

    lines.extend(
        [
            "",
            "## 3. Threshold Methodology: Matched vs. Mixed Easy+Hard Validation Transfer (IF, Test Set)",
            "",
            "| Split | Test Set | Val Source | Val Rule | Val Tau | Test Precision | Test Recall | Test F1 | Test FPR |",
            "| --- | --- | --- | --- | --- | --- | --- | --- | --- |",
        ]
    )
    for split_mode in ("time", "identity"):
        for test_name, rows in data["part3_mixed_val_transfer"][split_mode].items():
            for vname, rules in rows.items():
                for rname, m in rules.items():
                    lines.append(
                        f"| {split_mode} | {test_name} | {vname} | {rname} | {m['threshold']:.4f} | "
                        f"{m['precision']:.3f} | {m['recall']:.3f} | {m['f1']:.3f} | {m['benign_fpr']:.4f} |"
                    )

    lines.extend(
        [
            "",
            "## 4. Final One-Shot Test on Held-Out `hard-v2` (Never Tuned On)",
            "",
            "| Split | Dataset | Candidate | Precision | Recall | F1 (Window 95% CI) | PR-AUC | ROC-AUC | Benign FPR | User-Cluster F1 95% CI |",
            "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |",
        ]
    )
    for split_mode in ("time", "identity"):
        hv2 = data["part4_hard_v2_once"][split_mode]["candidates"]
        for cname, info in hv2.items():
            pt = info["point"]
            wci = info["window_ci95"]["f1"]["ci95"]
            uci = info["user_cluster_ci95"]
            u_str = (
                f"[{uci['f1']['ci95'][0]:.3f}, {uci['f1']['ci95'][1]:.3f}]"
                if uci
                else "n/a (time split)"
            )
            lines.append(
                f"| {split_mode} | hard-v2 | {cname} | {pt['precision']:.3f} | {pt['recall']:.3f} | "
                f"{pt['f1']:.3f} [{wci[0]:.3f}, {wci[1]:.3f}] | {pt['pr_auc']:.3f} | "
                f"{pt['roc_auc']:.3f} | {pt['benign_fpr']:.4f} | {u_str} |"
            )

    return "\n".join(lines) + "\n"


def main() -> None:
    ap = argparse.ArgumentParser(description="Run Phase 3 ML baselines and diagnostics.")
    ap.add_argument("--seeds", type=int, default=20)
    ap.add_argument("--n-boot", type=int, default=1000)
    ap.add_argument("--json-out", default="docs/evaluation/raw/phase3_results.json")
    ap.add_argument("--md-out", default="docs/evaluation/ml_phase3_report.md")
    args = ap.parse_args()

    data = {
        "seeds": args.seeds,
        "n_boot": args.n_boot,
        "part1_baselines": _eval_single_and_multiseed_baselines(args.seeds, args.n_boot),
        "part2_diagnosis": _diagnose_if_on_validation_only(),
        "part3_mixed_val_transfer": _eval_mixed_val_threshold_transfer(),
        "part4_hard_v2_once": _eval_once_on_hard_v2(args.n_boot),
    }

    os.makedirs(os.path.dirname(args.json_out) or ".", exist_ok=True)
    with open(args.json_out, "w", encoding="utf-8") as fp:
        json.dump(data, fp, indent=2)

    md = format_phase3_markdown(data)
    with open(args.md_out, "w", encoding="utf-8") as fp:
        fp.write(md)
    print(md)


if __name__ == "__main__":
    main()
