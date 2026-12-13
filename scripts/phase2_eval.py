"""
File: scripts/phase2_eval.py

Purpose:
Runs Phase 2 rigorous offline evaluation across all four split/difficulty combinations
(time/identity x easy/hard) for Isolation Forest, Z-score, OneClassSVM, and LOF:
- Test-set Precision, Recall, F1, PR-AUC, ROC-AUC, Benign FPR (single seed + 20-seed mean +/- std)
- 95% window-level bootstrap CIs (and user-cluster bootstrap CIs for identity splits)
- Per-attack-kind recall and detection latency (median & P90 windows)
- Per-scenario recall across all 12 scenarios in `backend/scenarios/definitions.py`
- Expected daily false alerts scaled to 25, 100, and 1000 identities
- Validation PR-curve threshold selection (`val_p99`, `val_max_f1`, `val_prec90`)
- PNG Precision-Recall curves saved under `docs/`
"""

import argparse
import json
import os
import sys
from typing import Any, Dict, List, Tuple

sys.path.insert(0, os.getcwd())

import numpy as np

from backend.ml_engine.eval_metrics import (
    bootstrap_user_cluster_cis,
    bootstrap_window_cis,
    compute_binary_metrics,
    compute_expected_false_alerts_per_day,
    compute_per_kind_recall_and_latency,
    evaluate_12_scenarios,
    save_pr_curve_png,
    select_val_pr_thresholds,
)
from backend.ml_engine.trainer import (
    DETECTOR_NAMES,
    calibrate_thresholds,
    evaluate_unlabelled_flaws_logs,
    fit_scaler_and_detectors,
    prepare_controlled_splits,
    prepare_validation_with_attacks,
    preprocess_window_features,
    score_all_detectors,
)

COMBOS = [
    ("time", "easy", "synthetic easy"),
    ("time", "hard", "synthetic hard"),
    ("identity", "easy", "synthetic easy"),
    ("identity", "hard", "synthetic hard"),
]
DETECTORS = ["isolation_forest", "zscore", "ocsvm", "lof"]


def run_phase2(seeds: int = 20, n_boot: int = 1000, flaws_files: int = 3) -> Dict[str, Any]:
    out: Dict[str, Any] = {
        "seeds": seeds,
        "n_boot": n_boot,
        "combos": {},
        "scenarios_12": {},
        "real_unlabelled_flaws": {},
    }

    for split_mode, attack_mode, data_label in COMBOS:
        key = f"{split_mode}_{attack_mode}"
        tr, va_ben, te, att, train_hist, meta = prepare_controlled_splits(
            benign_seed=0,
            attack_seed=1,
            split_mode=split_mode,
            attack_difficulty=attack_mode,
            return_history=True,
        )
        sc, models = fit_scaler_and_detectors(preprocess_window_features(tr))
        thr_p99 = calibrate_thresholds(sc, models, preprocess_window_features(va_ben))

        # Validation with attacks (used ONLY to select candidate PR thresholds).
        va_ben_mix, va_att = prepare_validation_with_attacks(
            benign_seed=0,
            val_attack_seed=501,
            split_mode=split_mode,
            attack_difficulty=attack_mode,
            train_history=train_hist,
            meta=meta,
        )
        s_va_ben_pure = score_all_detectors(sc, models, preprocess_window_features(va_ben))
        s_va_ben = score_all_detectors(sc, models, preprocess_window_features(va_ben_mix))
        s_va_att = score_all_detectors(sc, models, preprocess_window_features(va_att))
        y_va = np.r_[np.zeros(len(va_ben_mix)), np.ones(len(va_att))]

        # Test set scoring (touched once for reporting).
        s_te = score_all_detectors(sc, models, preprocess_window_features(te))
        s_att = score_all_detectors(sc, models, preprocess_window_features(att))
        y_te = np.r_[np.zeros(len(te)), np.ones(len(att))]
        principals_te = np.r_[te["principal"].to_numpy(), att["principal"].to_numpy()]

        single_detectors: Dict[str, Any] = {}
        pr_scores: Dict[str, np.ndarray] = {}
        if_operating_pts: Dict[str, Tuple[float, float]] = {}

        for det in DETECTORS:
            s_comb = np.r_[s_te[det], s_att[det]]
            pr_scores[det] = s_comb
            tau = thr_p99[det]
            point = compute_binary_metrics(y_te, s_comb, tau)
            win_ci = bootstrap_window_cis(y_te, s_comb, tau, n_boot=n_boot, seed=42)
            cluster_ci = (
                bootstrap_user_cluster_cis(
                    principals_te, y_te, s_comb, tau, n_boot=n_boot, seed=42
                )
                if split_mode == "identity"
                else None
            )
            lat = compute_per_kind_recall_and_latency(att, s_att[det], tau)
            daily_fp = compute_expected_false_alerts_per_day(te, point["benign_fpr"])

            # Validation PR candidate thresholds -> test metrics.
            s_va_comb = np.r_[s_va_ben[det], s_va_att[det]]
            cand_taus = select_val_pr_thresholds(
                y_va, s_va_comb, s_va_ben_pure[det], fixed_precision=0.90
            )
            cand_eval = {}
            for cname, ctau in cand_taus.items():
                cm = compute_binary_metrics(y_te, s_comb, ctau)
                cm["threshold"] = round(float(ctau), 6)
                cand_eval[cname] = cm
                if det == "isolation_forest":
                    if_operating_pts[cname] = (cm["recall"], cm["precision"])

            single_detectors[det] = {
                "threshold_p99": round(float(tau), 6),
                "point": {k: round(v, 4) for k, v in point.items()},
                "window_bootstrap_ci95": win_ci,
                "user_cluster_bootstrap_ci95": cluster_ci,
                "per_kind_and_latency": lat,
                "expected_false_alerts_per_day": daily_fp,
                "val_pr_candidates_on_test": cand_eval,
            }

        pr_path = f"docs/pr_curve_{key}.png"
        save_pr_curve_png(
            y_te,
            pr_scores,
            pr_path,
            title=f"PR CURVE: {split_mode.upper()} / {data_label.upper()} (SEED=0)",
            operating_points=if_operating_pts,
        )

        # 20-seed evaluation (test set only).
        ms_rows: Dict[str, List[Dict[str, float]]] = {d: [] for d in DETECTORS}
        for seed in range(seeds):
            tr_s, va_s, te_s, att_s = prepare_controlled_splits(
                benign_seed=seed,
                attack_seed=seed + 1000,
                split_mode=split_mode,
                attack_difficulty=attack_mode,
            )
            sc_s, mod_s = fit_scaler_and_detectors(preprocess_window_features(tr_s))
            thr_s = calibrate_thresholds(sc_s, mod_s, preprocess_window_features(va_s))
            ste_s = score_all_detectors(sc_s, mod_s, preprocess_window_features(te_s))
            satt_s = score_all_detectors(sc_s, mod_s, preprocess_window_features(att_s))
            y_s = np.r_[np.zeros(len(te_s)), np.ones(len(att_s))]
            for det in DETECTORS:
                m = compute_binary_metrics(y_s, np.r_[ste_s[det], satt_s[det]], thr_s[det])
                l = compute_per_kind_recall_and_latency(att_s, satt_s[det], thr_s[det])
                m["run_detection_rate"] = l["run_detection_rate"]
                if l["latency_median_windows"] is not None:
                    m["latency_median"] = l["latency_median_windows"]
                ms_rows[det].append(m)

        ms_summary: Dict[str, Dict[str, Any]] = {}
        for det in DETECTORS:
            det_rows = ms_rows[det]
            det_stat: Dict[str, Any] = {}
            for mkey in (
                "precision",
                "recall",
                "f1",
                "pr_auc",
                "roc_auc",
                "benign_fpr",
                "run_detection_rate",
                "latency_median",
            ):
                vals = [r[mkey] for r in det_rows if mkey in r]
                if vals:
                    arr = np.asarray(vals, dtype=float)
                    det_stat[mkey] = {
                        "mean": round(float(arr.mean()), 4),
                        "std": round(float(arr.std()), 4),
                    }
            ms_summary[det] = det_stat

        # Evaluate 12 scenarios & flaws.cloud on seed=0 easy models once per split_mode.
        if attack_mode == "easy":
            out["scenarios_12"][split_mode] = evaluate_12_scenarios(sc, models, thr_p99)
            flaws_res: Dict[str, Dict[str, Any]] = {d: {} for d in DETECTORS}
            evaluate_unlabelled_flaws_logs(
                "datasets/raw/flaws", flaws_files, sc, models, thr_p99, flaws_res
            )
            out["real_unlabelled_flaws"][split_mode] = {
                d: flaws_res[d].get("old_real_unlabelled") for d in DETECTORS
            }

        out["combos"][key] = {
            "split_mode": split_mode,
            "attack_mode": attack_mode,
            "dataset_label": data_label,
            "pr_curve_png": pr_path,
            "counts": {
                "train": int(len(tr)),
                "val_benign": int(len(va_ben)),
                "val_attacks": int(len(va_att)),
                "test_benign": int(len(te)),
                "test_attacks": int(len(att)),
            },
            "single_seed": single_detectors,
            "multi_seed": ms_summary,
        }
        print(f"Completed Phase 2 combo: {key}", flush=True)

    return out


def format_phase2_markdown(data: Dict[str, Any]) -> str:
    seeds = data["seeds"]
    lines: List[str] = [
        "# ThreatGuard Phase 2: Rigorous Test-Set Metrics, CIs, Latency, and Scenarios",
        "",
        "All synthetic benchmarks are explicitly labelled **synthetic easy** or **synthetic hard**.",
        "Real `flaws.cloud` logs are unlabelled and labelled **real (unlabelled alert rate only)**.",
        "Production `models/baseline_v1.joblib` and `tau = 0.610` were NOT modified.",
        "",
        f"## 1. Main Multi-Seed Test Results ({seeds} seeds, mean +/- std, Test Set Only)",
        "",
        "| Split | Dataset | Detector | Precision | Recall | F1 | PR-AUC | ROC-AUC | Benign FPR |",
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for split_mode, attack_mode, data_label in COMBOS:
        c = data["combos"][f"{split_mode}_{attack_mode}"]["multi_seed"]
        for det in DETECTORS:
            ms = c[det]
            cells = [
                f"{ms[m]['mean']:.3f} +/- {ms[m]['std']:.3f}"
                for m in ("precision", "recall", "f1", "pr_auc", "roc_auc", "benign_fpr")
            ]
            lines.append(
                f"| {split_mode} | {data_label} | {DETECTOR_NAMES[det]} | " + " | ".join(cells) + " |"
            )

    lines.extend(
        [
            "",
            "## 2. Single-Seed Test Metrics & 95% Bootstrap CIs (n_boot={}, seed=0)".format(data["n_boot"]),
            "",
            "| Split | Dataset | Detector | F1 (Window 95% CI) | PR-AUC (Window 95% CI) | ROC-AUC (Window 95% CI) | User-Cluster F1 95% CI |",
            "| --- | --- | --- | --- | --- | --- | --- |",
        ]
    )
    for split_mode, attack_mode, data_label in COMBOS:
        s = data["combos"][f"{split_mode}_{attack_mode}"]["single_seed"]
        for det in DETECTORS:
            d = s[det]
            pt = d["point"]
            wci = d["window_bootstrap_ci95"]
            uci = d["user_cluster_bootstrap_ci95"]
            u_str = (
                f"[{uci['f1']['ci95'][0]:.3f}, {uci['f1']['ci95'][1]:.3f}]"
                if uci
                else "n/a (time split)"
            )
            lines.append(
                f"| {split_mode} | {data_label} | {DETECTOR_NAMES[det]} | "
                f"{pt['f1']:.3f} [{wci['f1']['ci95'][0]:.3f}, {wci['f1']['ci95'][1]:.3f}] | "
                f"{pt['pr_auc']:.3f} [{wci['pr_auc']['ci95'][0]:.3f}, {wci['pr_auc']['ci95'][1]:.3f}] | "
                f"{pt['roc_auc']:.3f} [{wci['roc_auc']['ci95'][0]:.3f}, {wci['roc_auc']['ci95'][1]:.3f}] | "
                f"{u_str} |"
            )

    lines.extend(
        [
            "",
            "## 3. Per-Attack-Kind Recall & Detection Latency (16 Attack Runs, Test Set, seed=0)",
            "",
            "| Split | Dataset | Detector | recon | exfil | privesc | evasion | Runs Detected | Latency Median (win) | Latency P90 (win) |",
            "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |",
        ]
    )
    for split_mode, attack_mode, data_label in COMBOS:
        s = data["combos"][f"{split_mode}_{attack_mode}"]["single_seed"]
        for det in ("isolation_forest", "zscore", "ocsvm", "lof"):
            lat = s[det]["per_kind_and_latency"]
            pk = lat["per_kind_recall"]
            med = "n/a" if lat["latency_median_windows"] is None else f"{lat['latency_median_windows']:.1f}"
            p90 = "n/a" if lat["latency_p90_windows"] is None else f"{lat['latency_p90_windows']:.1f}"
            lines.append(
                f"| {split_mode} | {data_label} | {DETECTOR_NAMES[det]} | "
                f"{pk.get('recon', {}).get('recall', 0.0):.3f} | "
                f"{pk.get('exfil', {}).get('recall', 0.0):.3f} | "
                f"{pk.get('privesc', {}).get('recall', 0.0):.3f} | "
                f"{pk.get('evasion', {}).get('recall', 0.0):.3f} | "
                f"{lat['runs_detected']}/{lat['runs_total']} | {med} | {p90} |"
            )

    lines.extend(
        [
            "",
            "## 4. Per-Scenario Recall Across 12 Scenarios (`backend/scenarios/definitions.py`, Synthetic Traces)",
            "",
            "Synthetic CloudTrail traces derived from each scenario's relationship actions during business hours (`11:00 UTC`).",
            "",
            "| Scenario ID | Category | Calls | Sensitive | IAM Changes | IF Detected (Time / ID) | Z-score Detected (Time / ID) | IF Score (Time) | Z-score (Time) |",
            "| --- | --- | --- | --- | --- | --- | --- | --- | --- |",
        ]
    )
    t_sc = {r["scenario_id"]: r for r in data["scenarios_12"]["time"]}
    i_sc = {r["scenario_id"]: r for r in data["scenarios_12"]["identity"]}
    for sc_id, rt in t_sc.items():
        ri = i_sc[sc_id]
        lines.append(
            f"| {sc_id} | {rt['category']} | {rt['call_count']} | {rt['sensitive_count']} | "
            f"{rt['iam_change_count']} | "
            f"{'PASS' if rt['isolation_forest_detected'] else 'MISS'} / {'PASS' if ri['isolation_forest_detected'] else 'MISS'} | "
            f"{'PASS' if rt['zscore_detected'] else 'MISS'} / {'PASS' if ri['zscore_detected'] else 'MISS'} | "
            f"{rt['isolation_forest_score']:.4f} | {rt['zscore_score']:.4f} |"
        )

    lines.extend(
        [
            "",
            "## 5. Expected False Alerts Per Day (Synthetic Benign Rate Scaled by Fleet Size)",
            "",
            "Formula: `benign_fpr x windows_per_identity_per_day x num_identities`.",
            "",
            "| Split | Dataset | Detector | Benign FPR | Win/ID/Day | 25 IDs / Day | 100 IDs / Day | 1000 IDs / Day |",
            "| --- | --- | --- | --- | --- | --- | --- | --- |",
        ]
    )
    for split_mode, attack_mode, data_label in [("time", "easy", "synthetic easy"), ("identity", "easy", "synthetic easy")]:
        s = data["combos"][f"{split_mode}_{attack_mode}"]["single_seed"]
        for det in DETECTORS:
            fp = s[det]["expected_false_alerts_per_day"]
            fpr = s[det]["point"]["benign_fpr"]
            fl = fp["fleet"]
            lines.append(
                f"| {split_mode} | {data_label} | {DETECTOR_NAMES[det]} | {fpr:.4f} | "
                f"{fp['windows_per_identity_per_day']:.2f} | {fl['25']:.2f} | {fl['100']:.2f} | {fl['1000']:.2f} |"
            )

    lines.extend(
        [
            "",
            "## 6. Validation PR-Curve Candidate Thresholds Evaluated on Test Set (Isolation Forest)",
            "",
            "| Split | Dataset | Rule (Selected on Val Only) | Val Tau | Test Precision | Test Recall | Test F1 | Test Benign FPR |",
            "| --- | --- | --- | --- | --- | --- | --- | --- |",
        ]
    )
    for split_mode, attack_mode, data_label in COMBOS:
        cands = data["combos"][f"{split_mode}_{attack_mode}"]["single_seed"]["isolation_forest"][
            "val_pr_candidates_on_test"
        ]
        for cname in ("val_p99", "val_max_f1", "val_prec90"):
            m = cands[cname]
            lines.append(
                f"| {split_mode} | {data_label} | {cname} | {m['threshold']:.4f} | "
                f"{m['precision']:.3f} | {m['recall']:.3f} | {m['f1']:.3f} | {m['benign_fpr']:.4f} |"
            )

    lines.extend(
        [
            "",
            "## 7. Real Dataset (`flaws.cloud`, 3 Chunks, 43,847 Windows) — Real (Unlabelled Alert Rate Only)",
            "",
            "| Split (Calibration Source) | Dataset | Detector | Alert Rate (Unlabelled) |",
            "| --- | --- | --- | --- |",
        ]
    )
    for split_mode in ("time", "identity"):
        fl = data["real_unlabelled_flaws"][split_mode]
        for det in DETECTORS:
            info = fl.get(det) or {}
            rate = info.get("alert_rate", 0.0)
            lines.append(
                f"| {split_mode} | real (unlabelled alert rate only) | {DETECTOR_NAMES[det]} | {rate * 100:.2f}% |"
            )

    return "\n".join(lines) + "\n"


def main() -> None:
    ap = argparse.ArgumentParser(description="Run Phase 2 rigorous ML evaluation.")
    ap.add_argument("--seeds", type=int, default=20)
    ap.add_argument("--n-boot", type=int, default=1000)
    ap.add_argument("--flaws-files", type=int, default=3)
    ap.add_argument("--json-out", default="docs/evaluation/raw/phase2_results.json")
    ap.add_argument("--md-out", default="docs/evaluation/ml_phase2_report.md")
    args = ap.parse_args()

    data = run_phase2(seeds=args.seeds, n_boot=args.n_boot, flaws_files=args.flaws_files)
    os.makedirs(os.path.dirname(args.json_out) or ".", exist_ok=True)
    with open(args.json_out, "w", encoding="utf-8") as fp:
        json.dump(data, fp, indent=2)

    md = format_phase2_markdown(data)
    with open(args.md_out, "w", encoding="utf-8") as fp:
        fp.write(md)
    print(md)


if __name__ == "__main__":
    main()
