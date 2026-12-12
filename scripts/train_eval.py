"""
File: scripts/train_eval.py

Purpose:
Reproducible CLI training, validation-threshold calibration, final Phase 6 evaluation,
and model-verification entry point for ThreatGuard (`models/baseline_v2.joblib`).

Interactions with other modules:
- `backend/ml_engine/trainer.py`: Core training, evaluation, saving, and comparison helpers.
- `backend/ml_engine/pipeline.py`: Canonical 12-feature extractor (`min_calls_guard_5`) and generators.
- `models/baseline_v2.joblib`: Target model bundle (keeps `models/baseline_v1.joblib` preserved).
- `docs/ml_results.json`: Output benchmark metrics read by `/api/ml`, `static/charts.js`, and `scripts/make_table.py`.
- `scripts/multi_seed.py`: Re-exports `LOG`, `TRAIN_END`, `VAL_END`, `prep`, `fit`, and `score`.
"""

import argparse
import json
import os
import sys
from typing import Any, Dict

sys.path.insert(0, os.getcwd())

import pandas as pd

from backend.ml_engine.pipeline import (
    FEATURES,
    LOG_FEATURES,
    START,
    gen_attacks_full_mimicry,
    gen_benign,
    windows,
)
from backend.ml_engine.trainer import (
    DEFAULT_MODEL_PATH,
    TRAIN_END,
    VAL_END,
    build_model_bundle,
    calibrate_ensemble_thresholds,
    calibrate_thresholds,
    compare_bundles,
    compute_training_data_hash,
    discover_cloudtrail_files,
    evaluate_controlled_benchmark,
    evaluate_real_attack_datasets,
    evaluate_unlabelled_flaws_logs,
    fit_scaler_and_detectors,
    load_model_bundle,
    prepare_controlled_splits,
    preprocess_window_features,
    save_model_bundle,
    score_all_detectors,
)

# Backwards-compatible aliases imported by `scripts/multi_seed.py` and external tools.
LOG = LOG_FEATURES
prep = preprocess_window_features
fit = fit_scaler_and_detectors
score = score_all_detectors


def load_real(folder: str, label: int, limit=None):
    """Discover `.json` / `.json.gz` CloudTrail log files recursively under `folder`."""
    return discover_cloudtrail_files(folder, limit=limit)


def _evaluate_mimicry_slice(
    split_mode: str,
    sc: Any,
    models: Dict[str, Any],
    thr: Dict[str, float],
    ens_thr: Dict[str, float],
    train_hist: Any,
    meta: Dict[str, Any],
) -> Dict[str, Dict[str, Any]]:
    """Build leakage-free mimicry test windows and evaluate all detectors."""
    raw_ben = gen_benign(days=21, users=25, seed=0)
    att_mimic = gen_attacks_full_mimicry(
        raw_ben,
        seed=8888,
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
    te_m = te_all[te_all.label == 0].copy()
    att_m = te_all[te_all.label == 1].copy()
    return evaluate_controlled_benchmark(te_m, att_m, sc, models, thr, ensemble_thresholds=ens_thr)


def _evaluate_phase6_matrix(
    final_bundle: Dict[str, Any],
    train_hist_time: Any,
    meta_time: Dict[str, Any],
) -> Dict[str, Any]:
    """
    Evaluate:
    - `time` split (`easy`, `hard`, `mimicry`) using the saved `final_bundle` directly.
    - `identity` split (`easy`, `hard`, `mimicry`) using identical pipeline fit/calibration on disjoint users.
    """
    sc_t = final_bundle["scaler"]
    models_t = final_bundle["models"]
    thr_t = final_bundle["thresholds"]
    ens_t = final_bundle["ensemble_thresholds"]

    _, _, te_t_easy, att_t_easy = prepare_controlled_splits(
        split_mode="time", attack_difficulty="easy"
    )
    _, _, te_t_hard, att_t_hard = prepare_controlled_splits(
        split_mode="time", attack_difficulty="hard"
    )

    tr_id, va_id, te_id_easy, att_id_easy, train_hist_id, meta_id = prepare_controlled_splits(
        split_mode="identity", attack_difficulty="easy", return_history=True
    )
    _, _, te_id_hard, att_id_hard = prepare_controlled_splits(
        split_mode="identity", attack_difficulty="hard"
    )
    sc_id, models_id = fit(prep(tr_id))
    thr_id = calibrate_thresholds(sc_id, models_id, prep(va_id))
    ens_id = calibrate_ensemble_thresholds(sc_id, models_id, prep(va_id))

    return {
        "time_easy": evaluate_controlled_benchmark(te_t_easy, att_t_easy, sc_t, models_t, thr_t, ens_t),
        "time_hard": evaluate_controlled_benchmark(te_t_hard, att_t_hard, sc_t, models_t, thr_t, ens_t),
        "time_mimicry": _evaluate_mimicry_slice(
            "time", sc_t, models_t, thr_t, ens_t, train_hist_time, meta_time
        ),
        "identity_easy": evaluate_controlled_benchmark(te_id_easy, att_id_easy, sc_id, models_id, thr_id, ens_id),
        "identity_hard": evaluate_controlled_benchmark(te_id_hard, att_id_hard, sc_id, models_id, thr_id, ens_id),
        "identity_mimicry": _evaluate_mimicry_slice(
            "identity", sc_id, models_id, thr_id, ens_id, train_hist_id, meta_id
        ),
    }


def main() -> None:
    """Run reproducible dataset split, training, calibration, evaluation, and optional export."""
    ap = argparse.ArgumentParser(
        description="Train, evaluate, or verify ThreatGuard anomaly detectors."
    )
    ap.add_argument(
        "--new",
        default="datasets/raw/new",
        help="folder of Splunk CloudTrail development case logs",
    )
    ap.add_argument(
        "--old",
        default="datasets/raw/flaws",
        help="folder with flaws.cloud .json.gz chunks",
    )
    ap.add_argument(
        "--old-files",
        type=int,
        default=3,
        help="how many flaws chunks to use (20 = all)",
    )
    ap.add_argument(
        "--output",
        default=DEFAULT_MODEL_PATH,
        help="destination path for serialized Joblib model bundle",
    )
    ap.add_argument(
        "--metrics-output",
        default="docs/ml_results.json",
        help="destination path for benchmark evaluation JSON",
    )
    ap.add_argument(
        "--split-mode",
        choices=["time", "identity", "legacy"],
        default=None,
        help="Split policy: time (leakage-free temporal), identity (user holdout), or legacy.",
    )
    ap.add_argument(
        "--attack-mode",
        choices=["easy", "hard"],
        default="hard",
        help="Synthetic attack difficulty: easy (03:00 bursts) or hard (mixed hours/IPs/slow-and-low).",
    )
    ap.add_argument(
        "--eval-only",
        action="store_true",
        help="Evaluate and print calibrated thresholds/metrics without overwriting model or default docs.",
    )
    ap.add_argument(
        "--verify-only",
        action="store_true",
        help=(
            "Train cleanly in memory and verify exact reproducibility against the existing "
            "models/baseline_v2.joblib (or --output) bundle without modifying disk artifacts."
        ),
    )
    a = ap.parse_args()
    is_v1_target = "baseline_v1" in os.path.basename(a.output)
    split_mode = a.split_mode or ("legacy" if (a.verify_only and is_v1_target) else "time")

    # 1. Build controlled synthetic dataset and split without cross-split leakage.
    tr, va, te, att, train_hist, split_meta = prepare_controlled_splits(
        split_mode=split_mode,
        attack_difficulty=a.attack_mode,
        return_history=True,
    )
    post_att_cnt = int(te["post_attack"].sum()) if "post_attack" in te.columns else 0
    print(
        f"split_mode={split_mode} attack_mode={a.attack_mode} "
        f"windows: train={len(tr)} validation={len(va)} "
        f"benign_test={len(te)} (post_attack={post_att_cnt}) attack_windows={len(att)}"
    )

    # 2. Fit StandardScaler & unsupervised estimators on TRAIN ONLY,
    #    then calibrate p99 and p99.5 thresholds on VALIDATION ONLY.
    sc, models = fit(prep(tr))
    thr = calibrate_thresholds(sc, models, prep(va))
    ens_thr = calibrate_ensemble_thresholds(sc, models, prep(va))
    print("CALIBRATED_THRESHOLDS (p99):", json.dumps(thr, indent=2))
    print("CALIBRATED_ENSEMBLE_THRESHOLDS (p99.5):", json.dumps(ens_thr, indent=2))

    training_meta = {
        "training_data_hash": compute_training_data_hash(tr),
        "seeds": {
            "benign_seed": 0,
            "attack_seed": 1,
            "isolation_forest_random_state": 0,
        },
        "split_mode": split_mode,
        "train_windows": int(len(tr)),
        "val_windows": int(len(va)),
    }
    candidate_bundle = build_model_bundle(
        sc,
        models,
        thr,
        ensemble_thresholds=None if is_v1_target else ens_thr,
        training_metadata=training_meta,
    )

    # Verification mode: prove exact parity against the preserved artifact without writing to disk.
    if a.verify_only:
        if not os.path.exists(a.output):
            raise FileNotFoundError(f"Cannot verify: {a.output} does not exist.")
        reference_bundle = load_model_bundle(a.output)
        comparison = compare_bundles(
            reference_bundle,
            candidate_bundle,
            pd.concat([te, att]),
        )
        res = evaluate_controlled_benchmark(
            te,
            att,
            reference_bundle["scaler"],
            reference_bundle["models"],
            reference_bundle["thresholds"],
            ensemble_thresholds=reference_bundle.get("ensemble_thresholds") or None,
        )
        print("VERIFICATION COMPARISON:", json.dumps(comparison, indent=2))
        print(json.dumps(res, indent=2))
        if not comparison["features_identical"] or not comparison["log_features_identical"]:
            raise SystemExit("Verification failed: feature definitions differ.")
        if comparison.get("training_data_hash_identical") is False:
            raise SystemExit("Verification failed: training data hash differs.")
        for k, diff in comparison["threshold_diffs"].items():
            if diff > 1e-12:
                raise SystemExit(f"Verification failed: threshold diff for {k}: {diff}")
        for k, diff in comparison.get("ensemble_threshold_diffs", {}).items():
            if diff > 1e-12:
                raise SystemExit(f"Verification failed: ensemble threshold diff for {k}: {diff}")
        for k, info in comparison["detector_diffs"].items():
            if info["prediction_mismatches"] != 0 or info["max_score_diff"] > 1e-10:
                raise SystemExit(f"Verification failed: detector mismatch for {k}: {info}")
        print("VERIFICATION PASSED: exact bit-for-bit parity confirmed.")
        return

    # Save artifact first when writing, then load back and evaluate using the saved final artifact.
    if not a.eval_only:
        save_model_bundle(candidate_bundle, a.output)
        eval_bundle = load_model_bundle(a.output)
    else:
        eval_bundle = candidate_bundle

    sc_eval = eval_bundle["scaler"]
    models_eval = eval_bundle["models"]
    thr_eval = eval_bundle["thresholds"]
    ens_eval = eval_bundle.get("ensemble_thresholds") or ens_thr

    res = evaluate_controlled_benchmark(
        te,
        att,
        sc_eval,
        models_eval,
        thr_eval,
        ensemble_thresholds=ens_eval,
    )
    res["_meta"] = {
        **split_meta,
        "artifact": os.path.basename(a.output),
        "dataset_label": f"synthetic {a.attack_mode}",
        "training_data_hash": training_meta["training_data_hash"],
    }

    evaluate_real_attack_datasets(
        a.new, sc_eval, models_eval, thr_eval, res, ensemble_thresholds=ens_eval
    )
    top = evaluate_unlabelled_flaws_logs(
        a.old, a.old_files, sc_eval, models_eval, thr_eval, res, ensemble_thresholds=ens_eval
    )
    res["phase6_matrix"] = _evaluate_phase6_matrix(eval_bundle, train_hist, split_meta)

    if a.eval_only:
        if a.metrics_output != "docs/ml_results.json":
            metrics_dir = os.path.dirname(a.metrics_output)
            if metrics_dir:
                os.makedirs(metrics_dir, exist_ok=True)
            with open(a.metrics_output, "w", encoding="utf-8") as fp:
                json.dump(res, fp, indent=2)
        print(json.dumps(res, indent=2))
        return

    if top is not None:
        os.makedirs("datasets/processed", exist_ok=True)
        top.to_csv(
            "datasets/processed/flaws_top_alerts_for_review.csv",
            index=False,
        )

    metrics_dir = os.path.dirname(a.metrics_output)
    if metrics_dir:
        os.makedirs(metrics_dir, exist_ok=True)
    with open(a.metrics_output, "w", encoding="utf-8") as fp:
        json.dump(res, fp, indent=2)
    print(json.dumps(res, indent=2))


if __name__ == "__main__":
    main()

