"""
File: scripts/train_eval.py

Purpose:
Reproducible CLI training, validation-threshold calibration, 3-tier evaluation,
and model-verification entry point for ThreatGuard (`models/baseline_v1.joblib`).

Why this file is used:
All core preprocessing (`log1p` + `StandardScaler`), algorithm construction
(`IsolationForest`, `LocalOutlierFactor`, `OneClassSVM`, `Z-score`), threshold
calibration, evaluation, and Joblib serialization live in readable modular Python
inside `backend/ml_engine/trainer.py`. This script connects CLI arguments to that
pipeline and supports `--verify-only` to verify reproducibility against the saved
`models/baseline_v1.joblib` artifact without overwriting production weights.

Project module:
ML Training & Offline Evaluation Pipeline (`scripts`)

Interactions with other modules:
- `backend/ml_engine/trainer.py`: Core training, evaluation, saving, and comparison helpers.
- `backend/ml_engine/pipeline.py`: Canonical 12-feature extractor and synthetic generators.
- `models/baseline_v1.joblib`: Target model bundle (preserved unless explicitly overwritten).
- `docs/ml_results.json`: Output benchmark metrics read by `/api/ml` and `scripts/make_table.py`.
- `scripts/multi_seed.py`: Re-exports `LOG`, `TRAIN_END`, `VAL_END`, `prep`, `fit`, and `score`.
"""

# Standard library imports for CLI parsing, JSON reporting, path setup, and os operations.
import argparse
import json
import os
import sys

# Ensure repository root is importable when invoked as `python scripts/train_eval.py`.
sys.path.insert(0, os.getcwd())

import pandas as pd

# Core readable ML training & evaluation functions imported from backend.ml_engine.trainer.
from backend.ml_engine.pipeline import FEATURES, LOG_FEATURES, START
from backend.ml_engine.trainer import (
    DEFAULT_MODEL_PATH,
    TRAIN_END,
    VAL_END,
    build_model_bundle,
    calibrate_thresholds,
    compare_bundles,
    discover_cloudtrail_files,
    evaluate_controlled_benchmark,
    evaluate_real_attack_datasets,
    evaluate_unlabelled_flaws_logs,
    fit_scaler_and_detectors,
    load_model_bundle,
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


def main() -> None:
    """Run reproducible dataset split, training, calibration, evaluation, and optional export."""
    ap = argparse.ArgumentParser(
        description="Train, evaluate, or verify ThreatGuard anomaly detectors."
    )
    ap.add_argument(
        "--new",
        default="datasets/raw/new",
        help="folder of newer attack logs (Splunk, Stratus, your own)",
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
        default="easy",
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
            "Train cleanly in memory and compare scores/thresholds against the existing "
            "models/baseline_v1.joblib bundle without modifying disk artifacts."
        ),
    )
    a = ap.parse_args()
    split_mode = a.split_mode or ("legacy" if a.verify_only else "time")

    # 1. Build controlled synthetic dataset and split without data leakage.
    from backend.ml_engine.trainer import prepare_controlled_splits

    tr, va, te, att, _, split_meta = prepare_controlled_splits(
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

    # 2. Fit StandardScaler and all three unsupervised estimators on benign training windows,
    #    then calibrate 99th-percentile thresholds on benign validation windows.
    sc, models = fit(prep(tr))
    thr = calibrate_thresholds(sc, models, prep(va))
    print("CALIBRATED_THRESHOLDS:", json.dumps(thr, indent=2))

    # 3. Tier 1 Evaluation: Controlled synthetic benchmark (Precision, Recall, F1, PR-AUC, FPR).
    res = evaluate_controlled_benchmark(te, att, sc, models, thr)
    res["_meta"] = split_meta

    # 4. Tier 2 Evaluation: Real public attack datasets (Splunk CloudTrail recall).
    evaluate_real_attack_datasets(a.new, sc, models, thr, res)

    # 5. Tier 3 Evaluation: Unlabelled real flaws.cloud logs (alert rate & top-50 review CSV).
    top = evaluate_unlabelled_flaws_logs(a.old, a.old_files, sc, models, thr, res)

    candidate_bundle = build_model_bundle(sc, models, thr)

    # Verification mode: prove bit-for-bit parity against preserved baseline_v1.joblib.
    if a.verify_only:
        if not os.path.exists(DEFAULT_MODEL_PATH):
            raise FileNotFoundError(
                f"Cannot verify: {DEFAULT_MODEL_PATH} does not exist."
            )
        reference_bundle = load_model_bundle(DEFAULT_MODEL_PATH)
        comparison = compare_bundles(
            reference_bundle,
            candidate_bundle,
            pd.concat([te, att]),
        )
        print("VERIFICATION COMPARISON:", json.dumps(comparison, indent=2))
        print(json.dumps(res, indent=2))
        return

    if a.eval_only:
        if a.metrics_output != "docs/ml_results.json":
            metrics_dir = os.path.dirname(a.metrics_output)
            if metrics_dir:
                os.makedirs(metrics_dir, exist_ok=True)
            with open(a.metrics_output, "w", encoding="utf-8") as fp:
                json.dump(res, fp, indent=2)
        print(json.dumps(res, indent=2))
        return

    # 6. Persist top review CSV, trained Joblib bundle, and benchmark JSON when not verifying only.
    if top is not None:
        os.makedirs("datasets/processed", exist_ok=True)
        top.to_csv(
            "datasets/processed/flaws_top_alerts_for_review.csv",
            index=False,
        )

    save_model_bundle(candidate_bundle, a.output)
    metrics_dir = os.path.dirname(a.metrics_output)
    if metrics_dir:
        os.makedirs(metrics_dir, exist_ok=True)
    with open(a.metrics_output, "w", encoding="utf-8") as fp:
        json.dump(res, fp, indent=2)
    print(json.dumps(res, indent=2))


if __name__ == "__main__":
    main()


