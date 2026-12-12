"""
File: scripts/multi_seed.py

Purpose:
Runs the controlled synthetic ML benchmark across N random seeds (default 20) and
writes mean +/- standard deviation metrics to `docs/multi_seed_results.md`.

Why this file is used:
Evaluating an ML detector on a single random seed can look artificially strong or weak.
Repeating training and evaluation over 20 seeds measures statistical stability.

Project module:
ML Training & Offline Evaluation Pipeline (`scripts`)

Interactions with other modules:
- `scripts/train_eval.py`: Imports `TRAIN_END`, `VAL_END`, `fit`, `prep`, and `score`.
- `backend/ml_engine/pipeline.py`: Imports `gen_attacks`, `gen_benign`, and `windows`.
- `docs/multi_seed_results.md`: Output Markdown table displayed in the `#threats` dashboard view.
"""

# Standard library imports for OS paths and CLI seed-count argument.
import argparse
import os
import sys

# Ensure repository root is importable when invoked directly.
sys.path.insert(0, os.getcwd())

# Third-party numerical/metrics libraries.
import numpy as np
from sklearn.metrics import (
    average_precision_score,
    precision_recall_fscore_support,
    roc_auc_score,
)

# Internal training helpers and leakage-free split generator.
from backend.ml_engine.trainer import prepare_controlled_splits
try:
    from scripts.train_eval import fit, prep, score
except ImportError:
    from train_eval import fit, prep, score

NAMES = {
    "zscore": "Z-score",
    "isolation_forest": "Isolation Forest",
    "lof": "LocalOutlierFactor",
    "ocsvm": "OneClassSVM",
}


def main() -> None:
    ap = argparse.ArgumentParser(description="Multi-seed synthetic ML evaluation.")
    ap.add_argument("seeds", nargs="?", type=int, default=20, help="Number of random seeds.")
    ap.add_argument(
        "--split-mode",
        choices=["time", "identity", "legacy"],
        default="time",
        help="Split policy: time, identity, or legacy.",
    )
    ap.add_argument(
        "--attack-mode",
        choices=["easy", "hard"],
        default="easy",
        help="Synthetic attack difficulty: easy or hard.",
    )
    ap.add_argument(
        "--output",
        default="docs/multi_seed_results.md",
        help="Output Markdown file path (pass empty string to skip writing).",
    )
    args = ap.parse_args()

    rows = {k: [] for k in NAMES}
    for seed in range(args.seeds):
        tr, va, te, att = prepare_controlled_splits(
            benign_seed=seed,
            attack_seed=seed + 1000,
            split_mode=args.split_mode,
            attack_difficulty=args.attack_mode,
        )
        sc, models = fit(prep(tr))
        thr = {
            k: float(np.quantile(v, 0.99))
            for k, v in score(sc, models, prep(va)).items()
        }
        s_te, s_att = score(sc, models, prep(te)), score(sc, models, prep(att))
        y = np.r_[np.zeros(len(te)), np.ones(len(att))]

        for k in NAMES:
            s = np.r_[s_te[k], s_att[k]]
            p, r, f, _ = precision_recall_fscore_support(
                y,
                (s > thr[k]).astype(int),
                average="binary",
                zero_division=0,
            )
            rows[k].append(
                (
                    p,
                    r,
                    f,
                    average_precision_score(y, s),
                    roc_auc_score(y, s) if len(np.unique(y)) == 2 else 0.0,
                    float((s_te[k] > thr[k]).mean()),
                )
            )
        print("seed", seed, "done", flush=True)

    head = "| Detector | Precision | Recall | F1 | PR-AUC | ROC-AUC | Benign false-alarm rate |"
    lines = [
        f"Controlled {args.attack_mode} synthetic benchmark ({args.split_mode} split), {args.seeds} seeds, mean +/- standard deviation",
        "",
        head,
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    for k, n in NAMES.items():
        a = np.array(rows[k])
        cells = ["{:.3f} +/- {:.3f}".format(a[:, i].mean(), a[:, i].std()) for i in range(6)]
        lines.append("| " + n + " | " + " | ".join(cells) + " |")

    if args.output:
        out_dir = os.path.dirname(args.output)
        if out_dir:
            os.makedirs(out_dir, exist_ok=True)
        with open(args.output, "w", encoding="utf-8") as fp:
            fp.write("\n".join(lines) + "\n")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
