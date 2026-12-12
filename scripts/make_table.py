"""
File: scripts/make_table.py

Purpose:
Formats `docs/multi_seed_results.json` (20-seed mean +/- std + bootstrap CIs) and
`docs/ml_results.json` (saved artifact single-seed evaluation + Splunk + flaws.cloud)
into `docs/results_table.md`. Zero hand-typed numbers.
"""

import json
import os

with open("docs/ml_results.json", encoding="utf-8") as fp:
    r = json.load(fp)

ms = None
if os.path.exists("docs/multi_seed_results.json"):
    with open("docs/multi_seed_results.json", encoding="utf-8") as fp:
        ms = json.load(fp)

names = {
    "or_ensemble": "OR Ensemble (IF+Z)",
    "zscore": "Z-score",
    "isolation_forest": "Isolation Forest",
    "lof": "LocalOutlierFactor",
    "ocsvm": "OneClassSVM",
}

lines = [
    "# ThreatGuard Evaluation Results (Generated from `docs/multi_seed_results.json` and `docs/ml_results.json`)",
    "",
    "Production pipeline (`min_calls_guard_5` for `error_ratio`, leakage-free splits, validated thresholds from benign validation windows only). Saved artifact: `models/baseline_v2.joblib`.",
    "",
]

if ms and ms.get("benchmarks"):
    b = ms["benchmarks"]
    seeds = ms.get("seeds", 20)

    # Headline Table 1: 20-seed mean +/- std on `synthetic hard` (`time` split) + seed-0 95% CIs + Splunk + flaws.cloud
    if "time_hard" in b:
        lines.extend(
            [
                f"## 1. Headline Benchmark: `time` Split on `synthetic hard` ({seeds}-Seed Mean +/- Std + Seed-0 95% Window CI) & Unlabelled Real Logs",
                "",
                "| Detector | Dataset | Precision (20-seed) | Recall (20-seed) | F1 (20-seed) [Seed-0 95% CI] | PR-AUC (20-seed) [Seed-0 95% CI] | Benign FPR (20-seed) | Splunk 7-win dev cases (unlabelled/dev) | flaws.cloud alert rate (unlabelled real, NOT FPR) |",
                "| --- | --- | --- | --- | --- | --- | --- | --- | --- |",
            ]
        )
        th = b["time_hard"]
        for k, n in names.items():
            d = th[k]
            ci_f1 = d["seed0_ci95"]["window_ci95"]["f1"]
            ci_pr = d["seed0_ci95"]["window_ci95"]["pr_auc"]
            nr = r.get(k, {}).get("new_real_recall", {})
            tot = sum(v["windows"] for v in nr.values())
            hit = round(sum(v["windows"] * v["recall"] for v in nr.values()))
            old = r.get(k, {}).get("old_real_unlabelled")
            rate = "n/a" if not old else "{:.2f}%".format(old["alert_rate"] * 100)
            lines.append(
                f"| {n} | synthetic hard (time) | {d['precision']['formatted']} | {d['recall']['formatted']} | "
                f"{d['f1']['formatted']} [{ci_f1[0]:.3f}, {ci_f1[1]:.3f}] | "
                f"{d['pr_auc']['formatted']} [{ci_pr[0]:.3f}, {ci_pr[1]:.3f}] | "
                f"{d['benign_fpr']['formatted']} | {hit} of {tot} | {rate} |"
            )

    # Table 2: Identity Holdout 20-seed on synthetic hard with Window & User-Cluster 95% CIs
    if "identity_hard" in b:
        lines.extend(
            [
                "",
                f"## 2. Identity-Holdout Benchmark: `identity` Split on `synthetic hard` ({seeds}-Seed Mean +/- Std + Seed-0 Window & User-Cluster 95% CIs)",
                "",
                "| Detector | Dataset | Precision (20-seed) | Recall (20-seed) | F1 (20-seed) | PR-AUC (20-seed) | Seed-0 F1 Window CI | Seed-0 F1 User-Cluster CI | Benign FPR (20-seed) |",
                "| --- | --- | --- | --- | --- | --- | --- | --- | --- |",
            ]
        )
        ih = b["identity_hard"]
        for k, n in names.items():
            d = ih[k]
            w_f1 = d["seed0_ci95"]["window_ci95"]["f1"]
            u_f1 = (d["seed0_ci95"].get("user_cluster_ci95") or {}).get("f1", [0.0, 0.0])
            lines.append(
                f"| {n} | synthetic hard (identity) | {d['precision']['formatted']} | {d['recall']['formatted']} | "
                f"{d['f1']['formatted']} | {d['pr_auc']['formatted']} | "
                f"[{w_f1[0]:.3f}, {w_f1[1]:.3f}] | [{u_f1[0]:.3f}, {u_f1[1]:.3f}] | {d['benign_fpr']['formatted']} |"
            )

    # Table 3: Full 20-seed matrix across time & identity x synthetic easy / synthetic hard / mimicry
    lines.extend(
        [
            "",
            f"## 3. Full {seeds}-Seed Matrix (`time` and `identity` Splits; `synthetic easy`, `synthetic hard`, `mimicry`)",
            "",
            "| Split | Dataset | Detector | Precision (20-seed) | Recall (20-seed) | F1 (20-seed) | PR-AUC (20-seed) | ROC-AUC (20-seed) | Benign FPR (20-seed) |",
            "| --- | --- | --- | --- | --- | --- | --- | --- | --- |",
        ]
    )
    combos = [
        ("time_easy", "time", "synthetic easy"),
        ("time_hard", "time", "synthetic hard"),
        ("time_mimicry", "time", "mimicry"),
        ("identity_easy", "identity", "synthetic easy"),
        ("identity_hard", "identity", "synthetic hard"),
        ("identity_mimicry", "identity", "mimicry"),
    ]
    for key, split_lbl, ds_lbl in combos:
        block = b.get(key)
        if not block:
            continue
        for k, n in names.items():
            d = block[k]
            lines.append(
                f"| {split_lbl} | {ds_lbl} | {n} | {d['precision']['formatted']} | {d['recall']['formatted']} | "
                f"{d['f1']['formatted']} | {d['pr_auc']['formatted']} | {d['roc_auc']['formatted']} | {d['benign_fpr']['formatted']} |"
            )

# Table 4: Saved single-seed artifact matrix (`models/baseline_v2.joblib`)
matrix = r.get("phase6_matrix") or {}
if matrix:
    lines.extend(
        [
            "",
            "## 4. Saved Single-Seed Artifact Evaluation (`models/baseline_v2.joblib`, `seed=0`)",
            "",
            "| Split | Dataset | Detector | Precision | Recall | F1 | PR-AUC | ROC-AUC | Benign FPR |",
            "| --- | --- | --- | --- | --- | --- | --- | --- | --- |",
        ]
    )
    slice_labels = [
        ("time_easy", "time", "synthetic easy"),
        ("time_hard", "time", "synthetic hard"),
        ("time_mimicry", "time", "mimicry"),
        ("identity_easy", "identity", "synthetic easy"),
        ("identity_hard", "identity", "synthetic hard"),
        ("identity_mimicry", "identity", "mimicry"),
    ]
    for key, split_lbl, ds_lbl in slice_labels:
        block = matrix.get(key)
        if not block:
            continue
        for k, n in names.items():
            if k not in block:
                continue
            m = block[k]["controlled"]
            lines.append(
                "| {} | {} | {} | {} | {} | {} | {} | {} | {} |".format(
                    split_lbl,
                    ds_lbl,
                    n,
                    m["precision"],
                    m["recall"],
                    m["f1"],
                    m["pr_auc"],
                    m.get("roc_auc", "n/a"),
                    m["benign_fpr"],
                )
            )

with open("docs/results_table.md", "w", encoding="utf-8") as fp:
    fp.write("\n".join(lines) + "\n")
print("\n".join(lines))
