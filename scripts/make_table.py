"""
File: scripts/make_table.py

Purpose:
Formats `docs/ml_results.json` into a clean Markdown comparison report at `docs/results_table.md`.
"""

import json

with open("docs/ml_results.json", encoding="utf-8") as fp:
    r = json.load(fp)

names = {
    "or_ensemble": "OR Ensemble (IF+Z)",
    "zscore": "Z-score",
    "isolation_forest": "Isolation Forest",
    "lof": "LocalOutlierFactor",
    "ocsvm": "OneClassSVM",
}

lines = [
    "# ThreatGuard Evaluation Results (Generated from `docs/ml_results.json`)",
    "",
    "Primary artifact: `models/baseline_v2.joblib` (`min_calls_guard_5` for `error_ratio`, leakage-free `time` split, calibrated on validation benign windows only).",
    "",
    "## 1. Primary Benchmark (`time` split, `synthetic hard`) & Unlabelled / Dev Logs",
    "",
    "| Detector | Precision (synthetic hard) | Recall (synthetic hard) | F1 (synthetic hard) | PR-AUC (synthetic hard) | Benign FPR (synthetic hard) | False alarms/hr (synthetic hard) | Splunk 7-window dev cases flagged | flaws.cloud alert rate (unlabelled only) |",
    "| --- | --- | --- | --- | --- | --- | --- | --- | --- |",
]

for k, n in names.items():
    if k not in r:
        continue
    c = r[k]["controlled"]
    nr = r[k].get("new_real_recall", {})
    tot = sum(v["windows"] for v in nr.values())
    hit = round(sum(v["windows"] * v["recall"] for v in nr.values()))
    old = r[k].get("old_real_unlabelled")
    rate = "n/a" if not old else "{:.2f}%".format(old["alert_rate"] * 100)
    lines.append(
        "| {} | {} | {} | {} | {} | {} | {} | {} of {} | {} |".format(
            n,
            c["precision"],
            c["recall"],
            c["f1"],
            c["pr_auc"],
            c["benign_fpr"],
            c["false_alarms_per_hour"],
            hit,
            tot,
            rate,
        )
    )

matrix = r.get("phase6_matrix") or {}
if matrix:
    lines.extend(
        [
            "",
            "## 2. Multi-Split & Attack-Difficulty Matrix (`time` and `identity` splits; `synthetic easy`, `synthetic hard`, `mimicry`)",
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
