"""
File: backend/ml_engine/eval_metrics.py

Purpose:
Rigorous offline ML evaluation metrics, bootstrap confidence intervals, detection latency,
expected daily false-alert scaling, validation PR threshold selection, 12-scenario evaluation,
and PNG Precision-Recall curve generation for ThreatGuard.
"""

import math
import os
import struct
import zlib
from typing import Any, Dict, List, Optional, Sequence, Tuple

import numpy as np
import pandas as pd
from sklearn.metrics import (
    average_precision_score,
    precision_recall_curve,
    precision_recall_fscore_support,
    roc_auc_score,
)

from backend.ml_engine.pipeline import COLS, START, windows
from backend.ml_engine.trainer import (
    classify_scores,
    preprocess_window_features,
    score_all_detectors,
)
from backend.scenarios.definitions import get_scenario_catalog


# ============================================================================
# 1. Core Binary Metrics & Bootstrap Confidence Intervals
# ============================================================================
def compute_binary_metrics(
    y_true: np.ndarray,
    scores: np.ndarray,
    threshold: float,
) -> Dict[str, float]:
    """Compute precision, recall, F1, PR-AUC, ROC-AUC, and benign FPR on test scores."""
    y_pred = classify_scores(scores, threshold)
    precision, recall, f1, _ = precision_recall_fscore_support(
        y_true, y_pred, average="binary", zero_division=0
    )
    pr_auc = float(average_precision_score(y_true, scores)) if y_true.sum() > 0 else 0.0
    roc_auc = (
        float(roc_auc_score(y_true, scores)) if len(np.unique(y_true)) == 2 else 0.0
    )
    neg_mask = y_true == 0
    fpr = float(y_pred[neg_mask].mean()) if neg_mask.any() else 0.0
    return {
        "precision": float(precision),
        "recall": float(recall),
        "f1": float(f1),
        "pr_auc": pr_auc,
        "roc_auc": roc_auc,
        "benign_fpr": fpr,
    }


def _summarize_boot_samples(samples: Dict[str, List[float]]) -> Dict[str, Dict[str, Any]]:
    """Convert raw bootstrap arrays into mean and [2.5%, 97.5%] 95% confidence intervals."""
    out: Dict[str, Dict[str, Any]] = {}
    for metric, vals in samples.items():
        if not vals:
            out[metric] = {"mean": 0.0, "ci95": [0.0, 0.0]}
        else:
            arr = np.asarray(vals, dtype=float)
            out[metric] = {
                "mean": round(float(arr.mean()), 4),
                "ci95": [
                    round(float(np.quantile(arr, 0.025)), 4),
                    round(float(np.quantile(arr, 0.975)), 4),
                ],
            }
    return out


def bootstrap_window_cis(
    y_true: np.ndarray,
    scores: np.ndarray,
    threshold: float,
    n_boot: int = 1000,
    seed: int = 42,
) -> Dict[str, Any]:
    """Compute non-parametric 95% bootstrap CIs by resampling test windows."""
    rng = np.random.default_rng(seed)
    n = len(y_true)
    keys = ("precision", "recall", "f1", "pr_auc", "roc_auc", "benign_fpr")
    samples: Dict[str, List[float]] = {k: [] for k in keys}
    valid = 0
    for _ in range(n_boot):
        idx = rng.integers(0, n, size=n)
        yb = y_true[idx]
        if yb.sum() == 0 or yb.sum() == n:
            continue
        sb = scores[idx]
        m = compute_binary_metrics(yb, sb, threshold)
        for k in keys:
            samples[k].append(m[k])
        valid += 1
    summary = _summarize_boot_samples(samples)
    summary["valid_bootstraps"] = valid
    return summary


def bootstrap_user_cluster_cis(
    principals: Sequence[str],
    y_true: np.ndarray,
    scores: np.ndarray,
    threshold: float,
    n_boot: int = 1000,
    seed: int = 42,
) -> Dict[str, Any]:
    """
    Compute 95% cluster-bootstrap CIs by resampling unique users (identities).

    Required for identity-split tests because windows belonging to the same user
    are serially correlated rather than independent.
    """
    rng = np.random.default_rng(seed)
    principal_arr = np.asarray(principals)
    unique_users = sorted(set(principal_arr.tolist()))
    user_indices = [np.where(principal_arr == u)[0] for u in unique_users]
    n_users = len(user_indices)

    keys = ("precision", "recall", "f1", "pr_auc", "roc_auc", "benign_fpr")
    samples: Dict[str, List[float]] = {k: [] for k in keys}
    valid = 0
    for _ in range(n_boot):
        chosen = rng.integers(0, n_users, size=n_users)
        idx = np.concatenate([user_indices[c] for c in chosen])
        yb = y_true[idx]
        if yb.sum() == 0 or yb.sum() == len(yb):
            continue
        sb = scores[idx]
        m = compute_binary_metrics(yb, sb, threshold)
        for k in keys:
            samples[k].append(m[k])
        valid += 1
    summary = _summarize_boot_samples(samples)
    summary["valid_bootstraps"] = valid
    summary["n_users"] = n_users
    return summary


# ============================================================================
# 2. Per-Scenario Recall & Detection Latency
# ============================================================================
def _parse_attack_source(source_val: str) -> Tuple[str, str]:
    """Parse `synthetic_attack:<kind>:<run_id>` into `(kind, run_id)`."""
    parts = str(source_val).split(":")
    if len(parts) >= 3:
        return parts[1], parts[2]
    if len(parts) == 2:
        return parts[1], "00"
    return str(source_val), "00"


def compute_per_kind_recall_and_latency(
    test_attacks: pd.DataFrame,
    attack_scores: np.ndarray,
    threshold: float,
) -> Dict[str, Any]:
    """
    Compute per-attack-kind recall and per-run detection latency (in 5-min windows).

    Latency for a detected attack run is `(first_alert_win - start_win) / 5min`, where
    `0` means alerted in the very first window of the attack.
    """
    if test_attacks.empty:
        return {
            "per_kind_recall": {},
            "runs_total": 0,
            "runs_detected": 0,
            "run_detection_rate": 0.0,
            "latency_median_windows": None,
            "latency_p90_windows": None,
        }

    df = test_attacks[["win", "source"]].copy()
    parsed = [_parse_attack_source(s) for s in df["source"]]
    df["kind"] = [p[0] for p in parsed]
    df["run_id"] = [p[1] for p in parsed]
    df["detected"] = classify_scores(attack_scores, threshold).astype(bool)

    per_kind_recall: Dict[str, Dict[str, Any]] = {}
    for kind, grp in df.groupby("kind"):
        per_kind_recall[str(kind)] = {
            "windows": int(len(grp)),
            "recall": round(float(grp["detected"].mean()), 4),
        }

    latencies: List[int] = []
    runs_total = 0
    runs_detected = 0
    for run_id, grp in df.groupby("run_id"):
        runs_total += 1
        start_win = grp["win"].min()
        hits = grp[grp["detected"]]
        if not hits.empty:
            runs_detected += 1
            first_hit = hits["win"].min()
            lat = int(round((first_hit - start_win).total_seconds() / 300.0))
            latencies.append(max(0, lat))

    return {
        "per_kind_recall": per_kind_recall,
        "runs_total": runs_total,
        "runs_detected": runs_detected,
        "run_detection_rate": round(runs_detected / max(runs_total, 1), 4),
        "latency_median_windows": (
            round(float(np.median(latencies)), 2) if latencies else None
        ),
        "latency_p90_windows": (
            round(float(np.quantile(latencies, 0.90)), 2) if latencies else None
        ),
    }


def _map_action_to_event(action: str) -> Tuple[str, str]:
    """Translate a scenario relationship action (`service:Action`) into `(service, event)`."""
    if ":" not in action:
        return "iam", action
    svc, act = action.split(":", 1)
    if act == "*":
        wildcard_defaults = {
            "iam": "AttachUserPolicy",
            "s3": "GetObject",
            "ec2": "RunInstances",
            "kms": "Decrypt",
        }
        return svc, wildcard_defaults.get(svc, "ListBuckets")
    return svc, act


def evaluate_12_scenarios(
    scaler: Any,
    models: Dict[str, Any],
    thresholds: Dict[str, float],
) -> List[Dict[str, Any]]:
    """
    Evaluate trained detectors on synthetic CloudTrail traces derived from each of the
    12 attack scenarios in `backend/scenarios/definitions.py`.

    Each scenario runs after 4 warm-up benign windows on an internal corporate IP (`10.0.0.10`),
    emitting the scenario's own relationship actions during business hours (`11:00 UTC`),
    and using `203.0.113.50` only for external/anonymous principals.
    """
    catalog = get_scenario_catalog()
    rows_out: List[Dict[str, Any]] = []
    warmup_events = [
        ("s3", "GetObject"),
        ("ec2", "DescribeInstances"),
        ("cloudwatch", "GetMetricData"),
    ]

    for sc_id, sc in catalog.items():
        primary = sc.identities[0].arn if sc.identities else f"user/{sc_id}"
        is_external = any(k in sc_id for k in ("public", "ssh")) or any(
            k in primary for k in ("anonymous", "external")
        )
        home_ip = "10.0.0.10"
        attack_ip = "203.0.113.50" if is_external else home_ip

        events = []
        # 4 prior benign windows for realistic warm-up (`warm=True`).
        for w_idx in range(4):
            wt = START + pd.Timedelta(days=w_idx + 1, hours=10, minutes=10)
            for s_off, (svc, ev_name) in enumerate(warmup_events):
                events.append(
                    (
                        wt + pd.Timedelta(seconds=s_off * 20),
                        primary,
                        ev_name,
                        svc,
                        home_ip,
                        0,
                        f"scenario_warmup:{sc_id}",
                        0,
                    )
                )

        # Scenario attack window during business hours (`11:00 UTC` on Day 15).
        t_att = START + pd.Timedelta(days=15, hours=11, minutes=5)
        actions: List[str] = []
        for rel in sc.relationships:
            actions.extend(rel.actions)
        if not actions:
            actions = ["iam:GetUser"]

        for idx, act in enumerate(actions):
            svc, ev_name = _map_action_to_event(act)
            events.append(
                (
                    t_att + pd.Timedelta(seconds=idx * 15),
                    primary,
                    ev_name,
                    svc,
                    attack_ip,
                    0,
                    f"scenario_trace:{sc_id}",
                    1,
                )
            )

        df_ev = pd.DataFrame(events, columns=COLS).sort_values("time").reset_index(drop=True)
        w_df = windows(df_ev, update_on_attack=False)
        att_w = w_df[w_df["label"] == 1]
        scores = score_all_detectors(scaler, models, preprocess_window_features(att_w))

        row: Dict[str, Any] = {
            "scenario_id": sc_id,
            "category": sc.category.value,
            "actions_count": len(actions),
            "call_count": int(att_w["call_count"].iloc[0]),
            "sensitive_count": int(att_w["sensitive_count"].iloc[0]),
            "iam_change_count": int(att_w["iam_change_count"].iloc[0]),
            "first_ip": float(att_w["first_ip"].iloc[0]),
        }
        for det_key in ("isolation_forest", "zscore", "ocsvm", "lof"):
            val = float(scores[det_key][0])
            row[f"{det_key}_score"] = round(val, 4)
            row[f"{det_key}_detected"] = bool(val > thresholds[det_key])
        rows_out.append(row)

    return rows_out


# ============================================================================
# 3. Expected Daily False Alerts & Validation PR Threshold Selection
# ============================================================================
def compute_expected_false_alerts_per_day(
    test_benign: pd.DataFrame,
    benign_fpr: float,
    fleet_sizes: Sequence[int] = (25, 100, 1000),
) -> Dict[str, Any]:
    """
    Compute expected false alerts per day = FPR x (windows/identity/day) x N_identities.
    """
    if test_benign.empty:
        return {"windows_per_identity_per_day": 0.0, "fleet": {}}
    n_identities = max(1, int(test_benign["principal"].nunique()))
    active_days = max(1, int(test_benign["win"].dt.date.nunique()))
    win_per_id_per_day = float(len(test_benign)) / (n_identities * active_days)
    return {
        "n_identities_measured": n_identities,
        "active_days_measured": active_days,
        "windows_per_identity_per_day": round(win_per_id_per_day, 4),
        "fleet": {
            str(n): round(benign_fpr * win_per_id_per_day * n, 3)
            for n in fleet_sizes
        },
    }


def select_val_pr_thresholds(
    y_val: np.ndarray,
    scores_val: np.ndarray,
    val_benign_scores: np.ndarray,
    fixed_precision: float = 0.90,
) -> Dict[str, float]:
    """
    Select candidate thresholds strictly from the validation set:
    - `val_p99`: 99th percentile of benign validation scores.
    - `val_max_f1`: validation PR-curve threshold maximizing F1.
    - `val_prec90`: validation PR-curve threshold with precision >= `fixed_precision`
      and maximum recall (falls back to max-precision threshold if unreachable).
    """
    val_p99 = float(np.quantile(val_benign_scores, 0.99))
    prec, rec, thr = precision_recall_curve(y_val, scores_val)
    if len(thr) == 0:
        return {"val_p99": val_p99, "val_max_f1": val_p99, "val_prec90": val_p99}

    # Align arrays: precision_recall_curve returns len(prec) == len(thr) + 1.
    p = prec[:-1]
    r = rec[:-1]
    denom = np.where((p + r) > 0, p + r, 1.0)
    f1s = np.where((p + r) > 0, 2.0 * p * r / denom, 0.0)
    best_f1_idx = int(np.argmax(f1s))
    # Subtract tiny epsilon because classify_scores uses strict `score > tau`.
    val_max_f1 = float(thr[best_f1_idx]) - 1e-9

    valid_prec = np.where(p >= fixed_precision)[0]
    if len(valid_prec) > 0:
        best_idx = int(valid_prec[np.argmax(r[valid_prec])])
    else:
        best_idx = int(np.argmax(p))
    val_prec90 = float(thr[best_idx]) - 1e-9

    return {
        "val_p99": val_p99,
        "val_max_f1": val_max_f1,
        "val_prec90": val_prec90,
    }


# ============================================================================
# 4. Self-Contained PNG Precision-Recall Curve Plotter
# ============================================================================
# Minimal 5x7 ASCII bitmap font for crisp pure-Python PNG labels when matplotlib is absent.
_FONT_5X7: Dict[str, List[str]] = {
    "A": ["01110", "10001", "10001", "11111", "10001", "10001", "10001"],
    "B": ["11110", "10001", "10001", "11110", "10001", "10001", "11110"],
    "C": ["01111", "10000", "10000", "10000", "10000", "10000", "01111"],
    "D": ["11110", "10001", "10001", "10001", "10001", "10001", "11110"],
    "E": ["11111", "10000", "10000", "11110", "10000", "10000", "11111"],
    "F": ["11111", "10000", "10000", "11110", "10000", "10000", "10000"],
    "G": ["01111", "10000", "10000", "10111", "10001", "10001", "01111"],
    "H": ["10001", "10001", "10001", "11111", "10001", "10001", "10001"],
    "I": ["01110", "00100", "00100", "00100", "00100", "00100", "01110"],
    "J": ["00111", "00010", "00010", "00010", "10010", "10010", "01100"],
    "K": ["10001", "10010", "10100", "11000", "10100", "10010", "10001"],
    "L": ["10000", "10000", "10000", "10000", "10000", "10000", "11111"],
    "M": ["10001", "11011", "10101", "10101", "10001", "10001", "10001"],
    "N": ["10001", "11001", "10101", "10011", "10001", "10001", "10001"],
    "O": ["01110", "10001", "10001", "10001", "10001", "10001", "01110"],
    "P": ["11110", "10001", "10001", "11110", "10000", "10000", "10000"],
    "Q": ["01110", "10001", "10001", "10001", "10101", "10010", "01101"],
    "R": ["11110", "10001", "10001", "11110", "10100", "10010", "10001"],
    "S": ["01111", "10000", "10000", "01110", "00001", "00001", "11110"],
    "T": ["11111", "00100", "00100", "00100", "00100", "00100", "00100"],
    "U": ["10001", "10001", "10001", "10001", "10001", "10001", "01110"],
    "V": ["10001", "10001", "10001", "10001", "10001", "01010", "00100"],
    "W": ["10001", "10001", "10001", "10101", "10101", "11011", "10001"],
    "X": ["10001", "10001", "01010", "00100", "01010", "10001", "10001"],
    "Y": ["10001", "10001", "01010", "00100", "00100", "00100", "00100"],
    "Z": ["11111", "00001", "00010", "00100", "01000", "10000", "11111"],
    "0": ["01110", "10011", "10101", "10101", "11001", "10001", "01110"],
    "1": ["00100", "01100", "00100", "00100", "00100", "00100", "01110"],
    "2": ["01110", "10001", "00001", "00110", "01000", "10000", "11111"],
    "3": ["11110", "00001", "00001", "01110", "00001", "00001", "11110"],
    "4": ["00010", "00110", "01010", "10010", "11111", "00010", "00010"],
    "5": ["11111", "10000", "11110", "00001", "00001", "10001", "01110"],
    "6": ["01110", "10000", "11110", "10001", "10001", "10001", "01110"],
    "7": ["11111", "00001", "00010", "00100", "01000", "01000", "01000"],
    "8": ["01110", "10001", "10001", "01110", "10001", "10001", "01110"],
    "9": ["01110", "10001", "10001", "01111", "00001", "00001", "01110"],
    ".": ["00000", "00000", "00000", "00000", "00000", "01100", "01100"],
    ":": ["00000", "01100", "01100", "00000", "01100", "01100", "00000"],
    "-": ["00000", "00000", "00000", "11111", "00000", "00000", "00000"],
    "=": ["00000", "00000", "11111", "00000", "11111", "00000", "00000"],
    "(": ["00010", "00100", "01000", "01000", "01000", "00100", "00010"],
    ")": ["01000", "00100", "00010", "00010", "00010", "00100", "01000"],
    "/": ["00001", "00010", "00100", "00100", "01000", "10000", "00000"],
    " ": ["00000", "00000", "00000", "00000", "00000", "00000", "00000"],
}


def _draw_text(
    canvas: np.ndarray,
    x: int,
    y: int,
    text: str,
    color: Tuple[int, int, int],
    scale: int = 2,
) -> None:
    h, w, _ = canvas.shape
    cx = x
    for ch in text.upper():
        glyph = _FONT_5X7.get(ch, _FONT_5X7[" "])
        for ry, row_str in enumerate(glyph):
            for rx, bit in enumerate(row_str):
                if bit == "1":
                    y0, y1 = y + ry * scale, min(h, y + (ry + 1) * scale)
                    x0, x1 = cx + rx * scale, min(w, cx + (rx + 1) * scale)
                    if y0 >= 0 and x0 >= 0 and y0 < h and x0 < w:
                        canvas[y0:y1, x0:x1] = color
        cx += 6 * scale


def _draw_line(
    canvas: np.ndarray,
    x0: int,
    y0: int,
    x1: int,
    y1: int,
    color: Tuple[int, int, int],
    thickness: int = 2,
) -> None:
    h, w, _ = canvas.shape
    steps = max(abs(x1 - x0), abs(y1 - y0), 1)
    xs = np.linspace(x0, x1, steps + 1).astype(int)
    ys = np.linspace(y0, y1, steps + 1).astype(int)
    r = max(0, thickness // 2)
    for px, py in zip(xs, ys):
        y_lo, y_hi = max(0, py - r), min(h, py + r + 1)
        x_lo, x_hi = max(0, px - r), min(w, px + r + 1)
        canvas[y_lo:y_hi, x_lo:x_hi] = color


def _write_png_rgb(path: str, rgb: np.ndarray) -> None:
    h, w, _ = rgb.shape
    raw_rows = b"".join(b"\x00" + rgb[y].tobytes() for y in range(h))
    compressed = zlib.compress(raw_rows, level=6)

    def chunk(tag: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(tag + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)
    png_bytes = (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", ihdr)
        + chunk(b"IDAT", compressed)
        + chunk(b"IEND", b"")
    )
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(path, "wb") as fp:
        fp.write(png_bytes)


def save_pr_curve_png(
    y_true: np.ndarray,
    detector_scores: Dict[str, np.ndarray],
    output_path: str,
    title: str,
    operating_points: Optional[Dict[str, Tuple[float, float]]] = None,
) -> str:
    """
    Render a labeled Precision-Recall curve PNG comparing all detectors on the test set.
    Uses `matplotlib` if installed, or a dependency-free pure-Python PNG renderer.
    """
    colors = {
        "isolation_forest": (29, 78, 216),   # Blue
        "zscore": (220, 38, 38),             # Red
        "ocsvm": (5, 150, 105),              # Green
        "lof": (217, 119, 6),                # Amber
    }
    labels = {
        "isolation_forest": "ISOLATION FOREST",
        "zscore": "Z-SCORE",
        "ocsvm": "ONECLASSSVM",
        "lof": "LOF",
    }

    w, h = 920, 620
    left, right, top, bottom = 100, 880, 75, 535
    canvas = np.full((h, w, 3), 255, dtype=np.uint8)

    # Gridlines at 0.2 increments.
    for tick in [0.0, 0.2, 0.4, 0.6, 0.8, 1.0]:
        gx = int(left + tick * (right - left))
        gy = int(bottom - tick * (bottom - top))
        _draw_line(canvas, gx, top, gx, bottom, (226, 232, 240), thickness=1)
        _draw_line(canvas, left, gy, right, gy, (226, 232, 240), thickness=1)
        _draw_text(canvas, gx - 16, bottom + 12, f"{tick:.1f}", (71, 85, 105), scale=2)
        _draw_text(canvas, left - 52, gy - 7, f"{tick:.1f}", (71, 85, 105), scale=2)

    # Axes & labels.
    _draw_line(canvas, left, top, left, bottom, (30, 41, 59), thickness=2)
    _draw_line(canvas, left, bottom, right, bottom, (30, 41, 59), thickness=2)
    _draw_text(canvas, 45, 28, title, (15, 23, 42), scale=2)
    _draw_text(canvas, (left + right) // 2 - 40, bottom + 42, "RECALL", (15, 23, 42), scale=2)
    _draw_text(canvas, 15, top - 28, "PRECISION", (15, 23, 42), scale=2)

    # Draw PR curves and legend.
    legend_x, legend_y = left + 20, bottom - 115
    canvas[legend_y - 8 : legend_y + 102, legend_x - 8 : legend_x + 365] = (248, 250, 252)
    for row_idx, (det_key, scores) in enumerate(detector_scores.items()):
        prec, rec, _ = precision_recall_curve(y_true, scores)
        ap = float(average_precision_score(y_true, scores))
        col = colors.get(det_key, (51, 65, 85))
        pts = [
            (
                int(left + float(r) * (right - left)),
                int(bottom - float(p) * (bottom - top)),
            )
            for p, r in zip(prec, rec)
        ]
        for (x0, y0), (x1, y1) in zip(pts[:-1], pts[1:]):
            _draw_line(canvas, x0, y0, x1, y1, col, thickness=3)

        ly = legend_y + row_idx * 24
        _draw_line(canvas, legend_x, ly + 7, legend_x + 28, ly + 7, col, thickness=3)
        _draw_text(
            canvas,
            legend_x + 38,
            ly,
            f"{labels.get(det_key, det_key)} (PR-AUC={ap:.3f})",
            (15, 23, 42),
            scale=2,
        )

    # Mark Isolation Forest candidate operating points without overlapping labels.
    if operating_points:
        grouped: Dict[Tuple[int, int], List[str]] = {}
        for op_name, (rec_pt, prec_pt) in operating_points.items():
            ox = int(left + rec_pt * (right - left))
            oy = int(bottom - prec_pt * (bottom - top))
            grouped.setdefault((ox, oy), []).append(op_name.replace("_", " ").upper())

        placed_boxes: List[Tuple[int, int, int, int]] = []
        for (ox, oy), names in sorted(grouped.items(), key=lambda kv: (kv[0][1], kv[0][0])):
            label_txt = " / ".join(names)
            text_w = len(label_txt) * 12
            canvas[max(0, oy - 5) : min(h, oy + 6), max(0, ox - 5) : min(w, ox + 6)] = (15, 23, 42)
            tx = ox + 10 if ox + 14 + text_w < right else max(left + 8, ox - text_w - 10)
            ty = max(top + 6, oy - 8)
            while any(
                not (tx + text_w < bx0 or tx > bx1 or ty + 16 < by0 or ty > by1)
                for bx0, by0, bx1, by1 in placed_boxes
            ):
                ty += 22
            if ty + 16 > bottom - 12:
                ty = max(top + 6, oy - 26)
            _draw_line(canvas, ox, oy, tx + (0 if tx >= ox else text_w), ty + 7, (100, 116, 139), thickness=1)
            _draw_text(canvas, tx, ty, label_txt, (15, 23, 42), scale=2)
            placed_boxes.append((tx, ty, tx + text_w, ty + 16))

    _write_png_rgb(output_path, canvas)
    return output_path
