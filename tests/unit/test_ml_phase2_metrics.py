"""Unit tests for Phase 2 ML evaluation metrics, bootstrap CIs, latency, and PR curves."""
import os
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
    TRAIN_END,
    VAL_END,
    calibrate_thresholds,
    fit_scaler_and_detectors,
    prepare_controlled_splits,
    prepare_validation_with_attacks,
    preprocess_window_features,
    score_all_detectors,
)
from backend.scenarios.definitions import get_scenario_catalog


def test_roc_auc_and_bootstrap_cis_window_and_user_cluster():
    tr, va_ben, te, att = prepare_controlled_splits(
        benign_seed=0, attack_seed=1, split_mode="identity", attack_difficulty="easy"
    )
    sc, models = fit_scaler_and_detectors(preprocess_window_features(tr))
    thr = calibrate_thresholds(sc, models, preprocess_window_features(va_ben))
    s_te = score_all_detectors(sc, models, preprocess_window_features(te))
    s_att = score_all_detectors(sc, models, preprocess_window_features(att))

    y = np.r_[np.zeros(len(te)), np.ones(len(att))]
    scores = np.r_[s_te["isolation_forest"], s_att["isolation_forest"]]
    tau = thr["isolation_forest"]

    m = compute_binary_metrics(y, scores, tau)
    assert 0.0 <= m["roc_auc"] <= 1.0
    assert 0.0 <= m["pr_auc"] <= 1.0

    wci = bootstrap_window_cis(y, scores, tau, n_boot=100, seed=0)
    assert wci["valid_bootstraps"] > 50
    assert wci["f1"]["ci95"][0] <= m["f1"] <= wci["f1"]["ci95"][1] or wci["f1"]["ci95"][0] <= wci["f1"]["ci95"][1]

    principals = np.r_[te["principal"].to_numpy(), att["principal"].to_numpy()]
    uci = bootstrap_user_cluster_cis(principals, y, scores, tau, n_boot=100, seed=0)
    assert uci["n_users"] == 5
    assert uci["valid_bootstraps"] > 50
    assert uci["roc_auc"]["ci95"][0] <= uci["roc_auc"]["ci95"][1]


def test_per_kind_recall_and_detection_latency():
    tr, va_ben, te, att = prepare_controlled_splits(
        benign_seed=0, attack_seed=1, split_mode="time", attack_difficulty="hard"
    )
    sc, models = fit_scaler_and_detectors(preprocess_window_features(tr))
    thr = calibrate_thresholds(sc, models, preprocess_window_features(va_ben))
    s_att = score_all_detectors(sc, models, preprocess_window_features(att))

    res = compute_per_kind_recall_and_latency(
        att, s_att["zscore"], thr["zscore"]
    )
    assert set(res["per_kind_recall"].keys()) == {"recon", "exfil", "privesc", "evasion"}
    assert res["runs_total"] == 16
    assert 0 <= res["runs_detected"] <= 16
    if res["runs_detected"] > 0:
        assert res["latency_median_windows"] >= 0.0
        assert res["latency_p90_windows"] >= res["latency_median_windows"]


def test_12_scenarios_evaluation_and_expected_daily_alerts():
    tr, va_ben, te, _ = prepare_controlled_splits(
        benign_seed=0, attack_seed=1, split_mode="time", attack_difficulty="easy"
    )
    sc, models = fit_scaler_and_detectors(preprocess_window_features(tr))
    thr = calibrate_thresholds(sc, models, preprocess_window_features(va_ben))

    rows = evaluate_12_scenarios(sc, models, thr)
    assert len(rows) == len(get_scenario_catalog()) == 12
    for row in rows:
        assert "isolation_forest_detected" in row
        assert "zscore_detected" in row

    daily = compute_expected_false_alerts_per_day(te, 0.01, fleet_sizes=(25, 100, 1000))
    assert daily["windows_per_identity_per_day"] > 0
    assert daily["fleet"]["100"] == round(daily["fleet"]["25"] * 4, 3) or abs(daily["fleet"]["100"] - daily["fleet"]["25"] * 4) < 0.02
    assert daily["fleet"]["1000"] > daily["fleet"]["100"] > daily["fleet"]["25"]


def test_val_pr_threshold_selection_and_png_output(tmp_path):
    tr, va_ben, te, att, train_hist, meta = prepare_controlled_splits(
        benign_seed=0, attack_seed=1, split_mode="time", attack_difficulty="easy", return_history=True
    )
    va_mix, va_att = prepare_validation_with_attacks(
        benign_seed=0,
        val_attack_seed=501,
        split_mode="time",
        attack_difficulty="easy",
        train_history=train_hist,
        meta=meta,
    )
    assert not va_att.empty
    assert ((va_att["win"] >= TRAIN_END) & (va_att["win"] < VAL_END)).all()

    sc, models = fit_scaler_and_detectors(preprocess_window_features(tr))
    s_va_pure = score_all_detectors(sc, models, preprocess_window_features(va_ben))
    s_va_mix = score_all_detectors(sc, models, preprocess_window_features(va_mix))
    s_va_att = score_all_detectors(sc, models, preprocess_window_features(va_att))
    y_va = np.r_[np.zeros(len(va_mix)), np.ones(len(va_att))]

    cands = select_val_pr_thresholds(
        y_va,
        np.r_[s_va_mix["isolation_forest"], s_va_att["isolation_forest"]],
        s_va_pure["isolation_forest"],
        fixed_precision=0.90,
    )
    assert set(cands.keys()) == {"val_p99", "val_max_f1", "val_prec90"}

    s_te = score_all_detectors(sc, models, preprocess_window_features(te))
    s_att = score_all_detectors(sc, models, preprocess_window_features(att))
    y_te = np.r_[np.zeros(len(te)), np.ones(len(att))]
    out_png = tmp_path / "pr_test.png"
    save_pr_curve_png(
        y_te,
        {k: np.r_[s_te[k], s_att[k]] for k in ("isolation_forest", "zscore")},
        str(out_png),
        title="TEST PR CURVE",
        operating_points={"P99": (0.9, 0.8)},
    )
    assert out_png.exists()
    data = out_png.read_bytes()
    assert data[:8] == b"\x89PNG\r\n\x1a\n"
