"""Unit tests for Phase 5 XAI validation, unified OR explanation, mimicry, and error_ratio."""
import numpy as np

from backend.ml_engine.pipeline import FEATURES, gen_benign
from backend.ml_engine.trainer import (
    fit_scaler_and_detectors,
    prepare_controlled_splits,
    preprocess_window_features,
)
from scripts.experiments.phase5 import (
    _apply_error_variant,
    _extract_treepath_vector,
    explain_or_unified,
    explain_zscore_standardized,
    gen_attacks_full_mimicry,
)


def test_treepath_zscore_and_unified_or_attributions():
    tr, _, _, att = prepare_controlled_splits(
        benign_seed=0, attack_seed=1, split_mode="time", attack_difficulty="hard"
    )
    sc, models = fit_scaler_and_detectors(preprocess_window_features(tr))
    iso = models["isolation_forest"]

    x_raw = att[FEATURES].to_numpy(float)[0]
    x_log = preprocess_window_features(att.iloc[[0]])[0]
    z_row = sc.transform(x_log.reshape(1, -1))[0]

    tp = _extract_treepath_vector(iso, sc, x_raw, z_row)
    zs = explain_zscore_standardized(sc, x_log)
    assert tp.shape == (12,) and zs.shape == (12,)
    assert abs(tp.sum() - 1.0) < 1e-2
    assert abs(zs.sum() - 1.0) < 1e-6

    uni_if = explain_or_unified(True, False, tp, zs)
    uni_z = explain_or_unified(False, True, tp, zs)
    uni_both = explain_or_unified(True, True, tp, zs)
    assert np.allclose(uni_if, tp)
    assert np.allclose(uni_z, zs)
    assert abs(uni_both.sum() - 1.0) < 1e-2


def test_full_mimicry_matches_user_seen_services_ips_and_hours():
    raw_ben = gen_benign(days=21, users=25, seed=0)
    mimic = gen_attacks_full_mimicry(raw_ben, seed=8888)
    assert len(mimic) > 0
    pre = raw_ben[raw_ben["time"] < "2026-01-19T00:00:00Z"]
    for user, grp in mimic.groupby("principal"):
        u_ben = pre[pre["principal"] == user]
        assert set(grp["service"]).issubset(set(u_ben["service"]))
        assert set(grp["ip"]).issubset(set(u_ben["ip"]))
        assert set(grp["time"].dt.hour).issubset(set(u_ben["time"].dt.hour))


def test_error_ratio_variants_apply_cleanly():
    tr, _, _, _ = prepare_controlled_splits(
        benign_seed=0, attack_seed=1, split_mode="time", attack_difficulty="hard"
    )
    df_test = tr.head(5).copy()
    df_test["call_count"] = [1, 2, 5, 10, 4]
    df_test["error_ratio"] = [1.0, 0.5, 0.4, 0.2, 0.25]

    guarded = _apply_error_variant(df_test, "min_calls_guard_5")
    assert list(guarded["error_ratio"]) == [0.0, 0.0, 0.4, 0.2, 0.0]

    cnt_log = _apply_error_variant(df_test, "error_count_log")
    expected = np.log1p([1.0, 1.0, 2.0, 2.0, 1.0])
    assert np.allclose(cnt_log["error_ratio"].to_numpy(), expected)
