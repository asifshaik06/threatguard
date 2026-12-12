"""Unit tests for Phase 4 ablation, window-size, hyperparameter, evasion, and XAI coverage."""
import numpy as np

from backend.ml_engine.pipeline import FEATURES, gen_benign
from backend.ml_engine.trainer import prepare_controlled_splits
from scripts.experiments.phase4 import (
    FEATURE_GROUPS,
    _fit_and_score_subset,
    gen_evasion_sweep_attacks,
    run_or_explanation_coverage,
    windows_custom_size,
)


def test_ablation_subset_refits_and_recalibrates_threshold():
    tr, va, te, att = prepare_controlled_splits(
        benign_seed=0, attack_seed=1, split_mode="time", attack_difficulty="hard"
    )
    full_te, full_att, full_thr, _ = _fit_and_score_subset(tr, va, te, att, FEATURES)
    sub_cols = [f for f in FEATURES if f not in FEATURE_GROUPS["group:novelty"]]
    sub_te, sub_att, sub_thr, _ = _fit_and_score_subset(tr, va, te, att, sub_cols)

    assert len(full_te["isolation_forest"]) == len(te)
    assert len(sub_att["isolation_forest"]) == len(att)
    # Threshold is freshly recalibrated on validation, not reused from full model.
    assert sub_thr["isolation_forest"] != full_thr["isolation_forest"]


def test_custom_window_sizes_and_scaling_variants():
    raw_ben = gen_benign(days=6, users=5, seed=0)
    w1 = windows_custom_size(raw_ben, window_minutes=1, update_on_attack=False)
    w5 = windows_custom_size(raw_ben, window_minutes=5, update_on_attack=False)
    w15 = windows_custom_size(raw_ben, window_minutes=15, update_on_attack=False)

    assert len(w1) >= len(w5) >= len(w15)
    assert all(col in w1.columns for col in FEATURES)

    tr, va, te, att = prepare_controlled_splits(
        benign_seed=0, attack_seed=1, split_mode="time", attack_difficulty="hard"
    )
    for sc_kind in ("standard_log1p", "robust_log1p", "raw_unscaled"):
        s_te, s_att, thr, _ = _fit_and_score_subset(
            tr, va, te, att, FEATURES, if_params={"n_estimators": 50, "max_samples": 64}, scaler_kind=sc_kind
        )
        assert not np.isnan(s_te["isolation_forest"]).any()
        assert thr["or_if_z_q995"] == 1.0


def test_evasion_sweep_generator_and_or_coverage():
    raw_ben = gen_benign(days=21, users=25, seed=0)
    known_ips = dict(zip(raw_ben["principal"], raw_ben["ip"]))
    full_att = gen_evasion_sweep_attacks(
        seed=3000, rate_scale=1.0, spread_windows=3, known_ips=known_ips
    )
    low_att = gen_evasion_sweep_attacks(
        seed=3000, rate_scale=0.1, spread_windows=6, known_ips=known_ips
    )
    assert len(low_att) < len(full_att)
    assert low_att["source"].nunique() == 16

    cov = run_or_explanation_coverage(seeds=2)
    for split_mode in ("time", "identity"):
        all_a = cov[split_mode]["all_or_alerts"]
        assert all_a["all_alerts"] == all_a["if_only"] + all_a["z_only"] + all_a["both"]
        assert 0.0 <= all_a["tree_xai_applicable_pct"] <= 1.0
