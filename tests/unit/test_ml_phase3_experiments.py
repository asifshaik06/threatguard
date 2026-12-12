"""Unit tests for Phase 3 experimental baselines, IF diagnostics, mixed val, and hard-v2."""
import numpy as np
import pytest

from backend.ml_engine.pipeline import gen_benign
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
from scripts.experiments.baselines import (
    OrIFZEnsemble,
    PerIdentityIsolationForest,
    RankAvgIFZEnsemble,
    RuleBaseline,
    audit_feature_sparsity,
    fit_random_forest_upper_bound,
    prepare_disjoint_train_attacks,
    prepare_mixed_validation,
)
from scripts.experiments.hard_v2 import gen_attacks_hard_v2


def test_rule_baseline_fits_cutoff_on_validation_only():
    tr, va_ben, te, att, train_hist, meta = prepare_controlled_splits(
        benign_seed=0, attack_seed=1, split_mode="time", attack_difficulty="hard", return_history=True
    )
    va_mix, va_att = prepare_validation_with_attacks(
        0, 501, split_mode="time", attack_difficulty="hard", train_history=train_hist, meta=meta
    )
    rule = RuleBaseline()
    cutoff = rule.fit_cutoff_on_val(va_mix, va_att)
    assert 0.0 < cutoff <= 1.01
    scores_att = rule.score_raw(att)
    assert len(scores_att) == len(att)
    # Any window with iam_change_count > 0 or sensitive_count > 0 must exceed error_cutoff.
    rule_hits = (att["iam_change_count"] > 0) | (att["sensitive_count"] > 0)
    if rule_hits.any():
        assert (scores_att[rule_hits] > cutoff).all()


@pytest.mark.parametrize("split_mode", ["time", "identity"])
def test_random_forest_training_attacks_disjoint_from_val_and_test(split_mode):
    tr, va_ben, te, att, train_hist, meta = prepare_controlled_splits(
        benign_seed=0, attack_seed=1, split_mode=split_mode, attack_difficulty="hard", return_history=True
    )
    tr_att = prepare_disjoint_train_attacks(
        benign_seed=0,
        split_mode=split_mode,
        attack_difficulty="hard",
        train_users=meta.get("train_users"),
    )
    assert not tr_att.empty
    if split_mode == "time":
        assert (tr_att["win"] < TRAIN_END).all()
    else:
        assert set(tr_att["principal"]).isdisjoint(set(va_ben["principal"]))
        assert set(tr_att["principal"]).isdisjoint(set(te["principal"]))

    rf = fit_random_forest_upper_bound(tr, tr_att, seed=0)
    probs = rf.predict_proba(preprocess_window_features(att))[:, 1]
    assert probs.shape == (len(att),)
    assert (probs >= 0.0).all() and (probs <= 1.0).all()


def test_feature_sparsity_per_id_if_and_ensembles():
    tr, va_ben, _, _, train_hist, meta = prepare_controlled_splits(
        benign_seed=0, attack_seed=1, split_mode="time", attack_difficulty="hard", return_history=True
    )
    sparsity = audit_feature_sparsity(tr)
    assert len(sparsity) == 12
    const_feats = {r["feature"] for r in sparsity if r["is_constant"]}
    assert {"sensitive_count", "iam_change_count", "first_ip"}.issubset(const_feats)

    va_mix, va_att = prepare_validation_with_attacks(
        0, 501, split_mode="time", attack_difficulty="hard", train_history=train_hist, meta=meta
    )
    pid_if = PerIdentityIsolationForest().fit(tr)
    s_b = pid_if.score(va_mix)
    s_a = pid_if.score(va_att)
    assert len(s_b) == len(va_mix) and len(s_a) == len(va_att)

    sc, models = fit_scaler_and_detectors(preprocess_window_features(tr))
    s_pure = score_all_detectors(sc, models, preprocess_window_features(va_ben))
    thr_995 = calibrate_thresholds(sc, models, preprocess_window_features(va_ben), quantile=0.995)

    rank_ens = RankAvgIFZEnsemble().fit_reference(s_pure["isolation_forest"], s_pure["zscore"])
    r_att = rank_ens.score(
        score_all_detectors(sc, models, preprocess_window_features(va_att))["isolation_forest"],
        score_all_detectors(sc, models, preprocess_window_features(va_att))["zscore"],
    )
    assert (r_att >= 0.0).all() and (r_att <= 1.0).all()

    or_ens = OrIFZEnsemble(thr_995["isolation_forest"], thr_995["zscore"])
    o_att = or_ens.score(
        score_all_detectors(sc, models, preprocess_window_features(va_att))["isolation_forest"],
        score_all_detectors(sc, models, preprocess_window_features(va_att))["zscore"],
    )
    assert (o_att >= 0.0).all()


@pytest.mark.parametrize("split_mode", ["time", "identity"])
def test_mixed_validation_and_hard_v2_generator(split_mode):
    tr, va_ben, _, att, train_hist, meta = prepare_controlled_splits(
        benign_seed=0, attack_seed=1, split_mode=split_mode, attack_difficulty="hard", return_history=True
    )
    vb, va = prepare_mixed_validation(
        0, 501, split_mode=split_mode, train_history=train_hist, meta=meta
    )
    assert not vb.empty and not va.empty
    if split_mode == "time":
        assert ((va["win"] >= TRAIN_END) & (va["win"] < VAL_END)).all()
    else:
        assert set(va["principal"]).issubset(set(meta["val_users"]))
        assert set(va["principal"]).isdisjoint(set(meta["test_users"]))

    raw_ben = gen_benign(days=21, users=25, seed=0)
    known_ips = dict(zip(raw_ben["principal"], raw_ben["ip"]))
    hv2 = gen_attacks_hard_v2(seed=9999, days=21, users=25, min_day=14, known_ips=known_ips)
    assert set(hv2["time"].dt.hour.unique()).issubset({6, 7, 12, 13, 17, 18, 19})
    assert any(str(ip).startswith("198.51.100.") for ip in hv2["ip"].unique())
    assert any("secret_harvest" in s for s in hv2["source"].unique())
