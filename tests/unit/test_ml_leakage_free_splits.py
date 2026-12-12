"""Unit tests verifying leakage-free ML splits, history isolation, and hard attacks."""
import numpy as np
import pandas as pd
import pytest

from backend.ml_engine.pipeline import (
    FEATURES,
    clone_history,
    gen_attacks,
    gen_benign,
    windows,
)
from backend.ml_engine.trainer import (
    TRAIN_END,
    VAL_END,
    calibrate_thresholds,
    evaluate_controlled_benchmark,
    fit_scaler_and_detectors,
    prepare_controlled_splits,
    preprocess_window_features,
)


@pytest.mark.parametrize("seed", [0, 1, 2])
@pytest.mark.parametrize("difficulty", ["easy", "hard"])
def test_identity_split_has_disjoint_users_and_mixed_test(seed, difficulty):
    """(a) No identity appears in more than one split in identity mode, and test has both benign and attacked users."""
    tr, va, te, att, _, meta = prepare_controlled_splits(
        benign_seed=seed,
        attack_seed=seed + 1000,
        split_mode="identity",
        attack_difficulty=difficulty,
        return_history=True,
    )
    tr_users = set(tr["principal"])
    va_users = set(va["principal"])
    te_ben_users = set(te["principal"])
    te_att_users = set(att["principal"])
    te_all_users = te_ben_users | te_att_users

    assert tr_users and va_users and te_ben_users and te_att_users
    assert tr_users.isdisjoint(va_users)
    assert tr_users.isdisjoint(te_all_users)
    assert va_users.isdisjoint(te_all_users)

    # Test set must include at least one purely benign held-out user alongside attacked users.
    purely_benign_test_users = te_ben_users - te_att_users
    assert len(purely_benign_test_users) >= 1
    assert set(meta["benign_only_test_users"]) <= te_ben_users
    assert te_att_users <= set(meta["attacked_test_users"])


@pytest.mark.parametrize("seed", [0, 1, 2])
@pytest.mark.parametrize("difficulty", ["easy", "hard"])
def test_time_split_respects_strict_temporal_boundaries(seed, difficulty):
    """(b) No window timestamp crosses TRAIN_END or VAL_END split boundaries in time mode."""
    tr, va, te, att = prepare_controlled_splits(
        benign_seed=seed,
        attack_seed=seed + 1000,
        split_mode="time",
        attack_difficulty=difficulty,
    )
    assert not tr.empty and not va.empty and not te.empty and not att.empty
    assert (tr["win"] < TRAIN_END).all()
    assert ((va["win"] >= TRAIN_END) & (va["win"] < VAL_END)).all()
    assert (te["win"] >= VAL_END).all()
    assert (att["win"] >= VAL_END).all()

    # Window timestamps across splits must be strictly disjoint.
    tr_wins = set(tr["win"])
    va_wins = set(va["win"])
    te_wins = set(te["win"])
    assert tr_wins.isdisjoint(va_wins)
    assert tr_wins.isdisjoint(te_wins)
    assert va_wins.isdisjoint(te_wins)


def test_val_and_test_scoring_never_mutates_train_history():
    """(c) Scoring val/test with frozen or copied history never alters train-derived history."""
    raw_ben = gen_benign(days=21, users=25, seed=0)
    raw_att = gen_attacks(seed=1, days=21, difficulty="easy")

    raw_tr = raw_ben[raw_ben["time"] < TRAIN_END].sort_values("time")
    raw_va = raw_ben[(raw_ben["time"] >= TRAIN_END) & (raw_ben["time"] < VAL_END)].sort_values("time")
    raw_te = pd.concat([raw_ben[raw_ben["time"] >= VAL_END], raw_att]).sort_values("time")

    _, train_hist = windows(raw_tr, update_on_attack=False, return_history=True)
    snapshot = clone_history(train_hist)

    # Run validation and test using freeze_history=True.
    windows(raw_va, initial_history=train_hist, freeze_history=True, update_on_attack=False)
    windows(raw_te, initial_history=train_hist, freeze_history=True, update_on_attack=False)
    assert train_hist == snapshot

    # Even with freeze_history=False, windows() must copy initial_history rather than mutating caller state.
    windows(raw_va, initial_history=train_hist, freeze_history=False, update_on_attack=False)
    assert train_hist == snapshot


@pytest.mark.parametrize("split_mode", ["time", "identity"])
@pytest.mark.parametrize("difficulty", ["easy", "hard"])
def test_attack_windows_do_not_contaminate_later_benign_history(split_mode, difficulty):
    """(d) Attack windows never alter causal history used to score later benign windows."""
    _, _, te_with_att, att = prepare_controlled_splits(
        benign_seed=0,
        attack_seed=1,
        split_mode=split_mode,
        attack_difficulty=difficulty,
    )

    # Reconstruct the identical test benign stream WITHOUT any attack events.
    raw_ben = gen_benign(days=21, users=25, seed=0)
    _, _, _, _, train_hist, meta = prepare_controlled_splits(
        benign_seed=0,
        attack_seed=1,
        split_mode=split_mode,
        attack_difficulty=difficulty,
        return_history=True,
    )
    if split_mode == "time":
        raw_te_only = raw_ben[raw_ben["time"] >= VAL_END].sort_values("time")
    else:
        raw_te_only = raw_ben[raw_ben["principal"].isin(meta["test_users"])].sort_values("time")

    # Exclude any bucket where an attack event happened to land in the exact same (principal, win) bucket
    # BEFORE calling windows() on the benign-only reference, so both runs process the exact same benign buckets.
    att_keys = set(zip(att["principal"], att["win"]))
    raw_te_clean = raw_te_only[
        [(p, w) not in att_keys for p, w in zip(raw_te_only["principal"], raw_te_only["time"].dt.floor("5min"))]
    ].sort_values("time")

    if split_mode == "time":
        te_no_att_clean = windows(
            raw_te_clean,
            initial_history=train_hist,
            freeze_history=True,
            update_on_attack=False,
        )
    else:
        te_no_att_clean = windows(
            raw_te_clean,
            initial_history=None,
            freeze_history=False,
            update_on_attack=False,
        )

    te_no_att_clean = te_no_att_clean.sort_values(["principal", "win"]).reset_index(drop=True)
    te_with_att_clean = te_with_att.sort_values(["principal", "win"]).reset_index(drop=True)

    assert len(te_no_att_clean) == len(te_with_att_clean)
    pd.testing.assert_frame_equal(
        te_with_att_clean[["principal", "win"] + FEATURES],
        te_no_att_clean[["principal", "win"] + FEATURES],
    )


def test_hard_synthetic_mode_varies_hours_ips_and_call_rates():
    """Hard synthetic mode includes business hours, known benign IPs, and lower call rates."""
    raw_ben = gen_benign(days=21, users=25, seed=0)
    known_ips = dict(zip(raw_ben["principal"], raw_ben["ip"]))

    easy_att = gen_attacks(seed=1, days=21, difficulty="easy", known_ips=known_ips)
    hard_att = gen_attacks(seed=1, days=21, difficulty="hard", known_ips=known_ips)

    assert set(easy_att["time"].dt.hour.unique()) == {3}
    hard_hours = set(hard_att["time"].dt.hour.unique())
    assert any(8 <= h < 18 for h in hard_hours)

    # Hard mode reuses at least some known 10.0.x.y benign IPs alongside external IPs.
    assert any(str(ip).startswith("10.0.") for ip in hard_att["ip"].unique())
    assert any(str(ip).startswith("203.0.113.") for ip in hard_att["ip"].unique())

    # Hard mode generates substantially fewer total calls than easy burst mode.
    assert len(hard_att) < len(easy_att)


def test_post_attack_tagging_and_filtered_metrics():
    """Controlled evaluation reports metrics both with and without post-attack benign windows."""
    tr, va, te, att = prepare_controlled_splits(
        benign_seed=0,
        attack_seed=1,
        split_mode="time",
        attack_difficulty="easy",
    )
    assert "post_attack" in te.columns
    assert int(te["post_attack"].sum()) > 0

    sc, models = fit_scaler_and_detectors(preprocess_window_features(tr))
    thr = calibrate_thresholds(sc, models, preprocess_window_features(va))
    res = evaluate_controlled_benchmark(te, att, sc, models, thr)

    for key in thr:
        assert "controlled" in res[key]
        assert "controlled_excluding_post_attack" in res[key]
        assert res[key]["controlled"]["post_attack_benign_windows"] == int(te["post_attack"].sum())
        assert (
            res[key]["controlled_excluding_post_attack"]["benign_windows"]
            == len(te) - int(te["post_attack"].sum())
        )
