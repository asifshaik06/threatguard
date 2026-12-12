"""Unit tests for Phase 2 ML Engine and XAI:
- Streaming 5-minute rolling window feature aggregator
- Cold-start history management
- Multi-detector runtime inference with baseline_v1.joblib
- TreeSHAP decision tree feature attribution
"""
from datetime import datetime, timezone
import pandas as pd
import pytest
import numpy as np

from backend.ml_engine.detector import RuntimeDetector
from backend.ml_engine.pipeline import COLS, FEATURES, windows
from backend.ml_engine.window_aggregator import StreamingWindowAggregator
from backend.ml_engine.xai import (
    explain_ensemble_sample,
    explain_isolation_forest_sample,
    explain_zscore_sample,
)


def test_streaming_window_aggregator_features():
    agg = StreamingWindowAggregator(window_minutes=5)
    t0 = datetime(2026, 11, 14, 10, 0, 0, tzinfo=timezone.utc)

    # Ingest 5 benign S3 read events
    for i in range(5):
        features, rolled = agg.add_event(
            principal="user-dev",
            event_name="GetObject",
            service="s3",
            event_time=t0,
            source_ip="10.0.0.5",
            error=False,
        )

    assert features["call_count"] == 5.0
    assert features["enumeration_ratio"] == 1.0  # GetObject is in READ
    assert features["error_ratio"] == 0.0
    assert features["unique_services"] == 1.0
    assert features["sensitive_count"] == 0.0


def test_streaming_window_sensitive_and_errors():
    """Verify min_calls_guard_5 suppresses noisy error_ratio below 5 calls and matches windows()."""
    agg = StreamingWindowAggregator(window_minutes=5)
    t0 = datetime(2026, 11, 14, 10, 0, 0, tzinfo=timezone.utc)

    # Ingest 3 IAM sensitive changes with 2 errors (< 5 calls -> error_ratio must stay 0.0)
    agg.add_event("attacker", "CreateUser", "iam", event_time=t0, source_ip="10.0.0.1", error=True)
    agg.add_event("attacker", "AttachUserPolicy", "iam", event_time=t0, source_ip="10.0.0.1", error=False)
    agg.add_event("attacker", "CreateAccessKey", "iam", event_time=t0, source_ip="10.0.0.1", error=True)

    feat_3 = agg.get_current_features("attacker")
    assert feat_3["call_count"] == 3.0
    assert feat_3["sensitive_count"] == 3.0
    assert feat_3["iam_change_count"] == 3.0
    assert feat_3["error_ratio"] == 0.0

    # Reaching >= 5 calls activates error_ratio = 2 / 5 = 0.40
    agg.add_event("attacker", "GetUser", "iam", event_time=t0, source_ip="10.0.0.1", error=False)
    agg.add_event("attacker", "ListUsers", "iam", event_time=t0, source_ip="10.0.0.1", error=False)
    feat_5 = agg.get_current_features("attacker")
    assert feat_5["call_count"] == 5.0
    assert round(feat_5["error_ratio"], 2) == 0.40

    # Batch aggregator pipeline.windows() must match StreamingWindowAggregator identically
    raw_df = pd.DataFrame(
        [
            (t0, "attacker", "CreateUser", "iam", "10.0.0.1", 1, "test", 1),
            (t0, "attacker", "AttachUserPolicy", "iam", "10.0.0.1", 0, "test", 1),
            (t0, "attacker", "CreateAccessKey", "iam", "10.0.0.1", 1, "test", 1),
            (t0, "attacker", "GetUser", "iam", "10.0.0.1", 0, "test", 1),
            (t0, "attacker", "ListUsers", "iam", "10.0.0.1", 0, "test", 1),
        ],
        columns=COLS,
    )
    w_df = windows(raw_df)
    assert round(float(w_df.iloc[0]["error_ratio"]), 2) == 0.40


def test_streaming_window_cold_start_neutrality():
    """Verify that during cold start (< 3 previous windows), history features
    remain neutral (call_velocity=1.0, first_service_ratio=0.0)."""
    agg = StreamingWindowAggregator(window_minutes=5)

    # Window 1
    t1 = datetime(2026, 11, 14, 10, 0, 0, tzinfo=timezone.utc)
    feat1, _ = agg.add_event("newbie", "DescribeInstances", "ec2", event_time=t1)
    assert feat1["call_velocity"] == 1.0
    assert feat1["first_service_ratio"] == 0.0

    # Window 2 (10 minutes later)
    t2 = datetime(2026, 11, 14, 10, 10, 0, tzinfo=timezone.utc)
    feat2, rolled = agg.add_event("newbie", "GetObject", "s3", event_time=t2)
    assert rolled is True
    assert feat2["call_velocity"] == 1.0  # Still cold start (only 1 previous window)

    # Window 3 (20 minutes later)
    t3 = datetime(2026, 11, 14, 10, 20, 0, tzinfo=timezone.utc)
    agg.add_event("newbie", "GetObject", "s3", event_time=t3)

    # Window 4 (30 minutes later) -> Warm!
    t4 = datetime(2026, 11, 14, 10, 30, 0, tzinfo=timezone.utc)
    for _ in range(10):
        feat4, _ = agg.add_event("newbie", "PutObject", "s3", event_time=t4)

    # Now warm features activate
    assert feat4["call_velocity"] > 1.0


def test_runtime_detector_inference():
    detector = RuntimeDetector()

    # Benign-looking feature vector
    benign_feat = {
        "call_count": 3.0,
        "call_velocity": 1.0,
        "error_ratio": 0.0,
        "unique_services": 1.0,
        "unique_events": 2.0,
        "enumeration_ratio": 0.3,
        "sensitive_count": 0.0,
        "iam_change_count": 0.0,
        "first_service_ratio": 0.0,
        "first_ip": 0.0,
        "off_hours": 0.0,
        "event_entropy": 0.5,
    }
    benign_res = detector.score_window(benign_feat)
    assert "isolation_forest" in benign_res["scores"]
    assert "zscore" in benign_res["scores"]
    assert "or_ensemble" in benign_res["scores"]
    assert benign_res["is_anomaly"] is False

    # Extreme attack feature vector (high velocity, new IP, off hours, sensitive calls, high errors)
    attack_feat = {
        "call_count": 150.0,
        "call_velocity": 25.0,
        "error_ratio": 0.8,
        "unique_services": 5.0,
        "unique_events": 12.0,
        "enumeration_ratio": 0.9,
        "sensitive_count": 8.0,
        "iam_change_count": 5.0,
        "first_service_ratio": 0.8,
        "first_ip": 1.0,
        "off_hours": 1.0,
        "event_entropy": 2.8,
    }
    attack_res = detector.score_window(attack_feat)
    assert attack_res["is_anomaly"] is True
    assert attack_res["triggered_by"] == "both"
    assert len(attack_res["explanations"]) > 0


def test_treeshap_feature_attribution():
    detector = RuntimeDetector()
    iso_model = detector.models["isolation_forest"]
    scaler = detector.scaler

    x_raw = np.array([[120.0, 15.0, 0.6, 4.0, 8.0, 0.9, 6.0, 4.0, 0.5, 1.0, 1.0, 2.5]])
    x_log = x_raw.copy()
    for idx, f in enumerate(detector.features):
        if f in detector.log_features:
            x_log[0, idx] = np.log1p(x_log[0, idx])
    x_scaled = scaler.transform(x_log)

    explanations = explain_isolation_forest_sample(
        iso_model, scaler, x_raw, x_scaled, detector.features, top_k=5
    )

    assert len(explanations) == 5
    weights_sum = sum(e[1] for e in explanations)
    assert weights_sum > 0.0
    for desc, weight in explanations:
        assert isinstance(desc, str)
        assert weight >= 0.0


def test_explain_zscore_sample_uses_log1p_space():
    """Regression test: explain_zscore_sample must standardize log1p(x), not raw x."""
    class _DummyScaler:
        mean_ = np.zeros(len(FEATURES), dtype=float)
        var_ = np.ones(len(FEATURES), dtype=float)

    scaler = _DummyScaler()
    scaler.mean_[0] = float(np.log1p(100.0))  # call_count expected around log1p(100)
    scaler.var_[2] = 0.01  # error_ratio floored std = 0.1

    x_raw = np.zeros((1, len(FEATURES)), dtype=float)
    x_raw[0, 0] = 100.0  # log1p(100) matches mean_[0] -> z[0] == 0.0
    x_raw[0, 2] = 0.8    # raw z[2] = 0.8 / 0.1 = 8.0 -> MUST dominate!

    res = explain_zscore_sample(scaler, x_raw, FEATURES, top_k=3)
    top_label, top_weight = res[0]
    assert top_label.startswith("High Error Ratio:"), f"Old raw-space bug would pick API Call Burst: got {res}"
    assert top_weight > 0.9


def test_detector_mode_switching_and_ensemble_triggers(monkeypatch):
    """Verify DETECTOR_MODE switching and isolation_forest / zscore / both trigger paths."""
    det = RuntimeDetector()
    assert det.detector_mode == "ensemble"
    assert det.active_threshold == 1.0

    # Environment-based switching works dynamically
    monkeypatch.setenv("DETECTOR_MODE", "isolation_forest")
    assert det.detector_mode == "isolation_forest"
    assert det.active_threshold < 1.0

    monkeypatch.setenv("DETECTOR_MODE", "ensemble")
    assert det.detector_mode == "ensemble"

    with pytest.raises(ValueError):
        RuntimeDetector(detector_mode="invalid_mode")

    # Build controlled ensemble scenarios using fixed detector thresholds
    class _MockModel:
        def __init__(self, neg_score: float):
            self._neg_score = neg_score
            self.estimators_ = det.models["isolation_forest"].estimators_

        def score_samples(self, X):
            return np.full(len(X), -self._neg_score, dtype=float)

    det_custom = RuntimeDetector()
    det_custom.thresholds = {"isolation_forest": 0.60, "zscore": 2.60}
    det_custom.ensemble_thresholds = {"isolation_forest": 0.62, "zscore": 5.0}

    # 1. Z-score only trigger (IF below 0.62, Z-score above 5.0)
    det_custom.models = {"isolation_forest": _MockModel(0.50)}
    high_z_feat = {f: 0.0 for f in FEATURES}
    high_z_feat.update({"call_count": 20.0, "iam_change_count": 5.0, "sensitive_count": 5.0})
    r_z = det_custom.score_window(high_z_feat)
    assert r_z["is_anomaly"] is True
    assert r_z["triggered_by"] == "zscore"
    assert r_z["explanation_method"] == "zscore_standardized"

    # In isolation_forest mode, a Z-score-only spike does NOT trigger
    det_if_only = RuntimeDetector(detector_mode="isolation_forest")
    det_if_only.thresholds = det_custom.thresholds
    det_if_only.ensemble_thresholds = det_custom.ensemble_thresholds
    det_if_only.models = {"isolation_forest": _MockModel(0.50)}
    assert det_if_only.score_window(high_z_feat)["is_anomaly"] is False

    # 2. Isolation Forest only trigger (IF above 0.62, Z-score below 5.0)
    det_custom.ensemble_thresholds = {"isolation_forest": 0.62, "zscore": 50.0}
    det_custom.models = {"isolation_forest": _MockModel(0.75)}
    r_if = det_custom.score_window({f: 0.0 for f in FEATURES})
    assert r_if["is_anomaly"] is True
    assert r_if["triggered_by"] == "isolation_forest"
    assert r_if["explanation_method"] == "tree_path"

    # 3. Unified explanation combines both when both trigger
    det_custom.ensemble_thresholds = {"isolation_forest": 0.62, "zscore": 1.0}
    r_both = det_custom.score_window(high_z_feat)
    assert r_both["is_anomaly"] is True
    assert r_both["triggered_by"] == "both"
    assert r_both["explanation_method"] == "unified_tree_path_and_zscore"
    assert len(r_both["explanations"]) == 5
