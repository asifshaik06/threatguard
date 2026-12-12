"""
File: backend/ml_engine/detector.py

Purpose:
Loads the trained `models/baseline_v1.joblib` artifact and performs live anomaly
scoring across Isolation Forest, Z-score, One-Class SVM, and Local Outlier Factor
with Explainable AI (XAI) feature attribution.

Why this file is used:
Separates ML model loading, log1p preprocessing, StandardScaler normalization,
calibrated threshold comparison (tau ~ 0.610), and XAI attribution into one reusable
runtime class so Flask endpoints and streaming pipelines get identical scores.

Project module:
Machine Learning & Behavioral Feature Engineering Engine (`backend.ml_engine`)

Interactions with other modules:
- `models/baseline_v1.joblib`: Trained model bundle saved by `scripts/train_eval.py`.
- `backend/ml_engine/pipeline.py`: Supplies the ordered 12 `FEATURES` list.
- `backend/ml_engine/xai.py`: Computes `explain_isolation_forest_sample` when anomalous.
- `app.py`, `backend/telemetry.py`, `backend/ingestion/stream.py`, `backend/soc/store.py`:
  Call `detector.score_window(features)` for live scoring and alert generation.
"""

# Standard library imports for logging, filesystem checks, and typing annotations.
import logging
import os
from typing import Any, Dict, List, Optional

# Third-party imports: joblib loads the trusted serialized scikit-learn bundle; numpy performs vector math.
import joblib
import numpy as np

# Internal feature order, shared log-feature list, trainer defaults, and unified XAI.
from backend.ml_engine.pipeline import FEATURES, LOG_FEATURES
from backend.ml_engine.trainer import (
    DEFAULT_DETECTOR_MODE,
    DEFAULT_MODEL_PATH,
    DETECTOR_MODES,
    ZSCORE_VARIANCE_FLOOR,
)
from backend.ml_engine.xai import explain_ensemble_sample

logger = logging.getLogger("threatguard.detector")


def _normalize_detector_mode(raw_mode: str) -> str:
    """Validate and normalize DETECTOR_MODE (`ensemble` | `isolation_forest`)."""
    mode = (raw_mode or DEFAULT_DETECTOR_MODE).strip().lower()
    if mode not in DETECTOR_MODES:
        raise ValueError(
            f"Unsupported DETECTOR_MODE '{raw_mode}'. Expected one of {DETECTOR_MODES}."
        )
    return mode


class RuntimeDetector:
    """
    Multi-detector anomaly inference engine supporting OR ensemble (IF + Z-score)
    and standalone Isolation Forest modes backed by `models/baseline_v2.joblib`.

    Security note on deserialization:
    `joblib.load()` uses Python pickle internally and should only ever load trusted
    model files generated within this repository (`scripts/train_eval.py`).
    """

    def __init__(
        self,
        model_path: Optional[str] = None,
        detector_mode: Optional[str] = None,
    ) -> None:
        """
        Initialize detector attributes and load serialized scaler, models, and thresholds.

        Args:
            model_path: Path to the Joblib model bundle (default: `models/baseline_v2.joblib`).
            detector_mode: Optional explicit mode (`ensemble` | `isolation_forest`). If None,
                reads `DETECTOR_MODE` env var dynamically (default: `ensemble`).
        """
        self.model_path: str = (
            model_path or os.getenv("THREATGUARD_MODEL_PATH") or DEFAULT_MODEL_PATH
        )
        self._configured_mode: Optional[str] = (
            _normalize_detector_mode(detector_mode)
            if detector_mode is not None
            else None
        )
        self.scaler: Any = None
        self.models: Dict[str, Any] = {}
        self.thresholds: Dict[str, float] = {}
        self.ensemble_thresholds: Dict[str, float] = {}
        self.zscore_stats: Dict[str, Any] = {}
        self.metadata: Dict[str, Any] = {}
        self.features: List[str] = FEATURES
        self.log_features: List[str] = LOG_FEATURES
        self._load_model()

    @property
    def detector_mode(self) -> str:
        """Active runtime detection mode (`ensemble` | `isolation_forest`)."""
        if self._configured_mode is not None:
            return self._configured_mode
        return _normalize_detector_mode(os.getenv("DETECTOR_MODE", DEFAULT_DETECTOR_MODE))

    @property
    def active_threshold(self) -> float:
        """Decision threshold matching the active `score` scale (`1.0` for OR ensemble)."""
        if self.detector_mode == "ensemble":
            return 1.0
        return float(self.thresholds.get("isolation_forest", 0.610))

    def _load_model(self) -> None:
        """Load the trained Joblib bundle or initialize a lightweight fallback for isolated tests."""
        if os.path.exists(self.model_path):
            try:
                card = joblib.load(self.model_path)
                self.scaler = card.get("scaler")
                self.models = card.get("models", {})
                self.thresholds = card.get("thresholds", {})
                self.ensemble_thresholds = card.get("ensemble_thresholds") or {}
                self.zscore_stats = card.get("zscore_stats") or {}
                self.metadata = card.get("metadata") or {}
                self.features = card.get("features", FEATURES)
                self.log_features = card.get("log_features", LOG_FEATURES)
                logger.info(
                    "Loaded runtime detector from %s with %d models (mode=%s)",
                    self.model_path,
                    len(self.models),
                    self.detector_mode,
                )
                return
            except Exception as exc:
                logger.warning(
                    "Error loading %s: %s. Using fallback initialization.",
                    self.model_path,
                    exc,
                )

        # Fallback initialization when no trained artifact is present (e.g., isolated unit test path).
        from sklearn.ensemble import IsolationForest
        from sklearn.preprocessing import StandardScaler

        rng = np.random.default_rng(0)
        X_dummy = rng.uniform(0.1, 5.0, (100, len(self.features)))
        self.scaler = StandardScaler().fit(X_dummy)
        self.models = {
            "isolation_forest": IsolationForest(
                n_estimators=50,
                random_state=0,
            ).fit(X_dummy),
        }
        self.thresholds = {
            "isolation_forest": 0.5,
            "zscore": 3.0,
        }
        self.ensemble_thresholds = {
            "isolation_forest": 0.5,
            "zscore": 3.0,
        }

    def score_window(self, features_dict: Dict[str, float]) -> Dict[str, Any]:
        """
        Score one 12-feature window dictionary across anomaly detectors and return unified XAI.

        In `ensemble` mode (default), flags anomaly when EITHER Isolation Forest OR Z-score
        exceeds its 99.5th-percentile benign validation threshold (`or_ensemble > 1.0`).
        In `isolation_forest` mode, flags anomaly when `score_if > thresholds["isolation_forest"]`.
        """
        # 1. Assemble raw feature vector in exact training column order.
        x_raw = np.array(
            [[features_dict.get(f, 0.0) for f in self.features]],
            dtype=float,
        )

        # 2. Apply log1p transform to designated count/velocity features.
        x_log = x_raw.copy()
        for idx, f in enumerate(self.features):
            if f in self.log_features:
                x_log[0, idx] = np.log1p(max(0.0, x_log[0, idx]))

        # 3. Standardize using the benign-fitted StandardScaler.
        x_scaled = self.scaler.transform(x_log)

        # 4. Compute detector scores (negated so higher values always mean more anomalous).
        iso_model = self.models.get("isolation_forest")
        score_if = float(-iso_model.score_samples(x_scaled)[0]) if iso_model else 0.0

        # Z-score detector uses a 0.1 standard-deviation floor to avoid division by ~0 on sparse features.
        var_floor = np.maximum(np.sqrt(self.scaler.var_), ZSCORE_VARIANCE_FLOOR)
        z_scores = np.abs((x_log[0] - self.scaler.mean_) / var_floor)
        score_z = float(z_scores.max())

        ocsvm_model = self.models.get("ocsvm")
        score_ocsvm = (
            float(-ocsvm_model.score_samples(x_scaled)[0]) if ocsvm_model else 0.0
        )

        lof_model = self.models.get("lof")
        score_lof = float(-lof_model.score_samples(x_scaled)[0]) if lof_model else 0.0

        thr_if_single = float(self.thresholds.get("isolation_forest", 0.610))
        thr_z_single = float(self.thresholds.get("zscore", 4.4))
        thr_if_ens = float(self.ensemble_thresholds.get("isolation_forest", thr_if_single))
        thr_z_ens = float(self.ensemble_thresholds.get("zscore", thr_z_single))

        score_or = max(
            score_if / max(thr_if_ens, 1e-9),
            score_z / max(thr_z_ens, 1e-9),
        )

        # 5. Evaluate active triggering policy (`ensemble` | `isolation_forest`).
        mode = self.detector_mode
        if mode == "ensemble":
            if_triggered = bool(score_if > thr_if_ens)
            z_triggered = bool(score_z > thr_z_ens)
            is_anomaly = bool(if_triggered or z_triggered)
            primary_score_raw = score_or
            active_threshold = 1.0
        else:
            if_triggered = bool(score_if > thr_if_single)
            z_triggered = False
            is_anomaly = if_triggered
            primary_score_raw = score_if
            active_threshold = thr_if_single

        if if_triggered and z_triggered:
            triggered_by: Optional[str] = "both"
        elif if_triggered:
            triggered_by = "isolation_forest"
        elif z_triggered:
            triggered_by = "zscore"
        else:
            triggered_by = None

        threshold_rounded = round(active_threshold, 4)
        primary_score = round(primary_score_raw, 4)
        if is_anomaly and primary_score <= threshold_rounded:
            # Guard against 4-decimal rounding pulling a valid trigger <= threshold.
            primary_score = round(threshold_rounded + 0.0001, 4)

        # 6. Compute unified explanation aligned with the triggering detector(s).
        explanations: List[List[Any]] = []
        explanation_method: Optional[str] = None
        if is_anomaly:
            explanations, explanation_method = explain_ensemble_sample(
                iso_model,
                self.scaler,
                x_raw,
                x_scaled,
                triggered_by=triggered_by,
                feature_names=self.features,
                top_k=5,
                log_features=self.log_features,
                x_log=x_log[0],
            )

        return {
            "is_anomaly": is_anomaly,
            "detector_mode": mode,
            "triggered_by": triggered_by,
            "if_triggered": if_triggered,
            "z_triggered": z_triggered,
            "score": primary_score,
            "threshold": threshold_rounded,
            "scores": {
                "isolation_forest": round(score_if, 4),
                "zscore": round(score_z, 4),
                "ocsvm": round(score_ocsvm, 4),
                "lof": round(score_lof, 4),
                "or_ensemble": round(score_or, 4),
            },
            "thresholds": {
                "isolation_forest": round(thr_if_single, 4),
                "zscore": round(thr_z_single, 4),
                "ensemble_isolation_forest": round(thr_if_ens, 4),
                "ensemble_zscore": round(thr_z_ens, 4),
                "or_ensemble": 1.0,
            },
            "explanation_method": explanation_method,
            "explanations": explanations,
            "features": features_dict,
        }
