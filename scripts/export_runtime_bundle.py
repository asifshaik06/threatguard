"""Export a slim runtime-only model bundle (IF + Z-score only, dropping LOF & OCSVM)."""

import argparse
import os
import sys
from pathlib import Path
from typing import Any, Dict

import joblib

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from backend.ml_engine.trainer import DEFAULT_MODEL_PATH


def export_runtime_bundle(
    source_path: str = DEFAULT_MODEL_PATH,
    output_path: str = "models/runtime_v2.joblib",
) -> str:
    """Strip LOF and OneClassSVM from a full bundle, preserving IF + Z-score + thresholds."""
    bundle: Dict[str, Any] = joblib.load(source_path)
    full_models = bundle.get("models", {}) or {}
    runtime_models = {}
    if "isolation_forest" in full_models:
        runtime_models["isolation_forest"] = full_models["isolation_forest"]

    full_thresholds = bundle.get("thresholds", {}) or {}
    runtime_thresholds = {
        k: v for k, v in full_thresholds.items() if k in {"isolation_forest", "zscore"}
    }

    metadata = dict(bundle.get("metadata") or {})
    metadata["runtime_only"] = True
    metadata["stripped_models"] = sorted(set(full_models.keys()) - set(runtime_models.keys()))

    runtime_bundle = {
        "scaler": bundle.get("scaler"),
        "models": runtime_models,
        "thresholds": runtime_thresholds,
        "ensemble_thresholds": dict(bundle.get("ensemble_thresholds") or {}),
        "zscore_stats": dict(bundle.get("zscore_stats") or {}),
        "features": bundle.get("features"),
        "log_features": bundle.get("log_features"),
        "window": bundle.get("window", "5min"),
        "threshold_rule": bundle.get("threshold_rule", ""),
        "ensemble_threshold_rule": bundle.get("ensemble_threshold_rule", ""),
        "detector_modes": list(bundle.get("detector_modes") or ["ensemble", "isolation_forest"]),
        "default_detector_mode": bundle.get("default_detector_mode", "ensemble"),
        "metadata": metadata,
    }

    parent = os.path.dirname(output_path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    joblib.dump(runtime_bundle, output_path, compress=3)
    return output_path


def main() -> int:
    ap = argparse.ArgumentParser(description="Export slim IF + Z-score runtime bundle.")
    ap.add_argument("--source", default=DEFAULT_MODEL_PATH)
    ap.add_argument("--output", default="models/runtime_v2.joblib")
    args = ap.parse_args()

    out = export_runtime_bundle(source_path=args.source, output_path=args.output)
    src_kb = os.path.getsize(args.source) / 1024
    out_kb = os.path.getsize(out) / 1024
    print(f"Exported runtime bundle {out} ({out_kb:.1f} KiB, from {args.source} {src_kb:.1f} KiB)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
