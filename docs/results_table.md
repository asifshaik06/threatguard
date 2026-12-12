# ThreatGuard Evaluation Results (Generated from `docs/ml_results.json`)

Primary artifact: `models/baseline_v2.joblib` (`min_calls_guard_5` for `error_ratio`, leakage-free `time` split, calibrated on validation benign windows only).

## 1. Primary Benchmark (`time` split, `synthetic hard`) & Unlabelled / Dev Logs

| Detector | Precision (synthetic hard) | Recall (synthetic hard) | F1 (synthetic hard) | PR-AUC (synthetic hard) | Benign FPR (synthetic hard) | False alarms/hr (synthetic hard) | Splunk 7-window dev cases flagged | flaws.cloud alert rate (unlabelled only) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| OR Ensemble (IF+Z) | 0.735 | 0.923 | 0.818 | 0.929 | 0.0122 | 0.123 | 7 of 7 | 29.06% |
| Z-score | 0.825 | 0.846 | 0.835 | 0.87 | 0.0066 | 0.066 | 7 of 7 | 19.06% |
| Isolation Forest | 0.654 | 0.436 | 0.523 | 0.561 | 0.0084 | 0.085 | 7 of 7 | 16.07% |
| LocalOutlierFactor | 0.604 | 0.821 | 0.696 | 0.862 | 0.0197 | 0.198 | 3 of 7 | 79.47% |
| OneClassSVM | 0.621 | 0.923 | 0.742 | 0.903 | 0.0206 | 0.208 | 7 of 7 | 34.65% |

## 2. Multi-Split & Attack-Difficulty Matrix (`time` and `identity` splits; `synthetic easy`, `synthetic hard`, `mimicry`)

| Split | Dataset | Detector | Precision | Recall | F1 | PR-AUC | ROC-AUC | Benign FPR |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| time | synthetic easy | OR Ensemble (IF+Z) | 0.69 | 1.0 | 0.817 | 1.0 | 1.0 | 0.0122 |
| time | synthetic easy | Z-score | 0.806 | 1.0 | 0.892 | 1.0 | 1.0 | 0.0066 |
| time | synthetic easy | Isolation Forest | 0.75 | 0.931 | 0.831 | 0.972 | 0.999 | 0.0084 |
| time | synthetic easy | LocalOutlierFactor | 0.562 | 0.931 | 0.701 | 0.926 | 0.997 | 0.0197 |
| time | synthetic easy | OneClassSVM | 0.569 | 1.0 | 0.725 | 1.0 | 1.0 | 0.0206 |
| time | synthetic hard | OR Ensemble (IF+Z) | 0.735 | 0.923 | 0.818 | 0.929 | 0.985 | 0.0122 |
| time | synthetic hard | Z-score | 0.825 | 0.846 | 0.835 | 0.87 | 0.958 | 0.0066 |
| time | synthetic hard | Isolation Forest | 0.654 | 0.436 | 0.523 | 0.561 | 0.928 | 0.0084 |
| time | synthetic hard | LocalOutlierFactor | 0.604 | 0.821 | 0.696 | 0.862 | 0.963 | 0.0197 |
| time | synthetic hard | OneClassSVM | 0.621 | 0.923 | 0.742 | 0.903 | 0.954 | 0.0206 |
| time | mimicry | OR Ensemble (IF+Z) | 0.0 | 0.0 | 0.0 | 0.017 | 0.401 | 0.0122 |
| time | mimicry | Z-score | 0.0 | 0.0 | 0.0 | 0.018 | 0.41 | 0.0066 |
| time | mimicry | Isolation Forest | 0.0 | 0.0 | 0.0 | 0.016 | 0.395 | 0.0084 |
| time | mimicry | LocalOutlierFactor | 0.0 | 0.0 | 0.0 | 0.022 | 0.481 | 0.0197 |
| time | mimicry | OneClassSVM | 0.0 | 0.0 | 0.0 | 0.022 | 0.54 | 0.0206 |
| identity | synthetic easy | OR Ensemble (IF+Z) | 0.964 | 1.0 | 0.982 | 1.0 | 1.0 | 0.0016 |
| identity | synthetic easy | Z-score | 0.964 | 1.0 | 0.982 | 1.0 | 1.0 | 0.0016 |
| identity | synthetic easy | Isolation Forest | 0.92 | 0.852 | 0.885 | 0.938 | 0.995 | 0.0033 |
| identity | synthetic easy | LocalOutlierFactor | 0.0 | 0.0 | 0.0 | 0.45 | 0.971 | 0.0049 |
| identity | synthetic easy | OneClassSVM | 0.771 | 1.0 | 0.871 | 1.0 | 1.0 | 0.0131 |
| identity | synthetic hard | OR Ensemble (IF+Z) | 0.971 | 0.872 | 0.919 | 0.892 | 0.952 | 0.0016 |
| identity | synthetic hard | Z-score | 0.968 | 0.769 | 0.857 | 0.81 | 0.907 | 0.0016 |
| identity | synthetic hard | Isolation Forest | 0.857 | 0.308 | 0.453 | 0.523 | 0.841 | 0.0033 |
| identity | synthetic hard | LocalOutlierFactor | 0.571 | 0.103 | 0.174 | 0.439 | 0.875 | 0.0049 |
| identity | synthetic hard | OneClassSVM | 0.789 | 0.769 | 0.779 | 0.778 | 0.9 | 0.0132 |
| identity | mimicry | OR Ensemble (IF+Z) | 0.0 | 0.0 | 0.0 | 0.025 | 0.39 | 0.0016 |
| identity | mimicry | Z-score | 0.0 | 0.0 | 0.0 | 0.024 | 0.349 | 0.0016 |
| identity | mimicry | Isolation Forest | 0.0 | 0.0 | 0.0 | 0.025 | 0.392 | 0.0033 |
| identity | mimicry | LocalOutlierFactor | 0.0 | 0.0 | 0.0 | 0.052 | 0.492 | 0.0049 |
| identity | mimicry | OneClassSVM | 0.0 | 0.0 | 0.0 | 0.025 | 0.396 | 0.0131 |
