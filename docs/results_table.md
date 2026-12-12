# ThreatGuard Evaluation Results (Generated from `docs/multi_seed_results.json` and `docs/ml_results.json`)

Production pipeline (`min_calls_guard_5` for `error_ratio`, leakage-free splits, validated thresholds from benign validation windows only). Saved artifact: `models/baseline_v2.joblib`.

## 1. Headline Benchmark: `time` Split on `synthetic hard` (20-Seed Mean +/- Std + Seed-0 95% Window CI) & Unlabelled Real Logs

| Detector | Dataset | Precision (20-seed) | Recall (20-seed) | F1 (20-seed) [Seed-0 95% CI] | PR-AUC (20-seed) [Seed-0 95% CI] | Benign FPR (20-seed) | Splunk 7-win dev cases (unlabelled/dev) | flaws.cloud alert rate (unlabelled real, NOT FPR) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| OR Ensemble (IF+Z) | synthetic hard (time) | 0.793 +/- 0.072 | 0.942 +/- 0.056 | 0.859 +/- 0.052 [0.753, 0.921] | 0.948 +/- 0.046 [0.913, 1.000] | 0.010 +/- 0.004 | 7 of 7 | 29.06% |
| Z-score | synthetic hard (time) | 0.888 +/- 0.077 | 0.910 +/- 0.082 | 0.895 +/- 0.064 [0.824, 0.965] | 0.929 +/- 0.064 [0.917, 1.000] | 0.005 +/- 0.004 | 7 of 7 | 19.06% |
| Isolation Forest | synthetic hard (time) | 0.604 +/- 0.119 | 0.360 +/- 0.095 | 0.438 +/- 0.076 [0.308, 0.612] | 0.463 +/- 0.075 [0.355, 0.659] | 0.010 +/- 0.006 | 7 of 7 | 16.07% |
| LocalOutlierFactor | synthetic hard (time) | 0.721 +/- 0.106 | 0.732 +/- 0.188 | 0.718 +/- 0.143 [0.575, 0.792] | 0.832 +/- 0.126 [0.793, 0.964] | 0.011 +/- 0.004 | 3 of 7 | 79.47% |
| OneClassSVM | synthetic hard (time) | 0.771 +/- 0.091 | 0.885 +/- 0.100 | 0.816 +/- 0.062 [0.660, 0.857] | 0.899 +/- 0.074 [0.904, 0.997] | 0.011 +/- 0.006 | 7 of 7 | 34.65% |

## 2. Identity-Holdout Benchmark: `identity` Split on `synthetic hard` (20-Seed Mean +/- Std + Seed-0 Window & User-Cluster 95% CIs)

| Detector | Dataset | Precision (20-seed) | Recall (20-seed) | F1 (20-seed) | PR-AUC (20-seed) | Seed-0 F1 Window CI | Seed-0 F1 User-Cluster CI | Benign FPR (20-seed) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| OR Ensemble (IF+Z) | synthetic hard (identity) | 0.894 +/- 0.072 | 0.924 +/- 0.053 | 0.906 +/- 0.045 | 0.946 +/- 0.039 | [0.841, 0.974] | [0.800, 0.974] | 0.008 +/- 0.006 |
| Z-score | synthetic hard (identity) | 0.978 +/- 0.023 | 0.894 +/- 0.077 | 0.933 +/- 0.047 | 0.925 +/- 0.055 | [0.841, 0.974] | [0.800, 0.974] | 0.001 +/- 0.001 |
| Isolation Forest | synthetic hard (identity) | 0.634 +/- 0.141 | 0.300 +/- 0.068 | 0.403 +/- 0.082 | 0.443 +/- 0.101 | [0.179, 0.524] | [0.170, 0.521] | 0.012 +/- 0.007 |
| LocalOutlierFactor | synthetic hard (identity) | 0.731 +/- 0.121 | 0.546 +/- 0.259 | 0.597 +/- 0.217 | 0.705 +/- 0.178 | [0.057, 0.364] | [0.000, 0.438] | 0.012 +/- 0.006 |
| OneClassSVM | synthetic hard (identity) | 0.843 +/- 0.071 | 0.827 +/- 0.097 | 0.831 +/- 0.064 | 0.877 +/- 0.078 | [0.666, 0.871] | [0.545, 0.931] | 0.011 +/- 0.007 |

## 3. Full 20-Seed Matrix (`time` and `identity` Splits; `synthetic easy`, `synthetic hard`, `mimicry`)

| Split | Dataset | Detector | Precision (20-seed) | Recall (20-seed) | F1 (20-seed) | PR-AUC (20-seed) | ROC-AUC (20-seed) | Benign FPR (20-seed) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| time | synthetic easy | OR Ensemble (IF+Z) | 0.741 +/- 0.081 | 1.000 +/- 0.000 | 0.849 +/- 0.054 | 1.000 +/- 0.000 | 1.000 +/- 0.000 | 0.010 +/- 0.004 |
| time | synthetic easy | Z-score | 0.863 +/- 0.084 | 1.000 +/- 0.000 | 0.924 +/- 0.053 | 1.000 +/- 0.000 | 1.000 +/- 0.000 | 0.005 +/- 0.004 |
| time | synthetic easy | Isolation Forest | 0.730 +/- 0.116 | 0.942 +/- 0.038 | 0.816 +/- 0.074 | 0.956 +/- 0.019 | 0.998 +/- 0.002 | 0.010 +/- 0.006 |
| time | synthetic easy | LocalOutlierFactor | 0.633 +/- 0.147 | 0.728 +/- 0.248 | 0.666 +/- 0.188 | 0.807 +/- 0.190 | 0.991 +/- 0.009 | 0.011 +/- 0.004 |
| time | synthetic easy | OneClassSVM | 0.727 +/- 0.116 | 0.998 +/- 0.008 | 0.836 +/- 0.081 | 0.998 +/- 0.004 | 1.000 +/- 0.000 | 0.011 +/- 0.006 |
| time | synthetic hard | OR Ensemble (IF+Z) | 0.793 +/- 0.072 | 0.942 +/- 0.056 | 0.859 +/- 0.052 | 0.948 +/- 0.046 | 0.978 +/- 0.018 | 0.010 +/- 0.004 |
| time | synthetic hard | Z-score | 0.888 +/- 0.077 | 0.910 +/- 0.082 | 0.895 +/- 0.064 | 0.929 +/- 0.064 | 0.977 +/- 0.024 | 0.005 +/- 0.004 |
| time | synthetic hard | Isolation Forest | 0.604 +/- 0.119 | 0.360 +/- 0.095 | 0.438 +/- 0.076 | 0.463 +/- 0.075 | 0.850 +/- 0.036 | 0.010 +/- 0.006 |
| time | synthetic hard | LocalOutlierFactor | 0.721 +/- 0.106 | 0.732 +/- 0.188 | 0.718 +/- 0.143 | 0.832 +/- 0.126 | 0.967 +/- 0.022 | 0.011 +/- 0.004 |
| time | synthetic hard | OneClassSVM | 0.771 +/- 0.091 | 0.885 +/- 0.100 | 0.816 +/- 0.062 | 0.899 +/- 0.074 | 0.975 +/- 0.020 | 0.011 +/- 0.006 |
| time | mimicry | OR Ensemble (IF+Z) | 0.000 +/- 0.000 | 0.000 +/- 0.000 | 0.000 +/- 0.000 | 0.020 +/- 0.004 | 0.451 +/- 0.052 | 0.010 +/- 0.004 |
| time | mimicry | Z-score | 0.000 +/- 0.000 | 0.000 +/- 0.000 | 0.000 +/- 0.000 | 0.021 +/- 0.005 | 0.423 +/- 0.043 | 0.005 +/- 0.004 |
| time | mimicry | Isolation Forest | 0.007 +/- 0.019 | 0.007 +/- 0.017 | 0.007 +/- 0.017 | 0.020 +/- 0.003 | 0.449 +/- 0.050 | 0.010 +/- 0.006 |
| time | mimicry | LocalOutlierFactor | 0.069 +/- 0.085 | 0.037 +/- 0.044 | 0.047 +/- 0.055 | 0.045 +/- 0.026 | 0.508 +/- 0.058 | 0.011 +/- 0.004 |
| time | mimicry | OneClassSVM | 0.006 +/- 0.024 | 0.003 +/- 0.011 | 0.004 +/- 0.016 | 0.023 +/- 0.003 | 0.507 +/- 0.030 | 0.011 +/- 0.006 |
| identity | synthetic easy | OR Ensemble (IF+Z) | 0.861 +/- 0.093 | 1.000 +/- 0.000 | 0.923 +/- 0.055 | 1.000 +/- 0.000 | 1.000 +/- 0.000 | 0.008 +/- 0.006 |
| identity | synthetic easy | Z-score | 0.973 +/- 0.028 | 1.000 +/- 0.000 | 0.986 +/- 0.014 | 1.000 +/- 0.000 | 1.000 +/- 0.000 | 0.001 +/- 0.001 |
| identity | synthetic easy | Isolation Forest | 0.779 +/- 0.094 | 0.911 +/- 0.048 | 0.835 +/- 0.054 | 0.947 +/- 0.026 | 0.996 +/- 0.002 | 0.012 +/- 0.007 |
| identity | synthetic easy | LocalOutlierFactor | 0.469 +/- 0.302 | 0.418 +/- 0.353 | 0.423 +/- 0.331 | 0.569 +/- 0.259 | 0.965 +/- 0.022 | 0.012 +/- 0.006 |
| identity | synthetic easy | OneClassSVM | 0.815 +/- 0.087 | 0.998 +/- 0.007 | 0.895 +/- 0.053 | 0.997 +/- 0.004 | 1.000 +/- 0.000 | 0.011 +/- 0.007 |
| identity | synthetic hard | OR Ensemble (IF+Z) | 0.894 +/- 0.072 | 0.924 +/- 0.053 | 0.906 +/- 0.045 | 0.946 +/- 0.039 | 0.976 +/- 0.022 | 0.008 +/- 0.006 |
| identity | synthetic hard | Z-score | 0.978 +/- 0.023 | 0.894 +/- 0.077 | 0.933 +/- 0.047 | 0.925 +/- 0.055 | 0.973 +/- 0.022 | 0.001 +/- 0.001 |
| identity | synthetic hard | Isolation Forest | 0.634 +/- 0.141 | 0.300 +/- 0.068 | 0.403 +/- 0.082 | 0.443 +/- 0.101 | 0.811 +/- 0.052 | 0.012 +/- 0.007 |
| identity | synthetic hard | LocalOutlierFactor | 0.731 +/- 0.121 | 0.546 +/- 0.259 | 0.597 +/- 0.217 | 0.705 +/- 0.178 | 0.932 +/- 0.037 | 0.012 +/- 0.006 |
| identity | synthetic hard | OneClassSVM | 0.843 +/- 0.071 | 0.827 +/- 0.097 | 0.831 +/- 0.064 | 0.877 +/- 0.078 | 0.964 +/- 0.024 | 0.011 +/- 0.007 |
| identity | mimicry | OR Ensemble (IF+Z) | 0.000 +/- 0.000 | 0.000 +/- 0.000 | 0.000 +/- 0.000 | 0.028 +/- 0.004 | 0.396 +/- 0.061 | 0.008 +/- 0.006 |
| identity | mimicry | Z-score | 0.000 +/- 0.000 | 0.000 +/- 0.000 | 0.000 +/- 0.000 | 0.030 +/- 0.004 | 0.393 +/- 0.049 | 0.001 +/- 0.001 |
| identity | mimicry | Isolation Forest | 0.004 +/- 0.016 | 0.003 +/- 0.011 | 0.003 +/- 0.013 | 0.029 +/- 0.004 | 0.396 +/- 0.061 | 0.012 +/- 0.007 |
| identity | mimicry | LocalOutlierFactor | 0.012 +/- 0.035 | 0.007 +/- 0.023 | 0.009 +/- 0.028 | 0.043 +/- 0.015 | 0.467 +/- 0.102 | 0.012 +/- 0.006 |
| identity | mimicry | OneClassSVM | 0.003 +/- 0.014 | 0.003 +/- 0.011 | 0.003 +/- 0.012 | 0.037 +/- 0.008 | 0.496 +/- 0.067 | 0.011 +/- 0.007 |

## 4. Saved Single-Seed Artifact Evaluation (`models/baseline_v2.joblib`, `seed=0`)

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
