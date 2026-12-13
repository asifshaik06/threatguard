# ThreatGuard Phase 3: Baselines, IF Failure Diagnosis, Mixed Validation, and Held-Out hard-v2

All synthetic benchmarks are explicitly labelled **synthetic easy**, **synthetic hard**, or **hard-v2**.
Nothing under `backend/`, `models/baseline_v1.joblib`, or production `tau = 0.610` was modified.

## 1. Baselines Comparison (20 seeds, mean +/- std, Test Set Only)

| Split | Dataset | Model | Precision | Recall | F1 | PR-AUC | ROC-AUC | Benign FPR |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| time | synthetic easy | Isolation Forest | 0.757 +/- 0.124 | 0.916 +/- 0.047 | 0.821 +/- 0.070 | 0.950 +/- 0.022 | 0.997 +/- 0.002 | 0.009 +/- 0.006 |
| time | synthetic easy | Z-score | 0.798 +/- 0.140 | 1.000 +/- 0.000 | 0.881 +/- 0.089 | 1.000 +/- 0.000 | 1.000 +/- 0.000 | 0.008 +/- 0.006 |
| time | synthetic easy | OneClassSVM | 0.731 +/- 0.111 | 1.000 +/- 0.000 | 0.840 +/- 0.078 | 0.998 +/- 0.005 | 1.000 +/- 0.000 | 0.011 +/- 0.006 |
| time | synthetic easy | LocalOutlierFactor | 0.645 +/- 0.149 | 0.738 +/- 0.232 | 0.678 +/- 0.181 | 0.819 +/- 0.189 | 0.992 +/- 0.009 | 0.011 +/- 0.005 |
| time | synthetic easy | Rule Baseline | 0.598 +/- 0.211 | 0.663 +/- 0.098 | 0.595 +/- 0.055 | 0.659 +/- 0.021 | 0.943 +/- 0.017 | 0.016 +/- 0.010 |
| time | synthetic easy | Random Forest (p>0.5, upper) | 1.000 +/- 0.000 | 1.000 +/- 0.000 | 1.000 +/- 0.000 | 1.000 +/- 0.000 | 1.000 +/- 0.000 | 0.000 +/- 0.000 |
| time | synthetic easy | Random Forest (val_p99, upper) | 0.785 +/- 0.087 | 1.000 +/- 0.000 | 0.877 +/- 0.058 | 1.000 +/- 0.000 | 1.000 +/- 0.000 | 0.008 +/- 0.004 |
| time | synthetic hard | Isolation Forest | 0.641 +/- 0.143 | 0.354 +/- 0.105 | 0.442 +/- 0.083 | 0.473 +/- 0.084 | 0.864 +/- 0.030 | 0.009 +/- 0.006 |
| time | synthetic hard | Z-score | 0.832 +/- 0.115 | 0.874 +/- 0.120 | 0.843 +/- 0.080 | 0.909 +/- 0.077 | 0.979 +/- 0.026 | 0.008 +/- 0.006 |
| time | synthetic hard | OneClassSVM | 0.779 +/- 0.085 | 0.902 +/- 0.088 | 0.829 +/- 0.053 | 0.905 +/- 0.080 | 0.979 +/- 0.021 | 0.011 +/- 0.006 |
| time | synthetic hard | LocalOutlierFactor | 0.715 +/- 0.123 | 0.711 +/- 0.205 | 0.703 +/- 0.160 | 0.819 +/- 0.143 | 0.969 +/- 0.023 | 0.011 +/- 0.005 |
| time | synthetic hard | Rule Baseline | 0.746 +/- 0.258 | 0.365 +/- 0.052 | 0.466 +/- 0.048 | 0.426 +/- 0.034 | 0.738 +/- 0.023 | 0.009 +/- 0.011 |
| time | synthetic hard | Random Forest (p>0.5, upper) | 0.985 +/- 0.029 | 0.905 +/- 0.078 | 0.941 +/- 0.046 | 0.950 +/- 0.049 | 0.979 +/- 0.022 | 0.001 +/- 0.001 |
| time | synthetic hard | Random Forest (val_p99, upper) | 0.775 +/- 0.072 | 0.950 +/- 0.046 | 0.851 +/- 0.043 | 0.950 +/- 0.049 | 0.979 +/- 0.022 | 0.011 +/- 0.005 |
| identity | synthetic easy | Isolation Forest | 0.784 +/- 0.111 | 0.911 +/- 0.061 | 0.835 +/- 0.060 | 0.947 +/- 0.030 | 0.996 +/- 0.002 | 0.012 +/- 0.008 |
| identity | synthetic easy | Z-score | 0.886 +/- 0.067 | 1.000 +/- 0.000 | 0.938 +/- 0.039 | 1.000 +/- 0.000 | 1.000 +/- 0.000 | 0.006 +/- 0.004 |
| identity | synthetic easy | OneClassSVM | 0.822 +/- 0.065 | 0.998 +/- 0.007 | 0.900 +/- 0.039 | 0.997 +/- 0.005 | 1.000 +/- 0.000 | 0.010 +/- 0.005 |
| identity | synthetic easy | LocalOutlierFactor | 0.496 +/- 0.313 | 0.459 +/- 0.344 | 0.467 +/- 0.328 | 0.596 +/- 0.263 | 0.968 +/- 0.021 | 0.012 +/- 0.006 |
| identity | synthetic easy | Rule Baseline | 0.816 +/- 0.180 | 0.607 +/- 0.102 | 0.673 +/- 0.045 | 0.716 +/- 0.032 | 0.945 +/- 0.019 | 0.009 +/- 0.009 |
| identity | synthetic easy | Random Forest (p>0.5, upper) | 1.000 +/- 0.000 | 1.000 +/- 0.000 | 1.000 +/- 0.000 | 1.000 +/- 0.000 | 1.000 +/- 0.000 | 0.000 +/- 0.000 |
| identity | synthetic easy | Random Forest (val_p99, upper) | 0.844 +/- 0.073 | 1.000 +/- 0.000 | 0.914 +/- 0.044 | 1.000 +/- 0.000 | 1.000 +/- 0.000 | 0.009 +/- 0.005 |
| identity | synthetic hard | Isolation Forest | 0.649 +/- 0.160 | 0.298 +/- 0.060 | 0.401 +/- 0.073 | 0.457 +/- 0.101 | 0.833 +/- 0.041 | 0.012 +/- 0.008 |
| identity | synthetic hard | Z-score | 0.908 +/- 0.058 | 0.869 +/- 0.090 | 0.885 +/- 0.059 | 0.916 +/- 0.061 | 0.976 +/- 0.023 | 0.006 +/- 0.004 |
| identity | synthetic hard | OneClassSVM | 0.853 +/- 0.057 | 0.853 +/- 0.088 | 0.849 +/- 0.053 | 0.882 +/- 0.071 | 0.968 +/- 0.020 | 0.010 +/- 0.005 |
| identity | synthetic hard | LocalOutlierFactor | 0.708 +/- 0.141 | 0.540 +/- 0.264 | 0.590 +/- 0.231 | 0.686 +/- 0.196 | 0.933 +/- 0.039 | 0.012 +/- 0.006 |
| identity | synthetic hard | Rule Baseline | 0.876 +/- 0.180 | 0.353 +/- 0.043 | 0.493 +/- 0.029 | 0.462 +/- 0.037 | 0.737 +/- 0.025 | 0.005 +/- 0.008 |
| identity | synthetic hard | Random Forest (p>0.5, upper) | 0.965 +/- 0.045 | 0.903 +/- 0.064 | 0.931 +/- 0.038 | 0.939 +/- 0.051 | 0.981 +/- 0.014 | 0.002 +/- 0.003 |
| identity | synthetic hard | Random Forest (val_p99, upper) | 0.822 +/- 0.089 | 0.953 +/- 0.034 | 0.880 +/- 0.054 | 0.939 +/- 0.051 | 0.981 +/- 0.014 | 0.014 +/- 0.008 |

## 2A. Diagnostic: Benign Training Feature Sparsity (`train_benign`, seed=0)

| Split | Feature | Zero Fraction | Mean | Std | Constant | Always Zero |
| --- | --- | --- | --- | --- | --- | --- |
| time | `call_count` | 0.0000 | 3.9859 | 2.7574 | False | False |
| time | `call_velocity` | 0.0000 | 0.8282 | 0.5707 | False | False |
| time | `error_ratio` | 0.8866 | 0.0295 | 0.1063 | False | False |
| time | `unique_services` | 0.0000 | 1.8701 | 0.7099 | False | False |
| time | `unique_events` | 0.0000 | 2.7757 | 1.4856 | False | False |
| time | `enumeration_ratio` | 0.0674 | 0.7618 | 0.2899 | False | False |
| time | `sensitive_count` | 1.0000 | 0.0000 | 0.0000 | True | True |
| time | `iam_change_count` | 1.0000 | 0.0000 | 0.0000 | True | True |
| time | `first_service_ratio` | 0.9994 | 0.0003 | 0.0124 | False | False |
| time | `first_ip` | 1.0000 | 0.0000 | 0.0000 | True | True |
| time | `off_hours` | 0.8719 | 0.1281 | 0.3342 | False | False |
| time | `event_entropy` | 0.2494 | 1.1888 | 0.8084 | False | False |
| identity | `call_count` | 0.0000 | 4.0341 | 2.8130 | False | False |
| identity | `call_velocity` | 0.0000 | 0.8154 | 0.5709 | False | False |
| identity | `error_ratio` | 0.8912 | 0.0271 | 0.0968 | False | False |
| identity | `unique_services` | 0.0000 | 1.9096 | 0.7365 | False | False |
| identity | `unique_events` | 0.0000 | 2.8018 | 1.5165 | False | False |
| identity | `enumeration_ratio` | 0.0628 | 0.7578 | 0.2873 | False | False |
| identity | `sensitive_count` | 1.0000 | 0.0000 | 0.0000 | True | True |
| identity | `iam_change_count` | 1.0000 | 0.0000 | 0.0000 | True | True |
| identity | `first_service_ratio` | 1.0000 | 0.0000 | 0.0000 | True | True |
| identity | `first_ip` | 1.0000 | 0.0000 | 0.0000 | True | True |
| identity | `off_hours` | 0.9285 | 0.0715 | 0.2576 | False | False |
| identity | `event_entropy` | 0.2501 | 1.1950 | 0.8159 | False | False |

## 2B. Diagnostic: Global vs. Per-Identity IF & Ensembles (VALIDATION Set Only, seed=0)

| Split | Dataset | Candidate | Precision | Recall | F1 | PR-AUC | ROC-AUC | Benign FPR |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| time | synthetic easy | global_if | 0.839 | 0.897 | 0.867 | 0.958 | 0.996 | 0.0123 |
| time | synthetic easy | per_identity_if | 0.833 | 0.862 | 0.848 | 0.936 | 0.994 | 0.0123 |
| time | synthetic easy | zscore | 0.906 | 1.000 | 0.951 | 1.000 | 1.000 | 0.0074 |
| time | synthetic easy | rank_avg_if_z | 0.839 | 0.897 | 0.867 | 0.982 | 0.999 | 0.0123 |
| time | synthetic easy | or_if_z_q995 | 0.829 | 1.000 | 0.906 | 1.000 | 1.000 | 0.0148 |
| time | synthetic easy | or_if_z_q990 | 0.806 | 1.000 | 0.892 | 1.000 | 1.000 | 0.0172 |
| time | synthetic hard | global_if | 0.737 | 0.333 | 0.459 | 0.624 | 0.871 | 0.0123 |
| time | synthetic hard | per_identity_if | 0.706 | 0.286 | 0.407 | 0.532 | 0.869 | 0.0123 |
| time | synthetic hard | zscore | 0.925 | 0.881 | 0.902 | 0.927 | 0.965 | 0.0074 |
| time | synthetic hard | rank_avg_if_z | 0.762 | 0.381 | 0.508 | 0.739 | 0.926 | 0.0123 |
| time | synthetic hard | or_if_z_q995 | 0.854 | 0.833 | 0.843 | 0.870 | 0.923 | 0.0148 |
| time | synthetic hard | or_if_z_q990 | 0.844 | 0.905 | 0.874 | 0.916 | 0.942 | 0.0173 |
| identity | synthetic easy | global_if | 0.750 | 0.750 | 0.750 | 0.891 | 0.992 | 0.0108 |
| identity | synthetic easy | per_identity_if | 0.759 | 0.786 | 0.772 | 0.849 | 0.991 | 0.0108 |
| identity | synthetic easy | zscore | 0.903 | 1.000 | 0.949 | 1.000 | 1.000 | 0.0046 |
| identity | synthetic easy | rank_avg_if_z | 0.781 | 0.893 | 0.833 | 0.901 | 0.995 | 0.0108 |
| identity | synthetic easy | or_if_z_q995 | 0.824 | 1.000 | 0.903 | 1.000 | 1.000 | 0.0093 |
| identity | synthetic easy | or_if_z_q990 | 0.757 | 1.000 | 0.862 | 1.000 | 1.000 | 0.0139 |
| identity | synthetic hard | global_if | 0.588 | 0.238 | 0.339 | 0.476 | 0.848 | 0.0108 |
| identity | synthetic hard | per_identity_if | 0.562 | 0.214 | 0.310 | 0.311 | 0.778 | 0.0108 |
| identity | synthetic hard | zscore | 0.930 | 0.952 | 0.941 | 0.953 | 0.980 | 0.0046 |
| identity | synthetic hard | rank_avg_if_z | 0.708 | 0.405 | 0.515 | 0.584 | 0.915 | 0.0108 |
| identity | synthetic hard | or_if_z_q995 | 0.870 | 0.952 | 0.909 | 0.950 | 0.953 | 0.0093 |
| identity | synthetic hard | or_if_z_q990 | 0.816 | 0.952 | 0.879 | 0.950 | 0.953 | 0.0139 |

## 3. Threshold Methodology: Matched vs. Mixed Easy+Hard Validation Transfer (IF, Test Set)

| Split | Test Set | Val Source | Val Rule | Val Tau | Test Precision | Test Recall | Test F1 | Test FPR |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| time | easy_test (synthetic easy) | easy_val | val_max_f1 | 0.6186 | 0.931 | 0.931 | 0.931 | 0.0019 |
| time | easy_test (synthetic easy) | easy_val | val_prec90 | 0.6186 | 0.931 | 0.931 | 0.931 | 0.0019 |
| time | easy_test (synthetic easy) | hard_val | val_max_f1 | 0.5822 | 0.527 | 1.000 | 0.691 | 0.0244 |
| time | easy_test (synthetic easy) | hard_val | val_prec90 | 0.6178 | 0.931 | 0.931 | 0.931 | 0.0019 |
| time | easy_test (synthetic easy) | mixed_val | val_max_f1 | 0.6264 | 0.964 | 0.931 | 0.947 | 0.0009 |
| time | easy_test (synthetic easy) | mixed_val | val_prec90 | 0.6264 | 0.964 | 0.931 | 0.947 | 0.0009 |
| time | hard_test (synthetic hard) | easy_val | val_max_f1 | 0.6186 | 0.857 | 0.308 | 0.453 | 0.0019 |
| time | hard_test (synthetic hard) | easy_val | val_prec90 | 0.6186 | 0.857 | 0.308 | 0.453 | 0.0019 |
| time | hard_test (synthetic hard) | hard_val | val_max_f1 | 0.5822 | 0.435 | 0.513 | 0.471 | 0.0244 |
| time | hard_test (synthetic hard) | hard_val | val_prec90 | 0.6178 | 0.875 | 0.359 | 0.509 | 0.0019 |
| time | hard_test (synthetic hard) | mixed_val | val_max_f1 | 0.6264 | 0.889 | 0.205 | 0.333 | 0.0009 |
| time | hard_test (synthetic hard) | mixed_val | val_prec90 | 0.6264 | 0.889 | 0.205 | 0.333 | 0.0009 |
| identity | easy_test (synthetic easy) | easy_val | val_max_f1 | 0.6636 | 1.000 | 0.778 | 0.875 | 0.0000 |
| identity | easy_test (synthetic easy) | easy_val | val_prec90 | 0.6636 | 1.000 | 0.778 | 0.875 | 0.0000 |
| identity | easy_test (synthetic easy) | hard_val | val_max_f1 | 0.5846 | 0.429 | 1.000 | 0.600 | 0.0590 |
| identity | easy_test (synthetic easy) | hard_val | val_prec90 | 0.7023 | 1.000 | 0.667 | 0.800 | 0.0000 |
| identity | easy_test (synthetic easy) | mixed_val | val_max_f1 | 0.6636 | 1.000 | 0.778 | 0.875 | 0.0000 |
| identity | easy_test (synthetic easy) | mixed_val | val_prec90 | 0.6936 | 1.000 | 0.667 | 0.800 | 0.0000 |
| identity | hard_test (synthetic hard) | easy_val | val_max_f1 | 0.6636 | 1.000 | 0.154 | 0.267 | 0.0000 |
| identity | hard_test (synthetic hard) | easy_val | val_prec90 | 0.6636 | 1.000 | 0.154 | 0.267 | 0.0000 |
| identity | hard_test (synthetic hard) | hard_val | val_max_f1 | 0.5846 | 0.379 | 0.564 | 0.454 | 0.0592 |
| identity | hard_test (synthetic hard) | hard_val | val_prec90 | 0.7023 | 1.000 | 0.077 | 0.143 | 0.0000 |
| identity | hard_test (synthetic hard) | mixed_val | val_max_f1 | 0.6636 | 1.000 | 0.154 | 0.267 | 0.0000 |
| identity | hard_test (synthetic hard) | mixed_val | val_prec90 | 0.6936 | 1.000 | 0.077 | 0.143 | 0.0000 |

## 4. Final One-Shot Test on Held-Out `hard-v2` (Never Tuned On)

| Split | Dataset | Candidate | Precision | Recall | F1 (Window 95% CI) | PR-AUC | ROC-AUC | Benign FPR | User-Cluster F1 95% CI |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| time | hard-v2 | isolation_forest_baseline | 0.684 | 0.317 | 0.433 [0.261, 0.576] | 0.432 | 0.813 | 0.0056 | n/a (time split) |
| time | hard-v2 | or_if_z_q995 | 0.825 | 0.805 | 0.815 [0.714, 0.901] | 0.861 | 0.949 | 0.0066 | n/a (time split) |
| time | hard-v2 | rank_avg_if_z | 0.846 | 0.268 | 0.407 [0.222, 0.566] | 0.518 | 0.914 | 0.0019 | n/a (time split) |
| time | hard-v2 | ocsvm | 0.698 | 0.902 | 0.787 [0.691, 0.870] | 0.932 | 0.987 | 0.0150 | n/a (time split) |
| time | hard-v2 | zscore | 0.919 | 0.829 | 0.872 [0.784, 0.943] | 0.870 | 0.978 | 0.0028 | n/a (time split) |
| time | hard-v2 | rf_upper_p50 | 1.000 | 0.780 | 0.877 [0.783, 0.951] | 0.925 | 0.972 | 0.0000 | n/a (time split) |
| identity | hard-v2 | isolation_forest_baseline | 1.000 | 0.220 | 0.360 [0.176, 0.526] | 0.406 | 0.706 | 0.0000 | [0.087, 0.588] |
| identity | hard-v2 | or_if_z_q995 | 0.861 | 0.902 | 0.881 [0.800, 0.949] | 0.926 | 0.965 | 0.0098 | [0.787, 0.953] |
| identity | hard-v2 | rank_avg_if_z | 0.786 | 0.268 | 0.400 [0.231, 0.548] | 0.458 | 0.846 | 0.0049 | [0.174, 0.688] |
| identity | hard-v2 | ocsvm | 0.917 | 0.805 | 0.857 [0.762, 0.935] | 0.828 | 0.971 | 0.0049 | [0.727, 0.980] |
| identity | hard-v2 | zscore | 0.854 | 0.854 | 0.854 [0.762, 0.925] | 0.903 | 0.978 | 0.0098 | [0.745, 0.948] |
| identity | hard-v2 | rf_upper_p50 | 0.974 | 0.902 | 0.937 [0.868, 0.986] | 0.962 | 0.986 | 0.0016 | [0.815, 1.000] |
