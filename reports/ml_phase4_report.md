# ThreatGuard Phase 4: Ablations and Robustness

Production `tau = 0.610`, `models/baseline_v1.joblib`, and all files under `backend/` remain untouched.
All ablation/sensitivity runs use **synthetic hard** data across `20` seeds (`mean +/- std`).

## 0. Full-Feature Baseline Bootstrap 95% CIs (synthetic hard, seed=0)

| Split | Dataset | Candidate | F1 (Window 95% CI) | PR-AUC (Window 95% CI) | User-Cluster F1 95% CI |
| --- | --- | --- | --- | --- | --- |
| time | synthetic hard | Isolation Forest | 0.475 [0.308, 0.630] | 0.531 [0.375, 0.686] | n/a (time split) |
| time | synthetic hard | Z-score | 0.937 [0.875, 0.986] | 0.958 [0.901, 0.996] | n/a (time split) |
| time | synthetic hard | OneClassSVM | 0.817 [0.716, 0.900] | 0.972 [0.915, 1.000] | n/a (time split) |
| time | synthetic hard | OR Ensemble (IF+Z, q=0.995) | 0.850 [0.757, 0.925] | 0.918 [0.835, 0.981] | n/a (time split) |
| identity | synthetic hard | Isolation Forest | 0.304 [0.125, 0.475] | 0.524 [0.368, 0.670] | [0.000, 0.531] |
| identity | synthetic hard | Z-score | 0.846 [0.754, 0.923] | 0.875 [0.774, 0.957] | [0.724, 0.900] |
| identity | synthetic hard | OneClassSVM | 0.800 [0.694, 0.885] | 0.784 [0.644, 0.892] | [0.634, 0.941] |
| identity | synthetic hard | OR Ensemble (IF+Z, q=0.995) | 0.861 [0.773, 0.932] | 0.909 [0.828, 0.972] | [0.727, 0.909] |

## 1. Feature & Feature-Group Ablation (synthetic hard, 20 seeds, re-fit & re-calibrated on val)

| Split | Dataset | Ablation | IF PR-AUC (dPR) | IF F1 (dF1) | Z-score PR-AUC (dPR) | OCSVM PR-AUC (dPR) | OR-Ens PR-AUC (dPR) | OR-Ens F1 (dF1) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| time | synthetic hard | `full_12` | 0.473 (+0.000) | 0.442 (+0.000) | 0.909 (+0.000) | 0.905 (+0.000) | 0.898 (+0.000) | 0.848 (+0.000) |
| time | synthetic hard | `drop:call_count` | 0.439 (-0.035) | 0.403 (-0.039) | 0.909 (-0.000) | 0.910 (+0.004) | 0.894 (-0.004) | 0.837 (-0.011) |
| time | synthetic hard | `drop:call_velocity` | 0.434 (-0.039) | 0.387 (-0.055) | 0.905 (-0.003) | 0.910 (+0.005) | 0.899 (+0.001) | 0.847 (-0.001) |
| time | synthetic hard | `drop:error_ratio` | 0.500 (+0.026) | 0.467 (+0.024) | 0.931 (+0.022) | 0.926 (+0.021) | 0.954 (+0.056) | 0.895 (+0.047) |
| time | synthetic hard | `drop:unique_services` | 0.410 (-0.063) | 0.393 (-0.050) | 0.909 (+0.000) | 0.911 (+0.006) | 0.895 (-0.003) | 0.841 (-0.008) |
| time | synthetic hard | `drop:unique_events` | 0.444 (-0.030) | 0.404 (-0.038) | 0.909 (+0.000) | 0.909 (+0.004) | 0.898 (+0.000) | 0.850 (+0.002) |
| time | synthetic hard | `drop:enumeration_ratio` | 0.430 (-0.043) | 0.401 (-0.041) | 0.916 (+0.007) | 0.927 (+0.022) | 0.904 (+0.006) | 0.848 (-0.001) |
| time | synthetic hard | `drop:sensitive_count` | 0.450 (-0.023) | 0.426 (-0.017) | 0.900 (-0.009) | 0.890 (-0.015) | 0.888 (-0.010) | 0.839 (-0.010) |
| time | synthetic hard | `drop:iam_change_count` | 0.450 (-0.023) | 0.426 (-0.017) | 0.909 (+0.000) | 0.896 (-0.009) | 0.899 (+0.001) | 0.847 (-0.001) |
| time | synthetic hard | `drop:first_service_ratio` | 0.411 (-0.062) | 0.379 (-0.064) | 0.743 (-0.165) | 0.725 (-0.180) | 0.770 (-0.127) | 0.732 (-0.117) |
| time | synthetic hard | `drop:first_ip` | 0.448 (-0.026) | 0.417 (-0.025) | 0.794 (-0.114) | 0.857 (-0.048) | 0.796 (-0.102) | 0.754 (-0.094) |
| time | synthetic hard | `drop:off_hours` | 0.336 (-0.137) | 0.310 (-0.132) | 0.900 (-0.009) | 0.904 (-0.002) | 0.881 (-0.017) | 0.836 (-0.012) |
| time | synthetic hard | `drop:event_entropy` | 0.433 (-0.041) | 0.394 (-0.048) | 0.908 (-0.000) | 0.908 (+0.003) | 0.896 (-0.002) | 0.838 (-0.010) |
| time | synthetic hard | `group:volume` | 0.270 (-0.203) | 0.222 (-0.221) | 0.901 (-0.007) | 0.904 (-0.001) | 0.876 (-0.021) | 0.833 (-0.016) |
| time | synthetic hard | `group:error` | 0.500 (+0.026) | 0.467 (+0.024) | 0.931 (+0.022) | 0.926 (+0.021) | 0.954 (+0.056) | 0.895 (+0.047) |
| time | synthetic hard | `group:novelty` | 0.320 (-0.154) | 0.308 (-0.134) | 0.427 (-0.482) | 0.584 (-0.321) | 0.480 (-0.417) | 0.480 (-0.368) |
| time | synthetic hard | `group:iam_sensitive` | 0.458 (-0.015) | 0.427 (-0.015) | 0.873 (-0.036) | 0.874 (-0.031) | 0.877 (-0.021) | 0.828 (-0.020) |
| time | synthetic hard | `group:entropy` | 0.433 (-0.041) | 0.394 (-0.048) | 0.908 (-0.000) | 0.908 (+0.003) | 0.896 (-0.002) | 0.838 (-0.010) |
| identity | synthetic hard | `full_12` | 0.457 (+0.000) | 0.401 (+0.000) | 0.916 (+0.000) | 0.882 (+0.000) | 0.906 (+0.000) | 0.856 (+0.000) |
| identity | synthetic hard | `drop:call_count` | 0.424 (-0.033) | 0.333 (-0.069) | 0.916 (-0.000) | 0.892 (+0.009) | 0.902 (-0.004) | 0.857 (+0.001) |
| identity | synthetic hard | `drop:call_velocity` | 0.436 (-0.021) | 0.354 (-0.047) | 0.912 (-0.004) | 0.889 (+0.006) | 0.905 (-0.001) | 0.864 (+0.008) |
| identity | synthetic hard | `drop:error_ratio` | 0.456 (-0.001) | 0.417 (+0.016) | 0.926 (+0.010) | 0.910 (+0.028) | 0.949 (+0.043) | 0.913 (+0.057) |
| identity | synthetic hard | `drop:unique_services` | 0.409 (-0.048) | 0.337 (-0.064) | 0.916 (+0.000) | 0.888 (+0.006) | 0.905 (-0.001) | 0.865 (+0.009) |
| identity | synthetic hard | `drop:unique_events` | 0.421 (-0.035) | 0.338 (-0.063) | 0.916 (+0.000) | 0.891 (+0.009) | 0.902 (-0.004) | 0.857 (+0.000) |
| identity | synthetic hard | `drop:enumeration_ratio` | 0.435 (-0.022) | 0.389 (-0.012) | 0.917 (+0.001) | 0.920 (+0.037) | 0.910 (+0.004) | 0.879 (+0.023) |
| identity | synthetic hard | `drop:sensitive_count` | 0.440 (-0.017) | 0.370 (-0.031) | 0.909 (-0.007) | 0.865 (-0.017) | 0.896 (-0.010) | 0.855 (-0.002) |
| identity | synthetic hard | `drop:iam_change_count` | 0.440 (-0.017) | 0.370 (-0.031) | 0.916 (+0.000) | 0.874 (-0.008) | 0.905 (-0.001) | 0.862 (+0.006) |
| identity | synthetic hard | `drop:first_service_ratio` | 0.416 (-0.041) | 0.349 (-0.052) | 0.763 (-0.154) | 0.729 (-0.154) | 0.787 (-0.119) | 0.739 (-0.117) |
| identity | synthetic hard | `drop:first_ip` | 0.438 (-0.019) | 0.361 (-0.040) | 0.827 (-0.089) | 0.832 (-0.051) | 0.822 (-0.084) | 0.785 (-0.071) |
| identity | synthetic hard | `drop:off_hours` | 0.385 (-0.072) | 0.320 (-0.081) | 0.914 (-0.002) | 0.900 (+0.018) | 0.903 (-0.002) | 0.870 (+0.014) |
| identity | synthetic hard | `drop:event_entropy` | 0.418 (-0.039) | 0.348 (-0.053) | 0.916 (-0.000) | 0.889 (+0.006) | 0.903 (-0.003) | 0.852 (-0.004) |
| identity | synthetic hard | `group:volume` | 0.290 (-0.166) | 0.173 (-0.228) | 0.909 (-0.007) | 0.877 (-0.005) | 0.888 (-0.018) | 0.850 (-0.006) |
| identity | synthetic hard | `group:error` | 0.456 (-0.001) | 0.417 (+0.016) | 0.926 (+0.010) | 0.910 (+0.028) | 0.949 (+0.043) | 0.913 (+0.057) |
| identity | synthetic hard | `group:novelty` | 0.377 (-0.080) | 0.316 (-0.085) | 0.504 (-0.412) | 0.609 (-0.273) | 0.554 (-0.352) | 0.510 (-0.346) |
| identity | synthetic hard | `group:iam_sensitive` | 0.443 (-0.014) | 0.368 (-0.034) | 0.874 (-0.043) | 0.844 (-0.038) | 0.879 (-0.027) | 0.836 (-0.020) |
| identity | synthetic hard | `group:entropy` | 0.418 (-0.039) | 0.348 (-0.053) | 0.916 (-0.000) | 0.889 (+0.006) | 0.903 (-0.003) | 0.852 (-0.004) |

## 2. Window-Size Sensitivity: 1, 5, 15 Minutes (synthetic hard, 20 seeds, Latency in Minutes)

| Split | Dataset | Window | Candidate | Precision | Recall | F1 | PR-AUC | Runs Detected | Lat Median (min) | Lat P90 (min) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| time | synthetic hard | 1min | Isolation Forest | 0.485 +/- 0.087 | 0.227 +/- 0.050 | 0.306 +/- 0.051 | 0.305 +/- 0.064 | 0.451 | 1.0 +/- 0.8 | 6.3 +/- 2.7 |
| time | synthetic hard | 1min | Z-score | 0.956 +/- 0.105 | 0.806 +/- 0.109 | 0.866 +/- 0.078 | 0.888 +/- 0.066 | 0.930 | 0.0 +/- 0.0 | 0.7 +/- 1.3 |
| time | synthetic hard | 1min | OneClassSVM | 0.772 +/- 0.081 | 0.861 +/- 0.086 | 0.812 +/- 0.074 | 0.883 +/- 0.073 | 0.970 | 0.0 +/- 0.0 | 0.6 +/- 0.9 |
| time | synthetic hard | 1min | OR Ensemble (IF+Z, q=0.995) | 0.860 +/- 0.055 | 0.835 +/- 0.088 | 0.845 +/- 0.059 | 0.879 +/- 0.071 | 0.958 | 0.0 +/- 0.0 | 0.5 +/- 0.9 |
| time | synthetic hard | 5min | Isolation Forest | 0.641 +/- 0.143 | 0.354 +/- 0.105 | 0.442 +/- 0.083 | 0.473 +/- 0.084 | 0.505 | 0.6 +/- 1.6 | 5.2 +/- 3.1 |
| time | synthetic hard | 5min | Z-score | 0.832 +/- 0.115 | 0.874 +/- 0.120 | 0.843 +/- 0.080 | 0.909 +/- 0.077 | 0.930 | 0.0 +/- 0.0 | 0.3 +/- 0.8 |
| time | synthetic hard | 5min | OneClassSVM | 0.779 +/- 0.085 | 0.902 +/- 0.088 | 0.829 +/- 0.053 | 0.905 +/- 0.080 | 0.979 | 0.0 +/- 0.0 | 1.1 +/- 1.7 |
| time | synthetic hard | 5min | OR Ensemble (IF+Z, q=0.995) | 0.852 +/- 0.079 | 0.854 +/- 0.096 | 0.848 +/- 0.062 | 0.898 +/- 0.065 | 0.945 | 0.0 +/- 0.0 | 0.7 +/- 1.5 |
| time | synthetic hard | 15min | Isolation Forest | 0.552 +/- 0.121 | 0.382 +/- 0.093 | 0.436 +/- 0.068 | 0.502 +/- 0.064 | 0.457 | 0.0 +/- 0.0 | 58.8 +/- 165.8 |
| time | synthetic hard | 15min | Z-score | 0.777 +/- 0.105 | 0.909 +/- 0.072 | 0.832 +/- 0.065 | 0.924 +/- 0.054 | 0.950 | 0.0 +/- 0.0 | 0.0 +/- 0.0 |
| time | synthetic hard | 15min | OneClassSVM | 0.753 +/- 0.117 | 0.903 +/- 0.063 | 0.816 +/- 0.076 | 0.887 +/- 0.062 | 0.960 | 0.0 +/- 0.0 | 0.5 +/- 2.0 |
| time | synthetic hard | 15min | OR Ensemble (IF+Z, q=0.995) | 0.751 +/- 0.140 | 0.920 +/- 0.045 | 0.819 +/- 0.084 | 0.931 +/- 0.039 | 0.966 | 0.0 +/- 0.0 | 0.0 +/- 0.0 |
| identity | synthetic hard | 1min | Isolation Forest | 0.564 +/- 0.143 | 0.201 +/- 0.049 | 0.292 +/- 0.063 | 0.341 +/- 0.074 | 0.397 | 0.9 +/- 0.9 | 120.2 +/- 498.3 |
| identity | synthetic hard | 1min | Z-score | 0.958 +/- 0.085 | 0.784 +/- 0.109 | 0.860 +/- 0.091 | 0.867 +/- 0.089 | 0.905 | 0.0 +/- 0.0 | 0.6 +/- 1.3 |
| identity | synthetic hard | 1min | OneClassSVM | 0.837 +/- 0.065 | 0.849 +/- 0.081 | 0.841 +/- 0.060 | 0.870 +/- 0.060 | 0.976 | 0.0 +/- 0.0 | 0.9 +/- 1.9 |
| identity | synthetic hard | 1min | OR Ensemble (IF+Z, q=0.995) | 0.895 +/- 0.056 | 0.816 +/- 0.107 | 0.851 +/- 0.077 | 0.878 +/- 0.080 | 0.942 | 0.0 +/- 0.0 | 0.5 +/- 1.0 |
| identity | synthetic hard | 5min | Isolation Forest | 0.649 +/- 0.160 | 0.298 +/- 0.060 | 0.401 +/- 0.073 | 0.457 +/- 0.101 | 0.439 | 0.4 +/- 1.2 | 5.8 +/- 2.2 |
| identity | synthetic hard | 5min | Z-score | 0.908 +/- 0.058 | 0.869 +/- 0.090 | 0.885 +/- 0.059 | 0.916 +/- 0.061 | 0.916 | 0.0 +/- 0.0 | 0.9 +/- 1.7 |
| identity | synthetic hard | 5min | OneClassSVM | 0.853 +/- 0.057 | 0.853 +/- 0.088 | 0.849 +/- 0.053 | 0.882 +/- 0.071 | 0.956 | 0.0 +/- 0.0 | 1.3 +/- 1.9 |
| identity | synthetic hard | 5min | OR Ensemble (IF+Z, q=0.995) | 0.854 +/- 0.076 | 0.865 +/- 0.087 | 0.856 +/- 0.062 | 0.906 +/- 0.076 | 0.949 | 0.0 +/- 0.0 | 1.4 +/- 1.9 |
| identity | synthetic hard | 15min | Isolation Forest | 0.591 +/- 0.163 | 0.338 +/- 0.053 | 0.423 +/- 0.065 | 0.471 +/- 0.093 | 0.416 | 0.0 +/- 0.0 | 35.6 +/- 115.0 |
| identity | synthetic hard | 15min | Z-score | 0.857 +/- 0.081 | 0.903 +/- 0.093 | 0.875 +/- 0.062 | 0.936 +/- 0.053 | 0.933 | 0.0 +/- 0.0 | 0.5 +/- 2.0 |
| identity | synthetic hard | 15min | OneClassSVM | 0.788 +/- 0.070 | 0.829 +/- 0.128 | 0.802 +/- 0.078 | 0.866 +/- 0.088 | 0.914 | 0.0 +/- 0.0 | 1.1 +/- 3.6 |
| identity | synthetic hard | 15min | OR Ensemble (IF+Z, q=0.995) | 0.801 +/- 0.084 | 0.915 +/- 0.066 | 0.850 +/- 0.048 | 0.932 +/- 0.058 | 0.960 | 0.0 +/- 0.0 | 1.1 +/- 3.5 |

## 3. Isolation Forest Hyperparameter & Scaling Sensitivity (synthetic hard, 20 seeds)

| Split | Dataset | Config | Precision | Recall | F1 | PR-AUC | ROC-AUC | Benign FPR |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| time | synthetic hard | `n_est=50,max_samples=auto,standard_log1p` | 0.602 +/- 0.121 | 0.322 +/- 0.097 | 0.410 +/- 0.088 | 0.441 +/- 0.080 | 0.855 +/- 0.030 | 0.0087 +/- 0.0045 |
| time | synthetic hard | `n_est=100,max_samples=auto,standard_log1p` | 0.625 +/- 0.145 | 0.346 +/- 0.102 | 0.432 +/- 0.080 | 0.464 +/- 0.079 | 0.862 +/- 0.030 | 0.0091 +/- 0.0052 |
| time | synthetic hard | `n_est=200,max_samples=auto,standard_log1p` | 0.641 +/- 0.143 | 0.354 +/- 0.105 | 0.442 +/- 0.083 | 0.473 +/- 0.084 | 0.864 +/- 0.030 | 0.0087 +/- 0.0056 |
| time | synthetic hard | `n_est=400,max_samples=auto,standard_log1p` | 0.631 +/- 0.131 | 0.374 +/- 0.111 | 0.459 +/- 0.089 | 0.483 +/- 0.084 | 0.868 +/- 0.030 | 0.0092 +/- 0.0050 |
| time | synthetic hard | `n_est=200,max_samples=64,standard_log1p` | 0.524 +/- 0.092 | 0.337 +/- 0.090 | 0.398 +/- 0.066 | 0.406 +/- 0.080 | 0.841 +/- 0.036 | 0.0129 +/- 0.0067 |
| time | synthetic hard | `n_est=200,max_samples=256,standard_log1p` | 0.641 +/- 0.143 | 0.354 +/- 0.105 | 0.442 +/- 0.083 | 0.473 +/- 0.084 | 0.864 +/- 0.030 | 0.0087 +/- 0.0056 |
| time | synthetic hard | `n_est=200,max_samples=auto,robust_log1p` | 0.641 +/- 0.143 | 0.354 +/- 0.105 | 0.442 +/- 0.083 | 0.473 +/- 0.084 | 0.864 +/- 0.030 | 0.0087 +/- 0.0056 |
| time | synthetic hard | `n_est=200,max_samples=auto,raw_unscaled` | 0.548 +/- 0.120 | 0.300 +/- 0.089 | 0.378 +/- 0.081 | 0.421 +/- 0.079 | 0.849 +/- 0.033 | 0.0104 +/- 0.0051 |
| identity | synthetic hard | `n_est=50,max_samples=auto,standard_log1p` | 0.592 +/- 0.136 | 0.281 +/- 0.064 | 0.374 +/- 0.074 | 0.454 +/- 0.101 | 0.835 +/- 0.043 | 0.0139 +/- 0.0074 |
| identity | synthetic hard | `n_est=100,max_samples=auto,standard_log1p` | 0.630 +/- 0.149 | 0.277 +/- 0.059 | 0.378 +/- 0.071 | 0.460 +/- 0.107 | 0.835 +/- 0.044 | 0.0120 +/- 0.0076 |
| identity | synthetic hard | `n_est=200,max_samples=auto,standard_log1p` | 0.649 +/- 0.160 | 0.298 +/- 0.060 | 0.401 +/- 0.073 | 0.457 +/- 0.101 | 0.833 +/- 0.041 | 0.0121 +/- 0.0077 |
| identity | synthetic hard | `n_est=400,max_samples=auto,standard_log1p` | 0.633 +/- 0.150 | 0.293 +/- 0.059 | 0.395 +/- 0.072 | 0.458 +/- 0.101 | 0.837 +/- 0.039 | 0.0124 +/- 0.0071 |
| identity | synthetic hard | `n_est=200,max_samples=64,standard_log1p` | 0.605 +/- 0.165 | 0.257 +/- 0.070 | 0.351 +/- 0.083 | 0.389 +/- 0.097 | 0.816 +/- 0.040 | 0.0124 +/- 0.0079 |
| identity | synthetic hard | `n_est=200,max_samples=256,standard_log1p` | 0.649 +/- 0.160 | 0.298 +/- 0.060 | 0.401 +/- 0.073 | 0.457 +/- 0.101 | 0.833 +/- 0.041 | 0.0121 +/- 0.0077 |
| identity | synthetic hard | `n_est=200,max_samples=auto,robust_log1p` | 0.649 +/- 0.160 | 0.298 +/- 0.060 | 0.401 +/- 0.073 | 0.457 +/- 0.101 | 0.833 +/- 0.041 | 0.0121 +/- 0.0077 |
| identity | synthetic hard | `n_est=200,max_samples=auto,raw_unscaled` | 0.625 +/- 0.165 | 0.275 +/- 0.070 | 0.375 +/- 0.083 | 0.429 +/- 0.092 | 0.820 +/- 0.042 | 0.0122 +/- 0.0072 |

## 4A. Slow-and-Low Evasion Sweep: Recall vs. Rate Scale & Spread (evasion sweep, 20 seeds)

Freshly seeded attacks (`seed + 3000`); `hard-v2` was not touched.

| Split | Dataset | Spread (win) | Rate Scale | IF Recall | Z-score Recall | OCSVM Recall | OR-Ens Recall |
| --- | --- | --- | --- | --- | --- | --- | --- |
| time | evasion sweep | 1 | 1.00 | 0.513 +/- 0.079 | 0.877 +/- 0.096 | 0.951 +/- 0.034 | 0.937 +/- 0.036 |
| time | evasion sweep | 1 | 0.50 | 0.411 +/- 0.118 | 0.876 +/- 0.086 | 0.954 +/- 0.044 | 0.887 +/- 0.071 |
| time | evasion sweep | 1 | 0.25 | 0.271 +/- 0.134 | 0.805 +/- 0.132 | 0.866 +/- 0.081 | 0.773 +/- 0.119 |
| time | evasion sweep | 1 | 0.10 | 0.232 +/- 0.112 | 0.816 +/- 0.133 | 0.841 +/- 0.085 | 0.777 +/- 0.121 |
| time | evasion sweep | 1 | 0.05 | 0.188 +/- 0.107 | 0.871 +/- 0.107 | 0.885 +/- 0.097 | 0.840 +/- 0.090 |
| time | evasion sweep | 3 | 1.00 | 0.413 +/- 0.092 | 0.857 +/- 0.105 | 0.928 +/- 0.034 | 0.864 +/- 0.067 |
| time | evasion sweep | 3 | 0.50 | 0.260 +/- 0.102 | 0.851 +/- 0.080 | 0.904 +/- 0.057 | 0.817 +/- 0.087 |
| time | evasion sweep | 3 | 0.25 | 0.171 +/- 0.103 | 0.782 +/- 0.116 | 0.769 +/- 0.109 | 0.739 +/- 0.127 |
| time | evasion sweep | 3 | 0.10 | 0.183 +/- 0.087 | 0.796 +/- 0.111 | 0.790 +/- 0.115 | 0.771 +/- 0.121 |
| time | evasion sweep | 3 | 0.05 | 0.172 +/- 0.107 | 0.864 +/- 0.107 | 0.876 +/- 0.101 | 0.838 +/- 0.102 |
| time | evasion sweep | 6 | 1.00 | 0.262 +/- 0.127 | 0.843 +/- 0.095 | 0.900 +/- 0.058 | 0.807 +/- 0.099 |
| time | evasion sweep | 6 | 0.50 | 0.178 +/- 0.092 | 0.846 +/- 0.087 | 0.846 +/- 0.093 | 0.801 +/- 0.089 |
| time | evasion sweep | 6 | 0.25 | 0.139 +/- 0.107 | 0.774 +/- 0.121 | 0.756 +/- 0.107 | 0.759 +/- 0.120 |
| time | evasion sweep | 6 | 0.10 | 0.178 +/- 0.090 | 0.788 +/- 0.115 | 0.791 +/- 0.121 | 0.771 +/- 0.124 |
| time | evasion sweep | 6 | 0.05 | 0.172 +/- 0.107 | 0.863 +/- 0.107 | 0.875 +/- 0.101 | 0.840 +/- 0.102 |
| identity | evasion sweep | 1 | 1.00 | 0.481 +/- 0.080 | 0.888 +/- 0.081 | 0.928 +/- 0.037 | 0.929 +/- 0.040 |
| identity | evasion sweep | 1 | 0.50 | 0.383 +/- 0.083 | 0.876 +/- 0.089 | 0.914 +/- 0.043 | 0.893 +/- 0.086 |
| identity | evasion sweep | 1 | 0.25 | 0.203 +/- 0.094 | 0.828 +/- 0.147 | 0.817 +/- 0.105 | 0.796 +/- 0.133 |
| identity | evasion sweep | 1 | 0.10 | 0.167 +/- 0.110 | 0.846 +/- 0.092 | 0.765 +/- 0.148 | 0.794 +/- 0.119 |
| identity | evasion sweep | 1 | 0.05 | 0.114 +/- 0.104 | 0.866 +/- 0.108 | 0.819 +/- 0.119 | 0.826 +/- 0.108 |
| identity | evasion sweep | 3 | 1.00 | 0.341 +/- 0.087 | 0.862 +/- 0.091 | 0.891 +/- 0.052 | 0.870 +/- 0.060 |
| identity | evasion sweep | 3 | 0.50 | 0.194 +/- 0.086 | 0.857 +/- 0.078 | 0.849 +/- 0.078 | 0.821 +/- 0.091 |
| identity | evasion sweep | 3 | 0.25 | 0.133 +/- 0.072 | 0.806 +/- 0.131 | 0.709 +/- 0.158 | 0.768 +/- 0.136 |
| identity | evasion sweep | 3 | 0.10 | 0.120 +/- 0.085 | 0.813 +/- 0.097 | 0.741 +/- 0.140 | 0.773 +/- 0.108 |
| identity | evasion sweep | 3 | 0.05 | 0.109 +/- 0.095 | 0.852 +/- 0.109 | 0.813 +/- 0.108 | 0.816 +/- 0.106 |
| identity | evasion sweep | 6 | 1.00 | 0.205 +/- 0.085 | 0.839 +/- 0.096 | 0.840 +/- 0.078 | 0.815 +/- 0.078 |
| identity | evasion sweep | 6 | 0.50 | 0.150 +/- 0.089 | 0.849 +/- 0.086 | 0.760 +/- 0.126 | 0.808 +/- 0.091 |
| identity | evasion sweep | 6 | 0.25 | 0.086 +/- 0.048 | 0.786 +/- 0.138 | 0.702 +/- 0.153 | 0.763 +/- 0.140 |
| identity | evasion sweep | 6 | 0.10 | 0.113 +/- 0.073 | 0.808 +/- 0.104 | 0.761 +/- 0.141 | 0.773 +/- 0.107 |
| identity | evasion sweep | 6 | 0.05 | 0.109 +/- 0.095 | 0.854 +/- 0.109 | 0.816 +/- 0.110 | 0.818 +/- 0.108 |

## 4B. Evasion Collapse Point (First Rate Scale Where Recall < 0.50)

| Split | Dataset | Spread (win) | Isolation Forest | Z-score | OneClassSVM | OR Ensemble |
| --- | --- | --- | --- | --- | --- | --- |
| time | evasion sweep | 1 | 0.50 | never (<0.05) | never (<0.05) | never (<0.05) |
| time | evasion sweep | 3 | 1.00 | never (<0.05) | never (<0.05) | never (<0.05) |
| time | evasion sweep | 6 | 1.00 | never (<0.05) | never (<0.05) | never (<0.05) |
| identity | evasion sweep | 1 | 1.00 | never (<0.05) | never (<0.05) | never (<0.05) |
| identity | evasion sweep | 3 | 1.00 | never (<0.05) | never (<0.05) | never (<0.05) |
| identity | evasion sweep | 6 | 1.00 | never (<0.05) | never (<0.05) | never (<0.05) |

## 5. OR Ensemble (`or_if_z_q995`) Explanation Coverage (synthetic hard, 20 seeds)

Shows how often alerts are triggered by IF only, Z-score only (where Tree-Path IF XAI does not fire as primary trigger), or both.

| Split | Dataset | Alert Subset | Total Alerts | IF Only | Z-score Only | Both | Tree-Path XAI Applicable (IF Only + Both) |
| --- | --- | --- | --- | --- | --- | --- | --- |
| time | synthetic hard | All Alerts | 810 | 119 (14.7%) | 474 (58.5%) | 217 (26.8%) | 41.5% |
| time | synthetic hard | True Positives (Attacks) | 685 | 45 (6.6%) | 449 (65.5%) | 191 (27.9%) | 34.4% |
| time | synthetic hard | False Positives (Benign) | 125 | 74 (59.2%) | 25 (20.0%) | 26 (20.8%) | 80.0% |
| identity | synthetic hard | All Alerts | 821 | 137 (16.7%) | 525 (63.9%) | 159 (19.4%) | 36.0% |
| identity | synthetic hard | True Positives (Attacks) | 697 | 45 (6.5%) | 500 (71.7%) | 152 (21.8%) | 28.3% |
| identity | synthetic hard | False Positives (Benign) | 124 | 92 (74.2%) | 25 (20.2%) | 7 (5.7%) | 79.8% |

## 6. What This Does and Does Not Show (Limitations)

- **Synthetic data:** All controlled precision, recall, F1, ablation, and evasion numbers come from synthetic CloudTrail streams (`gen_benign` and `gen_attacks`), not labelled production cloud breaches.
- **Author-written generator:** Both normal user behavior (`08:00-18:04 UTC`, zero sensitive API calls, fixed user service sets) and attack variants were authored in the same codebase. Detector rankings reflect how well each algorithm separates these synthetic assumptions—for example, `sensitive_count=0` in benign training strongly favors Z-score and `or_if_z_q995` here, whereas real enterprise accounts have occasional admin/IAM changes in benign traffic.
- **Moto fidelity:** Local Moto AWS emulation (`http://127.0.0.1:5000`) reproduces boto3 control-plane structures for IAM/S3/EC2/CloudTrail but does not emulate live multi-tenant CloudTrail delivery delays, STS cross-account federation noise, or realistic background automation.
- **Small identity count:** The synthetic benchmark simulates only `25` users (`5` held-out test users in `identity` split), producing wide user-cluster bootstrap CIs and limiting conclusions about large-fleet false-alarm scaling (`100` or `1,000` identities).
- **What this DOES show cleanly:** Without cross-split leakage, standalone Isolation Forest is sensitive to feature dilution when attacks occur at business hours from known IPs at low call rates, and its recall collapses quickly under slow-and-low dilution unless paired with Z-score or replaced by a density/margin detector.
