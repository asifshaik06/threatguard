# ThreatGuard Phase 2: Rigorous Test-Set Metrics, CIs, Latency, and Scenarios

All synthetic benchmarks are explicitly labelled **synthetic easy** or **synthetic hard**.
Real `flaws.cloud` logs are unlabelled and labelled **real (unlabelled alert rate only)**.
Production `models/baseline_v1.joblib` and `tau = 0.610` were NOT modified.

## 1. Main Multi-Seed Test Results (20 seeds, mean +/- std, Test Set Only)

| Split | Dataset | Detector | Precision | Recall | F1 | PR-AUC | ROC-AUC | Benign FPR |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| time | synthetic easy | Isolation Forest | 0.757 +/- 0.124 | 0.916 +/- 0.047 | 0.821 +/- 0.070 | 0.950 +/- 0.022 | 0.997 +/- 0.002 | 0.009 +/- 0.006 |
| time | synthetic easy | Z-score | 0.798 +/- 0.140 | 1.000 +/- 0.000 | 0.881 +/- 0.089 | 1.000 +/- 0.000 | 1.000 +/- 0.000 | 0.008 +/- 0.006 |
| time | synthetic easy | OneClassSVM | 0.731 +/- 0.111 | 1.000 +/- 0.000 | 0.840 +/- 0.078 | 0.998 +/- 0.005 | 1.000 +/- 0.000 | 0.011 +/- 0.006 |
| time | synthetic easy | LocalOutlierFactor | 0.645 +/- 0.149 | 0.738 +/- 0.232 | 0.678 +/- 0.181 | 0.819 +/- 0.189 | 0.992 +/- 0.009 | 0.011 +/- 0.005 |
| time | synthetic hard | Isolation Forest | 0.641 +/- 0.143 | 0.354 +/- 0.105 | 0.442 +/- 0.083 | 0.473 +/- 0.084 | 0.864 +/- 0.030 | 0.009 +/- 0.006 |
| time | synthetic hard | Z-score | 0.832 +/- 0.115 | 0.874 +/- 0.120 | 0.843 +/- 0.080 | 0.909 +/- 0.077 | 0.979 +/- 0.026 | 0.008 +/- 0.006 |
| time | synthetic hard | OneClassSVM | 0.779 +/- 0.085 | 0.902 +/- 0.088 | 0.829 +/- 0.053 | 0.905 +/- 0.080 | 0.979 +/- 0.021 | 0.011 +/- 0.006 |
| time | synthetic hard | LocalOutlierFactor | 0.715 +/- 0.123 | 0.711 +/- 0.205 | 0.703 +/- 0.160 | 0.819 +/- 0.143 | 0.969 +/- 0.023 | 0.011 +/- 0.005 |
| identity | synthetic easy | Isolation Forest | 0.784 +/- 0.111 | 0.911 +/- 0.061 | 0.835 +/- 0.060 | 0.947 +/- 0.030 | 0.996 +/- 0.002 | 0.012 +/- 0.008 |
| identity | synthetic easy | Z-score | 0.886 +/- 0.067 | 1.000 +/- 0.000 | 0.938 +/- 0.039 | 1.000 +/- 0.000 | 1.000 +/- 0.000 | 0.006 +/- 0.004 |
| identity | synthetic easy | OneClassSVM | 0.822 +/- 0.065 | 0.998 +/- 0.007 | 0.900 +/- 0.039 | 0.997 +/- 0.005 | 1.000 +/- 0.000 | 0.010 +/- 0.005 |
| identity | synthetic easy | LocalOutlierFactor | 0.496 +/- 0.313 | 0.459 +/- 0.344 | 0.467 +/- 0.328 | 0.596 +/- 0.263 | 0.968 +/- 0.021 | 0.012 +/- 0.006 |
| identity | synthetic hard | Isolation Forest | 0.649 +/- 0.160 | 0.298 +/- 0.060 | 0.401 +/- 0.073 | 0.457 +/- 0.101 | 0.833 +/- 0.041 | 0.012 +/- 0.008 |
| identity | synthetic hard | Z-score | 0.908 +/- 0.058 | 0.869 +/- 0.090 | 0.885 +/- 0.059 | 0.916 +/- 0.061 | 0.976 +/- 0.023 | 0.006 +/- 0.004 |
| identity | synthetic hard | OneClassSVM | 0.853 +/- 0.057 | 0.853 +/- 0.088 | 0.849 +/- 0.053 | 0.882 +/- 0.071 | 0.968 +/- 0.020 | 0.010 +/- 0.005 |
| identity | synthetic hard | LocalOutlierFactor | 0.708 +/- 0.141 | 0.540 +/- 0.264 | 0.590 +/- 0.231 | 0.686 +/- 0.196 | 0.933 +/- 0.039 | 0.012 +/- 0.006 |

## 2. Single-Seed Test Metrics & 95% Bootstrap CIs (n_boot=1000, seed=0)

| Split | Dataset | Detector | F1 (Window 95% CI) | PR-AUC (Window 95% CI) | ROC-AUC (Window 95% CI) | User-Cluster F1 95% CI |
| --- | --- | --- | --- | --- | --- | --- |
| time | synthetic easy | Isolation Forest | 0.889 [0.792, 0.960] | 0.983 [0.950, 1.000] | 1.000 [0.998, 1.000] | n/a (time split) |
| time | synthetic easy | Z-score | 0.951 [0.885, 1.000] | 1.000 [1.000, 1.000] | 1.000 [1.000, 1.000] | n/a (time split) |
| time | synthetic easy | OneClassSVM | 0.784 [0.667, 0.875] | 1.000 [1.000, 1.000] | 1.000 [1.000, 1.000] | n/a (time split) |
| time | synthetic easy | LocalOutlierFactor | 0.730 [0.600, 0.833] | 0.931 [0.852, 0.982] | 0.997 [0.994, 0.999] | n/a (time split) |
| time | synthetic hard | Isolation Forest | 0.525 [0.361, 0.667] | 0.544 [0.384, 0.694] | 0.922 [0.876, 0.960] | n/a (time split) |
| time | synthetic hard | Z-score | 0.849 [0.750, 0.931] | 0.850 [0.740, 0.942] | 0.954 [0.903, 0.991] | n/a (time split) |
| time | synthetic hard | OneClassSVM | 0.791 [0.685, 0.875] | 0.919 [0.828, 0.989] | 0.951 [0.885, 1.000] | n/a (time split) |
| time | synthetic hard | LocalOutlierFactor | 0.719 [0.605, 0.815] | 0.864 [0.763, 0.944] | 0.961 [0.913, 0.996] | n/a (time split) |
| identity | synthetic easy | Isolation Forest | 0.920 [0.816, 0.984] | 0.965 [0.903, 0.997] | 0.998 [0.995, 1.000] | [0.667, 1.000] |
| identity | synthetic easy | Z-score | 0.900 [0.806, 0.970] | 1.000 [1.000, 1.000] | 1.000 [1.000, 1.000] | [0.762, 0.925] |
| identity | synthetic easy | OneClassSVM | 0.947 [0.875, 1.000] | 0.991 [0.965, 1.000] | 1.000 [0.999, 1.000] | [0.933, 1.000] |
| identity | synthetic easy | LocalOutlierFactor | 0.000 [0.000, 0.000] | 0.431 [0.291, 0.622] | 0.969 [0.955, 0.982] | [0.000, 0.000] |
| identity | synthetic hard | Isolation Forest | 0.375 [0.174, 0.536] | 0.502 [0.331, 0.654] | 0.834 [0.757, 0.902] | [0.216, 0.634] |
| identity | synthetic hard | Z-score | 0.784 [0.667, 0.876] | 0.798 [0.677, 0.899] | 0.902 [0.825, 0.963] | [0.578, 0.911] |
| identity | synthetic hard | OneClassSVM | 0.849 [0.750, 0.929] | 0.774 [0.619, 0.902] | 0.903 [0.833, 0.961] | [0.805, 0.899] |
| identity | synthetic hard | LocalOutlierFactor | 0.213 [0.053, 0.385] | 0.423 [0.287, 0.576] | 0.869 [0.782, 0.934] | [0.049, 0.392] |

## 3. Per-Attack-Kind Recall & Detection Latency (16 Attack Runs, Test Set, seed=0)

| Split | Dataset | Detector | recon | exfil | privesc | evasion | Runs Detected | Latency Median (win) | Latency P90 (win) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| time | synthetic easy | Isolation Forest | 1.000 | 1.000 | 1.000 | 0.857 | 16/16 | 0.0 | 0.0 |
| time | synthetic easy | Z-score | 1.000 | 1.000 | 1.000 | 1.000 | 16/16 | 0.0 | 0.0 |
| time | synthetic easy | OneClassSVM | 1.000 | 1.000 | 1.000 | 1.000 | 16/16 | 0.0 | 0.0 |
| time | synthetic easy | LocalOutlierFactor | 1.000 | 1.000 | 0.714 | 1.000 | 15/16 | 0.0 | 0.0 |
| time | synthetic hard | Isolation Forest | 0.364 | 0.727 | 0.200 | 0.286 | 10/16 | 0.5 | 1.0 |
| time | synthetic hard | Z-score | 0.818 | 0.455 | 1.000 | 1.000 | 14/16 | 0.0 | 0.0 |
| time | synthetic hard | OneClassSVM | 0.818 | 0.909 | 1.000 | 1.000 | 16/16 | 0.0 | 0.5 |
| time | synthetic hard | LocalOutlierFactor | 0.818 | 0.727 | 0.800 | 1.000 | 15/16 | 0.0 | 1.2 |
| identity | synthetic easy | Isolation Forest | 1.000 | 1.000 | 1.000 | 0.429 | 15/16 | 0.0 | 0.0 |
| identity | synthetic easy | Z-score | 1.000 | 1.000 | 1.000 | 1.000 | 16/16 | 0.0 | 0.0 |
| identity | synthetic easy | OneClassSVM | 1.000 | 1.000 | 1.000 | 1.000 | 16/16 | 0.0 | 0.0 |
| identity | synthetic easy | LocalOutlierFactor | 0.000 | 0.000 | 0.000 | 0.000 | 0/16 | n/a | n/a |
| identity | synthetic hard | Isolation Forest | 0.182 | 0.636 | 0.000 | 0.000 | 6/16 | 0.5 | 1.5 |
| identity | synthetic hard | Z-score | 0.727 | 0.364 | 1.000 | 1.000 | 12/16 | 0.0 | 0.0 |
| identity | synthetic hard | OneClassSVM | 0.545 | 0.818 | 1.000 | 1.000 | 15/16 | 0.0 | 0.0 |
| identity | synthetic hard | LocalOutlierFactor | 0.000 | 0.000 | 0.400 | 0.167 | 4/16 | 0.0 | 0.7 |

## 4. Per-Scenario Recall Across 12 Scenarios (`backend/scenarios/definitions.py`, Synthetic Traces)

Synthetic CloudTrail traces derived from each scenario's relationship actions during business hours (`11:00 UTC`).

| Scenario ID | Category | Calls | Sensitive | IAM Changes | IF Detected (Time / ID) | Z-score Detected (Time / ID) | IF Score (Time) | Z-score (Time) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| privesc-excessive-iam | Privilege Escalation | 5 | 3 | 4 | MISS / MISS | PASS / PASS | 0.5684 | 16.0944 |
| privesc-risky-trust | Privilege Escalation | 3 | 0 | 0 | MISS / MISS | PASS / PASS | 0.5179 | 4.9969 |
| privesc-passrole-ec2 | Privilege Escalation | 3 | 0 | 1 | PASS / MISS | PASS / PASS | 0.6269 | 6.9315 |
| privesc-policy-version | Privilege Escalation | 3 | 0 | 3 | PASS / MISS | PASS / PASS | 0.6153 | 13.8629 |
| resource-s3-public | Resource Exposure | 2 | 0 | 0 | MISS / MISS | PASS / PASS | 0.5387 | 10.0000 |
| resource-s3-wildcard | Resource Exposure | 3 | 0 | 0 | MISS / MISS | MISS / MISS | 0.5534 | 2.6093 |
| resource-kms-unrestricted | Resource Exposure | 2 | 0 | 0 | MISS / MISS | PASS / PASS | 0.6117 | 9.9969 |
| resource-ec2-ingress-ssh | Resource Exposure | 1 | 0 | 0 | PASS / PASS | PASS / PASS | 0.6366 | 10.0000 |
| lateral-compromised-dev | Identity & Lateral Movement | 3 | 0 | 0 | MISS / MISS | PASS / PASS | 0.5561 | 4.9969 |
| lateral-role-chaining | Identity & Lateral Movement | 4 | 0 | 0 | PASS / PASS | PASS / PASS | 0.6844 | 9.9969 |
| lateral-create-access-key | Identity & Lateral Movement | 1 | 1 | 1 | PASS / PASS | PASS / PASS | 0.6366 | 9.9969 |
| defense-evasion-cloudtrail | Identity & Lateral Movement | 3 | 1 | 0 | MISS / MISS | PASS / PASS | 0.5892 | 6.9315 |

## 5. Expected False Alerts Per Day (Synthetic Benign Rate Scaled by Fleet Size)

Formula: `benign_fpr x windows_per_identity_per_day x num_identities`.

| Split | Dataset | Detector | Benign FPR | Win/ID/Day | 25 IDs / Day | 100 IDs / Day | 1000 IDs / Day |
| --- | --- | --- | --- | --- | --- | --- | --- |
| time | synthetic easy | Isolation Forest | 0.0056 | 8.53 | 1.20 | 4.80 | 48.00 |
| time | synthetic easy | Z-score | 0.0028 | 8.53 | 0.60 | 2.40 | 24.00 |
| time | synthetic easy | OneClassSVM | 0.0150 | 8.53 | 3.20 | 12.80 | 128.00 |
| time | synthetic easy | LocalOutlierFactor | 0.0169 | 8.53 | 3.60 | 14.40 | 144.00 |
| identity | synthetic easy | Isolation Forest | 0.0000 | 8.13 | 0.00 | 0.00 | 0.00 |
| identity | synthetic easy | Z-score | 0.0098 | 8.13 | 2.00 | 8.00 | 80.00 |
| identity | synthetic easy | OneClassSVM | 0.0049 | 8.13 | 1.00 | 4.00 | 40.00 |
| identity | synthetic easy | LocalOutlierFactor | 0.0049 | 8.13 | 1.00 | 4.00 | 40.00 |

## 6. Validation PR-Curve Candidate Thresholds Evaluated on Test Set (Isolation Forest)

| Split | Dataset | Rule (Selected on Val Only) | Val Tau | Test Precision | Test Recall | Test F1 | Test Benign FPR |
| --- | --- | --- | --- | --- | --- | --- | --- |
| time | synthetic easy | val_p99 | 0.6118 | 0.824 | 0.966 | 0.889 | 0.0056 |
| time | synthetic easy | val_max_f1 | 0.6186 | 0.931 | 0.931 | 0.931 | 0.0019 |
| time | synthetic easy | val_prec90 | 0.6186 | 0.931 | 0.931 | 0.931 | 0.0019 |
| time | synthetic hard | val_p99 | 0.6118 | 0.727 | 0.410 | 0.525 | 0.0056 |
| time | synthetic hard | val_max_f1 | 0.5822 | 0.435 | 0.513 | 0.471 | 0.0244 |
| time | synthetic hard | val_prec90 | 0.6178 | 0.875 | 0.359 | 0.509 | 0.0019 |
| identity | synthetic easy | val_p99 | 0.6410 | 1.000 | 0.852 | 0.920 | 0.0000 |
| identity | synthetic easy | val_max_f1 | 0.6636 | 1.000 | 0.778 | 0.875 | 0.0000 |
| identity | synthetic easy | val_prec90 | 0.6636 | 1.000 | 0.778 | 0.875 | 0.0000 |
| identity | synthetic hard | val_p99 | 0.6410 | 1.000 | 0.231 | 0.375 | 0.0000 |
| identity | synthetic hard | val_max_f1 | 0.5846 | 0.379 | 0.564 | 0.454 | 0.0592 |
| identity | synthetic hard | val_prec90 | 0.7023 | 1.000 | 0.077 | 0.143 | 0.0000 |

## 7. Real Dataset (`flaws.cloud`, 3 Chunks, 43,847 Windows) — Real (Unlabelled Alert Rate Only)

| Split (Calibration Source) | Dataset | Detector | Alert Rate (Unlabelled) |
| --- | --- | --- | --- |
| time | real (unlabelled alert rate only) | Isolation Forest | 18.46% |
| time | real (unlabelled alert rate only) | Z-score | 18.47% |
| time | real (unlabelled alert rate only) | OneClassSVM | 34.21% |
| time | real (unlabelled alert rate only) | LocalOutlierFactor | 73.56% |
| identity | real (unlabelled alert rate only) | Isolation Forest | 6.99% |
| identity | real (unlabelled alert rate only) | Z-score | 18.18% |
| identity | real (unlabelled alert rate only) | OneClassSVM | 29.70% |
| identity | real (unlabelled alert rate only) | LocalOutlierFactor | 69.85% |
