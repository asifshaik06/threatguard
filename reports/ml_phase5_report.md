# ThreatGuard Phase 5: Custom XAI Validation, Full-Mimicry Stress Test, and error_ratio Follow-Up

Production code under `backend/`, `models/baseline_v1.joblib`, and `tau = 0.610` remain untouched.
`shap` is pinned strictly in `requirements-dev.txt` (never in `requirements.txt`).

## 1. Tree-Path XAI vs. `shap.TreeExplainer` on IF Alerts (synthetic hard, 20 seeds)

SHAP values are negated (`-shap_values`) so positive magnitude indicates features shortening isolation paths (pushing toward anomaly), matching `xai.py` polarity.

| Split | Dataset | IF Alerts | Spearman Corr (mean +/- std) | Top-1 Overlap | Top-3 Overlap | Top Rank Disagreements (TP - SHAP) |
| --- | --- | --- | --- | --- | --- | --- |
| time | synthetic hard | 463 | 0.678 +/- 0.227 | 0.823 +/- 0.382 | 0.795 +/- 0.191 | enumeration_ratio (-2.92), first_ip (+2.80), first_service_ratio (+2.54) |
| identity | synthetic hard | 390 | 0.764 +/- 0.156 | 0.862 +/- 0.345 | 0.856 +/- 0.170 | enumeration_ratio (-2.88), first_ip (+2.21), first_service_ratio (+2.21) |

## 2. Top-1 Feature Deletion Test with 95% Bootstrap CIs (synthetic hard, 20 seeds)

Neutralizes the top-1 attributed feature to the training median/mode and measures the drop in anomaly score (`s0 - s_neutralized`).

| Split | Dataset | Detector | Attribution Method | Alerts | Mean Score Drop (95% CI) |
| --- | --- | --- | --- | --- | --- |
| time | synthetic hard | Isolation Forest | Tree-Path XAI | 463 | 0.0785 [0.0731, 0.0844] |
| time | synthetic hard | Isolation Forest | SHAP TreeExplainer (-sv) | 463 | 0.0790 [0.0738, 0.0848] |
| time | synthetic hard | Isolation Forest | Random Feature | 463 | 0.0114 [0.0086, 0.0142] |
| time | synthetic hard | Z-score | Standardized Z-score Share | 861 | 3.9897 [3.7752, 4.1800] |
| time | synthetic hard | Z-score | Random Feature | 861 | 0.2829 [0.1959, 0.3705] |
| identity | synthetic hard | Isolation Forest | Tree-Path XAI | 390 | 0.0719 [0.0679, 0.0764] |
| identity | synthetic hard | Isolation Forest | SHAP TreeExplainer (-sv) | 390 | 0.0725 [0.0686, 0.0769] |
| identity | synthetic hard | Isolation Forest | Random Feature | 390 | 0.0107 [0.0080, 0.0137] |
| identity | synthetic hard | Z-score | Standardized Z-score Share | 773 | 3.7220 [3.5242, 3.9408] |
| identity | synthetic hard | Z-score | Random Feature | 773 | 0.1893 [0.1178, 0.2600] |

## 3. Ground-Truth Causal Feature Hit Rate on True-Attack Alerts (synthetic hard)

Causal feature mapping derived from `gen_attacks(..., difficulty='hard')` in `backend/ml_engine/pipeline.py` (plus `first_ip` / `off_hours` when active in that window):

- `recon`: `['call_count', 'call_velocity', 'enumeration_ratio', 'error_ratio', 'unique_events', 'unique_services']`
- `exfil`: `['call_count', 'call_velocity', 'enumeration_ratio', 'first_service_ratio']`
- `privesc`: `['first_service_ratio', 'iam_change_count', 'sensitive_count']`
- `evasion`: `['first_service_ratio', 'sensitive_count', 'unique_services']`

| Split | Dataset | Alert Source | Attribution Method | True Attack Alerts | Top-1 Hit Rate | Top-3 Hit Rate |
| --- | --- | --- | --- | --- | --- | --- |
| time | synthetic hard | IF Alerts | Tree-Path XAI | 284 | 0.866 | 0.965 |
| time | synthetic hard | IF Alerts | SHAP (-sv) | 284 | 0.898 | 0.986 |
| time | synthetic hard | IF Alerts | Random | 284 | 0.486 | 0.835 |
| time | synthetic hard | Z-score Alerts | Standardized Z-score | 701 | 0.899 | 0.999 |
| time | synthetic hard | Z-score Alerts | Random | 701 | 0.388 | 0.780 |
| time | synthetic hard | OR Ensemble (`q=0.995`) | Unified (IF + Z) | 685 (explained: 100.0%) | 0.933 | 1.000 |
| identity | synthetic hard | IF Alerts | Tree-Path XAI | 240 | 0.925 | 0.971 |
| identity | synthetic hard | IF Alerts | SHAP (-sv) | 240 | 0.929 | 0.975 |
| identity | synthetic hard | IF Alerts | Random | 240 | 0.454 | 0.875 |
| identity | synthetic hard | Z-score Alerts | Standardized Z-score | 700 | 0.893 | 1.000 |
| identity | synthetic hard | Z-score Alerts | Random | 700 | 0.430 | 0.834 |
| identity | synthetic hard | OR Ensemble (`q=0.995`) | Unified (IF + Z) | 697 (explained: 100.0%) | 0.921 | 0.999 |

## 4. Full-Mimicry Stress Test (mimicry, 20 seeds, mean +/- std)

Adversary uses ONLY services, IPs, business hours, and call counts already present in each target identity's baseline.

| Split | Dataset | Detector | Precision | Recall | F1 | PR-AUC | ROC-AUC | Benign FPR |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| time | mimicry | Isolation Forest | 0.019 +/- 0.073 | 0.005 +/- 0.014 | 0.006 +/- 0.020 | 0.026 +/- 0.012 | 0.471 +/- 0.058 | 0.0088 +/- 0.0057 |
| time | mimicry | Z-score | 0.032 +/- 0.078 | 0.012 +/- 0.027 | 0.015 +/- 0.032 | 0.026 +/- 0.008 | 0.460 +/- 0.051 | 0.0078 +/- 0.0063 |
| time | mimicry | OneClassSVM | 0.008 +/- 0.025 | 0.005 +/- 0.014 | 0.006 +/- 0.018 | 0.028 +/- 0.008 | 0.538 +/- 0.032 | 0.0106 +/- 0.0059 |
| time | mimicry | OR Ensemble (IF+Z, q=0.995) | 0.059 +/- 0.218 | 0.007 +/- 0.017 | 0.010 +/- 0.025 | 0.026 +/- 0.012 | 0.471 +/- 0.058 | 0.0061 +/- 0.0037 |
| time | mimicry | Rule Baseline | 0.023 +/- 0.042 | 0.021 +/- 0.037 | 0.021 +/- 0.037 | 0.027 +/- 0.007 | 0.495 +/- 0.038 | 0.0086 +/- 0.0105 |
| identity | mimicry | Isolation Forest | 0.018 +/- 0.044 | 0.007 +/- 0.017 | 0.010 +/- 0.025 | 0.032 +/- 0.006 | 0.419 +/- 0.062 | 0.0121 +/- 0.0077 |
| identity | mimicry | Z-score | 0.050 +/- 0.110 | 0.009 +/- 0.019 | 0.015 +/- 0.031 | 0.037 +/- 0.010 | 0.426 +/- 0.059 | 0.0060 +/- 0.0040 |
| identity | mimicry | OneClassSVM | 0.028 +/- 0.078 | 0.007 +/- 0.017 | 0.011 +/- 0.026 | 0.043 +/- 0.013 | 0.518 +/- 0.064 | 0.0100 +/- 0.0050 |
| identity | mimicry | OR Ensemble (IF+Z, q=0.995) | 0.020 +/- 0.048 | 0.007 +/- 0.017 | 0.011 +/- 0.025 | 0.034 +/- 0.008 | 0.419 +/- 0.062 | 0.0100 +/- 0.0058 |
| identity | mimicry | Rule Baseline | 0.022 +/- 0.075 | 0.005 +/- 0.014 | 0.007 +/- 0.023 | 0.043 +/- 0.011 | 0.493 +/- 0.032 | 0.0052 +/- 0.0080 |

## 5A. `error_ratio` Follow-Up on VALIDATION Data Only (synthetic hard, 20 seeds)

| Split | Dataset | Variant | IF F1 (Val) | Z-score F1 (Val) | OCSVM F1 (Val) | OR-Ens F1 (Val) | OR-Ens PR-AUC (Val) | OR-Ens FPR (Val) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| time | synthetic hard (val) | `baseline_error_ratio` | 0.460 | 0.858 | 0.879 | 0.874 | 0.914 | 0.0076 |
| time | synthetic hard (val) | `min_calls_guard_5` | 0.491 | 0.923 | 0.871 | 0.920 | 0.954 | 0.0089 |
| time | synthetic hard (val) | `error_count_log` | 0.484 | 0.903 | 0.877 | 0.908 | 0.948 | 0.0090 |
| identity | synthetic hard (val) | `baseline_error_ratio` | 0.394 | 0.872 | 0.832 | 0.874 | 0.912 | 0.0075 |
| identity | synthetic hard (val) | `min_calls_guard_5` | 0.394 | 0.928 | 0.807 | 0.898 | 0.934 | 0.0071 |
| identity | synthetic hard (val) | `error_count_log` | 0.393 | 0.893 | 0.828 | 0.895 | 0.942 | 0.0081 |

## 5B. One-Shot Evaluation of Validation-Selected `error_ratio` Variant on Fresh `hard-v3` (`benign_seed=123, attack_seed=12345`)

| Split | Dataset | Detector | Baseline (`error_ratio`) F1 (PR-AUC) | Val-Selected Variant | Selected F1 (PR-AUC) | Selected FPR |
| --- | --- | --- | --- | --- | --- | --- |
| time | hard-v3 | Isolation Forest | 0.308 (0.378) | `min_calls_guard_5` | 0.345 (0.370) | 0.0306 |
| time | hard-v3 | Z-score | 0.814 (0.872) | `min_calls_guard_5` | 0.847 (0.905) | 0.0086 |
| time | hard-v3 | OneClassSVM | 0.796 (0.914) | `min_calls_guard_5` | 0.813 (0.906) | 0.0134 |
| time | hard-v3 | OR Ensemble (IF+Z, q=0.995) | 0.780 (0.869) | `min_calls_guard_5` | 0.847 (0.944) | 0.0086 |
| identity | hard-v3 | Isolation Forest | 0.327 (0.417) | `min_calls_guard_5` | 0.304 (0.379) | 0.0000 |
| identity | hard-v3 | Z-score | 0.911 (0.928) | `min_calls_guard_5` | 0.935 (0.940) | 0.0035 |
| identity | hard-v3 | OneClassSVM | 0.838 (0.854) | `min_calls_guard_5` | 0.861 (0.901) | 0.0035 |
| identity | hard-v3 | OR Ensemble (IF+Z, q=0.995) | 0.901 (0.896) | `min_calls_guard_5` | 0.935 (0.942) | 0.0035 |

## 6. What This Does and Does Not Show (Limitations)

- **Tree-Path vs. SHAP agreement:** High rank correlation and deletion score drop on synthetic IF alerts validate that `backend/ml_engine/xai.py` aligns closely with TreeSHAP on `IsolationForest`, **not** that `IsolationForest` itself has high recall on hard attacks (Phases 1-4 showed standalone IF recall is only ~`0.30-0.35`).
- **Production `explain_zscore_sample` bug noticed:** `backend/ml_engine/xai.py:163` subtracts `scaler.mean_` (fit on `log1p` features) from `x_raw` rather than `x_log`; our Phase 5 Z-score attribution (`explain_zscore_standardized`) uses `x_log` to match scoring, and `backend/ml_engine/xai.py` remains untouched until Phase 7 / post-approval.
- **Full-mimicry blind spot:** When an attacker restricts calls to an identity's already-seen services, IP, business hours, and baseline call rate without triggering `SENSITIVE`/`iam` signatures, **every** single-window detector (`IF`, `Z-score`, `OCSVM`, `OR-Ens`, `Rule`) collapses to near-chance recall (`~0.00-0.02`, PR-AUC `~0.03-0.05`).
- **Synthetic / author-written scope:** Ground-truth causal hit rates and `hard-v3` validation follow-ups reflect the synthetic generator's distributions (`25` total users, `5` test users in `identity` split, Moto emulation).
