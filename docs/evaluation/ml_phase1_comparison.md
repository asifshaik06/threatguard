# ThreatGuard Phase 1: Leakage-Free Splits & Hard Synthetic Evaluation

**Branch:** `feature/ml-eval-rigor`
**Production artifact status:** `models/baseline_v1.joblib` and production `tau = 0.610` are **unchanged** (`scripts/train_eval.py --verify-only` reports `0.0` threshold and score diffs across `1,095` windows).

---

## 1. Stateful History & Split Policies

1. **Per-split windowing and attack-isolation (`backend/ml_engine/pipeline.py`, `backend/ml_engine/trainer.py`):**
   - `windows()` accepts `initial_history` (copied via `clone_history()`, never mutated in place), `freeze_history`, `update_on_attack`, and `return_history`.
   - **`time` split policy:** Raw events are filtered strictly by `TRAIN_END` (`2026-01-15 00:00 UTC`) and `VAL_END` (`2026-01-19 00:00 UTC`) *before* windowing. `hist[p]` is fitted only on `train_benign` (Days 0-9) and frozen read-only (`freeze_history=True`, `update_on_attack=False`) for `val_benign` and `test`. Chosen because test users are the same identities seen in training, and freezing prevents validation/test or attack windows from mutating training baselines.
   - **`identity` split policy:** Identities (`25` synthetic users) are partitioned into disjoint sets (`15` train / `5` val / `5` test, with `test` containing both attacked and purely benign users). Each split builds causal history independently from scratch using benign-only updates (`update_on_attack=False`), because validation and test identities do not exist in `train_history`.
   - **Post-attack benign tagging:** `test_benign` windows occurring after an attack on the same user are tagged `post_attack=True` and evaluated both with all clean benign windows (`controlled`) and excluding `post_attack` windows (`controlled_excluding_post_attack`).
2. **Hard synthetic attack mode (`gen_attacks(..., difficulty="hard")`):**
   - Randomizes attack hours (`65%` business hours `08:00-17:59 UTC`, `35%` off-hours), mixes previously seen benign IPs (`50%` `10.0.x.y`) with external IPs (`50%` `203.0.113.x`), and includes slow-and-low variants spread across 15 minutes (`900s`) with reduced call rates alongside moderate-rate variants.

---

## 2. Single-Seed Before / After Comparison (`benign_seed=0, attack_seed=1`)

All synthetic datasets below are explicitly **synthetic**; `splunk_*` (`7` windows) and `flaws.cloud` (`43,847` windows across 3 chunks) are **real**.

### Isolation Forest (Primary Detector)

| Setting | Dataset Type | Split Mode | Precision | Recall | F1 | PR-AUC | Benign FPR | False Alarms / Hr |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Baseline (before) | Easy synthetic | Legacy | 0.889 | 0.828 | 0.857 | 0.903 | 0.0028 | 0.028 |
| Phase 1 | Easy synthetic | Time | 0.824 | 0.966 | 0.889 | 0.983 | 0.0056 | 0.057 |
| Phase 1 (excl. post-attack) | Easy synthetic | Time | 0.848 | 0.966 | 0.903 | 0.983 | 0.0053 | 0.047 |
| Phase 1 | Hard synthetic | Time | 0.727 | 0.410 | 0.525 | 0.544 | 0.0056 | 0.057 |
| Phase 1 (excl. post-attack) | Hard synthetic | Time | 0.842 | 0.410 | 0.552 | 0.573 | 0.0037 | 0.028 |
| Phase 1 | Easy synthetic | Identity | 1.000 | 0.852 | 0.920 | 0.965 | 0.0000 | 0.000 |
| Phase 1 (excl. post-attack) | Easy synthetic | Identity | 1.000 | 0.852 | 0.920 | 0.965 | 0.0000 | 0.000 |
| Phase 1 | Hard synthetic | Identity | 1.000 | 0.231 | 0.375 | 0.502 | 0.0000 | 0.000 |
| Phase 1 (excl. post-attack) | Hard synthetic | Identity | 1.000 | 0.231 | 0.375 | 0.515 | 0.0000 | 0.000 |

### All Four Detectors (Single Seed, Clean Test Including Post-Attack Benign Windows)

| Split / Difficulty | Detector | Precision | Recall | F1 | PR-AUC | Benign FPR | False Alarms / Hr |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Legacy / Easy synthetic | Z-score | 0.906 | 1.000 | 0.951 | 0.983 | 0.0028 | 0.028 |
| Legacy / Easy synthetic | Isolation Forest | 0.889 | 0.828 | 0.857 | 0.903 | 0.0028 | 0.028 |
| Legacy / Easy synthetic | LocalOutlierFactor | 0.500 | 0.690 | 0.580 | 0.732 | 0.0188 | 0.189 |
| Legacy / Easy synthetic | OneClassSVM | 0.500 | 1.000 | 0.667 | 1.000 | 0.0272 | 0.274 |
| Time / Easy synthetic | Z-score | 0.906 | 1.000 | 0.951 | 1.000 | 0.0028 | 0.028 |
| Time / Easy synthetic | Isolation Forest | 0.824 | 0.966 | 0.889 | 0.983 | 0.0056 | 0.057 |
| Time / Easy synthetic | LocalOutlierFactor | 0.600 | 0.931 | 0.730 | 0.931 | 0.0169 | 0.170 |
| Time / Easy synthetic | OneClassSVM | 0.644 | 1.000 | 0.784 | 1.000 | 0.0150 | 0.151 |
| Time / Hard synthetic | Z-score | 0.912 | 0.795 | 0.849 | 0.850 | 0.0028 | 0.028 |
| Time / Hard synthetic | Isolation Forest | 0.727 | 0.410 | 0.525 | 0.544 | 0.0056 | 0.057 |
| Time / Hard synthetic | LocalOutlierFactor | 0.640 | 0.821 | 0.719 | 0.864 | 0.0169 | 0.170 |
| Time / Hard synthetic | OneClassSVM | 0.692 | 0.923 | 0.791 | 0.919 | 0.0150 | 0.151 |
| Identity / Easy synthetic | Z-score | 0.818 | 1.000 | 0.900 | 1.000 | 0.0098 | 0.014 |
| Identity / Easy synthetic | Isolation Forest | 1.000 | 0.852 | 0.920 | 0.965 | 0.0000 | 0.000 |
| Identity / Easy synthetic | LocalOutlierFactor | 0.000 | 0.000 | 0.000 | 0.431 | 0.0049 | 0.007 |
| Identity / Easy synthetic | OneClassSVM | 0.900 | 1.000 | 0.947 | 0.991 | 0.0049 | 0.007 |
| Identity / Hard synthetic | Z-score | 0.829 | 0.744 | 0.784 | 0.798 | 0.0099 | 0.014 |
| Identity / Hard synthetic | Isolation Forest | 1.000 | 0.231 | 0.375 | 0.502 | 0.0000 | 0.000 |
| Identity / Hard synthetic | LocalOutlierFactor | 0.625 | 0.128 | 0.213 | 0.423 | 0.0049 | 0.007 |
| Identity / Hard synthetic | OneClassSVM | 0.912 | 0.795 | 0.849 | 0.774 | 0.0049 | 0.007 |

---

## 3. 20-Seed Mean +/- Std Comparison (`scripts/multi_seed.py`)

| Setting | Detector | Precision | Recall | F1 | PR-AUC | Benign FPR |
| --- | --- | --- | --- | --- | --- | --- |
| Legacy / Easy synthetic | Z-score | 0.792 +/- 0.141 | 0.918 +/- 0.078 | 0.838 +/- 0.074 | 0.958 +/- 0.024 | 0.008 +/- 0.006 |
| Legacy / Easy synthetic | Isolation Forest | 0.760 +/- 0.121 | 0.802 +/- 0.074 | 0.772 +/- 0.067 | 0.862 +/- 0.045 | 0.008 +/- 0.005 |
| Legacy / Easy synthetic | LocalOutlierFactor | 0.573 +/- 0.139 | 0.610 +/- 0.186 | 0.573 +/- 0.137 | 0.679 +/- 0.144 | 0.013 +/- 0.007 |
| Legacy / Easy synthetic | OneClassSVM | 0.642 +/- 0.157 | 0.979 +/- 0.023 | 0.764 +/- 0.118 | 0.982 +/- 0.018 | 0.017 +/- 0.011 |
| Time / Easy synthetic | Z-score | 0.799 +/- 0.140 | 1.000 +/- 0.000 | 0.881 +/- 0.089 | 1.000 +/- 0.000 | 0.008 +/- 0.006 |
| Time / Easy synthetic | Isolation Forest | 0.757 +/- 0.124 | 0.916 +/- 0.047 | 0.821 +/- 0.070 | 0.950 +/- 0.022 | 0.009 +/- 0.006 |
| Time / Easy synthetic | LocalOutlierFactor | 0.645 +/- 0.149 | 0.738 +/- 0.232 | 0.678 +/- 0.181 | 0.819 +/- 0.189 | 0.011 +/- 0.005 |
| Time / Easy synthetic | OneClassSVM | 0.731 +/- 0.111 | 1.000 +/- 0.000 | 0.840 +/- 0.078 | 0.998 +/- 0.005 | 0.011 +/- 0.006 |
| Time / Hard synthetic | Z-score | 0.832 +/- 0.115 | 0.874 +/- 0.120 | 0.843 +/- 0.080 | 0.909 +/- 0.077 | 0.008 +/- 0.006 |
| Time / Hard synthetic | Isolation Forest | 0.641 +/- 0.144 | 0.354 +/- 0.105 | 0.442 +/- 0.083 | 0.473 +/- 0.084 | 0.009 +/- 0.006 |
| Time / Hard synthetic | LocalOutlierFactor | 0.715 +/- 0.123 | 0.711 +/- 0.205 | 0.703 +/- 0.160 | 0.819 +/- 0.143 | 0.011 +/- 0.005 |
| Time / Hard synthetic | OneClassSVM | 0.780 +/- 0.085 | 0.902 +/- 0.088 | 0.829 +/- 0.053 | 0.905 +/- 0.080 | 0.011 +/- 0.006 |
| Identity / Easy synthetic | Z-score | 0.886 +/- 0.067 | 1.000 +/- 0.000 | 0.938 +/- 0.039 | 1.000 +/- 0.000 | 0.006 +/- 0.004 |
| Identity / Easy synthetic | Isolation Forest | 0.784 +/- 0.111 | 0.911 +/- 0.061 | 0.835 +/- 0.060 | 0.947 +/- 0.030 | 0.012 +/- 0.008 |
| Identity / Easy synthetic | LocalOutlierFactor | 0.496 +/- 0.313 | 0.459 +/- 0.344 | 0.467 +/- 0.328 | 0.596 +/- 0.263 | 0.012 +/- 0.006 |
| Identity / Easy synthetic | OneClassSVM | 0.822 +/- 0.065 | 0.998 +/- 0.007 | 0.900 +/- 0.039 | 0.997 +/- 0.005 | 0.010 +/- 0.005 |
| Identity / Hard synthetic | Z-score | 0.908 +/- 0.058 | 0.869 +/- 0.090 | 0.885 +/- 0.059 | 0.916 +/- 0.061 | 0.006 +/- 0.004 |
| Identity / Hard synthetic | Isolation Forest | 0.649 +/- 0.160 | 0.298 +/- 0.060 | 0.401 +/- 0.073 | 0.457 +/- 0.100 | 0.012 +/- 0.008 |
| Identity / Hard synthetic | LocalOutlierFactor | 0.708 +/- 0.141 | 0.540 +/- 0.264 | 0.590 +/- 0.231 | 0.686 +/- 0.196 | 0.012 +/- 0.006 |
| Identity / Hard synthetic | OneClassSVM | 0.853 +/- 0.057 | 0.853 +/- 0.088 | 0.849 +/- 0.053 | 0.882 +/- 0.071 | 0.010 +/- 0.005 |

---

## 4. Recalibrated Threshold `tau` vs. Real `flaws.cloud` Alert Rate (`43,847` Windows)

| Split Mode | IF `tau` (99th pct, synthetic val) | `flaws.cloud` Alert Rate (real, unlabelled) | Splunk `s3_public_bucket` Recall (4 windows) |
| --- | --- | --- | --- |
| Legacy (saved `baseline_v1.joblib`) | 0.609988 | 18.61% | 1.000 (4/4) |
| Time (frozen train history) | 0.611783 | 18.46% | 1.000 (4/4) |
| Identity (disjoint users + warmup) | 0.641043 | 6.99% | 0.000 (0/4) |

---

## 5. Commands Executed

```powershell
.venv\Scripts\python.exe scripts/train_eval.py --verify-only
.venv\Scripts\python.exe scripts/train_eval.py --split-mode time --attack-mode easy --eval-only --metrics-output docs/evaluation/raw/phase1_time_easy.json
.venv\Scripts\python.exe scripts/train_eval.py --split-mode time --attack-mode hard --eval-only --metrics-output docs/evaluation/raw/phase1_time_hard.json
.venv\Scripts\python.exe scripts/train_eval.py --split-mode identity --attack-mode easy --eval-only --metrics-output docs/evaluation/raw/phase1_identity_easy.json
.venv\Scripts\python.exe scripts/train_eval.py --split-mode identity --attack-mode hard --eval-only --metrics-output docs/evaluation/raw/phase1_identity_hard.json
.venv\Scripts\python.exe scripts/multi_seed.py 20 --split-mode time --attack-mode easy --output docs/evaluation/raw/phase1_multiseed_time_easy.md
.venv\Scripts\python.exe scripts/multi_seed.py 20 --split-mode time --attack-mode hard --output docs/evaluation/raw/phase1_multiseed_time_hard.md
.venv\Scripts\python.exe scripts/multi_seed.py 20 --split-mode identity --attack-mode easy --output docs/evaluation/raw/phase1_multiseed_identity_easy.md
.venv\Scripts\python.exe scripts/multi_seed.py 20 --split-mode identity --attack-mode hard --output docs/evaluation/raw/phase1_multiseed_identity_hard.md
```
