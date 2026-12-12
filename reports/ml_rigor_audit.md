# ThreatGuard ML Evaluation Rigor Audit (Phase 0)

**Scope:** Audit only (no code or model edits).
**Files inspected:** `scripts/train_eval.py`, `scripts/multi_seed.py`, `scripts/make_table.py`, `backend/ml_engine/*`, `docs/results_table.md`, `docs/multi_seed_results.md`, `docs/ml_results.json`, `docs/decisions.md`, `docs/log.md`.

---

## (a) How Train, Validation, and Test Sets Are Split

Both `backend/ml_engine/trainer.py` (`prepare_controlled_splits`, lines 107-146) and `scripts/multi_seed.py` (lines 50-60) build the controlled synthetic benchmark as follows:

1. Concatenate raw events from `gen_benign(days=21, users=25, seed=...)` and `gen_attacks(seed=..., days=21)`, then sort chronologically by `time`.
2. Run `windows(raw_events)` once across the full 21-day combined stream to produce `(principal, win)` 5-minute feature rows.
3. Separate rows by ground-truth `label`:
   - `benign = all_windows[all_windows.label == 0]`
   - `attacks = all_windows[all_windows.label == 1]`
4. Split `benign` chronologically using `START = 2026-01-05 UTC`, `TRAIN_END = START + 10 days` (`2026-01-15 00:00 UTC`), `VAL_END = START + 14 days` (`2026-01-19 00:00 UTC`):
   - **Train (`train_benign`):** `benign.win < TRAIN_END` (Days 0-9; `1,632` windows for `benign_seed=0`).
   - **Validation (`val_benign`):** `(benign.win >= TRAIN_END) & (benign.win < VAL_END)` (Days 10-13, with Days 12-13 weekend skipped by `gen_benign`; `406` windows for `benign_seed=0`).
   - **Test benign (`test_benign`):** `benign.win >= VAL_END` (Days 14-20; `1,066` windows for `benign_seed=0`).
   - **Test attacks (`test_attacks`):** all `attacks` rows (`29` windows across 12 users for `attack_seed=1`; `gen_attacks` places all 16 attacks in Days 14-20).

**Key gap:** There is **no identity split**. All 25 synthetic users (`user-000` through `user-024`) appear in `train_benign`, `val_benign`, and `test_benign`, and all 12 attacked principals in `test_attacks` are sampled from those exact same 25 training identities.

In addition to the controlled synthetic split, `scripts/train_eval.py` evaluates two external datasets:
- **Real labelled attacks (`datasets/raw/new`):** 3 Splunk CloudTrail files (`splunk_bedrock.json`: 1 window, `splunk_s3_public_bucket.json`: 4 windows, `splunk_security_scanner.json`: 2 windows; 7 attack windows total, with no real benign control windows).
- **Real unlabelled traffic (`datasets/raw/flaws`):** First 3 `.json.gz` chunks by default (`43,847` windows in current `--verify-only` execution; `35,538` windows recorded in `docs/ml_results.json`).

---

## (b) Window Overlap and Cross-Split Identity/History Leakage

1. **Tumbling vs. overlapping windows:** Both `backend/ml_engine/pipeline.py` (`df["time"].dt.floor("5min")`, line 200) and `backend/ml_engine/window_aggregator.py` (`_floor_time`, lines 58-66) use fixed, non-overlapping (tumbling) 5-minute UTC buckets. Because `TRAIN_END` and `VAL_END` fall at `00:00 UTC` while `gen_benign` generates events only during `08:00-18:04 UTC` and `gen_attacks` generates events only during `03:00-03:54 UTC`, no single 5-minute bucket straddles a split boundary, and `0` raw `(principal, win)` buckets mix benign and attack events in the default `seed=0 / seed=1` run.
2. **Identity leakage across splits:** 25/25 identities in `val_benign`, 25/25 identities in `test_benign`, and 12/12 identities in `test_attacks` are present in `train_benign` with identical service profiles and source IPs.
3. **Cross-split stateful causal history leakage (`hist[p]`):** Because `windows(raw_events)` executes once on the full 21-day concatenated DataFrame before splitting:
   - Per-principal baseline state `hist[p]` (`svc`, `ips`, `hours`, `counts`) accumulated during `train_benign` (Days 0-9) carries directly into `val_benign` and `test_benign`/`test_attacks`. Validation and test identities never experience cold start (`warm = True` from prior splits).
   - Attack events in Days 14-20 mutate `hist[p]` for subsequent windows of the same identity:
     - Multi-window attacks insert the attacker IP, hour `03`, and elevated call count into `hist[p]` after the first window, causing 13/29 attack windows to have `first_ip = 0.0` and 17/29 attack windows to have `off_hours = 0.0`.
     - **122 of 1,066 `test_benign` windows** occur chronologically after an attack on the same principal, so their `call_velocity`, `first_service_ratio`, `first_ip`, and `off_hours` features are computed against attack-contaminated history.

---

## (c) Where `tau` Was Calibrated and on What Data

- **Location:** `calibrate_thresholds()` in `backend/ml_engine/trainer.py` (lines 283-305) and `scripts/multi_seed.py` (lines 62-65).
- **Rule and data:** `tau` is set to the `0.99` quantile (`CALIBRATION_QUANTILE = 0.99`, targeting a ~1% benign false-positive rate) of detector scores on the **synthetic** `val_benign` set (`406` windows from Days 10-13 across the same 25 training identities).
- **Calibrated values in `models/baseline_v1.joblib`** (confirmed via `python scripts/train_eval.py --verify-only`, `threshold_diffs = 0.0`):
  - `isolation_forest`: `0.6099879146769269` (`~0.610`)
  - `zscore`: `4.425702778554766`
  - `lof`: `4.267090940286025`
  - `ocsvm`: `-1.5025031593163904`
- **Limitations observed:**
  - `val_benign` has only `406` windows (5 of 406 exceed `tau`), causing noticeable quantile variance across seeds (in `docs/multi_seed_results.md`, 20-seed benign FPR is `0.008 +/- 0.005` for Isolation Forest and `0.017 +/- 0.011` for OneClassSVM).
  - Calibration uses benign-only synthetic data without evaluating validation precision/recall trade-offs. On real unlabelled `flaws.cloud` logs (`43,847` windows in current `--verify-only` run), Isolation Forest flags `18.61%` of windows (`9.79%` in the older `docs/ml_results.json`), far above the nominal 1% synthetic target.

---

## (d) Whether Anything Was Tuned on Test Data

1. **Explicit development-set tuning documented in `docs/decisions.md` and `docs/log.md`:**
   - `ZSCORE_VARIANCE_FLOOR = 0.1` (`backend/ml_engine/trainer.py:79, 274` and `backend/ml_engine/detector.py:145`) was added *after* seeing that Z-score missed `splunk_s3_public_bucket.json` because `sensitive_count` and `iam_change_count` had `0.0` variance in `train_benign`.
   - `docs/decisions.md` (Section 6) states: *"Decided after seeing the Splunk S3 public bucket result, so the 7 real windows are development cases, not a clean test."*
2. **Estimator hyperparameters and thresholds:**
   - `ISOLATION_FOREST_PARAMS` (`n_estimators=200, random_state=0`), `LOF_PARAMS` (`n_neighbors=20, novelty=True`), `OCSVM_PARAMS` (`nu=0.01, gamma="scale"`), and `CALIBRATION_QUANTILE = 0.99` are fixed constants in `backend/ml_engine/trainer.py`, and `calibrate_thresholds()` inspects only `val_benign` (not `test_benign` or `test_attacks`).
3. **Synthetic benchmark structural bias & stale JSON:**
   - `gen_benign()` generates traffic only at hours `08:00-18:04 UTC` with zero `SENSITIVE` or `iam` write calls (`scaler.mean_` is `0.0` for `sensitive_count`, `iam_change_count`, and `first_ip`), while `gen_attacks()` injects all attacks at `03:xx UTC` with foreign IPs (`203.0.113.x`) and high call bursts or sensitive APIs.
   - `docs/ml_results.json` is out of sync with the current `--verify-only` run on Tier 3 unlabelled `flaws.cloud` (`35,538` windows and `0.0979` IF alert rate in `docs/ml_results.json` vs. `43,847` windows and `0.1861` IF alert rate observed today).

---

## (e) Metrics Currently Reported

| Artifact | Scope | Metrics Reported | Key Omissions |
| --- | --- | --- | --- |
| `docs/ml_results.json` (`scripts/train_eval.py`) | Controlled synthetic (1 seed: `1,066` benign, `29` attack), 3 Splunk files (`7` windows), 3 `flaws` chunks | Controlled: `precision`, `recall`, `f1`, `pr_auc`, `benign_fpr`, `false_alarms_per_hour`; Splunk: per-file `windows`, `recall`; `flaws`: `windows`, `alert_rate` | No ROC-AUC, no confidence intervals, no per-scenario recall, no detection latency, no real benign FPR |
| `docs/results_table.md` (`scripts/make_table.py`) | Summary of `docs/ml_results.json` | `Controlled F1 (synthetic)`, `False alarms per hour (synthetic)`, `Real attack windows flagged` (`X of 7`), `flaws.cloud alert rate (unlabelled)` | Drops Precision, Recall, PR-AUC, and benign FPR from the summary table |
| `docs/multi_seed_results.md` (`scripts/multi_seed.py`) | Controlled synthetic (20 seeds, mean +/- std) | `Precision`, `Recall`, `F1`, `PR-AUC`, `Benign false-alarm rate` | No ROC-AUC, no bootstrap CIs, no per-scenario recall, no latency, no rule/supervised baselines |

---

## Baseline Verification Snapshot (Observed Commands)

- `.venv\Scripts\python.exe -m pytest -q` -> `287 passed in 31.50s`
- `.venv\Scripts\python.exe scripts/train_eval.py --verify-only`:
  - `windows: train=1632 validation=406 benign_test=1066 attack_windows=29`
  - `threshold_diffs`: `0.0` across all 4 detectors; `prediction_mismatches`: `0` of `1095` windows.
  - Controlled synthetic (`isolation_forest`): `precision=0.889`, `recall=0.828`, `f1=0.857`, `pr_auc=0.903`, `benign_fpr=0.0028`, `false_alarms_per_hour=0.028`.
  - Controlled synthetic (`zscore`): `precision=0.906`, `recall=1.0`, `f1=0.951`, `pr_auc=0.983`, `benign_fpr=0.0028`, `false_alarms_per_hour=0.028`.
  - Controlled synthetic (`lof`): `precision=0.5`, `recall=0.69`, `f1=0.58`, `pr_auc=0.732`, `benign_fpr=0.0188`, `false_alarms_per_hour=0.189`.
  - Controlled synthetic (`ocsvm`): `precision=0.5`, `recall=1.0`, `f1=0.667`, `pr_auc=1.0`, `benign_fpr=0.0272`, `false_alarms_per_hour=0.274`.
  - `old_real_unlabelled` (`43,847` windows): IF `alert_rate=0.1861`, Z-score `0.1847`, LOF `0.7345`, OCSVM `0.3431`.
