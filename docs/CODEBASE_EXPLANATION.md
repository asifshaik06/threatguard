# ThreatGuard Codebase Explanation

This guide explains the complete folder structure, source files, classes, functions, and module connections in **ThreatGuard** (AI-Based Cloud Security Monitoring and Threat Detection System) in plain language so a B.Tech CSE (AI & ML) student can understand and explain every file in VS Code to a project guide.

---

## 1. Complete Folder Structure

```text
c:\cloudguardian/
|-- app.py                          # Main Flask application, cloud rules, simulated attacks, startup
|-- requirements.txt                # Pinned Python dependencies (Flask, boto3, moto, scikit-learn, networkx, pytest)
|-- AGENTS.md                       # Repository conventions, safety invariants, and verification rules
|-- cg_audit.db                     # Local SQLite database (hash-chained audit ledger + FinOps cost reports)
|-- models/
|   `-- baseline_v1.joblib          # Trained ML model bundle (StandardScaler + IsolationForest + LOF + OneClassSVM)
|-- backend/                        # Modular backend packages
|   |-- aws_guard.py                # Safety boundary preventing unapproved live AWS calls
|   |-- security.py                 # Operator key auth, session cookies, CSRF validation, Telegram & log redaction
|   |-- state.py                    # Thread-safe StateStore + SQLite WAL hash-chained audit ledger
|   |-- posture.py                  # Authoritative 0-100% security posture score calculation
|   |-- dashboard_api.py            # Dashboard REST APIs (audit, findings, decide, rollback, ml, rules)
|   |-- telemetry.py                # Telemetry time-series, MITRE ATT&CK mapping, composite risk scoring
|   |-- replay.py                   # Replays recorded CloudTrail JSON/GZ datasets through ingestion + ML
|   |-- ingestion/                  # Real-time event validation and feature-window pipeline
|   |   |-- event_schema.py         # Pydantic Event data model
|   |   |-- validator.py            # Event schema & de-duplication guard
|   |   `-- stream.py               # EventStreamPipeline uniting validation, aggregation, ML, and XAI
|   |-- ml_engine/                  # Machine learning runtime, streaming features, and explainability
|   |   |-- pipeline.py             # Offline/batch feature engineering & synthetic log generators
|   |   |-- window_aggregator.py    # Real-time 5-minute sliding window aggregator (training/serving parity)
|   |   |-- detector.py             # RuntimeDetector loading baseline_v1.joblib and scoring live windows
|   |   `-- xai.py                  # Tree-Path Information Gain Attribution + Z-score XAI
|   |-- graph/                      # NetworkX IAM capability graph, escalation paths, blast radius
|   |   |-- iam_graph.py            # Directed multigraph modeling AWS identities, policies, and resources
|   |   |-- policy_evaluator.py     # AWS IAM Allow / Explicit Deny / wildcard permission evaluator
|   |   |-- escalation.py           # Detects multi-hop privilege escalation paths to admin
|   |   |-- blast_radius.py         # Quantifies compromise reachability and exposure severity (0-100)
|   |   `-- api.py                  # Flask endpoints under /api/graph/*
|   |-- scenarios/                  # Interactive Attack Simulation & Verification Lab
|   |   |-- models.py               # Dataclasses/enums for scenarios, IAM policies, findings, and runs
|   |   |-- definitions.py          # Pre-built multi-step cloud attack scenario catalog
|   |   |-- session.py              # Thread-safe ScenarioSessionManager executing isolated scenario runs
|   |   |-- remediation.py          # Applies & independently verifies fixes per scenario finding
|   |   `-- api.py                  # Flask endpoints under /api/scenarios/*
|   |-- soc/                        # Security Operations Center (Alerts, Incidents, Remediation Lifecycle)
|   |   |-- models.py               # Enums & models for AlertRecord, IncidentRecord, RemediationTask
|   |   |-- store.py                # In-memory SOCStore linking alerts -> incidents -> remediation tasks
|   |   `-- api.py                  # Flask endpoints under /api/alerts, /api/incidents, /api/remediations, /api/architecture, /api/demo
|   `-- cost/                       # Cloud FinOps Cost Intelligence & Optimization
|       |-- pricing.py              # PricingCatalog & PricingEntry loader for pricing_dataset.json
|       |-- pricing_dataset.json    # Static AWS reference prices (EC2, EBS, S3, EIP, CloudTrail)
|       |-- inventory.py            # Collects live/Moto AWS infrastructure metrics for cost analysis
|       |-- estimator.py            # Computes hourly, monthly, and annual cost breakdowns
|       |-- optimizer.py            # Detects idle instances, unattached EBS, untagged assets, oversized tiers
|       |-- remediation.py          # FinOps human-in-the-loop remediation tasks via SOCStore
|       |-- reports.py              # Generates structured Markdown/JSON optimization reports saved in SQLite
|       |-- demo_scenario.py        # FinOps high-waste demo scenario seed/inspect/reset handlers
|       `-- api.py                  # Flask endpoints under /api/cost/*
|-- scripts/                        # Offline training, benchmarking, and pre-commit verification tools
|   |-- train_eval.py               # Trains scaler & 3 unsupervised models, calibrates thresholds, saves baseline_v1.joblib
|   |-- multi_seed.py               # Repeats controlled synthetic benchmark across 20 random seeds
|   |-- make_table.py               # Formats docs/ml_results.json into docs/results_table.md
|   |-- gitleaks_precommit.py       # Pre-commit secret scanner for staged Git diffs
|   |-- docs/                       # Documentation/README validator (validate_readme.py)
|   |-- quality/                    # KaTeX validator (validate_math.py)
|   `-- security/                   # Repository-wide secret scanner (scan_secrets.py)
|-- static/                         # Single-Page Application (SPA) frontend
|   |-- index.html                  # HTML shell, design-system CSS, modals/toasts, hash router & polling loop
|   |-- views.js                    # View templates, slide-over drawers, authFetch, DOM interaction handlers
|   |-- charts.js                   # Apache ECharts visualization builders & responsive lifecycle manager
|   `-- vendor/echarts.min.js       # Vendored Apache ECharts bundle (offline-ready)
|-- datasets/                       # Raw and processed CloudTrail logs + provenance metadata
|   |-- metadata/                   # Source, license, hash, and record-count markdown files
|   |-- processed/                  # Sample review CSV generated by train_eval.py
|   `-- raw/                        # flaws.cloud CloudTrail archive & Splunk attack scenarios
|-- docs/                           # Technical explanations, ML benchmark results, decision logs
|   `-- abstracts/                  # Approved and proposed academic project abstracts (.docx, .pdf)
|-- reports/                        # Quality assurance audit report (independent_qa_audit.md)
`-- tests/
    |-- unit/                       # Fast unit tests for security, posture, ML, XAI, graph, SOC, FinOps
    `-- integration/                # End-to-end Flask API & security workflow tests
```

---

## 2. How Everything Connects (End-to-End Architecture)

Think of ThreatGuard in **five connected layers**:

1. **Cloud Emulation & Safety Layer (`backend/aws_guard.py`)**:
   Every AWS SDK (`boto3`) call passes through `aws_guard.get_aws_client()`, which points to a local Moto AWS emulator (`http://127.0.0.1:5000`) by default and blocks real AWS mutations unless `CG_ALLOW_LIVE_SETUP=1` is set.
2. **Event Ingestion & ML Detection Layer (`backend/ingestion/` + `backend/ml_engine/`)**:
   Cloud events (from simulated attacks, Moto polling, or dataset replay) flow into `EventStreamPipeline.ingest()` in `backend/ingestion/stream.py`. Events are validated by `validator.py`, aggregated into 5-minute principal windows by `StreamingWindowAggregator`, and scored by `RuntimeDetector` using `models/baseline_v1.joblib` with Tree-Path XAI in `xai.py`.
3. **IAM Capability Graph Layer (`backend/graph/`)**:
   Cloud identities, inline/managed policies, and resources are modeled as a directed NetworkX multigraph in `IAMCapabilityGraph`. `escalation.py` searches multi-hop paths toward `AdministratorAccess`, and `blast_radius.py` scores downstream impact from 0 to 100.
4. **State, Posture, SOC & FinOps Core (`backend/state.py`, `backend/posture.py`, `backend/soc/`, `backend/scenarios/`, `backend/cost/`)**:
   - `StateStore` (`backend/state.py`) stores runtime state behind thread locks and writes every security action into a SHA-256 hash-chained SQLite ledger (`cg_audit.db`).
   - `compute_posture_score()` (`backend/posture.py`) calculates the 0-100% security score directly from live checks and verified remediations.
   - `SOCStore` (`backend/soc/store.py`) manages alerts, escalated incidents, and human-in-the-loop remediation tasks.
5. **Flask API & Single-Page Frontend (`app.py`, `backend/*_api.py`, `static/`)**:
   `app.py` wires all route modules onto a single Flask `app` instance. The browser loads `static/index.html`, `static/charts.js`, and `static/views.js`, polls `/api/state` and `/api/metrics`, renders interactive ECharts visualizations, and sends authenticated POST requests (`X-CSRF-Token` + session cookie) for simulations, approvals, and rollbacks.

---

## 3. Core File-by-File Breakdown

### Root Entry Point
- **`app.py`**:
  - *Purpose*: Creates the Flask app (`app`), initializes `StateStore`, `SOCStore`, `ScenarioSessionManager`, `IAMCapabilityGraph`, `RuntimeDetector`, `StreamingWindowAggregator`, and `EventStreamPipeline`, registers all API modules, runs background Moto monitoring, and serves `/`.
  - *Key Functions*:
    - `c_s3()`, `c_ct()`, `c_sg()`, `c_key()`: Check functions inspecting Moto/AWS resources (S3 public access, CloudTrail logging, open SSH port 22, leaked/unused IAM key).
    - `a_s3()`, `a_ct()`, `a_sg()`, `a_key()`: Simulated attack triggers in local simulator mode.
    - `f_s3()`, `f_ct()`, `f_sg()`, `f_key()`: Remediation executors invoked only after operator approval.
    - `ml_check()`: Runs the 12-feature `StreamingWindowAggregator` + `RuntimeDetector` pipeline on incoming API telemetry and updates legacy ML score history.
    - `raise_finding(k, evs, explain)`: Records a finding, triggers anomaly alert gating, notifies SOC/Telegram if configured, and updates `StateStore`.
    - `decide(k, d)`: Executes operator approval (`ok`) or rejection (`no`) against the simulator and verifies the fix.
    - `scan()`: Polls cloud state and recomputes the posture score via `compute_posture_score()`.

### Backend Security, State, and Posture
- **`backend/aws_guard.py`**:
  - *Functions*: `is_simulator_available()`, `validate_endpoint_url()`, `is_live_aws()`, `is_dry_run()`, `is_live_setup_allowed()`, `get_aws_client()`, `resolve_account_id()`, `safe_setup()`, `safe_execute_remediation()`.
  - *Connection*: Used by `app.py`, `backend/scenarios/`, `backend/graph/`, `backend/cost/`, and `backend/dashboard_api.py` before any `boto3` client call.
- **`backend/security.py`**:
  - *Classes & Functions*: `SessionStore` (in-memory expiring session & CSRF token store), `load_api_key_from_file()`, `verify_operator_credential()`, `extract_token_from_request()`, `is_authenticated()`, `is_csrf_valid()`, `require_auth` (Flask decorator protecting every mutating `POST` route), `is_telegram_user_authorized()`, `validate_telegram_callback_data()`, `redact_sensitive_data()`.
  - *Connection*: Protects all state-changing endpoints in `app.py`, `dashboard_api.py`, `soc/api.py`, `scenarios/api.py`, `cost/api.py`, and `replay.py`.
- **`backend/state.py`**:
  - *Class*: `StateStore`.
  - *Why*: Multiple background threads (Moto poller, Telegram poller, HTTP handlers) read and mutate state concurrently. `StateStore` protects memory via `threading.RLock()` and persists tamper-evident audit logs and cost reports to SQLite in WAL mode (`cg_audit.db`).
  - *Ledger Integrity*: Each audit row stores `hash = SHA256(prev_hash + entry_text)` so `query_audit_trail()` detects any retroactive edit or deletion.
- **`backend/posture.py`**:
  - *Function*: `compute_posture_score(rules, state_store, soc_store)`.
  - *Why*: Ensures security score cannot be inflated superficially. Deducts weights (`ct: 30`, `s3: 25`, `sg: 25`, `key: 20`) unless the cloud check passes AND any matching finding/SOC task is fixed and verified.

### API & Telemetry Modules
- **`backend/dashboard_api.py`**: Registers `/api/finding/<k>`, `/api/decide/<k>/<d>`, `/api/rollback/<k>`, `/api/audit`, `/api/events`, `/api/ml`, `/api/datasets`, and `/api/rules`. Enforces resource configuration fingerprinting (`fingerprint()`) so approvals become stale if cloud config shifts before execution.
- **`backend/telemetry.py`**: Registers `/api/metrics` and enriches findings with MITRE ATT&CK metadata (`MITRE`), Asset criticality (`ASSET`), and composite 0-100 risk scores combining CSPM severity (35%), ML anomaly ratio (35%), and Asset criticality (30%).
- **`backend/replay.py`**: Registers `/api/replay/datasets` and `/api/replay/<dataset_id>`, normalizing raw AWS CloudTrail records (`.json`, `.jsonl`, `.json.gz`) and streaming them through `EventStreamPipeline`.

### Ingestion & ML Engine
- **`backend/ingestion/event_schema.py`**: Defines the immutable/validated Pydantic `Event` model.
- **`backend/ingestion/validator.py`**: Checks schema validity and drops duplicate `(event_id, principal_id, event_name, timestamp)` events.
- **`backend/ingestion/stream.py`**: `EventStreamPipeline.ingest()` validates an event -> updates `StreamingWindowAggregator` -> scores warm windows via `RuntimeDetector` -> generates Tree-Path XAI attributions via `xai.py` -> invokes the alert callback (`_ml_alert_callback` in `app.py`).
- **`backend/ml_engine/pipeline.py`**: Shared feature extraction logic (`windows()`) and synthetic traffic generators (`gen_benign()`, `gen_attacks()`).
- **`backend/ml_engine/window_aggregator.py`**: `StreamingWindowAggregator` computes the exact same 12 features in real time so live scoring matches offline training.
- **`backend/ml_engine/detector.py`**: `RuntimeDetector` loads `models/baseline_v1.joblib`, applies `log1p` transforms + `StandardScaler`, and flags windows where Isolation Forest anomaly score exceeds $\tau = 0.610$.
- **`backend/ml_engine/xai.py`**: `explain_isolation_forest_sample()` computes custom Tree-Path Information Gain Attribution across all 200 trees; `explain_zscore_sample()` computes standardized feature deviation shares.

### Graph, Scenarios, SOC, and FinOps Packages
- **`backend/graph/`**: `IAMCapabilityGraph` (`iam_graph.py`) builds a NetworkX `MultiDiGraph`; `PolicyEvaluator` (`policy_evaluator.py`) evaluates AWS IAM `Deny` > `Allow` precedence; `escalation.py` discovers multi-hop attack paths; `blast_radius.py` computes downstream reachability; `api.py` serves `/api/graph*`.
- **`backend/scenarios/`**: `ScenarioSessionManager` creates isolated scenario runs from `definitions.py`, evaluates vulnerabilities using live/mock graph & IAM state, applies targeted fixes in `remediation.py`, and verifies them independently.
- **`backend/soc/`**: `SOCStore` ties together alerts (`ALT-*`), escalated incidents (`INC-*`), and remediations (`REM-*`), keeping state in sync with `StateStore` and `RuntimeDetector` threshold gates, and exposes guided demo / architecture endpoints (`/api/architecture`, `/api/demo`).
- **`backend/cost/`**: Collects EC2, EBS, S3, EIP, and CloudTrail metadata (`inventory.py`), applies reference prices (`pricing.py`), detects waste (`optimizer.py`), creates FinOps remediation tasks (`remediation.py`), and saves structured reports to SQLite (`reports.py`).

### Frontend (`static/`)
- **`static/index.html`**: Defines dark/light CSS variables, responsive grid/panel styles, navigation shell, operator login & confirmation modals, hash router (`route()`, `V`), polling loop (`poll()`, `loadStatic()`, `loadAudit()`), and global event delegation (`[data-p]`).
- **`static/charts.js`**: Wraps Apache ECharts inside `window.CG` with light/dark token awareness, incremental `setOption()` updates that preserve `dataZoom` handles, force-directed IAM graph zoom/fit helpers, and custom posture/anomaly/cost charts.
- **`static/views.js`**: Builds all interactive pages (`overview`, `alerts`, `findings`, `incidents`, `graph`, `lab`, `remediation`, `cost`, `events`, `audit`, `architecture`, `demo`, `portfolio`), handles authenticated requests via `window.authFetch`, and mounts ECharts slots after renders.
