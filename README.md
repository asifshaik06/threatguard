# ThreatGuard – AI-Based Cloud Security Monitoring and Threat Detection System

**AI-Based Cloud Security Monitoring, IAM Attack-Path Intelligence, FinOps Cost Analysis, and Verified Remediation**

ThreatGuard (originally prototyped under the working name **CloudGuardian**, reflected in the `C:\cloudguardian` repository directory, `CG_*` environment variables, `.cg_key`, `cg_audit.db`, and `cg_session`) is a cloud security operations, posture management, and FinOps cost-intelligence platform designed around Amazon Web Services (AWS) API semantics. It combines deterministic security rule checks with unsupervised machine learning anomaly detection, builds a directed IAM capability graph (`networkx.DiGraph`) to enumerate multi-hop privilege escalation paths, surfaces heuristic feature attributions for flagged alerts, and enforces human-in-the-loop (HITL) approvals with independent post-remediation state checks.

By default, the platform operates against a local AWS emulator (`moto` on port `5000`), avoiding external cloud bills while providing reproducible testing for security engineers, evaluators, and students. Optional live-AWS read/check mode (`CG_LIVE_AWS=1`) exists behind explicit safety guards (`CG_ALLOW_LIVE_SETUP=1` for setup; live FinOps mutations remain blocked).

---

## Table of Contents

- [1. Project Overview](#1-project-overview)
- [2. Problem Statement](#2-problem-statement)
- [3. Project Objectives](#3-project-objectives)
- [4. Key Features](#4-key-features)
- [5. System Architecture](#5-system-architecture)
- [6. Technology Stack](#6-technology-stack)
- [7. Project Directory Structure](#7-project-directory-structure)
- [8. Dashboard Module Walkthrough](#8-dashboard-module-walkthrough)
- [9. Machine Learning Detection Methodology](#9-machine-learning-detection-methodology)
- [10. Twelve-Dimensional Feature Engineering](#10-twelve-dimensional-feature-engineering)
- [11. Explainable AI (XAI) Methodology](#11-explainable-ai-xai-methodology)
- [12. IAM Attack-Path Analysis](#12-iam-attack-path-analysis)
- [13. Blast-Radius Analysis](#13-blast-radius-analysis)
- [14. Alert and Incident Lifecycle](#14-alert-and-incident-lifecycle)
- [15. Attack Simulation Architecture](#15-attack-simulation-architecture)
- [16. Human-in-the-Loop Remediation](#16-human-in-the-loop-remediation)
- [17. Independent Verification and Rollback](#17-independent-verification-and-rollback)
- [18. Security Posture Scoring](#18-security-posture-scoring)
- [19. Tamper-Evident Audit Ledger](#19-tamper-evident-audit-ledger)
- [20. FinOps Cost Intelligence and Cloud Cost Optimization](#20-finops-cost-intelligence-and-cloud-cost-optimization)
  - [20.1 FinOps Overview](#201-finops-overview)
  - [20.2 FinOps Architecture Diagram](#202-finops-architecture-diagram)
  - [20.3 FinOps Workflow](#203-finops-workflow)
  - [20.4 Cost Calculation Methodology](#204-cost-calculation-methodology)
  - [Cloud Cost Optimization: Before vs After](#cloud-cost-optimization-before-vs-after)
  - [20.5 FinOps Dashboard Visualization](#205-finops-dashboard-visualization)
  - [20.6 FinOps Component Architecture](#206-finops-component-architecture)
  - [20.7 User Workflow](#207-user-workflow)
  - [20.8 Operator-Controlled FinOps Demo Scenario](#208-operator-controlled-finops-demo-scenario)
  - [20.9 Limitations and Assumptions](#209-limitations-and-assumptions)
- [21. Operator Authentication and Access Control](#21-operator-authentication-and-access-control)
- [22. Installation and Configuration](#22-installation-and-configuration)
- [23. Running the Application](#23-running-the-application)
- [24. Running Automated Tests and Quality Verification](#24-running-automated-tests-and-quality-verification)
- [25. Security Scanning](#25-security-scanning)
- [26. REST API Documentation](#26-rest-api-documentation)
- [27. Threats to Validity and Limitations](#27-threats-to-validity-and-limitations)
- [28. Evaluation History (Phases 0-5)](#28-evaluation-history-phases-0-5)
- [29. Future Improvements](#29-future-improvements)
- [30. License and Project Attribution](#30-license-and-project-attribution)

---

## 1. Project Overview

Modern cloud environments are heavily identity-centric. As organizations scale infrastructure on AWS, perimeter-based security models become ineffective. Cloud security operations teams require platforms that can continuously monitor infrastructure configurations, analyze identity trust relationships, detect behavioral anomalies in management API activity, and remediate confirmed risks with auditability.

ThreatGuard unifies these operational requirements into a single cohesive architecture. By combining behavioral API analytics, graph theory, deterministic compliance rules, and closed-loop verification, ThreatGuard provides security operations teams with complete situational awareness across their cloud estate.

---

## 2. Problem Statement

Cloud security operations face four fundamental operational challenges:

1. **Alert Fatigue and Lack of Context:** Traditional SIEM platforms generate high volumes of isolated alerts without correlating related activities or providing clear explanations of anomalous behavior.
2. **Hidden Multi-Hop Privilege Escalation:** Static IAM analyzers evaluate user policies in isolation. Attackers frequently exploit combinations of seemingly low-risk permissions across intermediate roles to move laterally and achieve administrative access.
3. **Unverified Automated Remediation:** Automated "self-healing" systems frequently declare success based solely on whether an API call returned an HTTP 200 response, without verifying that the underlying misconfiguration was truly eliminated in the cloud environment.
4. **Unreliable Audit Trails:** Forensic investigations require high confidence that recorded security events, approvals, and remediation actions have not been altered or deleted after the fact.

---

## 3. Project Objectives

- **Deliver Transparent Anomaly Detection:** Implement calibrated unsupervised machine learning to detect behavioral deviations in CloudTrail management events while providing heuristic feature-contribution explanations for flagged windows.
- **Model Identity Relationships Graphically:** Construct an in-memory directed capability graph (`networkx.DiGraph`) of IAM principals, policies, and cloud resources to identify transitive privilege escalation paths before exploitation.
- **Enforce Verified Remediation:** Implement a human-in-the-loop approval workflow where remediation outcomes are verified by re-querying active Moto/AWS state or re-analyzing the scenario graph rather than trusting execution status alone.
- **Guarantee Tamper-Evident Auditability:** Maintain a tamper-evident SHA-256 hash-chained SQLite audit ledger to detect partial row modification or deletion.
- **Provide Safe Offline Operation:** Execute by default against local Moto cloud emulation (`http://127.0.0.1:5000`) to enable reproducible testing without cloud vendor costs or credential exposure.

---

## 4. Key Features

- **Hybrid Detection Pipeline:** Combines deterministic security checks (`s3`, `ct`, `sg` mapped to CIS AWS Foundation Benchmark references) with an unsupervised OR-ensemble ML detector (`key`) and statistical/ML evaluation baselines.
- **Calibrated OR Ensemble & Isolation Forest:** Combines `IsolationForest(n_estimators=200, random_state=0)` OR standardized `log1p` Z-score (`DETECTOR_MODE=ensemble` default, `isolation_forest` selectable) serialized in `models/baseline_v2.joblib` (`baseline_v1.joblib` preserved), trained on synthetic benign 5-minute windows with `error_ratio` guarded by `min_calls_guard_5` and calibrated at the 99.5th percentile of synthetic validation benign windows (`0.6185` IF, `2.6860` Z-score -> normalized `score > 1.0`).
- **Unified Local Attribution (XAI):** Combines Tree-Path Information Gain Attribution (when Isolation Forest triggers) with `log1p`-standardized Z-score contributions (when Z-score triggers, averaged `50/50` when both fire), avoiding heavy C/SHAP runtime dependencies while validating rank correlation against `-shap.TreeExplainer` in dev benchmarks.
- **NetworkX IAM Attack Graph:** Directed graph (`nx.DiGraph`) modeling IAM users, roles, groups, policies, and cloud resources (`S3`, `EC2`, `KMS`) with bounded simple-path enumeration (`nx.all_simple_paths`), deterministic `PolicyEvaluator` classification (`CONFIRMED`, `POTENTIAL`, `BLOCKED`, `UNVERIFIED`), and heuristic blast-radius scoring.
- **Closed-Loop Remediation:** Tracks remediation tasks across `Pending`, `Approved`, `In Progress`, `Applied`, `Verified`, `Failed`, and `Rolled Back` states with pre-remediation configuration snapshots (`before_config`) and expected target states (`after_config`).
- **Independent State Verification:** Post-remediation verification queries active Moto/AWS APIs (or re-runs scenario graph analysis) to return `PASS`, `PARTIAL`, `FAIL`, or `UNVERIFIED` before updating posture state or crediting realized FinOps savings.
- **Snapshot-Gated Configuration Rollback:** Reverts core rule fixes (`R`) after verifying a 12-character SHA-256 configuration fingerprint (`after_ver`) has not drifted (no cross-resource ACID transaction guarantees; deleted FinOps EBS volumes are not restored by rollback).
- **Tamper-Evident SHA-256 Ledger:** SQLite-backed (`WAL` mode) audit log linked with SHA-256 hash chaining (`SHA256(prev_hash || entry_text)`), providing dynamic integrity verification against row tampering.
- **Attack Simulation Lab:** Built-in scenario execution engine with 12 predefined IAM/resource scenarios running in isolated in-memory graphs plus an IAM Policy Workbench.
- **Cost Intelligence and AWS Optimization:** Evaluates active Moto/AWS inventory (`EC2`, `EBS`, `S3`, `IAM`, `CloudTrail`, `STS`) against a configurable local pricing dataset (`backend/cost/pricing_dataset.json`) to produce resource-level cost estimates, explicit status indicators, and deduplicated optimization findings (`confirmed` vs. `inferred`).
- **In-Dashboard Cost Optimization Reports:** Generates structured 11-section reports and plain-text narratives persisted in SQLite (`cost_reports`), paired with a collapsible Report History bar above a full-width Report Detail view (no external PDF/CSV export endpoints).
- **Operator-Controlled FinOps Demo Scenario:** Optional, idempotent Moto scenario inside Simulation Lab (`#lab`) provisioning tagged EC2 instances, attached/unattached EBS volumes, and populated S3 buckets with selective reset support while preserving baseline `safe_setup()` resources.
- **Responsive SOC & FinOps Dashboard:** Single-page interface featuring Apache ECharts (`6.1.0`) visualizations and responsive layouts across desktop, laptop, tablet, and mobile viewports.

---

## 5. System Architecture

ThreatGuard is structured into five operational stages:

```mermaid
flowchart TD
    subgraph INGESTION["1. Telemetry Ingestion and Emulation"]
        MOTO["Moto AWS Simulator (Port 5000)<br/>Emulates S3, IAM, EC2, CloudTrail, STS"]
        PROBES["Boto3 SDK Probes and Collectors<br/>(backend/aws_guard.py)"]
        REPLAY["CloudTrail Telemetry Replay Engine<br/>(backend/replay.py)"]
        MOTO --> PROBES
        REPLAY --> PROBES
    end

    subgraph DETECTION["2. Hybrid Detection Pipeline"]
        CIS["CIS Rule Scanner<br/>(S3 PAB, CloudTrail, EC2 SG)"]
        AGG["Streaming 12-Feature Aggregator<br/>(5-Min Identity Windows)"]
        IFOREST["OR Ensemble: IF OR Z-Score (p99.5)<br/>Selectable via DETECTOR_MODE (default: ensemble)"]
        BENCH["Offline Evaluation Baselines<br/>(LOF, One-Class SVM, Z-Score)"]
        PROBES --> CIS
        PROBES --> AGG
        AGG --> IFOREST
        AGG --> BENCH
    end

    subgraph GRAPH_XAI["3. Graph Intelligence and Explainable AI"]
        NX["NetworkX IAM Capability Graph<br/>(Directed Graph: nx.DiGraph)"]
        PATHS["Bounded Simple-Path Enumeration<br/>(find_escalation_paths + PolicyEvaluator)"]
        BLAST["Heuristic Blast-Radius Scoring<br/>(backend/graph/blast_radius.py)"]
        XAI["Tree-Path Information Gain Heuristic<br/>(backend/ml_engine/xai.py)"]
        CIS --> NX
        PROBES --> NX
        NX --> PATHS
        NX --> BLAST
        IFOREST --> XAI
    end

    subgraph RESPONSE["4. Incident Response and Closed-Loop Remediation"]
        ALERTS["SOC Alerts Console<br/>(AlertStatus Lifecycle and Escalation)"]
        INCIDENTS["Incident Workspace<br/>(6-Stage Lifecycle & Evidence Snapshots)"]
        HITL["Operator Approval & Auth Gate<br/>(SOCStore & @require_auth)"]
        VERIFY["Independent Post-Fix Verifier<br/>(Probes Active Moto/AWS State)"]
        ROLLBACK["Snapshot-Gated Config Rollback<br/>(Core Rules & Fingerprint Check)"]
        CIS --> ALERTS
        IFOREST --> ALERTS
        PATHS --> ALERTS
        ALERTS --> INCIDENTS
        ALERTS --> HITL
        HITL --> VERIFY
        VERIFY --> ROLLBACK
    end

    subgraph AUDIT["5. Cryptographic Governance and Posture"]
        POSTURE["Project Posture Metric (0-100%)<br/>(Severity-Weighted Deductions)"]
        LEDGER["Tamper-Evident SHA-256 Ledger<br/>(SQLite WAL Hash Chain)"]
        VERIFY --> POSTURE
        VERIFY --> LEDGER
        ROLLBACK --> LEDGER
    end
```

In parallel with security detection, the **Cost Intelligence & FinOps Pipeline** (`backend/cost/`) queries the active Moto/AWS clients, maps observed resources onto the versioned pricing configuration (`pricing_dataset.json`), synthesizes classified optimization findings (`confirmed` vs. `inferred`), routes approved cost actions (`FIN-*`) through the shared `SOCStore` HITL remediation verifier, and snapshots 11-section reports to SQLite.

---

## 6. Technology Stack

| Component | Technology | Version | Functional Role |
| :--- | :--- | :--- | :--- |
| **Backend Framework** | Python / Flask | 3.12 / 3.1.3 | Core application server, REST APIs, session and CSRF control |
| **Frontend Architecture**| HTML5 / CSS3 / JavaScript | ES6+ / Native | Responsive single-page SOC and FinOps interface, reactive view controllers, modal dialogs |
| **Cloud Simulation** | Moto | 5.2.5 | Local standalone AWS emulator providing EC2, EBS, S3, IAM, CloudTrail, and STS |
| **AWS SDK** | Boto3 / Botocore | 1.43.126 | Resource configuration probing, FinOps inventory collection, and independent remediation verification |
| **Graph Modeling** | NetworkX | 3.7 | In-memory directed graph (`nx.DiGraph`) analysis, simple-path escalation tracing, and blast radius |
| **Machine Learning** | Scikit-Learn / Joblib | 1.9.1 / 1.6.0 | Isolation Forest, Local Outlier Factor, One-Class SVM, model artifact persistence |
| **Data Validation** | Pydantic | 2.14.3 | Declarative schema validation, event models, and scenario definitions |
| **Numerical Computing** | NumPy / SciPy / Pandas | 2.5.4 / 1.18.1 / 3.1.1 | Feature aggregation, matrix math, statistical threshold calibration |
| **Data Visualization** | Apache ECharts | 6.1.0 | Interactive Canvas/SVG telemetry timelines, IAM attack graphs, and FinOps spend breakdowns |
| **Data Persistence** | SQLite (WAL mode) | 3.x | Immutable `cost_reports` snapshots and SHA-256 hash-chained audit ledger (`SOCStore` state is in-memory) |
| **Testing and Security**| Pytest / Secret & Quality Scripts | 9.2.0 | 313-test regression suite across 34 test modules, secret scanning, and Gitleaks pre-commit integration |

---

## 7. Project Directory Structure

```
cloudguardian/                  # Local repository root (ThreatGuard application)
|-- app.py                      # Flask entry point, rule registry R, and background workers
|-- requirements.txt            # Pinned Python dependencies
|-- .env.example                # Environment configuration template
|-- .pre-commit-config.yaml     # Pre-commit Gitleaks secret scanning hook
|-- backend/                    # Core backend service modules
|   |-- aws_guard.py            # Local Moto endpoint isolation and Live AWS safety guards
|   |-- dashboard_api.py        # State fingerprinting, rollback, rules, ML, and audit endpoints
|   |-- posture.py              # Project-specific security posture score calculation engine
|   |-- replay.py               # CloudTrail telemetry replay processor
|   |-- security.py             # API-key/session auth, CSRF validation, and log redaction
|   |-- state.py                # Thread-safe in-memory state store & SQLite ledger/reports
|   |-- telemetry.py            # Background posture/baseline loops and metrics endpoints
|   |-- cost/                   # FinOps Cost Intelligence, optimization, and demo scenario
|   |   |-- api.py
|   |   |-- demo_scenario.py
|   |   |-- estimator.py
|   |   |-- inventory.py
|   |   |-- optimizer.py
|   |   |-- pricing.py
|   |   |-- pricing_dataset.json
|   |   |-- remediation.py
|   |   |-- reports.py
|   |-- graph/                  # IAM capability graph and attack pathfinder
|   |   |-- api.py
|   |   |-- blast_radius.py
|   |   |-- escalation.py
|   |   |-- iam_graph.py
|   |   |-- policy_evaluator.py
|   |-- ingestion/              # CloudTrail event processing
|   |   |-- event_schema.py
|   |   |-- stream.py
|   |   |-- validator.py
|   |-- ml_engine/              # Behavioral anomaly detection, training pipeline, and XAI
|   |   |-- detector.py
|   |   |-- pipeline.py
|   |   |-- trainer.py
|   |   |-- window_aggregator.py
|   |   |-- xai.py
|   |-- scenarios/              # Attack simulation and policy workbench
|   |   |-- api.py
|   |   |-- definitions.py
|   |   |-- models.py
|   |   |-- remediation.py
|   |   |-- session.py
|   |-- soc/                    # In-memory SOC store and hash-chained audit integration
|       |-- api.py
|       |-- models.py
|       |-- store.py
|-- data/
|   `-- fixtures/splunk/        # Apache-2.0 redacted Splunk CloudTrail replay fixtures & ATTRIBUTION.md
|-- datasets/                   # Evaluation CloudTrail datasets and provenance metadata
|   |-- metadata/               # Dataset documentation (flaws.cloud & Splunk)
|   |-- processed/              # Top reviewed alert sample CSV
|   |-- raw/                    # Local gitignored flaws.cloud logs & raw Splunk JSONs
|-- docs/                       # Evaluation reports, ML metrics, and PR/evasion figures
|   |-- evaluation/             # ML rigor audit and Phases 1-5 evaluation reports
|   |   `-- raw/                # Raw phase evaluation JSON and multi-seed summaries
|   |-- ml_results.json
|   |-- multi_seed_results.json
|   |-- multi_seed_results.md
|   |-- results_table.md
|   |-- pr_curve_*.png          # Precision-Recall curves (Phase 2)
|   `-- evasion_sweep_*.png     # Slow-and-low evasion sweep plots (Phase 4)
|-- models/                     # Trained ML model artifacts
|   |-- baseline_v1.joblib      # Preserved legacy v1 artifact (tau = 0.610)
|   `-- baseline_v2.joblib      # Production v2 OR-ensemble + Z-score + IF artifact
|-- scripts/                    # Training, validation, quality, and security scripts
|   |-- gitleaks_precommit.py
|   |-- make_table.py
|   |-- multi_seed.py
|   |-- train_eval.py
|   |-- docs/validate_readme.py
|   |-- quality/validate_math.py
|   |-- security/scan_secrets.py
|-- static/                     # Single-page application frontend
|   |-- index.html
|   |-- charts.js
|   |-- views.js
|   |-- logo.svg
|   |-- site.webmanifest
|   |-- favicon.* / apple-touch-icon.png
|   |-- img/
|   |-- vendor/echarts.min.js
|-- tests/                      # Automated test suite (34 test modules, 36 files)
    |-- integration/            # Workflow, security hardening & Cost API integration tests (12 modules)
    |-- unit/                   # Component isolation & ML evaluation unit tests (22 modules)
```

### Test Suite Organization

The recorded 313-test regression suite is organized across 34 test modules (`36` files including `__init__.py`) in two test scopes:

- **Unit Tests (`tests/unit/` — 22 modules, 189 tests):** Validates component logic in isolation, including AWS endpoint lockout guards (`test_aws_safety`), blast radius exposure scoring (`test_blast_radius`), Cost Intelligence pricing, resource estimation, optimization findings, remediation verification, and FinOps Demo idempotency/live-guard isolation (`test_cost_intelligence`), bounded escalation pathfinding (`test_escalation`), CloudTrail event schema parsing (`test_event_schema`), IAM capability directed graph construction (`test_iam_graph`), leakage-free ML splits (`test_ml_leakage_free_splits`), Phase 2 ML metrics (`test_ml_phase2_metrics`), Phase 3 ML baseline/diagnostic checks (`test_ml_phase3_experiments`), Phase 4 ablations and slow-and-low sweeps (`test_ml_phase4_experiments`), Phase 5 XAI/SHAP validation and mimicry tests (`test_ml_phase5_xai`), `baseline_v2` scoring determinism (`test_ml_score_reproducibility`), ensemble/single-detector threshold enforcement (`test_ml_threshold_enforcement`), model inference pipelines, `log1p` Z-score XAI fix, and `DETECTOR_MODE` switching (`test_ml_unification`), deterministic IAM policy evaluation (`test_policy_evaluator`), security posture recovery lifecycles (`test_posture_and_remediation_lifecycle`), scenario catalog templates (`test_scenario_definitions`), remediation verification (`test_scenario_remediation`), session sandboxing (`test_scenario_session`), API authentication security and `SessionStore` CSRF enforcement (`test_security`), SOC alert/incident/remediation workflows (`test_soc_store`), and thread-safe state concurrency (`test_state_thread_safety`).
- **Integration Tests (`tests/integration/` — 12 modules, 124 tests):** Validates multi-service interactions across HTTP routes and mock AWS infrastructure, including alerts inspection workflows (`test_alerts_page_audit`), core Flask REST endpoints (`test_api_endpoints`), Cost Intelligence APIs, report persistence, HITL remediation, and FinOps Demo workflow (`test_cost_api`), IAM graph and attack-path APIs (`test_graph_api`), alert-to-incident escalation workflows (`test_incident_escalation`), incident filtering state transitions (`test_incident_filtering`), playground remediation lifecycles (`test_playground_remediation`), CloudTrail replay ingestion pipelines (`test_replay_pipeline`), attack simulation lab execution APIs (`test_scenario_api`), SOC operations endpoints (`test_soc_api`), end-to-end authentication hardening and CSRF validation (`test_security_hardening`), and targeted end-to-end workflow checks for attack-to-alert, 6-stage incident lifecycle, remediation rollback, custom scenario risk-level validation, and audit hash-chain integrity (`test_university_evaluator_audit`).

### Module Responsibility Reference

| Directory | Responsibility |
| :--- | :--- |
| `backend/cost/` | Collects active Moto/AWS EC2, EBS, S3, IAM, CloudTrail, and STS inventory, estimates monthly spend against configurable regional pricing rates, identifies FinOps optimization findings, executes/verifies cost remediations, renders 11-section reports, and manages the optional FinOps Demo Scenario. |
| `backend/graph/` | Builds the NetworkX IAM capability directed graph (`nx.DiGraph`), computes heuristic blast-radius scores, executes bounded simple-path escalation tracing (`nx.all_simple_paths`), and evaluates IAM policies with explicit `Deny` precedence (`PolicyEvaluator`). |
| `backend/ingestion/` | Ingests CloudTrail management events, validates schemas with Pydantic, deduplicates by `event_id`, normalizes UTC timestamps and principal identifiers, and streams parsed events into rolling observation windows. |
| `backend/ml_engine/` | Extracts 12 behavioral features across 5-minute sliding identity windows (`min_calls_guard_5` for `error_ratio`), trains and calibrates unsupervised baselines (`trainer.py`), executes configurable `DETECTOR_MODE` scoring (`ensemble` p99.5 OR vs. `isolation_forest` p99) with `models/baseline_v2.joblib`, and computes unified Tree-Path + `log1p` Z-score XAI attribution. |
| `backend/scenarios/` | Manages 12 predefined attack simulation scenarios, tracks isolated in-memory `ScenarioSessionManager` graph sessions, and validates simulated policy/edge remediation fixes. |
| `backend/soc/` | Manages the in-memory `SOCStore` for alert triage, 6-stage incident response, and HITL remediation queues, recording `triggered_by` metadata and appending state mutations to the SQLite SHA-256 hash-chained ledger. |
| `static/` | Implements the responsive single-page application frontend featuring the dark/light SOC theme, reactive tab controllers, modal inspectors, collapsible FinOps report history, and Apache ECharts visualizations. |
| `models/` | Houses `models/baseline_v2.joblib` (200-estimator IF, LOF, OCSVM, `log1p` Z-score statistics, p99 single-detector thresholds, p99.5 OR-ensemble thresholds, and provenance metadata) alongside preserved legacy `models/baseline_v1.joblib`. |
| `tests/` | Houses the 34-module automated regression suite covering unit component logic, ML rigor/XAI checks, API integration routes, Cost Intelligence, AWS safety isolation, security hardening, and closed-loop remediation workflows. |

---

## 8. Dashboard Module Walkthrough

The ThreatGuard single-page application exposes **11 primary sidebar navigation modules** (`PAGES` in `static/index.html`) plus **4 integrated routed views** (`#cost`, `#architecture`, `#demo`, `#portfolio` in `TITLES`, for **15 total hash routes**):

1. **Security Overview (`#overview`):** Executive summary displaying the Security Posture Score, live telemetry status, quick-attack simulation buttons, synchronized telemetry charts, and a Cost Intelligence summary card.
2. **Alerts Management (`#alerts`):** Operational alert triage workspace displaying severity classifications, Isolation Forest anomaly scores, decision thresholds, feature attribution breakdowns, and alert status workflows (`New` -> `Acknowledged` -> `Investigating` -> `Resolved` / `Suppressed`).
3. **Findings (`#findings`):** List of core rule and ML findings (`s3`, `ct`, `sg`, `key`), showing affected resource details, detection latencies, composite risk breakdown, and mitigation controls.
4. **Incident Management (`#incidents`):** Formal incident investigation console featuring preserved forensic evidence snapshots, MITRE ATT&CK technique mappings, responder notes, 6-stage status progression (`Triage` -> `Investigation` -> `Containment` -> `Remediation` -> `Verification` -> `Closed`), and active versus closed filtering.
5. **IAM Attack Graph (`#graph`):** Interactive NetworkX force-directed graph modeling identity permissions, lateral movement vectors, classified privilege escalation paths (`CONFIRMED`, `POTENTIAL`, `BLOCKED`, `UNVERIFIED`), and heuristic blast-radius metrics.
6. **Detection and XAI (`#threats`):** Machine learning transparency center displaying model cards, real-time 12-dimensional feature values, model benchmark comparisons, and reviewed `flaws.cloud` samples.
7. **Simulation Lab (`#lab`):** Security testing and FinOps simulation suite containing the Attack Scenario Library (12 scenarios), the interactive IAM Policy Workbench, custom scenario builder, and the operator-controlled **FinOps Demo Scenario** tab.
8. **Remediation and Verification (`#remediation`):** Closed-loop remediation console for core security (`REM-*`), scenario, and FinOps optimization (`FIN-*`) tasks, displaying pending proposals, configuration diffs, human approval controls, independent verification results, and rollback triggers (where supported).
9. **Inventory and Posture (`#inventory`):** Catalog of monitored baseline cloud assets (`S3`, `CloudTrail`, `EC2 Security Group`, `IAM Access Key`), compliance statuses, raw API evidence, and direct links to Cost Intelligence (`#cost`) and Optimization Reports.
10. **Event Viewer (`#events`):** Raw telemetry log stream displaying ingested CloudTrail and simulated events with category filtering and JSON event inspection.
11. **Audit and Evaluation (`#audit`):** Cryptographic governance ledger displaying SHA-256 hash-chained event records and running full-chain integrity verification (`chain_ok`).
12. **Cost Intelligence & AWS Optimization (`#cost`):** Dedicated FinOps workspace accessible from Overview, Inventory & Posture, Simulation Lab, or direct `#cost` routing, providing three views:
    - **Overview & Breakdown:** KPI cards, spend status indicators, service-wise breakdown chart/table, resource-level property vs. usage basis table, and before-and-after spend comparison.
    - **Optimization Findings:** Classified FinOps opportunities (`confirmed` vs. `inferred`) with supporting JSON evidence, savings basis, and one-click staging into the Remediation queue.
    - **Reports & History:** Compact collapsible Report History panel (`Show History` / `Hide History`) above a full-width 11-section Cost Optimization Report Detail panel with plain-text narrative toggle and preserved historical SQLite snapshots.

Visual assets included in the repository: brand header and emblem PNG/SVG graphics reside under `static/img/` and `static/logo.svg`. Live dashboard views can be inspected interactively across desktop, laptop, tablet, and mobile viewports when running locally (`#overview`, `#cost`, `#lab`, `#architecture`, `#demo`, `#portfolio`).

---

## 9. Machine Learning Detection Methodology

ThreatGuard evaluates unsupervised behavioral detectors trained on **synthetic** benign 5-minute CloudTrail windows (`backend/ml_engine/trainer.py`), with the **OR Ensemble (`Isolation Forest OR Z-score`)** (`DETECTOR_MODE=ensemble`, default) serving as the production detector in `models/baseline_v2.joblib`, and standalone **Isolation Forest** (`DETECTOR_MODE=isolation_forest`) selectable via configuration. Controlled precision, recall, F1, PR-AUC, and benign FPR metrics come exclusively from synthetic benchmarks (`synthetic easy`, `synthetic hard`, `mimicry`); public `Splunk` logs provide 7 development windows, and `flaws.cloud` (`43,847` windows across 3 chunks) provides an **unlabelled alert rate only**.

### Model Components & Ensemble Formulation

1. **OR Ensemble (Default Production Detector):**
   Combines `IsolationForest` OR standardized `log1p` Z-score using per-detector thresholds calibrated at the **99.5th percentile** (`CALIBRATION_QUANTILE_ENSEMBLE = 0.995`) of synthetic benign validation scores:
   $$\text{Score}_{\text{OR}}(x) = \max\!\left(\frac{s_{\text{IF}}(x)}{\tau_{\text{IF}, 0.995}},\; \frac{s_{Z}(x)}{\tau_{Z, 0.995}}\right) > 1.0$$
   Using `ensemble` mode compensates for standalone Isolation Forest underperformance on hard synthetic attacks (mixed business hours, known IPs, slow-and-low call rates) while preserving multivariate Tree-Path sensitivity. Every alert records `triggered_by` (`isolation_forest`, `zscore`, or `both`).
2. **Isolation Forest (Selectable Standalone Mode):**
   An ensemble of $T = 200$ isolation trees (`IsolationForest(n_estimators=200, random_state=0)`) partitioning `log1p`-compressed and `StandardScaler`-standardized features, with negated `score_samples(x_scaled)`.
3. **Z-Score Statistical Detector:**
   Computes the maximum standardized deviation across the 12 `log1p`-preprocessed features using a standard-deviation floor of `0.1` (`ZSCORE_VARIANCE_FLOOR = 0.1`, `std_floored = max(sqrt(var), 0.1)`). Because synthetic benign training windows contain zero variance on `sensitive_count`, `iam_change_count`, and `first_ip`, this floor was added after inspecting the Splunk S3 public bucket run; consequently, the `7` real Splunk windows are treated strictly as development cases rather than an untouched test set.
4. **Benchmark Baselines (`LOF` and `OneClassSVM`):**
   Evaluated alongside `OR Ensemble`, `Z-score`, and `Isolation Forest` using `LocalOutlierFactor(n_neighbors=20, novelty=True)` and `OneClassSVM(nu=0.01, gamma="scale")`.

### Threshold Calibration & Generated Evaluation Summary (`models/baseline_v2.joblib`)

In `backend/ml_engine/trainer.py`, `StandardScaler` and detectors are fitted exclusively on **synthetic** benign training windows (`Days 0–9` of `gen_benign`, `1,632` windows in `time` split) with strict causal history (`freeze_history=True`, `update_on_attack=False`). Decision thresholds are calibrated on **synthetic** benign validation windows (`Days 10–13`, `406` windows) at `p99.5` for the OR ensemble (`0.6185` IF, `2.6860` Z-score -> normalized `1.0`) and `p99` for standalone detectors (`0.6154` IF, `2.6276` Z-score) to bound false alarms on synthetic baseline traffic rather than claiming a guaranteed 1% false-alarm rate on arbitrary production clouds. Legacy `models/baseline_v1.joblib` remains preserved on disk; if the target bundle is absent, `RuntimeDetector` falls back to a dummy 50-tree estimator for isolated unit testing.

Generated headline benchmark tables (`docs/results_table.md` via `scripts/multi_seed.py` + `scripts/make_table.py`, **20-seed mean +/- std** + seed-0 **95% bootstrap CIs**):

#### Table 9.1 — Headline Benchmark (`time` split, `synthetic hard`, 20-seed mean +/- std) & `unlabelled real` / dev logs

| Detector | Dataset | Precision (20-seed) | Recall (20-seed) | F1 (20-seed) [Seed-0 95% CI] | PR-AUC (20-seed) [Seed-0 95% CI] | Benign FPR (20-seed) | Splunk 7-win dev cases (unlabelled/dev) | flaws.cloud alert rate (unlabelled real, NOT FPR) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| OR Ensemble (IF+Z) | synthetic hard (time) | 0.793 +/- 0.072 | 0.942 +/- 0.056 | 0.859 +/- 0.052 [0.753, 0.921] | 0.948 +/- 0.046 [0.913, 1.000] | 0.010 +/- 0.004 | 7 of 7 | 29.06% |
| Z-score | synthetic hard (time) | 0.888 +/- 0.077 | 0.910 +/- 0.082 | 0.895 +/- 0.064 [0.824, 0.965] | 0.929 +/- 0.064 [0.917, 1.000] | 0.005 +/- 0.004 | 7 of 7 | 19.06% |
| Isolation Forest | synthetic hard (time) | 0.604 +/- 0.119 | 0.360 +/- 0.095 | 0.438 +/- 0.076 [0.308, 0.612] | 0.463 +/- 0.075 [0.355, 0.659] | 0.010 +/- 0.006 | 7 of 7 | 16.07% |
| LocalOutlierFactor | synthetic hard (time) | 0.721 +/- 0.106 | 0.732 +/- 0.188 | 0.718 +/- 0.143 [0.575, 0.792] | 0.832 +/- 0.126 [0.793, 0.964] | 0.011 +/- 0.004 | 3 of 7 | 79.47% |
| OneClassSVM | synthetic hard (time) | 0.771 +/- 0.091 | 0.885 +/- 0.100 | 0.816 +/- 0.062 [0.660, 0.857] | 0.899 +/- 0.074 [0.904, 0.997] | 0.011 +/- 0.006 | 7 of 7 | 34.65% |

#### Table 9.2 — Identity-Holdout Benchmark (`identity` split, `synthetic hard`, 20-seed mean +/- std + Seed-0 Window & User-Cluster 95% CIs)

| Detector | Dataset | Precision (20-seed) | Recall (20-seed) | F1 (20-seed) | PR-AUC (20-seed) | Seed-0 F1 Window CI | Seed-0 F1 User-Cluster CI | Benign FPR (20-seed) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| OR Ensemble (IF+Z) | synthetic hard (identity) | 0.894 +/- 0.072 | 0.924 +/- 0.053 | 0.906 +/- 0.045 | 0.946 +/- 0.039 | [0.841, 0.974] | [0.800, 0.974] | 0.008 +/- 0.006 |
| Z-score | synthetic hard (identity) | 0.978 +/- 0.023 | 0.894 +/- 0.077 | 0.933 +/- 0.047 | 0.925 +/- 0.055 | [0.841, 0.974] | [0.800, 0.974] | 0.001 +/- 0.001 |
| Isolation Forest | synthetic hard (identity) | 0.634 +/- 0.141 | 0.300 +/- 0.068 | 0.403 +/- 0.082 | 0.443 +/- 0.101 | [0.179, 0.524] | [0.170, 0.521] | 0.012 +/- 0.007 |
| LocalOutlierFactor | synthetic hard (identity) | 0.731 +/- 0.121 | 0.546 +/- 0.259 | 0.597 +/- 0.217 | 0.705 +/- 0.178 | [0.057, 0.364] | [0.000, 0.438] | 0.012 +/- 0.006 |
| OneClassSVM | synthetic hard (identity) | 0.843 +/- 0.071 | 0.827 +/- 0.097 | 0.831 +/- 0.064 | 0.877 +/- 0.078 | [0.666, 0.871] | [0.545, 0.931] | 0.011 +/- 0.007 |

Notice the precision-recall trade-off: the `OR Ensemble (IF+Z)` increases recall (`0.942` vs `0.910` `time`; `0.924` vs `0.894` `identity`) and PR-AUC (`0.948` vs `0.929` `time`; `0.946` vs `0.925` `identity`) over standalone `Z-score`, while trading precision (`0.793` vs `0.888` `time`; `0.894` vs `0.978` `identity`) and benign FPR (`0.010` vs `0.005` `time`; `0.008` vs `0.001` `identity`). See `docs/results_table.md` for all six 20-seed combinations (`time` and `identity` x `synthetic easy`, `synthetic hard`, and `mimicry`) plus single-seed `models/baseline_v2.joblib` metrics (`0.818` F1 on `time x synthetic hard`, `0.919` on `identity x synthetic hard`).

---

## 10. Twelve-Dimensional Feature Engineering

ThreatGuard extracts 12 numerical behavioral features aggregated over a sliding 5-minute identity window ($W_t = 300\text{s}$). The feature set combines call volume metrics, error ratios, permission and service access patterns, and novel entity indicators into a continuous observation vector.

### Feature Reference

| Index | Feature | Type | Description |
| :-: | :--- | :--- | :--- |
| 1 | `call_count` | Integer | Total number of API invocations in the current observation window. |
| 2 | `call_velocity` | Float | Rate of API calls relative to historical baseline mean ($\bar{N}_{\text{hist}} + 1$ smoothing; defaults to 1.0 until $\ge 3$ historical windows). |
| 3 | `error_ratio` | Float [0, 1] | Proportion of API calls returning an error code when `call_count >= 5` (`min_calls_guard_5`; `0.0` when `call_count < 5` to suppress single-call error noise). |
| 4 | `unique_services` | Integer | Number of distinct AWS service namespaces accessed (`s3`, `iam`, `sts`, etc.). |
| 5 | `unique_events` | Integer | Number of distinct API action names invoked during the observation window. |
| 6 | `enumeration_ratio` | Float [0, 1] | Proportion of reconnaissance actions (`List*`, `Describe*`, `Get*`). |
| 7 | `sensitive_count` | Integer | Number of high-impact security actions invoked (`GetObject`, `AuthorizeSecurityGroupIngress`). |
| 8 | `iam_change_count` | Integer | Number of mutating IAM actions invoked (`Attach*Policy`, `CreateAccessKey`), excluding read calls. |
| 9 | `first_service_ratio` | Float [0, 1] | Fraction of services accessed that were never previously accessed by this identity. |
| 10 | `first_ip` | Binary {0, 1} | Flag indicating if at least one previously unseen source IP occurred in the observation window. |
| 11 | `off_hours` | Binary {0, 1} | Flag indicating activity during an hour of the day never previously observed for this identity (defaults to 0.0 until $\ge 3$ historical windows). |
| 12 | `event_entropy` | Float $\ge 0$ | Shannon entropy of the invoked action distribution, quantifying activity dispersion. |

### Mathematical Feature Definitions

For an identity observation window $W_t$ containing $N_t$ events:

| Feature | Mathematical Definition |
| :--- | :--- |
| `call_count` | $N_t = \sum_{e \in W_t} 1$ |
| `call_velocity` | $V_t = \frac{N_t}{\bar{N}_{\text{hist}} + 1}$ (warm-up default: 1.0) |
| `error_ratio` | $E_t = \frac{1}{N_t} \sum_{e \in W_t} \mathbf{1}[e.\text{errorCode} \neq \emptyset]$ if $N_t \ge 5$, else $0$ (`min_calls_guard_5`) |
| `unique_services` | $S_t = \vert \{e.\text{service} \mid e \in W_t\} \vert$ |
| `unique_events` | $A_t = \vert \{e.\text{action} \mid e \in W_t\} \vert$ |
| `enumeration_ratio` | $R_t = \frac{1}{N_t} \sum_{e \in W_t} \mathbf{1}[e.\text{action} \in \mathcal{A}_{\text{enum}}]$ |
| `sensitive_count` | $K_t = \sum_{e \in W_t} \mathbf{1}[e.\text{action} \in \mathcal{A}_{\text{sensitive}}]$ |
| `iam_change_count` | $P_t = \sum_{e \in W_t} \mathbf{1}[e.\text{action} \in \mathcal{A}_{\text{iam-mod}}]$ |
| `first_service_ratio` | $F_t = \frac{1}{N_t} \sum_{e \in W_t} \mathbf{1}[e.\text{service} \notin \mathcal{S}_{\text{hist}}]$ |
| `first_ip` | $`\mathbf{1}[\mathcal{IP}_t \setminus \mathcal{IP}_{\text{hist}} \neq \emptyset]`$ |
| `off_hours` | $\mathbf{1}[w.\text{hour} \notin \mathcal{H}_{\text{hist}}]$ (warm-up default: 0.0) |
| `event_entropy` | $H_t = -\sum_{i=1}^{M} p_i \log_2 p_i$ |

---

## 11. Explainable AI (XAI) Methodology

To provide lightweight local interpretability without third-party attribution libraries (such as SHAP) or C-compiler dependencies in production, ThreatGuard implements unified local attribution in `backend/ml_engine/xai.py` (`explain_ensemble_sample`):

- **When `isolation_forest` triggers:** Uses **Tree-Path Information Gain Attribution** (`explain_isolation_forest_sample`), traversing every tree in `iso_model.estimators_` along `x_transformed` (`log1p` + `StandardScaler`) and accumulating split isolation density drops:
  $$\text{Gain}(k) = \max\Big(0,\; \log_2\big(n_{\text{parent}}(k)\big) - \log_2\big(n_{\text{child}}(k) + 1\big)\Big)$$
- **When `zscore` triggers:** Uses **Standardized `log1p` Z-Score Attribution** (`explain_zscore_sample`), computing normalized $|(\text{log1p}(x) - \mu) / \max(\sigma, 0.1)|$ shares consistent with how `StandardScaler` was fitted (fixing the prior raw-feature subtraction bug).
- **When `both` trigger:** Computes an equal-weighted `50/50` combination of Tree-Path shares and standardized `log1p` Z-score shares, renormalized across the 12 features (`unified_tree_path_and_zscore`).

In Phase 5 validation on `synthetic hard` alerts across 20 seeds (with dev-only `shap` in `requirements-dev.txt`), Tree-Path shares showed Spearman correlation `0.678 +/- 0.227` (`time`) and `0.764 +/- 0.156` (`identity`) against `-shap.TreeExplainer`, with top-1 deletion score drops of `0.0785 [0.0731, 0.0844]` (`time`) and `0.0719 [0.0679, 0.0764]` (`identity`) vs. random-feature drops of `0.0114` and `0.0107`. Standardized Z-score shares yielded top-1 deletion score drops of `3.9897 [3.7752, 4.1800]` (`time`) and `3.7220 [3.5242, 3.9408]` (`identity`) vs. random `0.2829` and `0.1893`.

> **Methodological Assumptions and Limitations:** Tree-Path Information Gain Attribution is a custom tree-traversal heuristic rather than exact Shapley values; contributions depend on random splits drawn during training and do not establish causal necessity in real AWS environments.

---

## 12. IAM Attack-Path Analysis

ThreatGuard models cloud identities, policies, and resources as an in-memory **directed graph** $G = (V, E)$ (`networkx.DiGraph`) in `backend/graph/iam_graph.py` (`IAMCapabilityGraph`):

- **Vertices ($V$, `NodeType`):** `IAMUser`, `IAMRole`, `IAMGroup`, `IAMPolicy`, `S3Bucket`, `EC2Instance`, and `KMSKey`.
- **Edges ($E$, `EdgeType`):** `AssumesRole`, `HasPolicy`, `CanAccessResource`, `MemberOf`, `AttachedTo`, `CanEscalateTo`, and `PassRole` (multiple permissions between the same `(source, target)` pair are merged onto a single directed edge).

### Privilege Escalation Pathfinding

In `backend/graph/escalation.py`, `find_escalation_paths()` and `find_all_escalation_paths()` enumerate cycle-free directed paths to nodes marked `is_admin=True` or `is_sensitive=True`:

1. **Bounded Simple-Path Enumeration:** Calls `nx.all_simple_paths(g, source=source_id, target=tgt, cutoff=cutoff)` (default `cutoff=5` for single-principal queries and `cutoff=4` for `/api/graph/all-paths`), preventing cycles and bounding combinatorial growth.
2. **Deterministic Policy Evaluation:** Each candidate path is evaluated hop by hop via `PolicyEvaluator.classify_path()` (`backend/graph/policy_evaluator.py`), checking explicit `Deny` effects, `AssumesRole` trust policies, condition operators (`Bool`, `String*`, `IpAddress`, `Numeric*`, `Arn*`, `Null`), MFA requirements, and `PassRole` compute dependencies to classify paths as `CONFIRMED`, `POTENTIAL`, `BLOCKED`, or `UNVERIFIED`.
3. **Escalation Primitives Monitored (`CRITICAL_ESCALATION_ACTIONS`):** `sts:AssumeRole`, `iam:PassRole`, `iam:CreateAccessKey`, `iam:AttachUserPolicy`, `iam:AttachRolePolicy`, `iam:PutUserPolicy`, `iam:PutRolePolicy`, `iam:CreatePolicyVersion`, `iam:SetDefaultPolicyVersion`, and `iam:UpdateAssumeRolePolicy`.

> **Graph Exploitability Boundary:** Graph reachability evaluates ingested IAM definitions, trust documents, and optional caller context; AWS Organizations Service Control Policies (SCPs) and external resource-based policies outside the graph are not automatically fetched. Live exploitability in production AWS accounts requires verifying full account boundaries and runtime session context.

---

## 13. Blast-Radius Analysis

When an IAM principal or resource node $v$ is evaluated in `backend/graph/blast_radius.py` (`calculate_blast_radius()`), ThreatGuard traverses all downstream reachable nodes $\mathcal{R}(v) = \text{descendants}(G, v) \cup \{v\}$ using `nx.descendants(g, v)`.

- **Missing Node Behavior:** If $v \notin V$, `calculate_blast_radius()` immediately returns `score = 0.0`, `severity = "Low"`, `total_reachable_nodes = 0`, and zero reachable targets.
- **Additive Heuristic Scoring (for $v \in V$):** ThreatGuard computes a bounded 4-component additive heuristic score clamped to $[5.0, 100.0]$:

$$\text{BlastScore}(v) = \min\Big(100.0,\; \max\big(5.0,\; S_{\text{admin}}(v) + S_{\text{sens}}(v) + S_{\text{lat}}(v) + S_{\text{res}}(v)\big)\Big)$$

Where:
- $S_{\text{admin}}(v) = 45.0$ if any node in $\mathcal{R}(v)$ has `is_admin=True`, else $30.0$ if any reachable principal ID contains `"admin"` (case-insensitive), else $0.0$.
- $S_{\text{sens}}(v) = \min(30.0,\; 15.0 \times |\mathcal{R}_{\text{sensitive}}(v)|)$ across reachable `S3Bucket`, `EC2Instance`, and `KMSKey` nodes marked `is_sensitive=True`.
- $S_{\text{lat}}(v) = \min(15.0,\; 5.0 \times |\mathcal{R}_{\text{principals}}(v) \setminus \{v\}|)$ across reachable `IAMUser`, `IAMRole`, and `IAMGroup` nodes.
- $S_{\text{res}}(v) = \min(10.0,\; 3.0 \times |\mathcal{R}_{\text{resources}}(v)|)$ across all reachable `S3Bucket`, `EC2Instance`, and `KMSKey` nodes.

Note that because of the `max(5.0, ...)` floor, any node present in $G$ with zero downstream targets receives a minimum score of `5.0` rather than `0.0`. Severity is assigned as `Critical` ($\text{score} \ge 75$ or `admin_reachable`), `High` ($\ge 50$), `Medium` ($\ge 25$), or `Low` ($< 25$).

---

## 14. Alert and Incident Lifecycle

Security alerts (`AlertStatus`) and escalated incidents (`IncidentStatus`) follow separate, decoupled state machines defined in `backend/soc/models.py` and managed in `SOCStore`:

```mermaid
flowchart TD
    subgraph AL["Alert Lifecycle (AlertStatus)"]
        direction TB
        RAW["Event / Rule Evaluation"] --> HYB{"Hybrid Detection Engine"}
        HYB -->|"CIS Rule Match"| NEW["Alert Created<br/>Status: New"]
        HYB -->|"ML Score > Tau (0.610)"| NEW
        NEW --> ACK["Acknowledged<br/>Analyst Receipt"]
        NEW --> INV["Investigating<br/>Active SOC Triage"]
        ACK --> INV
        NEW --> SUP["Suppressed<br/>Muted / Filtered"]
        INV --> RES["Resolved<br/>Alert Closed Independently"]
    end

    subgraph IL["Incident Lifecycle (IncidentStatus)"]
        direction TB
        INV -->|"Escalate to Incident<br/>Preserves Evidence Snapshot & MITRE Tags"| TRI["Incident Created<br/>Status: Triage"]
        TRI --> INVI["Investigation<br/>Notes & Forensics Added"]
        INVI --> CNT["Containment<br/>Containment Evidence Recorded"]
        CNT --> REM["Remediation<br/>HITL Fix Applied"]
        REM --> VER["Verification<br/>Independent Check (PASS/PARTIAL/FAIL)"]
        VER --> CLS["Closed<br/>Closure Reason Recorded & Audited"]
    end
```

---

## 15. Attack Simulation Architecture

The Attack Simulation Lab (`backend/scenarios/`) lets operators evaluate cloud attack chains in isolated in-memory graphs without affecting baseline Moto state or live AWS accounts:

- **Predefined Scenario Library (`backend/scenarios/definitions.py`):** Includes 12 scenarios across privilege escalation (`privesc-excessive-iam`, `privesc-risky-trust`, `privesc-passrole-ec2`, `privesc-policy-version`), resource exposure (`resource-s3-public`, `resource-s3-wildcard`, `resource-kms-unrestricted`, `resource-ec2-ingress-ssh`), lateral movement (`lateral-compromised-dev`, `lateral-role-chaining`, `lateral-create-access-key`), and defense evasion (`defense-evasion-cloudtrail`).
- **Isolated Execution Sandboxes (`ScenarioSessionManager`):** Each scenario run (`ScenarioRun`) maintains an independent in-memory `IAMCapabilityGraph` and supports launch, re-analysis with custom context, simulated edge/flag remediation, verification (`PASS`/`FAIL`), and full run reset.
- **Interactive Policy Workbench & Custom Builder:** Allows authenticated operators to validate IAM policy statements (`POST /api/scenarios/validate-policy`) and analyze custom Pydantic-validated scenario graphs (`POST /api/scenarios/custom`).

---

## 16. Human-in-the-Loop Remediation

ThreatGuard implements a **Human-in-the-Loop (HITL)** governance model across three remediation paths (`app.py`, `backend/soc/api.py`, and `backend/cost/remediation.py`):

1. **Remediation Proposal:** Findings (`s3`, `ct`, `sg`, `key`, scenario runs, or `FIN-*` FinOps opportunities) create `RemediationTask` records in `SOCStore` starting in `Pending` status with `before_config` and `after_config` snapshots.
2. **Configuration Diff Inspection:** Operators inspect proposed diffs in `#remediation` (or `#cost` for FinOps findings) before taking action.
3. **Approval & Execution Controls:**
   - Core rule approvals via `POST /api/decide/<k>/ok` (`app.py`, or authorized Telegram callbacks) require pending status and reject stale state if the 12-character SHA-256 resource fingerprint `ver(k)` drifted (`dashboard_api.py`).
   - FinOps cost remediations (`FIN-*`) in `POST /api/remediations/<rem_id>/apply` strictly enforce `status == RemediationStatus.APPROVED` (returning HTTP `409` if unapproved) before executing against Moto (`backend/soc/api.py`).
   - Non-FinOps `SOCStore` tasks support explicit `POST /api/remediations/<rem_id>/approve` followed by `POST /api/remediations/<rem_id>/apply` (both protected by `@require_auth` and CSRF checks).

---

## 17. Independent Verification and Rollback

### Independent Cloud & Scenario Verification

ThreatGuard separates fix execution from verification rather than treating a `200 OK` API response as proof of remediation (`SOCStore.execute_and_verify_remediation` and `POST /api/remediations/<rem_id>/verify`):

- **Core Security Controls (`app.py`):** Queries `s3.get_public_access_block` (all 4 flags enabled), `cloudtrail.get_trail_status` (`IsLogging == True`), `ec2.describe_security_groups` (no `0.0.0.0/0` ingress), and `iam.list_access_keys` (no `Active` key or no active anomaly).
- **FinOps Cost Tasks (`backend/cost/remediation.py`):** Re-queries Moto `s3.get_bucket_lifecycle_configuration`, `s3.get_bucket_tagging` / `ec2.describe_tags`, `ec2.describe_volumes` (deleted / `InvalidVolume.NotFound`), or `ec2.describe_instances` (updated `InstanceType`), returning `PARTIAL` when `CG_DRY_RUN=1` is active.
- **Scenario Runs (`backend/scenarios/remediation.py`):** Re-runs `ScenarioSessionManager.analyze_run()` on the isolated graph and checks measurable reduction in attack paths, confirmed paths, blast-radius score, or findings.

Only when verification returns `VerificationState.PASS` (or `PARTIAL` in dry-run/partial cases for `SOCStore` tasks) is the task marked `Verified`, and only `PASS` recovers posture penalties or credits `realized_monthly_savings`.

### Snapshot-Gated Configuration Rollback

Rollback endpoints (`POST /api/rollback/<k>` in `backend/dashboard_api.py` and `POST /api/remediations/<rem_id>/rollback` in `backend/soc/api.py`) execute inverse operations for core rule remediations `R` (`delete_public_access_block`, `stop_logging`, re-authorizing `0.0.0.0/0`, or re-activating the IAM key). `POST /api/rollback/<k>` verifies that the resource's SHA-256 fingerprint still matches `after_ver` (returning HTTP `409` on drift). **Rollback is not a transactional ACID database rollback**: multi-step cloud API calls cannot be rolled back atomically, and deleted FinOps EBS volumes (`delete_unattached_ebs_volume`) cannot be restored automatically without an external snapshot.

---

## 18. Security Posture Scoring

The Security Posture Score ($P \in [0, 100]$) in `backend/posture.py` (`compute_posture_score`) is a **project-specific severity-weighted metric** designed for ThreatGuard's monitored rules, **not** an industry-standard CVSS, CIS benchmark percentage, or AWS Security Hub score:

$$P = \max\left(0,\; \min\left(100,\; 100 - \sum_{k \in \mathcal{R}} \text{Weight}(k) \cdot \mathbf{1}[\text{RiskActive}(k)]\right)\right)$$

| Resource Rule ($k$) | Monitored Control | Severity Level | Penalty Deduction (`CORE_WEIGHTS`) | Cloud State Verification Method |
| :--- | :--- | :---: | :---: | :--- |
| **`ct`** | AWS CloudTrail Logging Active | **Critical** | **30 points** | `cloudtrail.get_trail_status()['IsLogging'] == True` |
| **`s3`** | S3 Bucket Public Access Block | **High** | **25 points** | `s3.get_public_access_block()` confirms 4 lock flags enabled |
| **`sg`** | EC2 Security Group Ingress | **High** | **25 points** | `ec2.describe_security_groups()` confirms no `0.0.0.0/0` ingress |
| **`key`** | IAM Access Key Credential Hygiene | **High** | **20 points** | `iam.list_access_keys()` confirms no `Active` key or no active anomaly |

A rule's penalty is deducted whenever **any** of three conditions holds: (1) the live/Moto cloud check `r["check"]()` fails or raises an exception, (2) a finding record exists in `StateStore` without both `status == "fixed"` and `verified == True`, or (3) a linked `RemediationTask` in `SOCStore` is not both `RemediationStatus.VERIFIED` and `VerificationState.PASS`. Any dynamically added rules outside `CORE_WEIGHTS` use `DEFAULT_SEVERITY_WEIGHTS` (`CRITICAL: 30`, `HIGH: 25`, `MEDIUM: 15`, `LOW: 10`).

---

## 19. Tamper-Evident Audit Ledger

Operational events (detections, alert updates, incident actions, approvals, remediations, rollbacks, FinOps demo operations, and cost reports) are written to a SQLite table (`audit` in `cg_audit.db`) operating in Write-Ahead Logging (`WAL`) mode (`backend/state.py`).

Each entry is formatted as `entry_text = f"[{timestamp}] {redacted}"` and chained sequentially from a 64-zero genesis hash (`"0" * 64`) using SHA-256:

$$\text{Hash}_i = \text{SHA256}\big(\text{Hash}_{i-1} \parallel \text{EntryText}_i\big)$$

`StateStore.query_audit_trail()` recomputes every hash from row `0` upward (`chain_ok` and `first_bad`) to detect any row modification, insertion, or deletion.

> **Tamper-Evidence Boundary:** SQLite hash-chaining provides **tamper-evident** detection of partial row edits or deletions within the local database file, **not** absolute cryptographic immutability. An adversary with host filesystem write privileges could replace `cg_audit.db` entirely and recompute a valid chain from genesis. External write-once-read-many (WORM) log shipping would be required for non-repudiation against host-level compromise.

---

## 20. FinOps Cost Intelligence and Cloud Cost Optimization

ThreatGuard extends cloud posture governance into Cloud Financial Operations (FinOps) through the `backend/cost/` subsystem (`inventory.py`, `pricing.py`, `pricing_dataset.json`, `estimator.py`, `optimizer.py`, `remediation.py`, `reports.py`, `demo_scenario.py`, and `api.py`), integrated directly with `SOCStore`, `StateStore`, and the `#cost` and `#lab` frontend views (`static/views.js`, `static/charts.js`).

### 20.1 FinOps Overview

**Cloud FinOps** is the operational practice of bringing financial accountability, cost visibility, and engineering discipline to variable cloud infrastructure spend. Rather than treating cloud costs as an opaque post-billing finance report, FinOps connects live infrastructure configuration and usage assumptions directly to engineering decisions.

Continuous cloud cost monitoring is essential because cloud waste accumulates silently through unattached storage volumes, idle or oversized compute instances, unlifecycle-managed object storage, and untagged resources with no accountable owner.

ThreatGuard's FinOps module addresses this alongside cloud security monitoring:

- **Shared Cloud Inventory and Governance:** Both security posture checks and FinOps cost estimation inspect the same AWS/Moto estate (`EC2`, `EBS`, `S3`, `IAM`, `CloudTrail`, and `STS`) via `backend/aws_guard.py`. Unmonitored, orphaned, or untagged assets simultaneously create security blind spots (for example, unencrypted or untracked EBS volumes and versioned S3 buckets without retention bounds) and recurring financial waste.
- **Unnecessary Expenditure Detection:** `backend/cost/optimizer.py` inspects estimated inventory rows and cross-resource relationships (such as stopped EC2 instances retaining attached EBS storage) to surface concrete waste patterns (`FIN-*` findings), explicitly separating **`confirmed`** configuration waste from **`inferred`** opportunities that depend on external CPU/RAM telemetry.
- **Actionable Optimization Recommendations:** Each finding pairs supporting JSON evidence with a specific remediation action, implementation risk level, and explicit savings basis, and can be staged into ThreatGuard's Human-in-the-Loop (HITL) remediation queue (`SOCStore`).
- **Transparent Potential vs. Realized Savings:** Users can inspect baseline monthly/annual spend, deduplicated potential savings, post-optimization target cost, and independently verified **realized savings** without conflating engineering estimates with actual AWS invoices.

### 20.2 FinOps Architecture Diagram

The diagram below shows the implemented FinOps architecture in ThreatGuard and explicitly distinguishes external AWS telemetry/billing services that are not simulated in local Moto.

```mermaid
flowchart TD
    subgraph SIM["Cloud Environment and Safety Guard (Implemented)"]
        MOTO["Local Moto AWS Simulator<br/>http://127.0.0.1:5000"]
        GUARD["backend/aws_guard.py<br/>get_aws_client(), is_live_aws(), is_dry_run()"]
        MOTO --> GUARD
    end

    subgraph EXT["External AWS Telemetry & Billing (Not Simulated in Moto)"]
        CW["AWS CloudWatch CPU & RAM Metrics<br/>(Unavailable in Moto)"]
        CUR["AWS Cost & Usage Report / Cost Explorer<br/>(Not Integrated; Not Used by Estimator)"]
    end

    subgraph ENGINE["FinOps Processing Pipeline: backend/cost/ (Implemented)"]
        INV["inventory.py<br/>collect_resource_inventory()"]
        JSON["pricing_dataset.json<br/>Local Reference Rates (2026.11-aws-finops-v1)"]
        PRICE["pricing.py<br/>load_pricing_catalog() -> PricingCatalog"]
        EST["estimator.py<br/>estimate_infrastructure_costs()"]
        UTIL["Utilization & Telemetry Context<br/>utilization_metrics='unavailable' + cloudtrail_summary"]
        OPT["optimizer.py<br/>analyze_cost_optimizations() -> FIN-* Findings"]
        RPT["reports.py<br/>build_cost_intelligence_snapshot() & generate_cost_report()"]
        DEMO["demo_scenario.py<br/>load / inspect / reset finops-demo"]

        GUARD --> INV
        JSON --> PRICE
        CW -. "Required externally before EC2 rightsizing" .-> UTIL
        INV --> EST
        INV --> UTIL
        PRICE --> EST
        EST --> OPT
        UTIL --> OPT
        PRICE --> OPT
        EST --> RPT
        OPT --> RPT
        GUARD --> DEMO
    end

    subgraph GOV["Governance, Persistence, and HITL Remediation (Implemented)"]
        REM["remediation.py + backend/soc/api.py<br/>create_cost_remediation_task(), build_cost_executor_and_verifier()"]
        SOC["SOCStore (Pending -> Approved -> Applied -> Verified PASS)"]
        SQLITE["StateStore (SQLite WAL)<br/>cost_reports & SHA-256 audit ledger"]
        OPT --> REM
        REM --> SOC
        SOC -->|"Verified PASS"| RPT
        RPT --> SQLITE
    end

    subgraph UI["Flask REST API & Dashboard Visualization (Implemented)"]
        API["backend/cost/api.py<br/>/api/cost/overview, /pricing, /reports, /demo-scenario"]
        DASH["static/views.js & static/charts.js<br/>#overview Card, #cost Workspace, #lab Demo, ECharts cost_services"]
        RPT --> API
        SQLITE --> API
        DEMO --> API
        API --> DASH
    end
```

### 20.3 FinOps Workflow

ThreatGuard executes a deterministic nine-step pipeline orchestrated by `build_cost_intelligence_snapshot()` and `generate_cost_report()` in `backend/cost/reports.py`:

```mermaid
flowchart LR
    S1["1. Resource Discovery<br/>aws_guard + boto3"] --> S2["2. Inventory Normalization<br/>collect_resource_inventory()"]
    S2 --> S3["3. Pricing Retrieval<br/>load_pricing_catalog()"]
    S3 --> S4["4. Monthly Cost Estimation<br/>estimate_infrastructure_costs()"]
    S4 --> S5["5. Utilization & Context Check<br/>CloudTrail + Metric Gaps"]
    S5 --> S6["6. Idle & Waste Detection<br/>analyze_cost_optimizations()"]
    S6 --> S7["7. Recommendation Generation<br/>FIN-* Findings & Evidence"]
    S7 --> S8["8. Deduplicated Savings Calc<br/>Before vs After + Realized"]
    S8 --> S9["9. Dashboard & Report Render<br/>#cost UI & SQLite Snapshot"]
```

| Step | Stage | Module / Function | Input | Processing Logic | Output |
| :-: | :--- | :--- | :--- | :--- | :--- |
| **1** | **Cloud Resource Discovery** | `backend/aws_guard.py` (`is_simulator_available`, `get_aws_client`, `resolve_account_id`) | Target regions (`DEFAULT_REGIONS = ["us-east-1"]`) and optional injected test clients | Probes Moto TCP port `5000`; creates timeout-bounded `boto3` clients (`sts`, `ec2`, `s3`, `iam`, `cloudtrail`) with loopback endpoint validation | Authenticated simulator or guarded AWS service clients and account ID |
| **2** | **Resource Inventory Collection** | `backend/cost/inventory.py` (`collect_resource_inventory`) | Active `boto3` clients, `StateStore`, `IAMCapabilityGraph` | Queries `sts:GetCallerIdentity`, `ec2:DescribeInstances` (excluding `terminated`), `ec2:DescribeVolumes` (excluding `deleted`), `s3:ListBuckets` / `GetBucketLocation` / `ListObjectsV2` / `GetBucketVersioning` / `GetBucketLifecycleConfiguration` / `GetBucketTagging` / `GetPublicAccessBlock`, `iam:ListUsers` / `ListRoles` / `ListPolicies`, and `cloudtrail:DescribeTrails` / `GetTrailStatus` | Normalized `inventory` dict containing `resources`, `service_availability`, `iam_graph_relationships`, and `cloudtrail_summary` |
| **3** | **Pricing Information Retrieval** | `backend/cost/pricing.py` (`load_pricing_catalog`, `PricingCatalog.lookup`) | `backend/cost/pricing_dataset.json` (or `CG_PRICING_DATASET_PATH` / `override_data`) | Loads regional pricing rules (`dataset_version`: `2026.11-aws-finops-v1`, `effective_date`: `2026-11-01`) and builds `(service, resource_type, region)` lookup index with `global` fallback for IAM | Indexed `PricingCatalog` with `unit_price`, `pricing_unit`, `pricing_source`, `downsize_target`, and `default_assumptions` |
| **4** | **Monthly Cost Estimation** | `backend/cost/estimator.py` (`estimate_resource_cost`, `estimate_infrastructure_costs`) | Normalized `inventory`, `PricingCatalog`, `operating_hours_per_month` (default `730.0`), optional service/region filters | Computes monthly and annual estimates per resource and aggregates `service_breakdown` across `ec2`, `ebs`, `s3`, `iam`, `cloudtrail`; flags missing metadata or pricing explicitly | `estimation` dict with `total_monthly_cost`, `total_annual_cost`, `service_breakdown`, and per-resource `cost_status` |
| **5** | **Resource Utilization Analysis** | `backend/cost/inventory.py`, `backend/cost/estimator.py` | EC2 state, EBS attachments, S3 `ListObjectsV2` byte counts, `StateStore` CloudTrail events (up to `300`) | Separates directly observed storage/state (`total_bytes`, `size_gb`, `Attachments`, `State`) from unsimulated runtime utilization (`utilization_metrics = "unavailable"`) and records `"Missing CloudTrail events do not prove a resource is idle."` | `observed_properties`, `estimated_usage`, and `utilization_telemetry_available` flags on each resource |
| **6** | **Idle & Underutilized Detection** | `backend/cost/optimizer.py` (`analyze_cost_optimizations`) | `inventory`, `estimation`, `PricingCatalog`, full un-filtered resource pool | Detects `available` unattached EBS volumes, `stopped` EC2 instances carrying attached EBS volumes, running EC2 instances with a lower-cost `downsize_target`, S3 buckets missing lifecycle rules (and versioned buckets lacking noncurrent expiration), and untagged resources | Classified `findings` (`FIN-*`) tagged `confirmed` or `inferred` with `supporting_evidence` JSON |
| **7** | **Recommendation Generation** | `backend/cost/optimizer.py`, `backend/cost/remediation.py` (`create_cost_remediation_task`) | Detected `FIN-*` findings | Attaches `recommended_action`, `remediation_action_type`, `proposed_change`, `savings_basis`, and `risk_of_implementation` (`Low`/`Medium`); optionally stages `RemediationTask` into `SOCStore` | Structured optimization recommendations ready for HITL review |
| **8** | **Potential & Realized Savings Calc** | `backend/cost/optimizer.py`, `backend/cost/remediation.py` (`summarize_cost_remediations`) | `findings` and `SOCStore.list_remediation_tasks()` | Deduplicates per-resource findings via `max(estimated_monthly_savings)` per `service:resource_id`, caps total potential savings at `current_monthly`, and sums `realized_monthly_savings` strictly from `Verified` + `PASS` `FIN-*` tasks | `cost_comparison` (`current`, `potential_monthly_savings`, `potential_annual_savings`, `optimized_estimated_monthly_cost`, `percentage_reduction`, `realized_monthly_savings`) |
| **9** | **Dashboard Visualization & Reporting** | `backend/cost/api.py`, `backend/cost/reports.py`, `static/views.js`, `static/charts.js` | Snapshot and persisted 11-section JSON reports in SQLite `cost_reports` | Exposes REST endpoints (`/api/cost/*`) consumed by `#overview`, `#cost`, and `#lab` views and renders ECharts `B.cost_services` horizontal bar chart plus structured/narrative reports | Live KPIs, resource/service tables, findings cards, comparison metrics, and persisted report history |

### 20.4 Cost Calculation Methodology

All cost calculations are implemented deterministically in `backend/cost/estimator.py`, `backend/cost/optimizer.py`, `backend/cost/remediation.py`, and `backend/cost/reports.py` using rates from `backend/cost/pricing_dataset.json` (`2026.11-aws-finops-v1`).

#### A. Resource Pricing and Monthly/Annual Cost Formulas

Let $p(s, t, r)$ denote the unit price returned by `PricingCatalog.lookup(service, resource_type, region)` in `USD`:

1. **EC2 Compute (`service == "ec2"`):**
   - **Running instance (`state == "running"`):** Uses the configured operating-hours assumption $H \in [0, 744]$ (default $H = 730.0$ hours/month continuous, or $H = 160.0$ business hours selectable in UI/API), classified as `Estimate based on assumptions`:

   $$\text{Monthly Cost}_{\text{EC2}} = \text{round}\big(p(\text{ec2}, \text{instanceType}, r) \times H,\; 4\big)$$

   - **Stopped or terminated instance:** Classified as `Zero usage observed` with `0.0` compute hours (`USD 0.0000/month`). Attached EBS volumes are priced independently under `ebs`.

2. **EBS Block Storage (`service == "ebs"`):**
   - Priced from provisioned volume size $S_{\text{GB}}$ (`size_gb`) and regional volume type (`gp2`, `gp3`, `io1`, `io2`, `st1`, `sc1`, `standard`), classified as `Calculated` (or `Zero usage observed` if $S_{\text{GB}} \le 0$):

   $$\text{Monthly Cost}_{\text{EBS}} = \text{round}\big(S_{\text{GB}} \times p(\text{ebs}, \text{volumeType}, r),\; 4\big)$$

3. **S3 Object Storage (`service == "s3"`):**
   - Priced strictly from observed object byte totals returned by `s3:ListObjectsV2` grouped by `StorageClass`, using $\text{BYTES PER GB} = 1024^3 = 1{,}073{,}741{,}824$:

   $$\text{Monthly Cost}_{\text{S3}} = \text{round}\left(\text{round}\left(\sum_{c \in \text{classes}} \frac{\text{bytes}_c}{1024^3} \times p(\text{s3}, c, r),\; 6\right),\; 4\right)$$

   - **Unrounded vs. Rounded S3 Calculation Example (`finops-demo-analytics-data`):** With `12,582,912` observed bytes (`0.01171875 GiB` at `1 GiB = 1,073,741,824 bytes`), `STANDARD` (`USD 0.0230/GB-mo`) yields an unrounded cost of `0.00026953125 USD/mo` (displayed rounded to 4 decimals as `USD 0.0003/mo`), `STANDARD_IA` (`USD 0.0125/GB-mo`) yields an unrounded cost of `0.000146484375 USD/mo` (displayed rounded to 4 decimals as `USD 0.0001/mo`), and the transition delta (`0.0230 - 0.0125 = 0.0105 USD/GB-mo`) yields an unrounded savings of `0.000123046875 USD/mo` (displayed rounded to 4 decimals as `USD 0.0001/mo`). Note that subtracting pre-rounded display values (`0.0003 - 0.0001 = 0.0002`) differs by `USD 0.0001` from rounding the unrounded post-transition cost (`0.000146484375 -> 0.0001`).
   - Empty buckets (`total_bytes == 0`) receive `USD 0.0000/month` (`Zero usage observed`). Unsimulated S3 PUT/GET request fees, lifecycle transition request fees, `STANDARD_IA` 30-day minimum storage duration / 128 KB minimum billable object-size rules, retrieval fees, and cross-region data transfer are excluded.

4. **IAM and CloudTrail (`service in {"iam", "cloudtrail"}`):**
   - IAM identities (`identity`, `global`) and first regional CloudTrail management-event trails (`management-trail`) carry `unit_price = 0.0000` (`USD 0.0000/month`). CloudTrail S3 delivery storage is priced under the target S3 bucket.

5. **Annual and Reporting-Period Projections:**
   - Annualized cost for any priced resource or portfolio total:

   $$\text{Annual Cost} = \text{round}(\text{Monthly Cost} \times 12.0,\; 4)$$

   - Period-scaled cost in `reports.py` and `/api/cost/overview` multiplies `total_monthly_cost` by `period_months` (`monthly = 1.0`, `quarterly = 3.0`, `annual = 12.0`).

6. **Explicit Unavailability Handling:**
   - When `size_gb` is missing, `total_bytes` is `None` (`storage_unknown`), or `PricingCatalog.lookup()` returns `None`, `estimated_monthly_cost` is set to `None` with `cost_status` set to `Resource unavailable` or `Pricing unavailable` rather than fabricating `USD 0.00`.

#### B. Utilization Assessment and Idle/Waste Identification

Moto does not emit CloudWatch CPU, memory, network, or disk I/O time series. Accordingly:

- Every EC2 row explicitly sets `observed_properties["utilization_metrics"] = "unavailable"` and `estimated_usage["utilization_telemetry_available"] = False`.
- S3 and EBS rows mark directly queried storage (`total_bytes`, `size_gb`, `Attachments`) while excluding unsimulated request/IOPS surcharges.
- `cloudtrail_summary` reads up to `300` recent events from `StateStore.get_telemetry_events(limit=300)` as behavioral context, accompanied by the explicit invariant: `"Missing CloudTrail events do not prove a resource is idle."`
- Idle and waste detection in `backend/cost/optimizer.py` therefore evaluates five deterministic rules:

| Finding ID Pattern | Condition Inspected | Classification | Savings Formula Implemented | Savings Status |
| :--- | :--- | :--- | :--- | :--- |
| `FIN-EBS-UNATTACHED-<id>` | EBS `state == "available"` and `attachments == 0` | `confirmed` | `100%` of volume `estimated_monthly_cost` | `Calculated` |
| `FIN-EC2-STOPPED-EBS-<id>` | EC2 `state == "stopped"` with `attached_volume_ids` | `inferred` | Sum of attached EBS volumes' `estimated_monthly_cost` | `Calculated` / `Zero eligible spend` |
| `FIN-EC2-OVERSIZED-<id>` | EC2 `state == "running"` with lower-priced `downsize_target` | `inferred` | `(cur_price - target_price) * hours` | `Estimate based on assumptions` |
| `FIN-S3-LIFECYCLE-<bucket>` | S3 `has_lifecycle is False` | `confirmed` (`0 B`) / `inferred` (`> 0 B`) | `(std_bytes / 1024^3) * (p_STANDARD - p_STANDARD_IA)` | `Estimate based on assumptions` / `Zero eligible spend` |
| `FIN-S3-VERSION-RETENTION-<bucket>` | S3 `versioning == "Enabled"` and `has_lifecycle is False` | `confirmed` | `0.0` (noncurrent version bytes not separated by `ListObjectsV2`) | `Governance only` |
| `FIN-TAG-MISSING-<SVC>-<id>` | EC2, EBS, or S3 lacks `Owner`, `CostCenter`, `Environment`, or `Project` tag | `confirmed` | `0.0` (cost allocation governance improvement) | `Governance only` |

#### C. Potential Savings, After-Cost, and Realized Savings Formulas

In `backend/cost/optimizer.py` (`analyze_cost_optimizations`), overlapping findings on the same resource are deduplicated before portfolio aggregation:

1. **Per-Resource Deduplication:** For each key `k = f"{service}:{resource_id}"`:

$$\text{Savings}(k) = \max_{f \in \text{Findings}(k)} \text{Estimated Monthly Savings}(f)$$

2. **Total Potential Monthly Savings (Capped at Current Monthly Cost):**

$$\text{Potential Monthly Savings} = \text{round}\!\left(\min\!\left(\text{Current Monthly Cost},\; \sum_{k} \text{Savings}(k)\right),\; 4\right)$$

3. **Potential Annual Savings:**

$$\text{Potential Annual Savings} = \text{round}(\text{Potential Monthly Savings} \times 12.0,\; 4)$$

4. **Optimized Estimated Monthly Cost:**

$$\text{Optimized Monthly Cost} = \text{round}\big(\max(0.0,\; \text{Current Monthly Cost} - \text{Potential Monthly Savings}),\; 4\big)$$

5. **Cost Reduction Percentage:**

$$\text{Cost Reduction (\%)} = \begin{cases} \text{round}\!\left(\dfrac{\text{Potential Monthly Savings}}{\text{Current Monthly Cost}} \times 100.0,\; 2\right), & \text{if Current Monthly Cost} > 0 \\ 0.0, & \text{otherwise} \end{cases}$$

6. **Realized Verified Savings (`backend/cost/remediation.py`):**

$$\text{Realized Monthly Savings} = \text{round}\!\left(\sum_{t \in \mathcal{T}_{\text{FIN, PASS}}} \text{Estimated Monthly Savings}(t),\; 4\right)$$

Where $\mathcal{T}_{\text{FIN, PASS}}$ contains only `FIN-*` (`cost_optimization`) tasks in `SOCStore` whose status is `Verified` and `verification_state` is `PASS`.

#### D. Pricing Sources and Key Assumptions

- **Pricing Source:** `backend/cost/pricing_dataset.json` (`dataset_version: "2026.11-aws-finops-v1"`, `effective_date: "2026-11-01"`, `currency: "USD"`) covering reference AWS On-Demand Linux EC2 hourly rates, EBS GB-month rates, S3 storage class GB-month rates, and `USD 0.00` IAM/CloudTrail direct rules across `us-east-1`, `us-west-2`, `eu-west-1`, and `ap-south-1`.
- **Assumptions & Exclusions:** Default `730` continuous hours/month (`160` business hours optional). Excludes EBS snapshot storage fees (unavailable in catalog), extra provisioned EBS IOPS/throughput surcharges, S3 PUT/GET/transition API fees, S3 `STANDARD_IA` 30-day minimum duration and 128 KB minimum object-size billing floors, data retrieval fees, data transfer, NAT/load balancer charges, and Reserved/Savings Plan discounts.

---

### Cloud Cost Optimization: Before vs After

This section demonstrates the before-and-after optimization workflow using ThreatGuard's deterministic **FinOps Demo Scenario** (`backend/cost/demo_scenario.py`, region `us-east-1`, `730` hours/month, pricing dataset `2026.11-aws-finops-v1`).

> **Important Estimation & Simulation Notice:** All cost figures below are deterministic calculations produced by `estimator.py` and `optimizer.py` against local Moto simulator resources and `backend/cost/pricing_dataset.json` (`2026.11-aws-finops-v1`). They are **engineering estimates, not actual AWS Cost and Usage Report (CUR) invoices or Cost Explorer billing data**. Potential savings are **projected estimates, not guaranteed realized savings**. ThreatGuard **never deletes, stops, or modifies resources automatically**—every action requires human approval in `SOCStore`, explicit execution, and independent Moto state verification before `realized_monthly_savings` is credited.

```mermaid
flowchart LR
    R["Cloud Resources<br/>Moto Inventory (EC2, EBS, S3, IAM, CloudTrail)"] --> E1["Initial Cost Estimation<br/>USD 78.3364/mo (USD 940.0368/yr)"]
    E1 --> U["Utilization Analysis<br/>Observed State/Bytes + Unavailable CloudWatch Note"]
    U --> I["Idle & Waste Detection<br/>Confirmed Waste vs Inferred Opportunities"]
    I --> REC["Optimization Recommendations<br/>Delete Orphan EBS, Lifecycle S3, Review Stopped/Oversized EC2"]
    REC --> E2["Recalculated Target Cost<br/>USD 31.1683/mo (4dp rounded)"]
    E2 --> PS["Potential Savings<br/>USD 47.1681/mo (60.21% / USD 566.0172/yr)"]
    PS -. "Approved HITL Execution + Independent PASS" .-> RS["Realized Verified Savings<br/>Credited per Verified Task"]
```

#### Stage 1: BEFORE OPTIMIZATION

By default, `safe_setup()` initializes only minimal security baseline resources (`student-records-demo`, `student-records-demo-trail`, `user/intern-dev`, `main-trail`, and `web-sg`), resulting in an initial estimated spend of **`USD 0.0000/month`** (`0` stored bytes, `USD 0.00` IAM/CloudTrail direct fees).

When an operator loads the optional **FinOps Demo Scenario** (`POST /api/cost/demo-scenario/load`, tagged `ThreatGuardScenario=finops-demo`), ThreatGuard provisions billable resources in Moto (`us-east-1`, `730` hours/month):

- **Estimated Baseline Monthly Cost:** **`USD 78.3364/month`** (`78.3363369140625` unrounded; `USD 940.0368/year`).
- **Service-Wise Initial Breakdown:**
  - **EC2 (`2` instances):** `USD 60.7360/month` (`77.53%` of spend) — driven by `finops-demo-compute-worker` (`t3.large`, `running` at `USD 0.0832/hr * 730h`), while `finops-demo-batch-standby` (`m5.large`, `stopped`) incurs `USD 0.0000/month` compute.
  - **EBS (`4` volumes):** `USD 17.6000/month` (`22.47%` of spend) — `finops-demo-orphaned-vol` (`80 GB gp2`, unattached `available`, `USD 8.0000/mo`), `finops-demo-standby-data` (`100 GB gp3` attached to stopped `m5.large`, `USD 8.0000/mo`), `finops-demo-standby-root` (`8 GB gp2` attached to stopped `m5.large`, `USD 0.8000/mo`), and `finops-demo-worker-root` (`8 GB gp2` attached to running `t3.large`, `USD 0.8000/mo`).
  - **S3 (`4` buckets total, `2` populated):** `USD 0.0004/month` (`< 0.01%` of spend) — `finops-demo-analytics-data` (`12,582,912` bytes = `0.01171875 GiB` in `STANDARD`, `0.00026953125` unrounded / `USD 0.0003/mo` displayed), `finops-demo-archive-logs` (`3,145,728` bytes = `0.0029296875 GiB` in `STANDARD`, `0.0000673828125` unrounded / `USD 0.0001/mo` displayed), plus `USD 0.0000/mo` for empty baseline buckets.
  - **IAM & CloudTrail:** `USD 0.0000/month` (`0.00%`).
- **Identified Unnecessary / At-Risk Expenditure:**
  - **Confirmed Waste:** `finops-demo-orphaned-vol` (`80 GB gp2`, `available`, `0` attachments) wastes `USD 8.0000/month` (`100%` of its provisioned volume charge).
  - **Inferred / Pending Validation:** Running `t3.large` has a `downsize_target` of `t3.medium` (`USD 30.3680/month` potential reduction pending external CPU/RAM validation); stopped `m5.large` continues incurring `USD 8.8000/month` across its two attached EBS volumes (`8 GB gp2 + 100 GB gp3`); `finops-demo-analytics-data` lacks an S3 lifecycle transition policy (`0.000123046875` unrounded / `USD 0.0001/month` displayed tiering delta on `12,582,912` bytes).
  - **Governance Gaps (`USD 0.0000/month` direct savings):** Missing ownership tags on `finops-demo-compute-worker`, `finops-demo-orphaned-vol`, `finops-demo-analytics-data`, and baseline buckets (`FIN-TAG-MISSING-*`), plus missing `NoncurrentVersionExpiration` on versioned `finops-demo-analytics-data` (`FIN-S3-VERSION-RETENTION-*`).

#### Stage 2: FINOPS ANALYSIS

`analyze_cost_optimizations()` correlates inventory state, pricing catalog targets, and cross-resource EBS attachments:

1. Flags `available` unattached EBS volume `finops-demo-orphaned-vol` as `confirmed` (`FIN-EBS-UNATTACHED-*`, `P1 High`, `delete_unattached_ebs_volume`). Note that `remediation.py` calls `ec2.delete_volume()` directly without creating an EBS snapshot; if an operator creates a snapshot beforehand for retention, snapshot storage costs are excluded/unavailable in ThreatGuard.
2. Cross-references `finops-demo-batch-standby` (`stopped`) against its `attached_volume_ids` (`finops-demo-standby-root`, `finops-demo-standby-data`) to attribute `USD 8.8000/month` in continuing EBS storage cost (`FIN-EC2-STOPPED-EBS-*`, `inferred`, `P2 Medium`). **Important:** The implemented automated remediation action on this finding is `apply_ownership_tags` (`FinOpsReview=StoppedInstanceEBSReviewed`), which yields `USD 0.0000/month` by itself; realizing the `USD 8.8000/month` EBS reduction requires owner confirmation, backing up/retaining required data appropriately (e.g., AMI or snapshot), and separate approved volume decommissioning.
3. Looks up `downsize_target` (`t3.medium` at `USD 0.0416/hr`) for running `t3.large` (`USD 0.0832/hr`) to calculate `USD 30.3680/month` potential savings (`FIN-EC2-OVERSIZED-*`, `inferred`, `P2 Medium`, `rightsize_ec2_instance`), explicitly marking CPU/memory utilization as unavailable in Moto.
4. Separately evaluates three distinct S3 conditions on `finops-demo-analytics-data`:
   - `FIN-S3-LIFECYCLE-*` (`inferred`): `STANDARD` (`USD 0.0230/GB-mo`) to `STANDARD_IA` (`USD 0.0125/GB-mo`) transition delta (`0.000123046875` unrounded / `USD 0.0001/mo` rounded; excludes 30-day minimum duration, 128 KB minimum object-size billing, transition request fees, and retrieval fees).
   - `FIN-S3-VERSION-RETENTION-*` (`confirmed`, `Governance only`, `USD 0.0000/mo`): missing `NoncurrentVersionExpiration` rule; monetary savings are not fabricated because `s3:ListObjectsV2` does not report noncurrent version byte counts separately.
   - `FIN-TAG-MISSING-S3-*` (`confirmed`, `Governance only`, `USD 0.0000/mo`): missing FinOps ownership tag.
5. Deduplicates savings per `service:resource_id` via `max(estimated_monthly_savings)` so governance tag findings (`USD 0.00`) never inflate or double-count compute/storage savings.

#### Stage 3: AFTER RECOMMENDED OPTIMIZATION

Assuming all cost-reducing recommendations are validated and approved (including external CPU/RAM validation for `t3.large` rightsizing, owner-approved decommissioning of the stopped instance's attached EBS volumes after appropriate data backup, and deletion of the unattached volume without ongoing snapshot fees), the projected before-and-after breakdown is:

| Resource | Before Cost | Recommended Action | After Estimated Cost | Estimated Savings |
|---|---:|---|---:|---:|
| `finops-demo-compute-worker` (`EC2 t3.large`, `running`, `730h`) | USD 60.7360/mo | Validate external CPU/RAM; rightsize `t3.large -> t3.medium` (`FIN-EC2-OVERSIZED`, inferred) + apply ownership tags | USD 30.3680/mo | USD 30.3680/mo |
| `finops-demo-batch-standby` (`EC2 m5.large`, `stopped`) + attached `standby-root` (`8 GB gp2`) & `standby-data` (`100 GB gp3`) | USD 8.8000/mo (`USD 0.0000` EC2 + `USD 0.8000` + `USD 8.0000` EBS) | Tag for FinOps review (`apply_ownership_tags`, `USD 0.00` alone); archive/back up needed data and decommission attached volumes after owner approval (snapshot costs excluded/unavailable) | USD 0.0000/mo *(excludes any retained backup/snapshot charges)* | USD 8.8000/mo *(requires approved volume decommissioning)* |
| `finops-demo-orphaned-vol` (`EBS 80 GB gp2`, `available`) | USD 8.0000/mo | Confirm no retention needed (create snapshot separately if required; snapshot fees excluded) and delete unattached EBS volume (`delete_unattached_ebs_volume`, `FIN-EBS-UNATTACHED`, confirmed) | USD 0.0000/mo *(excludes any retained snapshot charges)* | USD 8.0000/mo |
| `finops-demo-worker-root` (`EBS 8 GB gp2`, `in-use`) | USD 0.8000/mo | Retain (active root volume for compute worker; `Owner` tag present) | USD 0.8000/mo | USD 0.0000/mo |
| `finops-demo-analytics-data` (`S3`, `12,582,912` B `STANDARD`, versioned) | USD 0.0003/mo *(0.00026953125 unrounded)* | Apply 30-day `STANDARD -> STANDARD_IA` lifecycle (`apply_s3_lifecycle_policy`); add 90-day noncurrent expiration & ownership tags (`USD 0.00` governance) | USD 0.0001/mo *(0.000146484375 unrounded)* | USD 0.0001/mo *(0.000123046875 unrounded)* |
| `finops-demo-archive-logs` (`S3`, `3,145,728` B `STANDARD`, lifecycle active) | USD 0.0001/mo *(0.0000673828125 unrounded)* | Retain (lifecycle rule and `Owner` tag already configured) | USD 0.0001/mo | USD 0.0000/mo |
| Baseline Assets (`student-records-demo*`, `user/intern-dev`, `main-trail`) | USD 0.0000/mo | Apply governance ownership tags / S3 lifecycle baseline rules (`USD 0.00` cost impact) | USD 0.0000/mo | USD 0.0000/mo |
| **Portfolio Total (Simulated `finops-demo` + Baseline)** | **USD 78.3364/mo** *(78.3363 unrounded)* | **Combined confirmed + inferred optimization plan** | **USD 31.1683/mo** *(31.1682 unrounded)* | **USD 47.1681/mo** *(47.1681 unrounded)* |

> **Rounding Note:** `estimator.py` and `optimizer.py` round individual resource monthly costs and savings to 4 decimal places (`round(..., 4)`). For `finops-demo-analytics-data`, `0.00026953125` (`STANDARD`) minus `0.000123046875` (`STANDARD -> STANDARD_IA` savings) equals `0.000146484375` (`USD 0.0001/mo` when rounded to 4 decimal places). At portfolio level, `78.3364 - 47.1681 = USD 31.1683/mo` (`31.1682/mo` from unrounded totals).

#### Distinguishing Cost States in ThreatGuard

ThreatGuard explicitly separates four cost states across `cost_overview`, `before_after_cost_comparison`, and `remediation_summary`:

1. **Initial Estimated Cost (`current_estimated_monthly_cost`):** `USD 78.3364/month` (`USD 940.0368/year`) from current observed inventory and pricing assumptions.
2. **Recommended Optimized Cost (`optimized_estimated_monthly_cost`):** `USD 31.1683/month` (`USD 374.0196/year`) if all `confirmed` and `inferred` cost findings were executed (excluding unmodeled snapshot/AMI retention or S3 transition/retrieval fees).
3. **Potential Savings (`potential_monthly_savings` / `potential_annual_savings`):** `USD 47.1681/month` (`USD 566.0172/year`, **`60.21%`** estimated reduction) — a projection, not yet realized.
4. **Realized Savings (`realized_monthly_savings`):** Starts at **`USD 0.0000/month`**. Increases only when an operator stages a `FIN-*` task, approves it (`POST /api/remediations/<id>/approve`), applies it (`POST /api/remediations/<id>/apply`), and ThreatGuard's independent verifier returns `VerificationState.PASS` (for example, deleting `finops-demo-orphaned-vol` and confirming `PASS` realizes `USD 8.0000/month`, whereas approving `FIN-EC2-STOPPED-EBS` tagging yields `USD 0.00` automated realized savings until volumes are separately decommissioned).

---

### 20.5 FinOps Dashboard Visualization

The FinOps UI (`static/views.js` and `static/charts.js`) surfaces cost intelligence across `#overview`, `#cost`, and `#lab`:

- **Overview Summary Card (`#overview`):** Displays 5 live KPI tiles (`Est. Monthly Spend`, `Potential Savings`, `Optimized Monthly`, `Realized Savings`, and `Cost Findings` split by `confirmed` vs `inferred`) with quick links to `#cost`.
- **Workspace Controls (`#cost` header):** Interactive selectors for **Reporting Period** (`Monthly (30-Day)`, `Quarterly (90-Day)`, `Annual (365-Day)`), **Service Filter** (`All Services`, `EC2`, `EBS`, `S3`, `IAM`, `CloudTrail`), and **Operating Hours Assumption** (`730h/mo (Continuous)` vs `160h/mo (Business Hrs)`), plus **Refresh Analysis** and **Generate Report** buttons.
- **Tab 1 — `Overview & Breakdown`:**
  - **6 KPI Cards:** `Est. Monthly Cost`, `Est. Annual Cost`, `Potential Monthly Savings` (with `%` reduction), `Potential Annual Savings`, `Optimized Monthly Cost` (with realized savings sub-label), and `Resources / Findings`.
  - **Service Cost Breakdown Table:** Shows per-service resource count, explicit status badge (`Calculated`, `Estimate based on assumptions`, `Zero usage observed`, `Pricing unavailable`, `Resource unavailable`), monthly spend, `% Spend`, and optimization opportunity count.
  - **Before-and-After Cost Comparison Panel + Apache ECharts Chart (`B.cost_services`):** Displays 4 comparison tiles (`Current Estimated Monthly`, `Optimized Estimated Monthly`, `Potential Monthly Savings`, `Realized Verified Savings`) paired with a 2X supersampled horizontal grouped bar chart (`Monthly Cost (USD)` in orange vs `Optimization Findings` count in emerald).
  - **Resource-Level Cost Analysis Table:** Separates `Observed` simulator properties (`resource_type`, `size_gb`, `total_bytes`, `attachments_count`) from `Recommendation` and `assumption_note` so operators can audit every figure.
  - **Data Source & Simulator Availability Strip:** Lists per-service probe status (`STS`, `EC2`, `EBS`, `S3`, `IAM`, `CLOUDTRAIL`), resource counts, CloudTrail telemetry event count, and the idle-evidence disclaimer.
- **Tab 2 — `Optimization Findings`:**
  - Classification dropdown (`All Classifications`, `Confirmed Configurations`, `Inferred Opportunities`).
  - Finding cards showing priority/severity badges, `CONFIRMED` / `INFERRED` tags, monthly savings badge, `Supporting Evidence` JSON block, `Savings Basis` status, and inline HITL workflow controls (`Stage Remediation for Approval` -> `Approve Fix` -> `Execute & Independently Verify` -> `Inspect in Remediation Queue`).
- **Tab 3 — `Reports & History`:**
  - **Collapsible Report History Bar (`.cost-history-panel`):** Expands/collapses (`Show History` / `Hide History`) to select any persisted SQLite report snapshot (`FINOPS-RPT-*`).
  - **Full-Width Report Detail Panel (`.cost-report-detail`):** Renders all **11 report sections** (`1. Report Information`, `2. Executive Summary`, `3. Cost Overview`, `4. Service-Wise Cost Analysis`, `5. Resource-Level Analysis`, `6. Cost Optimization Findings`, `7. Optimization Recommendations`, `8. Before-and-After Cost Comparison`, `9. Remediation Summary`, `10. Final Assessment`, and `11. Methodology and Limitations`) with a **View Plain-Text Report** / **Switch to Structured Tables View** toggle. No external PDF, CSV, or JSON download endpoints are exposed.

### 20.6 FinOps Component Architecture

The sequence diagram below shows how the frontend, Flask API routes, FinOps processing modules, `SOCStore`, `StateStore`, and Moto simulator interact during cost analysis, report persistence, and HITL cost remediation.

```mermaid
sequenceDiagram
    participant UI as "SPA Dashboard (static/views.js + charts.js)"
    participant API as "Cost API (backend/cost/api.py)"
    participant RPT as "Orchestrator (backend/cost/reports.py)"
    participant INV as "Inventory (backend/cost/inventory.py)"
    participant PRC as "Pricing (backend/cost/pricing.py)"
    participant EST as "Estimator (backend/cost/estimator.py)"
    participant OPT as "Optimizer (backend/cost/optimizer.py)"
    participant SOC as "SOC Queue & Verifier (soc/api.py + cost/remediation.py)"
    participant DB as "SQLite Store (backend/state.py)"
    participant MOTO as "Moto Simulator (aws_guard.py :5000)"

    UI->>API: "GET /api/cost/overview?period=monthly&hours=730"
    API->>PRC: "load_pricing_catalog()"
    API->>RPT: "build_cost_intelligence_snapshot()"
    RPT->>INV: "collect_resource_inventory()"
    INV->>MOTO: "DescribeInstances, DescribeVolumes, ListBuckets, ListObjectsV2, IAM, CloudTrail"
    MOTO-->>INV: "Normalized resources + service_availability"
    RPT->>EST: "estimate_infrastructure_costs(inventory, catalog, hours)"
    RPT->>OPT: "analyze_cost_optimizations(inventory, estimation, catalog)"
    RPT->>SOC: "summarize_cost_remediations(soc_store)"
    API-->>UI: "JSON overview, breakdown, resources, findings, cost_comparison"

    UI->>API: "POST /api/cost/reports/generate (@require_auth)"
    API->>RPT: "generate_cost_report(persist=True)"
    RPT->>DB: "save_cost_report(report) + append_audit_entry()"
    API-->>UI: "201 Created (11-section report snapshot)"

    UI->>API: "POST /api/cost/findings/<id>/remediate (@require_auth)"
    API->>SOC: "create_cost_remediation_task() -> Pending RemediationTask"
    UI->>SOC: "POST /api/remediations/<id>/approve"
    UI->>SOC: "POST /api/remediations/<id>/apply"
    SOC->>MOTO: "Execute fix via safe_execute_remediation() + independent probe"
    MOTO-->>SOC: "VerificationState.PASS -> updates realized_monthly_savings"
```

### 20.7 User Workflow

1. **Open ThreatGuard Dashboard:** Launch Moto (`port 5000`) and Flask (`port 8000`) and open `http://127.0.0.1:8000` (`#overview`). Review the **Cost Intelligence & AWS Optimization** summary card.
2. **Optional — Load Billable Demo Infrastructure:** Authenticate via **Operator Login**, navigate to **Simulation Lab (`#lab`) -> FinOps Demo Scenario**, and click **Load FinOps Demo Scenario** (`POST /api/cost/demo-scenario/load`). Inspect provisioned EC2, EBS, and S3 assets with **Inspect Scenario Resources** or click **Refresh Cost Intelligence ->**.
3. **Navigate to Cost Intelligence (`#cost`):** Inspect the **Overview & Breakdown** tab to review baseline monthly/annual cost KPIs, service-wise spend percentages, the `cost_services` ECharts bar chart, and the **Resource-Level Cost Analysis** table. Adjust **Reporting Period** (`monthly` / `quarterly` / `annual`), **Service Filter**, or **Operating Hours** (`730h/mo` vs `160h/mo`) to evaluate sensitivity.
4. **Analyze Utilization & Assumptions:** Review each resource's `Observed` column (`size_gb`, `total_bytes`, attachment state) against its `assumption_note` (for example, `730h/mo` continuous runtime vs unavailable CloudWatch utilization).
5. **Review Optimization Findings:** Switch to **Optimization Findings** and filter by `Confirmed Configurations` vs `Inferred Opportunities`. Inspect the JSON `Supporting Evidence`, `Savings Basis`, and `Implementation Risk`.
6. **Approve & Verify FinOps Remediations:** For an eligible finding (`FIN-*`), click **Stage Remediation for Approval**, then click **Approve Fix** and **Execute & Independently Verify** (or inspect diffs in `#remediation`). Confirm `VerificationState.PASS` before expecting **Realized Savings** to update.
7. **Compare Before vs After & Persist Reports:** Click **Generate Report** to persist a new 11-section SQLite snapshot, then switch to **Reports & History** to inspect Section 8 (`Before-and-After Cost Comparison`), Section 9 (`Remediation Summary`), or toggle **View Plain-Text Report** and expand **Report History** to compare past snapshots.

### 20.8 Operator-Controlled FinOps Demo Scenario

Default `safe_setup()` initializes only minimal baseline simulator assets (`student-records-demo`, `student-records-demo-trail`, `user/intern-dev`, `main-trail`, and `web-sg`), yielding a verified `USD 0.00` monthly estimate. To demonstrate end-to-end FinOps analysis and remediation, operators can optionally load the **FinOps Demo Scenario** (`#lab` -> **FinOps Demo Scenario**):

1. **Operator-Controlled Loading (`Load FinOps Demo Scenario`):** Requires operator authentication (`POST /api/cost/demo-scenario/load`). Never provisions demo resources automatically on server startup, and executes idempotently when triggered repeatedly.
2. **Provisioned Moto Resources (Tagged `ThreatGuardScenario=finops-demo`):**
   - **EC2 (`2` instances):** `finops-demo-compute-worker` (`t3.large`, `running`, missing `Owner` tag) and `finops-demo-batch-standby` (`m5.large`, `stopped`, `Owner=finops-batch-team`).
   - **EBS (`4` volumes):** Two `8 GB gp2` root volumes (`in-use`), one explicit `100 GB gp3` attached volume (`finops-demo-standby-data`), and one explicit `80 GB gp2` unattached volume (`finops-demo-orphaned-vol`).
   - **S3 (`2` populated buckets):** `finops-demo-analytics-data` (`12,582,912` bytes across 2 objects, Versioning enabled, no lifecycle policy) and `finops-demo-archive-logs` (`3,145,728` bytes across 2 objects, Versioning disabled, `STANDARD_IA` lifecycle configured).
   - **IAM & CloudTrail:** Reuses existing simulator baseline identities (`user/intern-dev`) and telemetry (`main-trail`) without fabricating CloudTrail billing records.
3. **Inspection & Cost Refresh (`Inspect Scenario Resources`, `Refresh Cost Intelligence`):** Displays live Moto IDs/states/tags and recomputes service-wise spend, findings, and optimization reports.
4. **Closed-Loop FinOps Remediation:** Staging any eligible finding (`FIN-*`) creates a `RemediationTask` requiring human approval, verified execution against Moto (`delete_unattached_ebs_volume`, `apply_s3_lifecycle_policy`, `apply_ownership_tags`, or `rightsize_ec2_instance`), independent cloud verification (`PASS`), hash-chained audit logging, and updated realized savings in Before-and-After report comparisons.
5. **Selective Reset (`Reset FinOps Demo Scenario`):** `POST /api/cost/demo-scenario/reset` removes only resources tagged `ThreatGuardScenario=finops-demo`, restoring Moto to its baseline state while preserving baseline `safe_setup()` resources and historical SQLite reports.

### 20.9 Limitations and Assumptions

- **Estimated Costs vs. Actual AWS Billing:** ThreatGuard has no integration with AWS Cost and Usage Reports (CUR), AWS Cost Explorer, AWS Budgets, or enterprise billing discounts (Savings Plans, Reserved Instances, EDP). All dollar amounts are configuration-based estimates, not invoices.
- **Pricing Data Availability & Regional Coverage:** Default rates come from the local JSON catalog (`backend/cost/pricing_dataset.json`, `2026.11-aws-finops-v1`), which covers curated instance/volume/storage types across `us-east-1`, `us-west-2`, `eu-west-1`, and `ap-south-1` (plus `global` IAM). Unlisted types or regions are explicitly flagged as `Pricing unavailable`.
- **Usage & Exclusion Assumptions:** Running EC2 costs depend on assumed monthly operating hours (`730` continuous or `160` business hours). Calculations exclude EBS snapshots, extra provisioned IOPS/throughput fees, S3 PUT/GET request charges, S3 retrieval fees, data transfer, and CloudWatch/NAT costs.
- **Simulated vs. Real Telemetry:** Moto models control-plane state, not CloudWatch CPU/memory/network time series, and does not implement `cloudtrail:LookupEvents`. Consequently, `FIN-EC2-OVERSIZED-*` and `FIN-EC2-STOPPED-EBS-*` are marked `inferred` and require external utilization confirmation before production changes.
- **Potential vs. Realized Savings:** Potential savings reflect deduplicated theoretical reductions; realized savings reflect only `FIN-*` tasks verified `PASS` against Moto after execution.
- **Mandatory Human-in-the-Loop Execution:** Optimization actions are **never** auto-executed. Staging, approving (`POST /api/remediations/<id>/approve`), and applying (`POST /api/remediations/<id>/apply`) all require operator authentication (`@require_auth` and CSRF protection), and live AWS cost remediation execution is blocked by `is_live_aws()` in `backend/cost/remediation.py`.

---

## 21. Operator Authentication and Access Control

ThreatGuard separates unauthenticated read-only observation from privileged state-modifying operations using constant-time API-key verification, server-managed browser sessions, anti-CSRF validation, and Moto endpoint isolation (`backend/security.py`, `backend/aws_guard.py`).

### Getting Started / Authentication

Choose the setup matching how you run ThreatGuard:

- **Hosted Demo (`CG_DEMO_MODE=1`):** No key is needed to explore the hosted sandbox. Visitors automatically receive a CSRF-protected `cg_session` cookie (`role="demo"`, badge `[DEMO SANDBOX]`) enabling interactive attack simulations, per-visitor-isolated Scenario Lab runs, shipped Splunk fixture replays, HITL remediations against Moto, and SOC/FinOps workflows, guarded by per-IP write rate limits (`30`/min), a global concurrency cap on heavy operations, and lazy inactivity auto-resets (`CG_DEMO_IDLE_RESET_SECONDS=1800`). Admin-only operations (`POST /api/cost/demo-scenario/reset`, `GET /api/audit/export`, cross-visitor runs, non-fixture replays) return `403` for demo visitors; `.cg_key` is never generated and outbound Telegram polling/alerts remain disabled. Operator/admin login stays disabled unless `CG_API_KEY` is explicitly configured.
- **Run Locally (`python app.py`):** When `CG_API_KEY` is unset and no `.cg_key` exists, first startup generates a cryptographically random 32-byte URL-safe key (`secrets.token_urlsafe(32)`), saves it to `.cg_key` (gitignored, owner-only permissions where supported by the OS), and prints one startup message containing the `.cg_key` path, how to read it later, and the initial key (shown on first creation only). Later starts do not regenerate or reprint the key; inspect it anytime with:
  ```powershell
  python scripts/show_key.py
  ```
- **Your Own Deployment (Render, Docker, VPS):** Generate a fresh key offline and inject it as a secret environment variable named `CG_API_KEY` (which always overrides `.cg_key`):
  ```powershell
  python scripts/generate_key.py
  ```

### 21.1 Core Concepts: Master API Key, Operator Credential, and Session Cookie

Understanding the security model requires distinguishing between the four tokens used in ThreatGuard:

| Entity | Purpose | Storage & Lifetime | Transmission Mechanism |
| :--- | :--- | :--- | :--- |
| **Master API Key** (`CG_API_KEY` / `_ACTIVE_API_KEY`) | Server-side authorization secret for programmatic API calls, CLI, and automated tests. | Read from `CG_API_KEY` env var or `.cg_key` at repository root (auto-generated on startup if absent). Persistent across restarts. | Sent in `X-API-Key` or `Authorization: Bearer <token>` headers. Never sent in `/api/auth/session` or HTML responses. |
| **Operator Access Credential** | Secret submitted by human operators into the dashboard login modal. | Entered into the login modal; compared server-side via `secrets.compare_digest` against `_ACTIVE_API_KEY`. Not persisted in browser storage. | Sent once via `POST /api/auth/login` JSON payload (`key`, `token`, or `password`). |
| **Session Cookie** (`cg_session`) | Server-managed browser session token issued upon successful operator login. | Stored in memory inside `SessionStore` (1-hour TTL = `3600`s). Set with `HttpOnly`, `SameSite=Lax`, and `Secure=request.is_secure or CG_SECURE_COOKIES=1`. | Sent automatically by the browser on same-origin requests (`credentials: "include"`). |
| **Anti-CSRF Token** (`X-CSRF-Token`) | Per-session random 24-byte hex token (`secrets.token_hex(24)`) bound to `cg_session`. | Stored in `SessionStore` and held in browser tab memory (`window.CG_CSRF_TOKEN`). | Sent in `X-CSRF-Token` header on state-modifying cookie requests (`POST`, `PUT`, `DELETE`, `PATCH`). |

### 21.2 Public Viewer Access (Public Observer Mode)

By default, ThreatGuard runs in **Public Observer Mode** (`[PUBLIC DEMO]`). Unauthenticated visitors have read-only access to all dashboard `GET` views and JSON endpoints, including:

- Security posture score, resource compliance checks, and AWS/Moto account ID (`GET /api/state`, masked when `CG_MASK_IDS=1` in live mode; `123456789012` in Moto).
- Streaming telemetry events (`#events`), core findings (`#findings`), SOC alerts (`#alerts`), security incidents (`#incidents`), and remediation tasks (`#remediation`).
- Detection model metadata and benchmark metrics (`#threats`), IAM capability graph topology/paths/blast radius (`#graph`), SHA-256 audit log entries (`#audit`), and Cost Intelligence / report snapshots (`#cost`).
- Guided architecture and viva endpoints (`#architecture`, `#demo`, `#portfolio`).

**Information Exposure Boundary:** Public observer endpoints do **not** return `CG_API_KEY`, `.cg_key`, `TG_TOKEN`, or AWS secret credentials, and `audit` lines pass through `redact_sensitive_data()`. However, unauthenticated callers **can** read simulated/observed infrastructure IDs, incident summaries, finding details, IAM graph structure, audit log text, and cost reports; if deployed on a shared network rather than `localhost`, read endpoints should be placed behind an authenticating reverse proxy.

### 21.3 IAM Attack Graph Read-Only Access

The IAM capability graph endpoints (`GET /api/graph`, `/api/graph/paths/<principal_id>`, `/api/graph/all-paths`, `/api/graph/blast-radius/<target_id>`, `/api/graph/stats`) perform read-only analysis over the in-memory `IAMCapabilityGraph` (or refresh topology from active Moto/AWS clients when `?refresh=1`) and do not require operator authentication.

### 21.4 Privileged Operations, Demo Sandbox Scope, and Admin-Only Endpoints

All mutating endpoints (plus `GET /api/audit/export`) decorated with `@require_auth` reject unauthenticated callers with **HTTP 401 Unauthorized** (and cookie-authenticated requests lacking a valid `X-CSRF-Token` with **HTTP 403 Forbidden**). Under `CG_DEMO_MODE=1`, 22 interactive endpoints (`@require_auth(allow_demo=True)`) permit `demo` sessions while enforcing per-visitor scenario isolation and shipped-fixture replay limits, whereas 2 endpoints remain strictly `admin-only` (`403` for demo visitors):

1. **Core Simulation, Decision & Rollback (`app.py`, `backend/dashboard_api.py`):** `/api/attack/<k>`, `/api/decide/<k>/<d>`, `/api/rollback/<k>` *(demo-allowed in `CG_DEMO_MODE=1`)*.
2. **CloudTrail Dataset Replay (`backend/replay.py`):** `/api/replay/<dataset_id>` *(demo-allowed for shipped Apache-2.0 fixtures only; admin-only for local raw datasets)*.
3. **Simulation Lab (`backend/scenarios/api.py`):** `/api/scenarios/<id>/launch`, `/api/scenarios/runs/<run_id>/analyze`, `/remediate`, `/verify`, `/reset`, `/api/scenarios/custom`, and `/api/scenarios/validate-policy` *(demo-allowed with per-session run isolation)*.
4. **SOC Alerts, Incidents & Remediations (`backend/soc/api.py`):** `/api/alerts/<id>/action`, `/api/alerts/<id>/escalate`, `/api/incidents`, `/api/incidents/<id>/action`, `/api/remediations/<id>/approve`, `/apply`, `/verify`, `/rollback` *(demo-allowed)*.
5. **FinOps Reporting, Remediation Staging & Demo Control (`backend/cost/api.py`):** `/api/cost/reports/generate`, `/api/cost/findings/<id>/remediate`, `/api/cost/demo-scenario/load` *(demo-allowed)*; `/api/cost/demo-scenario/reset` *(strictly `admin-only`)*.
6. **Audit Ledger Export (`backend/dashboard_api.py`):** `GET /api/audit/export` *(strictly `admin-only`, redacted JSON/CSV download)*.

### 21.5 Operator Credential Configuration, Storage, and Generation Procedure

1. **Automatic Credential Initialization (`backend/security.py`):**
   At startup, `_init_active_api_key()` resolves `_ACTIVE_API_KEY` in the following order:
   - Environment variable `CG_API_KEY`: Always takes precedence over `.cg_key` if non-empty and matching `^[A-Za-z0-9_\-]{16,256}$`.
   - Hosted demo guard (`CG_DEMO_MODE=1`): When enabled without `CG_API_KEY`, `.cg_key` is never generated or read, `_ACTIVE_API_KEY` remains disabled (`""`), and `POST /api/auth/login` refuses admin login.
   - Local secret file `.cg_key`: Loaded from project root if present, non-empty, `<= 1024` bytes, and matching `RE_VALID_KEY_FORMAT`.
   - Dynamic token generation: If neither env nor `.cg_key` provides a valid key (and `CG_DEMO_MODE` is not active), generates `secrets.token_urlsafe(32)` (43 URL-safe characters / 256 bits) and writes it to `.cg_key` with owner-only `0o600` permissions where supported by the OS. `run_server()` prints one clear startup message indicating `.cg_key` and `python scripts/show_key.py`, showing the secret once on first creation and never on subsequent starts.
2. **Explicit Operator Key Configuration & Helpers:**
   Generate a fresh key with `python scripts/generate_key.py` and set `CG_API_KEY` in `.env` or your host environment secrets before launching `app.py`:
   ```powershell
   $env:CG_API_KEY = (python scripts/generate_key.py)
   ```
   To inspect the active local key (`CG_API_KEY` or `.cg_key`) without starting the server, run:
   ```powershell
   python scripts/show_key.py
   ```
3. **Credential Storage Safety Rules:**
   - `.cg_key` and `.env` are excluded from Git tracking via `.gitignore`.
   - Never commit, push, or publish `.cg_key`, `.env`, or API tokens.
   - Run `scripts/security/scan_secrets.py` and `scripts/gitleaks_precommit.py` before committing.

### 21.6 Operator Login and Logout Workflow

1. **Initiate Login:** Click **Operator Login** in the top-right header to open the authentication modal.
2. **Enter Credential & Submit:** Submit the operator token (`POST /api/auth/login` with `{"key": "<credential>"}`). The backend validates in constant time (`secrets.compare_digest`).
3. **Session Establishment (HTTP 200):** `SessionStore.create_session()` issues a 32-byte hex `session_id` (`cg_session` cookie with `HttpOnly`, `SameSite=Lax`, `Secure=request.is_secure or CG_SECURE_COOKIES=1`, `max_age=3600`) and a 24-byte hex `csrf_token`. The UI badge updates to `[OPERATOR]`.
4. **Termination (Logout):** Clicking **Logout** submits `POST /api/auth/logout`, removing the session from `SessionStore` and clearing `cg_session` (`expires=0`).

### 21.7 Session Expiration and Automatic Reconciliation

- **Server-Side TTL:** `SessionStore` enforces a 1-hour (`3600`-second) lifetime and rotates session IDs on every login; expired entries are purged lazily during `create_session()` and `get_session()`. Note that `SessionStore` is in-memory, so restarting `app.py` invalidates active browser sessions.
- **Client-Side Polling:** The dashboard polls `GET /api/auth/session` periodically and downgrades to Public Observer Mode if a session expires; any `401` on a privileged request prompts re-authentication.

### 21.8 Cross-Site Request Forgery (CSRF) Protection

- Cookie-authenticated mutating requests (`POST`, `PUT`, `DELETE`, `PATCH`) must include the `X-CSRF-Token` header matching the active `SessionStore` record (`is_csrf_valid(req)`), or `@require_auth` returns **HTTP 403 Forbidden**.
- Requests authenticating directly via `X-API-Key` or `Authorization: Bearer <token>` headers are exempt from `X-CSRF-Token` checks because browsers do not attach custom authorization headers automatically.
- For automated test-harness compatibility, `is_authenticated()` and `is_csrf_valid()` also accept `_ACTIVE_API_KEY` supplied directly in the `cg_session` cookie; production browser clients always receive an opaque `SessionStore` token instead.

### 21.9 Local Moto Simulator and AWS Safety Guards

ThreatGuard enforces multiple isolation checks in `backend/aws_guard.py`, `app.py`, `backend/cost/remediation.py`, and `backend/cost/demo_scenario.py`:

- **Endpoint Validation (`validate_endpoint_url`):** When `CG_LIVE_AWS != "1"`, `get_aws_client()` validates `AWS_ENDPOINT_URL` (default `http://127.0.0.1:5000`), explicitly rejects `amazonaws.com` or `.aws` domains, requires a loopback/local emulator host (`127.0.0.1`, `localhost`, `::1`, `0.0.0.0`, `mock*`, `moto*`), and injects dummy Moto credentials (`aws_access_key_id="test"`, `aws_secret_access_key="test"`).
- **Live Setup Guard (`safe_setup`):** When `CG_LIVE_AWS=1` and `CG_ALLOW_LIVE_SETUP != "1"`, `safe_setup()` logs a security alert and returns `(False, {}, msg)` so baseline demo resources are never created automatically in live AWS.
- **Live Attack & FinOps Mutation Blocks:** In `CG_LIVE_AWS=1` mode, `POST /api/attack/<k>` returns HTTP `403`, `load_finops_demo_scenario` / `reset_finops_demo_scenario` raise `PermissionError` (HTTP `403`), and `backend/cost/remediation.py` executors raise `RuntimeError` to prevent FinOps mutations against live AWS. Enabling `CG_DRY_RUN=1` additionally skips cloud mutations in `safe_execute_remediation()`. *(Note: if `CG_LIVE_AWS=1` is enabled without `CG_DRY_RUN=1`, core rule remediation endpoints `/api/decide/<k>/ok` and `/api/remediations/<id>/apply` for core rules `R` will invoke `R[k]["fix"]` directly when authorized by an authenticated operator.)*

### 21.10 Troubleshooting Authentication Issues

- **HTTP 401 Unauthorized on Login:** Verify the entered credential matches `CG_API_KEY` (if configured) or `.cg_key` without extra whitespace.
- **HTTP 403 Forbidden on Privileged Action:** Indicates a missing or stale `X-CSRF-Token` (for example, after server restart); refresh the page and sign in again.
- **Cannot Locate `.cg_key`:** `.cg_key` is generated at the repository root on first startup when `CG_API_KEY` is unset.

### 21.11 Security Precautions

- Never commit `.cg_key`, `.env`, or credentials to version control.
- Restrict filesystem permissions on `.cg_key` and `.env` if running on a shared machine.
- Run `python scripts/security/scan_secrets.py` before committing changes.
- Because public `GET` routes expose operational telemetry, run behind TLS and an authenticating reverse proxy if exposing ThreatGuard beyond `localhost`.

---

## 22. Installation and Configuration

### System Prerequisites

- **Operating System:** Windows 10/11, macOS, or Linux
- **Python:** Version 3.11 or 3.12 (`3.12` used in the recorded environment)
- **Git:** Version 2.30+

### Option A — Fresh Clone (No Virtual Environment Yet)

#### Windows PowerShell

```powershell
# 1. Create and activate a Python virtual environment
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# 2. Upgrade pip and install pinned dependencies
python -m pip install --upgrade pip
pip install -r requirements.txt

# 3. Create .env from template ONLY if .env does not already exist
if (-not (Test-Path .env)) { Copy-Item .env.example .env }
```

#### Linux / macOS (`bash` / `zsh`)

```bash
# 1. Create and activate a Python virtual environment
python3 -m venv .venv
source .venv/bin/activate

# 2. Upgrade pip and install pinned dependencies
python -m pip install --upgrade pip
pip install -r requirements.txt

# 3. Create .env from template ONLY if .env does not already exist
[ -f .env ] || cp .env.example .env
```

### Option B — Existing Virtual Environment

*(Never overwrite an existing `.env` or `.cg_key` file; both preserve local operator configuration and tokens.)*

#### Windows PowerShell

```powershell
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
if (-not (Test-Path .env)) { Copy-Item .env.example .env }
```

#### Linux / macOS (`bash` / `zsh`)

```bash
source .venv/bin/activate
pip install -r requirements.txt
[ -f .env ] || cp .env.example .env
```

### Environment Variables (`.env.example` & Optional Overrides)

| Variable | Default in `.env.example` / Code | Purpose |
| :--- | :--- | :--- |
| `CG_LIVE_AWS` | `0` | Keeps execution isolated to local Moto (`1` opts into live AWS boto3 clients). |
| `CG_DRY_RUN` | `0` | Enables dry-run mode preventing cloud mutations in guarded remediations/attacks. |
| `CG_ALLOW_LIVE_SETUP` | `0` | Must be explicitly set to `1` to permit `safe_setup()` provisioning when `CG_LIVE_AWS=1`. |
| `CG_MASK_IDS` | `1` | Masks 12-digit account IDs, AWS keys, and Telegram tokens in logs/audit strings. |
| `CG_API_KEY` | *(empty -> auto-generated)* | Static operator token overriding `.cg_key`; required for admin login when `CG_DEMO_MODE=1`. |
| `CG_DEMO_MODE` | `0` | Set to `1` on hosted demos: skips creating `.cg_key`, disables Telegram senders, enables `[DEMO SANDBOX]` visitor sessions, and requires `CG_API_KEY` for admin login. |
| `CG_DEMO_IDLE_RESET_SECONDS` | `1800` | Inactivity timeout (seconds) before lazy auto-reset clears volatile state in `CG_DEMO_MODE=1`. |
| `CG_BUCKET` | `student-records-demo` | Baseline S3 bucket initialized by `safe_setup()`. |
| `AWS_ENDPOINT_URL` | `http://127.0.0.1:5000` *(optional override)* | Local Moto simulator URL validated by `backend/aws_guard.py`. |
| `AWS_PROFILE` | *(commented out)* | Optional AWS CLI profile name for live AWS mode only. |
| `CG_PRICING_DATASET_PATH` | `backend/cost/pricing_dataset.json` *(optional override)* | Custom JSON pricing dataset path for `load_pricing_catalog()`. |
| `TG_TOKEN` | *(empty)* | Optional Telegram Bot token for inline HITL approval alerts. |
| `TG_CHAT_ID` | *(empty)* | Optional authorized Telegram chat ID. |
| `TG_ALLOWED_USERS` | *(empty)* | Optional comma-separated allowlist of authorized Telegram user IDs. |
| `CG_BASELINE` | `1` | Enables background simulated baseline telemetry generation in simulator mode. |
| `DETECTOR_MODE` | `ensemble` | Selects ML runtime detection mode: `ensemble` (IF OR Z-score, p99.5) or `isolation_forest` (p99). |
| `THREATGUARD_MODEL_PATH` | `models/baseline_v2.joblib` | Path to the trusted serialized ML bundle loaded by `RuntimeDetector`. |
| `CG_VIDEO_URL` | *(empty)* | Optional walkthrough video URL surfaced in `/api/state`. |

---

## 23. Running the Application

ThreatGuard uses a decoupled two-process local architecture: the **Moto AWS simulator** on port `5000` and the **Flask application server** on port `8000` (with background CIS scanner, posture loop, and optional baseline traffic threads). Two terminals are required:

### Terminal 1 — Start the Moto AWS Emulator (Port `5000`)

**Windows PowerShell:**
```powershell
.\.venv\Scripts\python.exe -m moto.server -p 5000
```

**Linux / macOS:**
```bash
.venv/bin/python -m moto.server -p 5000
```

*Wait until Moto outputs:* `* Running on http://127.0.0.1:5000`

### Terminal 2 — Start the ThreatGuard Flask Server (Port `8000`)

**Windows PowerShell:**
```powershell
.\.venv\Scripts\python.exe app.py
```

**Linux / macOS:**
```bash
.venv/bin/python app.py
```

*Wait until Flask outputs:* `* Running on http://127.0.0.1:8000`

*(If Moto is not running on port `5000`, `app.py` logs `"Simulator offline: Moto not detected on port 5000; starting in offline demonstration mode."` and serves the default seeded topology and offline dashboard views.)*

### Local Service URLs & Interactive Dashboard Views

- **ThreatGuard Dashboard:** `http://127.0.0.1:8000` (also reachable at `http://localhost:8000`)
- **Local Moto AWS Simulator:** `http://127.0.0.1:5000`
- **Security Overview (`#overview`):** `http://127.0.0.1:8000/#overview`
- **Cost Intelligence & Optimization (`#cost`):** `http://127.0.0.1:8000/#cost`
- **Simulation Lab & FinOps Demo (`#lab`):** `http://127.0.0.1:8000/#lab`
- **Portfolio, Viva & Architecture Views (`#portfolio`, `#demo`, `#architecture`):** Guided walkthroughs and technical pipeline documentation.

### Common Startup Troubleshooting

- **Port 5000 Already in Use:** Free port `5000` or set `AWS_ENDPOINT_URL` to another local loopback port.
- **PowerShell Execution Policy:** If virtual environment activation fails with `Script Execution Disabled`, run:
  ```powershell
  Set-ExecutionPolicy -Scope Process -ExecutionPolicy RemoteSigned
  ```
- **Moto Connection Refused:** Confirm Terminal 1 displays `Running on http://127.0.0.1:5000` before starting `app.py`.

---

## 24. Running Automated Tests and Quality Verification

ThreatGuard's test suite spans **34 test modules** (`22` unit modules in `tests/unit/` and `12` integration modules in `tests/integration/`), with **313 passing tests** (`189` unit + `124` integration) in the latest verification run:

```powershell
# Run the complete regression test suite
.\.venv\Scripts\python.exe -m pytest tests/ -q

# Run Cost Intelligence unit & integration suites
.\.venv\Scripts\python.exe -m pytest tests/unit/test_cost_intelligence.py tests/integration/test_cost_api.py -q

# Run security hardening and university evaluator audit checks
.\.venv\Scripts\python.exe -m pytest tests/integration/test_security_hardening.py tests/integration/test_university_evaluator_audit.py -q

# Run repository documentation and formatting audits
.\.venv\Scripts\python.exe scripts/docs/validate_readme.py
.\.venv\Scripts\python.exe scripts/quality/validate_math.py
git diff --check
```

### Latest Recorded Verification Run

- **Automated Test Suite (`pytest -q`):** `313 passed in 47.19s` (`0` failed, `0` skipped; `189` unit + `124` integration).
- **ML Reproducibility (`scripts/train_eval.py --verify-only`):** `features_identical: true`, `log_features_identical: true`, `training_data_hash_identical: true`, `max_score_diff: 0.0`, `prediction_mismatches: 0/1105` against `models/baseline_v2.joblib`.
- **Secret Scan (`scripts/security/scan_secrets.py`):** Passed (`0` exposed production secrets across `117` tracked files).
- **Gitleaks & Formatting:** `scripts/gitleaks_precommit.py` and `git diff --check` exited with code `0`.

---

## 25. Security Scanning

To verify that no credentials, API tokens, or private keys are introduced into tracked repository files, ThreatGuard provides both a native Python secret scanner and a Gitleaks pre-commit wrapper:

```powershell
.\.venv\Scripts\python.exe scripts/security/scan_secrets.py
.\.venv\Scripts\python.exe scripts/gitleaks_precommit.py
```

---

## 26. REST API Documentation

All routes marked **Required** enforce `@require_auth` (HTTP `401` if unauthenticated). Browser sessions authenticated via `cg_session` must also pass `X-CSRF-Token` on `POST` mutations (HTTP `403` if missing/invalid), whereas `X-API-Key` / `Authorization: Bearer` clients are CSRF-exempt.

### Core State, Auth, Replay, and Telemetry (`app.py`, `dashboard_api.py`, `telemetry.py`, `replay.py`)

| Method | Endpoint | Description | Auth (`@require_auth`) |
| :--- | :--- | :--- | :---: |
| `GET` | `/` | Serve single-page dashboard (`static/index.html`) | Public |
| `GET` | `/favicon.ico` | Serve brand favicon | Public |
| `GET` | `/api/auth/session` | Inspect session status and active `csrf_token` (no API keys returned) | Public |
| `POST` | `/api/auth/login` | Validate credential, issue `cg_session` cookie and `csrf_token` | Credential in JSON |
| `POST` | `/api/auth/logout` | Invalidate `SessionStore` session and expire `cg_session` cookie | Public |
| `GET` | `/api/state` | Posture score, core rule checks, findings, recent events, evidence | Public |
| `GET` | `/api/rules` | Core security rules (`R`) and live pass/fail status | Public |
| `GET` | `/api/metrics` | Posture history, anomaly timeline, threshold, minute buckets, remediation KPIs | Public |
| `GET` | `/api/events` | Searchable/filterable telemetry events (`?q=`, `?kind=`) | Public |
| `GET` | `/api/finding/<k>` | Detailed finding view, MITRE mapping, composite risk, and blast radius | Public |
| `GET` | `/api/ml` | Model card metadata, benchmark metrics (`ml_results.json`), `flaws` review rows | Public |
| `GET` | `/api/datasets` | Dataset provenance Markdown files from `datasets/metadata/` | Public |
| `GET` | `/api/audit` | Full SHA-256 hash-chain verification (`chain_ok`) and filtered audit rows | Public |
| `GET` | `/api/replay/datasets` | List available CloudTrail replay datasets and local sizes | Public |
| `POST` | `/api/replay/<dataset_id>` | Replay up to 200 CloudTrail records through `EventStreamPipeline` | **Required** |
| `POST` | `/api/attack/<k>` | Trigger simulated misconfiguration (`s3`, `ct`, `sg`, `key`; `403` if `LIVE`) | **Required** |
| `POST` | `/api/decide/<k>/<d>` | Approve (`ok`) or reject (`no`) a pending core finding | **Required** |
| `POST` | `/api/rollback/<k>` | Roll back fixed core finding `k` if SHA-256 `after_ver` matches (`409` on drift) | **Required** |

### SOC Alerts and Incidents (`backend/soc/api.py`)

| Method | Endpoint | Description | Auth (`@require_auth`) |
| :--- | :--- | :--- | :---: |
| `GET` | `/api/alerts` | List/filter SOC alerts (`severity`, `status`, `resource`, `source`, `q`, `sort`) | Public |
| `GET` | `/api/alerts/stats` | Aggregate alert counts by severity and status | Public |
| `GET` | `/api/alerts/<alert_id>` | Detailed alert record including ML score and explanation | Public |
| `POST` | `/api/alerts/<alert_id>/action` | Transition alert (`acknowledge`, `investigate`, `resolve`, `reopen`, `suppress`) | **Required** |
| `POST` | `/api/alerts/<alert_id>/escalate` | Escalate alert into formal incident with evidence snapshot | **Required** |
| `GET` | `/api/incidents` | List incidents (`severity`, `status`, `view=active\|all`) | Public |
| `GET` | `/api/incidents/<incident_id>` | Detailed incident with linked alert and remediation summaries | Public |
| `POST` | `/api/incidents` | Create a new incident record manually | **Required** |
| `POST` | `/api/incidents/<incident_id>/action` | Update incident status, investigation notes, containment, or closure | **Required** |

### IAM Graph and Blast Radius (`backend/graph/api.py`)

| Method | Endpoint | Description | Auth (`@require_auth`) |
| :--- | :--- | :--- | :---: |
| `GET` | `/api/graph` | IAM capability graph (`?refresh=1`, `?highlight=...`) formatted for ECharts | Public |
| `GET` | `/api/graph/paths/<path:principal_id>` | Multi-hop escalation paths from principal (`?target=`, `?admin_only=`, `?cutoff=`) | Public |
| `GET` | `/api/graph/all-paths` | Escalation paths across all `IAMUser` and `IAMRole` nodes (`?cutoff=4`) | Public |
| `GET` | `/api/graph/blast-radius/<path:target_id>` | Heuristic transitive blast-radius report for a node | Public |
| `GET` | `/api/graph/stats` | Graph counts (nodes, edges, users, roles, admin roles, S3, EC2) | Public |

### Remediation and Simulation Lab (`backend/soc/api.py`, `backend/scenarios/api.py`)

| Method | Endpoint | Description | Auth (`@require_auth`) |
| :--- | :--- | :--- | :---: |
| `GET` | `/api/scenarios` | Catalog of 12 attack scenarios (`?category=`, `?difficulty=`) | Public |
| `GET` | `/api/scenarios/<scenario_id>` | Full Pydantic definition of one scenario | Public |
| `POST` | `/api/scenarios/<scenario_id>/launch` | Launch isolated scenario graph run and stage linked `SOCStore` task | **Required** |
| `GET` | `/api/scenarios/runs/<run_id>` | Retrieve run state, findings, paths, blast radius, and ECharts graph | Public |
| `POST` | `/api/scenarios/runs/<run_id>/analyze` | Re-run pathfinding and `PolicyEvaluator` with optional context | **Required** |
| `POST` | `/api/scenarios/runs/<run_id>/remediate` | Apply simulated remediation action on isolated graph and verify | **Required** |
| `POST` | `/api/scenarios/runs/<run_id>/verify` | Inspect post-remediation verification metrics for a run | **Required** |
| `POST` | `/api/scenarios/runs/<run_id>/reset` | Reset isolated scenario run back to initial state | **Required** |
| `POST` | `/api/scenarios/custom` | Validate and analyze user-supplied custom scenario topology | **Required** |
| `POST` | `/api/scenarios/validate-policy` | Validate IAM policy statements and flag wildcard/admin risks | **Required** |
| `GET` | `/api/remediations` | List remediation tasks (`?status=`, `?severity=`) and summary stats | Public |
| `GET` | `/api/remediations/stats` | Aggregate remediation lifecycle metrics | Public |
| `GET` | `/api/remediations/<rem_id>` | Detailed remediation task including before/after diffs | Public |
| `POST` | `/api/remediations/<rem_id>/approve` | Grant human approval (`Approved`) for a remediation task | **Required** |
| `POST` | `/api/remediations/<rem_id>/apply` | Execute fix (`409` if unapproved for `FIN-*` tasks) and verify | **Required** |
| `POST` | `/api/remediations/<rem_id>/verify` | Re-run independent verification on a remediation task | **Required** |
| `POST` | `/api/remediations/<rem_id>/rollback` | Execute inverse core rule rollback (for `R` rules) and log to ledger | **Required** |

### Cost Intelligence & FinOps Demo (`backend/cost/api.py`)

| Method | Endpoint | Description | Auth (`@require_auth`) |
| :--- | :--- | :--- | :---: |
| `GET` | `/api/cost/overview` | Resource estimates, service breakdown, savings, and `FIN-*` findings | Public |
| `GET` | `/api/cost/pricing` | Active configurable regional pricing catalog metadata and rates | Public |
| `GET` | `/api/cost/reports` | List persisted SQLite Cost Optimization Report summaries (`limit<=200`) | Public |
| `GET` | `/api/cost/reports/<report_id>` | Fetch full 11-section Cost Optimization Report JSON snapshot | Public |
| `POST` | `/api/cost/reports/generate` | Generate and persist a new 11-section report snapshot in SQLite | **Required** |
| `POST` | `/api/cost/findings/<finding_id>/remediate` | Stage a **`Pending`** HITL `RemediationTask` in `SOCStore` for a `FIN-*` finding | **Required** |
| `GET` | `/api/cost/demo-scenario` | Inspect loaded `ThreatGuardScenario=finops-demo` Moto resources | Public |
| `POST` | `/api/cost/demo-scenario/load` | Idempotently provision optional FinOps Demo resources in Moto (`403` in Live) | **Required** |
| `POST` | `/api/cost/demo-scenario/reset` | Selectively remove FinOps Demo resources while preserving baseline (`403` in Live) | **Required** |

### Architecture and Guided Viva Documentation (`backend/soc/api.py`)

| Method | Endpoint | Description | Auth (`@require_auth`) |
| :--- | :--- | :--- | :---: |
| `GET` | `/api/architecture` | Pipeline stages, tech stack, and engineering highlights JSON | Public |
| `GET` | `/api/demo` | 17-step presentation script and 21-step guided viva sequence | Public |

---

## 27. Threats to Validity and Limitations

- **Synthetic, Author-Written Generator:** The primary training, validation, and test datasets (`gen_benign`, `gen_attacks`, `gen_attacks_full_mimicry`) are **synthetic** traces authored in `backend/ml_engine/pipeline.py`. Precision, recall, F1, PR-AUC, and benign FPR measured on these synthetic benchmarks do not imply equivalent detection accuracy on production multi-tenant AWS accounts.
- **Synthetic Calibration & Required Per-Environment Baseline Period:** Thresholds in `models/baseline_v2.joblib` are calibrated exclusively on **synthetic benign data** (`Days 10–13` of `gen_benign`). Any real AWS deployment requires collecting a **per-environment benign baseline period** and recalibrating thresholds to that organization's normal API distribution before enabling production alerting.
- **OR Ensemble Precision-Recall Trade-Off vs. Standalone Z-score:** By flagging a window whenever *either* Isolation Forest or Z-score exceeds its `99.5th` validation percentile, the OR ensemble deliberately **trades precision and higher benign FPR for higher recall** vs. Z-score alone (`0.942` vs `0.910` recall and `0.793` vs `0.888` precision over 20 seeds on `time` x `synthetic hard`; `0.924` vs `0.894` recall and `0.894` vs `0.978` precision on `identity` x `synthetic hard`). Operators requiring lower false-alarm volume can switch via `DETECTOR_MODE` or retune per-environment thresholds.
- **Unlabelled Real-Data Alert Rates Are Not False-Positive Rates:** Public `flaws.cloud` logs (`43,847` windows across 3 chunks) have no per-window ground-truth attack vs. benign labels. Reported percentages (`29.06%` `OR Ensemble`, `19.06%` `Z-score`, `16.07%` `Isolation Forest`) are **unlabelled real alert rates only and NOT false-positive rates (FPR)**, and the `7` real `Splunk` windows are **development cases** rather than a held-out test set (used when calibrating `ZSCORE_VARIANCE_FLOOR = 0.1` after observing zero benign training variance on sensitive/IAM features). This alert-rate gap shows that synthetic benign thresholds do not transfer directly to real AWS accounts without local calibration.
- **Moto Simulator Fidelity:** ThreatGuard targets the local Moto AWS emulator (`http://127.0.0.1:5000`) by default (`CG_ALLOW_LIVE_SETUP=1` guards live AWS setup; live FinOps mutations remain blocked). Moto omits AWS Organizations SCPs, real CloudTrail delivery latency, `cloudtrail:LookupEvents`, CloudWatch CPU/memory time series, and S3/EBS billing nuances.
- **Small Identity Cohort:** Controlled datasets simulate `25` synthetic IAM identities (`15` train / `5` validation / `5` test in `identity` split), causing wide user-cluster bootstrap intervals (`5` held-out principals) and limiting generalization across large diverse organizations.
- **Behavioral Drift:** Identity features (`first_ip`, `first_service_ratio`, `off_hours`, `call_velocity`) drift as teams onboard new developers, CI/CD jobs, and services, necessitating periodic retraining and validation recalibration.
- **Full-Mimicry Evasion Blind Spot & Defense-in-Depth Mitigation:** When an adversary restricts API activity exclusively to an identity's previously observed services, source IPs, business hours, and baseline call rates, **every** single-window behavioral detector collapses (`0.000 +/- 0.000` F1 / `0.020–0.028` PR-AUC for `OR Ensemble` and `Z-score` over 20 seeds on `mimicry`, and `0.006–0.021` F1 in Phase 5). **ThreatGuard covers this single-window blind spot through structural controls:** deterministic CIS configuration rules (`s3`, `ct`, `sg`) and NetworkX IAM capability graph escalation / `PolicyEvaluator` analysis (`backend/graph/`) detect misconfigurations and multi-hop privilege paths independently of call rate or mimicry timing.
- **Pricing, FinOps & In-Memory State Boundaries:** FinOps dollar amounts come from `backend/cost/pricing_dataset.json` (not AWS CUR/Cost Explorer invoices). While `audit` and `cost_reports` persist in SQLite (`cg_audit.db`), `SOCStore` alerts/incidents/remediations, `SessionStore`, and `ScenarioSessionManager` reside in process memory and reset on server restart; SQLite hash-chaining detects partial row tampering but cannot prevent full-file replacement under host filesystem compromise.

---

## 28. Evaluation History (Phases 0-5)

To avoid overclaiming metrics from an early leaky evaluation, the ML pipeline was audited and strengthened step by step on `feature/ml-eval-rigor` before producing `models/baseline_v2.joblib`:

| Phase | Key Audit / Change | Observed Outcome (synthetic easy / synthetic hard / mimicry / unlabelled real, `docs/evaluation/`) |
| --- | --- | --- |
| **Phase 0 (Audit)** | Audited legacy `train_eval.py` & `baseline_v1.joblib` | Identified temporal windowing + stateful `hist[p]` leakage and post-attack contamination (`baseline_v1.joblib` **synthetic easy** IF `F1 = 0.857`, `flaws.cloud` **unlabelled real** alert rate `18.61%`, `docs/evaluation/ml_rigor_audit.md`). |
| **Phase 1 (Splits & Hard Attacks)** | Added leakage-free `time` (`freeze_history=True`) & `identity` disjoint splits, `update_on_attack=False`, post-attack tagging, and `hard` synthetic mode | Over 20 seeds, IF F1 dropped from `0.821` (`time`, **synthetic easy**) to `0.442 +/- 0.083` (`time`, **synthetic hard**) and `0.401 +/- 0.073` (`identity`, **synthetic hard**), while Z-score scored `0.843 +/- 0.080` and `0.885 +/- 0.059` (`docs/evaluation/ml_phase1_comparison.md`). |
| **Phase 2 (Metrics & CIs)** | Added PR-AUC, ROC-AUC, window & user-cluster bootstrap CIs, detection latency, fleet alert scaling, and PR curves | Quantified wide user-cluster CIs on `5` test users and confirmed standalone IF missed slow-and-low/privesc/evasion runs (`6/16` `identity` **synthetic hard** vs Z-score `12/16`, `docs/evaluation/ml_phase2_report.md`). |
| **Phase 3 (Baselines & `hard-v2`)** | Benchmarked Rule baseline, supervised Random Forest upper bound, IF sparsity diagnostics, `OR Ensemble (IF+Z, q=0.995)`, and held-out **synthetic hard-v2** | `3–4` of `12` features were constant zero in benign train; RF upper bound reached `0.941` (`time`, **synthetic hard**) vs Rule `0.466`; `OR Ensemble` lifted recall over standalone IF (`docs/evaluation/ml_phase3_report.md`). |
| **Phase 4 (Ablations & Evasion)** | Tested feature drops, `1/5/15m` windows, IF hyperparameters, and slow-and-low call scaling | Dropping unguarded `error_ratio` raised `OR Ensemble` F1 (`0.848 -> 0.895` `time`, **synthetic hard**) due to single-call error noise; slow-and-low sweeps quantified recall collapse below `0.25x` intensity (`docs/evaluation/ml_phase4_report.md`). |
| **Phase 5 (XAI & `error_ratio` Follow-Up)** | Validated `xai.py` vs `-shap.TreeExplainer`, deletion tests, **mimicry** test, and `min_calls_guard_5` on validation -> **synthetic hard-v3** | `xai.py` achieved Spearman `0.678`/`0.764` (`synthetic hard`) and top-1 deletion drops `0.0785`/`0.0719` vs random `0.0114`/`0.0107`; exposed **mimicry** collapse (`~0.01–0.02` F1); selected `min_calls_guard_5` (`OR-Ens` F1 `0.780 -> 0.847` `time` & `0.901 -> 0.935` `identity` on **synthetic hard-v3**, `docs/evaluation/ml_phase5_report.md`). |

---

## 29. Future Improvements

- **Persistent SOC & Session Backends:** Persist `SOCStore` alerts, incidents, remediation tasks, and operator sessions in SQLite or an external database rather than process memory.
- **Multi-Cloud Posture & Cost Coverage:** Extend graph modeling, policy evaluation, and FinOps catalogs to Microsoft Azure Resource Manager and Google Cloud Platform IAM/Billing.
- **Streaming Ingestion & Live Telemetry:** Integrate AWS Kinesis / Kafka event ingestion and real CloudWatch utilization metrics for production rightsizing validation.

---

## 30. License and Project Attribution

Developed as an academic capstone project for the **Bachelor of Technology in Computer Science & Engineering (Artificial Intelligence & Machine Learning)** degree program (Academic Year 2026–2027), evolved from the initial **CloudGuardian** prototype into **ThreatGuard** (`commit 13e9bb8`, November 24, 2026).

**License Status & Third-Party Fixture Attribution:** No standalone `LICENSE` file is currently present in the repository root (`C:\cloudguardian`). For public open-source distribution, add an explicit `LICENSE` file (note that the standard MIT License permits both commercial and non-commercial use, modification, and distribution without a non-commercial restriction).

The shipped CloudTrail replay fixtures under `data/fixtures/splunk/` (`splunk_s3_public_bucket.json` and `splunk_bedrock.json`) are redistributed from **Splunk Inc.**'s [`splunk/attack_data`](https://github.com/splunk/attack_data) repository under the **Apache License 2.0** (full license text in [`data/fixtures/splunk/LICENSE`](data/fixtures/splunk/LICENSE) and SHA-256 / redaction details in [`data/fixtures/splunk/ATTRIBUTION.md`](data/fixtures/splunk/ATTRIBUTION.md)). Only non-secret `AKIA`/`ASIA` access key IDs (`*EXAMPLE` placeholders) and `pbareiss@splunk.local` (`analyst@example.com`) were redacted. Provenance for `splunk_bedrock.json` could only be partially verified (the local file's SHA-256 `9e9d2a8e...60b40e3` matched the leading 16 hex characters of the earlier `datasets/metadata/splunk_bedrock.md` record `9e9d2a8e...8a2eb` and could not be matched against upstream offline; `datasets/metadata/splunk_bedrock.md` was updated to reflect the actual local hash).
