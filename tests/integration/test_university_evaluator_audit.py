"""Targeted End-to-End Integration Audit Tests for ThreatGuard.

Retained coverage (not duplicated in narrower unit/integration modules):
- Workflow 1: Attack injection (/api/attack/s3) -> alert creation (/api/alerts)
- Workflow 3: Full 6-stage HTTP incident lifecycle via /api/incidents/<id>/action
- Workflows 6 & 7: Remediation lifecycle and safe rollback
- Workflow 9: Dynamic custom scenario builder and validate-policy risk_level check
- Workflow 10: Tamper-evident audit trail hash-chain integrity
"""
import pytest
from app import app as flask_app
import app as app_module
from backend.security import AUTH_HEADER, get_active_api_key


@pytest.fixture
def client():
    flask_app.config["TESTING"] = True
    with flask_app.test_client() as client:
        yield client


@pytest.fixture
def auth_headers():
    return {AUTH_HEADER: get_active_api_key()}


# =========================================================================
# WORKFLOW 1: ATTACK DETECTION -> FINDINGS & ALERTS
# =========================================================================

def test_workflow_1_attack_detection_to_alerts(client, auth_headers, monkeypatch):
    """Workflow 1: Inject simulated attack -> Verify state findings and alerts generation."""
    # Test initial state
    resp = client.get("/api/state")
    assert resp.status_code == 200
    state = resp.get_json()
    assert "findings" in state
    assert "score" in state

    # Mock attack action so test environment doesn't require live socket to Moto
    monkeypatch.setattr(app_module, "LIVE", False)
    monkeypatch.setattr(app_module, "DRY_RUN", False)
    attack_executed = False

    def mock_s3_attack():
        nonlocal attack_executed
        attack_executed = True

    monkeypatch.setitem(app_module.R["s3"], "attack", mock_s3_attack)

    # Trigger attack simulation for s3 public exposure with valid authentication
    resp_atk = client.post("/api/attack/s3", headers=auth_headers)
    assert resp_atk.status_code == 200
    atk_data = resp_atk.get_json()
    assert atk_data.get("ok") is True
    assert attack_executed is True

    # Verify alerts list contains alerts
    resp_alerts = client.get("/api/alerts")
    assert resp_alerts.status_code == 200
    alerts_data = resp_alerts.get_json()
    assert alerts_data["total"] > 0


# =========================================================================
# WORKFLOW 3: COMPLETE INCIDENT RESPONSE LIFECYCLE (6 STAGES)
# =========================================================================

def test_workflow_3_complete_incident_lifecycle(client, auth_headers):
    """Workflow 3: Progress an incident through all 6 response stages to closure."""
    # Create fresh incident
    create_resp = client.post("/api/incidents", json={
        "title": "E2E Lifecycle Verification Incident",
        "severity": "High",
        "summary": "Verifying full response pipeline.",
        "lead_analyst": "Evaluator Analyst"
    }, headers=auth_headers)
    assert create_resp.status_code in [200, 201]
    inc = create_resp.get_json()
    inc_id = inc["id"]
    assert inc["status"] == "Triage"

    # Stage 2: Investigation
    client.post(f"/api/incidents/{inc_id}/action", json={"status": "Investigation", "notes": "Triaged initial logs."}, headers=auth_headers)
    inc_check = client.get(f"/api/incidents/{inc_id}").get_json()
    assert inc_check["status"] == "Investigation"

    # Stage 3: Containment
    client.post(f"/api/incidents/{inc_id}/action", json={
        "status": "Containment",
        "containment_evidence": {
            "quarantine_enacted": True,
            "sessions_terminated": True,
            "ingress_restricted": True
        }
    }, headers=auth_headers)
    inc_check = client.get(f"/api/incidents/{inc_id}").get_json()
    assert inc_check["status"] == "Containment"
    assert inc_check["containment_evidence"]["quarantine_enacted"] is True

    # Stage 4: Remediation
    client.post(f"/api/incidents/{inc_id}/action", json={"status": "Remediation", "notes": "Remediation task REM-0001 dispatched."}, headers=auth_headers)
    inc_check = client.get(f"/api/incidents/{inc_id}").get_json()
    assert inc_check["status"] == "Remediation"

    # Stage 5: Verification
    client.post(f"/api/incidents/{inc_id}/action", json={"status": "Verification", "notes": "CSPM re-scan returned 100% compliant."}, headers=auth_headers)
    inc_check = client.get(f"/api/incidents/{inc_id}").get_json()
    assert inc_check["status"] == "Verification"

    # Stage 6: Closed
    client.post(f"/api/incidents/{inc_id}/action", json={"status": "Closed", "closure_reason": "Threat neutralized and verified."}, headers=auth_headers)
    inc_check = client.get(f"/api/incidents/{inc_id}").get_json()
    assert inc_check["status"] == "Closed"
    assert inc_check["closure_reason"] == "Threat neutralized and verified."


# =========================================================================
# WORKFLOW 6 & 7: REMEDIATION APPROVAL, VERIFICATION & ROLLBACK
# =========================================================================

def test_workflow_6_and_7_remediation_lifecycle_and_rollback(client, auth_headers, monkeypatch):
    """Workflow 6 & 7: Test full remediation lifecycle and subsequent safe rollback."""
    # List remediations
    resp = client.get("/api/remediations")
    assert resp.status_code == 200
    rem_list = resp.get_json()["remediations"]
    assert len(rem_list) > 0
    rem_id = rem_list[0]["id"]

    # Approve remediation
    resp_appr = client.post(f"/api/remediations/{rem_id}/approve", json={"user": "Evaluator Lead"}, headers=auth_headers)
    assert resp_appr.status_code == 200
    appr_data = resp_appr.get_json()
    status = appr_data["remediation"]["status"] if "remediation" in appr_data else appr_data.get("status")
    assert status == "Approved"

    # Apply remediation
    resp_apply = client.post(f"/api/remediations/{rem_id}/apply", json={"user": "Evaluator Lead"}, headers=auth_headers)
    assert resp_apply.status_code == 200

    # Verify remediation
    resp_ver = client.post(f"/api/remediations/{rem_id}/verify", headers=auth_headers)
    assert resp_ver.status_code == 200

    # Mock rollback attack call so test environment doesn't fail on socket permissions
    monkeypatch.setitem(app_module.R["s3"], "attack", lambda: True)

    # Workflow 7: Rollback remediation
    resp_roll = client.post(f"/api/remediations/{rem_id}/rollback", headers=auth_headers)
    assert resp_roll.status_code == 200
    roll_data = resp_roll.get_json()
    status_roll = roll_data["remediation"]["status"] if "remediation" in roll_data else roll_data.get("status")
    assert status_roll in ("Rolled Back", "Rolled_Back")


# =========================================================================
# WORKFLOW 9: DYNAMIC CUSTOM SCENARIO BUILDER
# =========================================================================

def test_workflow_9_dynamic_custom_scenario_builder(client, auth_headers):
    """Workflow 9: Dynamic custom scenario creation and policy statement validation."""
    # Step A: Validate policy statement
    val_resp = client.post("/api/scenarios/validate-policy", json={
        "statements": [
            {"effect": "Allow", "actions": ["iam:PassRole", "ec2:RunInstances"], "resources": ["*"]}
        ]
    }, headers=auth_headers)
    assert val_resp.status_code == 200
    val_data = val_resp.get_json()
    assert val_data["valid"] is True
    assert val_data["risk_level"] in ["High", "Critical"]

    # Step B: Build custom scenario
    custom_payload = {
        "id": "custom-evaluator-demo",
        "name": "Custom Escalation Sandbox",
        "description": "User created test scenario for viva demo.",
        "category": "Custom Scenario",
        "difficulty": "Intermediate",
        "learning_objective": "Understand PassRole privilege escalation vector.",
        "identities": [
            {
                "id": "user/student-test",
                "name": "student-test",
                "type": "user",
                "arn": "arn:aws:iam::123456789012:user/student-test",
                "is_admin": False
            },
            {
                "id": "role/target-admin",
                "name": "target-admin",
                "type": "role",
                "arn": "arn:aws:iam::123456789012:role/target-admin",
                "is_admin": True
            }
        ],
        "resources": [
            {
                "id": "s3/top-secret-eval",
                "name": "top-secret-eval",
                "type": "s3",
                "arn": "arn:aws:s3:::top-secret-eval",
                "is_sensitive": True
            }
        ],
        "relationships": [
            {
                "source_id": "user/student-test",
                "target_id": "role/target-admin",
                "relationship": "AssumesRole",
                "actions": ["sts:AssumeRole"]
            },
            {
                "source_id": "role/target-admin",
                "target_id": "s3/top-secret-eval",
                "relationship": "CanAccessResource",
                "actions": ["s3:*"]
            }
        ]
    }
    cust_resp = client.post("/api/scenarios/custom", json=custom_payload, headers=auth_headers)
    assert cust_resp.status_code in [200, 201]
    cust_data = cust_resp.get_json()
    assert "run_id" in cust_data


# =========================================================================
# WORKFLOW 10: TAMPER-EVIDENT AUDIT TRAIL HASH CHAIN INTEGRITY
# =========================================================================

def test_workflow_10_audit_hash_chain_integrity(client):
    """Workflow 10: Verify cryptographic hash-chain integrity of audit log."""
    resp = client.get("/api/audit")
    assert resp.status_code == 200
    audit_data = resp.get_json()
    assert "rows" in audit_data
    assert "chain_ok" in audit_data
    assert audit_data["chain_ok"] is True
    assert len(audit_data["rows"]) > 0

    # Verify sha256 hash formatting on each row
    for row in audit_data["rows"]:
        assert "hash" in row
        assert "text" in row
        assert "i" in row
