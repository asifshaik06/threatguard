"""Unit tests verifying secret scanner enforcement and EXAMPLE-placeholder handling."""

from pathlib import Path
from scripts.security.scan_secrets import scan_file


def test_secret_scanner_scans_data_fixtures_and_flags_non_example_keys(tmp_path):
    """Non-EXAMPLE AKIA/ASIA access key IDs inside data/fixtures/ must still be flagged."""
    fixture_dir = tmp_path / "data" / "fixtures" / "splunk"
    fixture_dir.mkdir(parents=True)

    non_example_akia = fixture_dir / "leak_akia.json"
    non_example_akia.write_text('{"accessKeyId": "AKIAREALKEY123456789"}', encoding="utf-8")
    findings_akia = scan_file(non_example_akia, tmp_path)
    assert len(findings_akia) == 1
    assert findings_akia[0]["type"] == "AWS Access Key ID"
    assert findings_akia[0]["is_exempt"] == "False"

    non_example_asia = fixture_dir / "leak_asia.json"
    non_example_asia.write_text('{"accessKeyId": "ASIAREALKEY123456789"}', encoding="utf-8")
    findings_asia = scan_file(non_example_asia, tmp_path)
    assert len(findings_asia) == 1
    assert findings_asia[0]["type"] == "AWS Access Key ID"
    assert findings_asia[0]["is_exempt"] == "False"


def test_secret_scanner_allows_standard_example_access_key_placeholders(tmp_path):
    """AWS documentation placeholder Key IDs ending in EXAMPLE are allowed cleanly."""
    fixture_dir = tmp_path / "data" / "fixtures" / "splunk"
    fixture_dir.mkdir(parents=True)

    safe_file = fixture_dir / "safe_placeholders.json"
    safe_file.write_text(
        '{"k1": "AKIAIOSFODNN7EXAMPLE", "k2": "AKIAI44QH8DHBEXAMPLE", "k3": "ASIAIOSFODNN7EXAMPLE"}',
        encoding="utf-8",
    )
    assert scan_file(safe_file, tmp_path) == []


def test_shipped_splunk_fixtures_pass_secret_scan():
    """The shipped fixtures under data/fixtures/splunk/ must pass scan_file cleanly."""
    root = Path(__file__).resolve().parents[2]
    for name in ("splunk_s3_public_bucket.json", "splunk_bedrock.json"):
        target = root / "data" / "fixtures" / "splunk" / name
        assert target.is_file()
        assert scan_file(target, root) == []
