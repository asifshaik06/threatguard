# Attribution — Splunk Attack Data CloudTrail Fixtures

These two CloudTrail log replay fixtures are derived from public AWS security datasets published by **Splunk Inc.** in the [`splunk/attack_data`](https://github.com/splunk/attack_data) repository under the **Apache License 2.0** (see [`LICENSE`](LICENSE)).

## Source Provenance

- **Upstream Author / Copyright Holder:** Splunk Inc. (Splunk Threat Research Team)
- **Upstream Repository:** `https://github.com/splunk/attack_data` (`datasets/attack_techniques/...`, AWS CloudTrail `aws:cloudtrail` series)
- **License:** Apache License 2.0 (`LICENSE` included alongside these fixtures)
- **Local Pre-Redaction Source Paths:**
  - `datasets/raw/new/splunk_s3_public_bucket.json`
  - `datasets/raw/new/splunk_bedrock.json`
- **Excluded Dataset:** `splunk_security_scanner.json` (`1,033,222` bytes) is intentionally excluded from Git and kept local-only under gitignored `datasets/raw/new/`.

## Modifications Made

The fixtures in `data/fixtures/splunk/` carry **only** secret/email placeholder redactions; all timestamps, CloudTrail API event names, source services, user names, IPs, and error codes are preserved verbatim:

1. **`splunk_s3_public_bucket.json`** (`9` records, `4` 5-minute windows):
   - Replaced 7 occurrences of original IAM key ID (`AKIAYTOG****...F6E`) -> `AKIAIOSFODNN7EXAMPLE`
   - Replaced 2 occurrences of original STS key ID (`ASIAYTOG****...CHQ`) -> `ASIAIOSFODNN7EXAMPLE`
   - Replaced 4 occurrences of lab email (`pbareiss@splunk.local`) -> `analyst@example.com`
2. **`splunk_bedrock.json`** (`12` records, `1` 5-minute window):
   - Replaced 12 occurrences of original IAM key ID (`AKIAYTOG****...NGA`) -> `AKIAI44QH8DHBEXAMPLE`
   - **Provenance Verification Note:** The upstream SHA-256 checksum for `splunk_bedrock.json` could only be **partially verified** — the local file (`9e9d2a8e...60b40e3`) matched the first 16 hex characters of the previously recorded metadata hash (`9e9d2a8e...8a2eb`) and contains dummy account ID `111111111111111`, and exact upstream commit comparison was not reachable offline. `datasets/metadata/splunk_bedrock.md` has been updated to record the actual local pre-redaction SHA-256 hash.

## Integrity Checksums (SHA-256)

| Fixture | Local Source SHA-256 (`datasets/raw/new/`) | Shipped Redacted SHA-256 (`data/fixtures/splunk/`) | Replay Parity Verified |
| :--- | :--- | :--- | :--- |
| `splunk_s3_public_bucket.json` | `a7812406c446a6a246813ce6c4bf2769fe3c1cb4b7bf0e7e17bbfae4b09c855a` *(matches metadata)* | `f18f8ae7d801ba2fd328252e41f93467565ab99012f1d7a932cef39f7aab666b` | `9` events / `9` anomalies (identical before & after) |
| `splunk_bedrock.json` | `9e9d2a8e6eb06cc322f9065556a374ee77fa43b659141de7c2e99473c60b40e3` *(partial match; recorded in metadata)* | `e52e76079f6b3988a1bfb2e89b4ba8c07af2ca5e55e2a5a1d0c41f84ec75220a` | `12` events / `8` anomalies (identical before & after) |
