# QA test report

Run all tests: `python -m pytest` (186 tests, no real API is called; all keys are emptied in `tests/conftest.py`).

| ID | Check | Expected | Result | Test |
|---|---|---|---|---|
| A-01 | `https://kapital.az`, `kapital.az/login`, `kapital.az:8080` | rejected | Pass | `test_qa_domain_cases.py` |
| A-02 | `kapital.az.evil.com`, `evil-kapital.az` | not our assets | Pass | `test_qa_domain_cases.py`, `test_domain_check.py` |
| A-03 | `169.254.169.254`, `127.0.0.1`, `10.0.0.5` | rejected | Pass | `test_qa_domain_cases.py` |
| A-04 | newline, `; rm -rf /`, `<script>` | rejected, escaped on screen | Pass | `test_qa_domain_cases.py`, `test_pages.py` |
| B-01 | same name from 2 sources | 1 asset, CONFIRMED | Pass | `test_builders.py` |
| B-02 | `*.lumorabank.test` | WILDCARD, not a host | Pass | `test_demo_templates.py` |
| B-03 | upper-case names in a certificate | normalized | Pass | `test_demo_templates.py` |
| B-04 | approved alias `lumora-pay.test` | ALIAS asset, never a lookalike | Pass | `test_demo_templates.py`, `test_lookalikes.py` |
| B-05 | vendor name in our certificate | THIRD_PARTY, not scored | Pass | `test_demo_templates.py`, `test_risk.py` |
| C-01 | provider 401/403 | FAILED, key not in the message | Pass | `test_http_client.py` |
| C-02 | provider 429 | RATE_LIMITED | Pass | `test_http_client.py` |
| C-03 | one source times out | others continue, scan PARTIAL | Pass | `test_live_sources.py` |
| C-04 | private IP in passive DNS | never looked up | Pass | `test_live_sources.py` |
| C-05 | internal-scan observation | ignored with a note | Pass | `test_demo_templates.py` |
| C-06 | duplicate observation | merged, best confidence kept | Pass | `test_builders.py`, `test_demo_templates.py` |
| C-07 | time in the future / no time | unknown, lower confidence, same risk | Pass | `test_builders.py`, `test_risk.py` |
| D-01 | `kap1tal.az`, `kapital-giris.az`, `zirvon-kargo.az` generated | yes | Pass | `test_variants.py` |
| D-02 | `kapitаl.az` (Cyrillic а) | `xn--kapitl-7nf.az`, mixed script | Pass | `test_idn_similarity.py` |
| D-03 | "confirmed phishing" | status does not exist | Pass | `test_lookalikes.py` |
| E-01 | every finding explains itself | rules, reasons, evidence, limits | Pass | `test_risk.py` |
| E-02 | KEV CVE on a web server | at least HIGH | Pass | `test_risk.py` |
| F-01 | zirvon run-01 -> run-02 | every value of `expected_for_review_only` | Pass | `test_demo_templates.py::test_zirvon_expected_results` |
| F-02 | same run twice | 0 alerts | Pass | `test_demo_templates.py`, `test_changes.py` |
| F-03 | source down | UNCONFIRMED, not REMOVED | Pass | `test_changes.py` |
| G-01 | the 8 security checklist items | see `SECURITY_CHECKLIST.md` | Pass | `test_security.py` |

## Team decision

`" kapital.az "` (spaces around) is trimmed and accepted. `"kapital.az\n"` is rejected.

## Manual check in the browser

1. Log in, scan `lumorabank.test` -> 5 data quality notes, RDP is HIGH, `lumorabank-login.test` EXISTS.
2. Scan `zirvon.test` twice -> Changes: 2 new hosts, 2 new certificates, `zirvon-kargo.test` new evidence, HSTS turned on.
3. Scan a real domain (admin) -> every API in "Source status"; a missing key shows "Not configured".
