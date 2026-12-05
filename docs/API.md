# API

Base URL: `https://127.0.0.1:8443/api/v1` (or `http://127.0.0.1:8000` without a certificate).

**Every endpoint except `/health` needs a logged-in session** (log in on `/login` first; the session
cookie is sent automatically). **POST requests must also send the header `X-CSRF-Token`** with the
token from `GET /session`. Every error has the same shape: `{"code": "...", "message": "..."}`.

| Method | Path | Who | What it does |
|---|---|---|---|
| GET | `/health` | everyone | `{"status": "ok"}` |
| GET | `/session` | logged in | `{"username", "role", "csrfToken"}` |
| POST | `/scans` | analyst, admin | start a scan. Body: `{"rootDomain": "example.com", "aliases": "example-pay.com", "mode": "PASSIVE"}`. Answers 202 with the job (`RUNNING`). |
| GET | `/scans` | logged in | the 20 most recent scans |
| GET | `/scans/{id}` | logged in | the job: `RUNNING`, `COMPLETED`, `PARTIAL` or `FAILED` |
| GET | `/scans/{id}/results` | logged in | everything the dashboard shows |
| POST | `/scans/{id}/ai-summary` | analyst, admin | body `{"language": "en"}` or `"az"`: AI action plan (Groq) |

## Errors

| HTTP | code | When |
|---|---|---|
| 400 | `INVALID_DOMAIN`, `INVALID_ALIAS` | URL, IP, path, wildcard, internal name, public suffix ... |
| 400 | `ACTIVE_SCAN_DISABLED` | `mode` is not `PASSIVE` |
| 400 | `INVALID_REQUEST` | missing or too long fields |
| 401 | `LOGIN_REQUIRED` | no session |
| 403 | `FORBIDDEN` | the role may not do this, or the CSRF token is missing |
| 403 | `OUT_OF_SCOPE` | an analyst asked for a domain that is not in `SCOPE_ALLOWLIST` |
| 404 | `NOT_FOUND` | unknown scan |
| 409 | `SCAN_IN_PROGRESS` | this domain is already being scanned |
| 429 | `RATE_LIMITED` | more than 10 scans in 10 minutes |
| 502 / 503 | `AI_FAILED`, `AI_NOT_CONFIGURED` | AI summary only |

## Results

```
scan              the job, with sourceRuns (how each provider did)
comparedWithScanId  previous scan of the same domain, or null
aliases           approved alias domains used in this scan
assets            hostnames with ownership (OWNED / ALIAS / THIRD_PARTY) and evidence
services          open ports with context, CVEs, worstCvss (NVD), exploitedCves (KEV), abuseScore, hsts
certificates      from CT logs, merged; relation OWNED / OTHER; isNew
lookalikes        candidates with status UNVERIFIED / EXISTS / REPORTED and risk
findings          sorted by risk, each with ruleHits, reasons, evidence, recommendedAction, limitations
alerts            changes since the previous scan
notes             data quality notes
```

The web pages (`app/web/pages.py`) use the same functions directly, and the same checks
(`app/core/scan_requests.py`), so the API and the pages can never disagree.
Downloads: `/scans/{id}/export/json` (everything) and `/scans/{id}/export/csv` (findings).
