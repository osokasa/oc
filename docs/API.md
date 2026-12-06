# API

Base URL: `https://127.0.0.1:8443/api/v1` (or `http://127.0.0.1:8000` without a certificate).

**Every endpoint needs a logged-in session** except `/health`, `/auth/state`, `/auth/login` and
`/auth/register` (the session cookie is sent automatically). **POST requests must also send the header `X-CSRF-Token`** with the
token from `GET /session`. Every error has the same shape: `{"code": "...", "message": "..."}`.

| Method | Path | Who | What it does |
|---|---|---|---|
| GET | `/health` | everyone | `{"status": "ok"}` |
| GET | `/session` | logged in | `{"username", "role", "csrfToken", "termsAccepted"}`; admins also get `pendingCount` and `adminUnlockedUntil` (unix seconds, or `null` when the admin panel is locked) |
| POST | `/scans` | analyst, admin | start a scan. Body: `{"rootDomain": "example.com", "aliases": "example-pay.com", "mode": "PASSIVE"}`. Answers 202 with the job (`RUNNING`). |
| GET | `/scans` | logged in | the most recent scans. `?mine=true` = only the scans this user started (the history in the menu); `?limit=` 1–100 (default 20) |
| GET | `/scans/{id}` | logged in | the job: `RUNNING`, `COMPLETED`, `PARTIAL` or `FAILED` |
| GET | `/scans/{id}/results` | logged in | everything the dashboard shows, plus `decision` ([DECISION_MODEL.md](DECISION_MODEL.md)) |
| GET | `/scans/{id}/findings/{findingId}/evidence-pack` | logged in | one finding as a JSON file with a SHA-256 seal (takedown request, ticket) |
| POST | `/scans/{id}/ai-summary` | analyst, admin | body `{"language": "en"}` or `"az"`: AI action plan (Groq) |

## Login, registration, users

The React frontend logs in with JSON instead of the `/login` HTML form. Both use the same code
(`app/security/login_flow.py`): same lockout, same pending check.

| Method | Path | Who | What it does |
|---|---|---|---|
| GET | `/auth/state` | everyone | `{"csrfToken", "registrationOpen", "termsVersion", "user"}`: `user` is `null` before login |
| POST | `/auth/login` | everyone | `{"username", "password"}` → the same fields as `/session`. Login starts a fresh session, so use the new `csrfToken` from now on |
| POST | `/auth/register` | everyone | `{"username", "password", "note", "acceptTerms": true, "termsVersion"}` → 201 `{"status": "pending"}`. Without the accepted current terms: 400 `TERMS_REQUIRED`. The account is a **pending viewer**: it cannot log in until an admin approves it |
| POST | `/auth/accept-terms` | logged in | `{"termsVersion"}`: accounts made by an admin (or before the terms changed) accept them at the first login. 409 `TERMS_OUTDATED` for an old version |
| POST | `/auth/logout` | logged in | ends the session |
| GET | `/me/activity` | logged in | the newest 100 activity log entries about **you** |
| GET | `/users` | admin* | all accounts `{username, role, status, note, createdAt, termsAccepted, termsAcceptedAt}`, pending requests first |
| POST | `/users` | admin* | `{"username", "password", "role"}`: an active account, no approval needed |
| POST | `/users/{name}/approve` | admin* | `{"role": "viewer" \| "analyst" \| "admin"}`: pending → active |
| PATCH | `/users/{name}` | admin* | `{"role": ...}` |
| DELETE | `/users/{name}` | admin* | delete an account, or reject a pending request |

### Admin panel

**admin\*** = the admin role **and** the password typed again in the last `ADMIN_UNLOCK_MINUTES`
(default 15). Otherwise 403 `ADMIN_LOCKED`. Someone at an admin's unlocked computer still cannot open the panel.

| Method | Path | Who | What it does |
|---|---|---|---|
| POST | `/admin/unlock` | admin | `{"password"}` → `{"adminUnlockedUntil"}`. Wrong: 401 `BAD_PASSWORD`; counts toward the login lockout |
| POST | `/admin/lock` | admin | close the panel now |
| GET | `/admin/audit` | admin* | the activity log. **`?reason=` is required**: `SECURITY_INCIDENT`, `ABUSE_SUSPECTED`, `USER_REQUEST`, `LEGAL_REQUEST` or `SECURITY_REVIEW` (else 400 `REASON_REQUIRED`); optional `note`, `user`, `action`, `q`, `limit`. Each reading is logged as `AUDIT_VIEWED` with the reason (once per reason in 10 minutes). → `{"entries", "users", "actions", "retentionDays"}` |
| GET | `/admin/scans` | admin* | `{"scans": [...], "stats": {...}}`: every scan (newest first, at most 500) with `startedBy`, `durationSeconds`, `findings`, `decisions`, `maxRisk`, `maxSeverity`, `assets`, `services`, `lookalikes`, `sourceProblems`, `hasAiSummary`; `stats` = `total`, `completed`, `partial`, `failed`, `running`, `domains`, `users`, `lastWeek` |
| DELETE | `/admin/scans/{id}` | admin* | delete one finished scan with its results and AI plan. 409 `SCAN_RUNNING` while it runs |
| POST | `/admin/scans/delete` | admin* | `{"ids": [...]}` (at most 100) → `{"deleted": [...], "running": [...], "missing": [...]}` |

Rules: password at least 10 characters with upper case, lower case and a digit; user name 3–32
characters `a-z 0-9 . _ -`; note at most 200 characters. An admin cannot delete or demote their own
account, and the last admin cannot be demoted. `ALLOW_REGISTRATION=0` in `.env` turns registration off.
The first admin is still made with `python scripts/create_user.py <name> admin`.

### Activity log

`app/security/audit.py`, table `audit_log`: `at`, `username`, `action`, `target`, `detail`, `ip`, `outcome`
(`ok`, `failed`, `denied`). Actions: `LOGIN_OK`, `LOGIN_FAILED`, `LOGIN_BLOCKED`, `LOGIN_PENDING`, `LOGOUT`,
`REGISTER`, `TERMS_ACCEPTED`, `USER_CREATED`, `USER_APPROVED`, `REQUEST_REJECTED`, `ROLE_CHANGED`, `USER_DELETED`,
`SCAN_STARTED`, `SCAN_REFUSED`, `SCAN_DELETED`, `EXPORT`, `EVIDENCE_PACK`, `AI_SUMMARY`, `ADMIN_UNLOCK`,
`ACCESS_DENIED` (a role that may not do this), `AUDIT_VIEWED`. Never written: passwords, keys, the name typed in
a failed login. Entries older than `AUDIT_RETENTION_DAYS` (default 90) are deleted at start and on reading.

## Errors

| HTTP | code | When |
|---|---|---|
| 400 | `INVALID_DOMAIN`, `INVALID_ALIAS` | URL, IP, path, wildcard, internal name, public suffix ... |
| 400 | `ACTIVE_SCAN_DISABLED` | `mode` is not `PASSIVE` |
| 400 | `INVALID_REQUEST` | missing or too long fields |
| 401 | `LOGIN_REQUIRED` | no session |
| 403 | `FORBIDDEN` | the role may not do this, or the CSRF token is missing |
| 403 | `ADMIN_LOCKED` | admin panel API without a recent password re-entry (`/admin/unlock`) |
| 400 | `TERMS_REQUIRED`, `REASON_REQUIRED` | registration without accepted terms; activity log without a reason |
| 403 | `OUT_OF_SCOPE` | an analyst asked for a domain that is not in `SCOPE_ALLOWLIST` |
| 404 | `NOT_FOUND` | unknown scan or finding |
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
decision          computed on read, adds no score (docs/DECISION_MODEL.md):
  threshold         40: findings at or above it need a decision
  riskIndex         weighted average of the top 5 risk scores (5, 4, 3, 2, 1)
  queue             ids of the findings that need a decision, highest risk first
  hiddenCount       findings below the threshold (counted, not deleted)
  funnel            assets, services, certificates, lookalikeNames, findings, decisions
  chains            Gözətçi attack paths: kind, title, narrative, riskScore (of the lead finding),
                    severity, steps, action, leadFindingId, findingIds  (at most 4)
  teck              {findingId: [T, E, C, K]}, each {key, level: high|medium|low, text} (T also has ruleId)
```

The web pages (`app/web/pages.py`) use the same functions directly, and the same checks
(`app/core/scan_requests.py`), so the API and the pages can never disagree.
Downloads: `/scans/{id}/export/json` (everything) and `/scans/{id}/export/csv` (findings).
