# Threat model

## What we protect

| Asset | Why it matters |
|---|---|
| Scan results | a ready-made attack map of a company (open RDP, old admin panels) |
| API keys in `.env` | someone could use our quotas or our identity at the providers |
| User accounts and sessions | whoever logs in sees all results |
| Activity log | IP addresses and actions of every user (personal data) |
| The scanned targets | Omicron must never become an attack tool against them |

## Data flow and trust boundaries

```
User browser --HTTPS--> React app (Vite :5173 in development, or /app on the backend)
     |                      |
     |                      +--HTTPS, certificate checked--+
     |                                                     v
     +-----HTTPS (server pages)----------------> Omicron (FastAPI :8443) --HTTPS--> public APIs (crt.sh, Netlas,
     ^                                               |        Shodan, Censys, OTX, NVD, KEV, AbuseIPDB, URLhaus,
     |                                               |        Pulsedive, VirusTotal, Groq)
  boundary 1: user input                             +--> SQLite file (users, scans, activity log)
                                                     +--> subfinder program (optional)
                                                     boundary 2: provider answers are untrusted
```

The React app holds no key and no data of its own: it only calls `/api/v1` with the session cookie.

## STRIDE

| Threat | Example | Control in Omicron | Status |
|---|---|---|---|
| **S**poofing | someone uses the dashboard without an account | login on every page/API, scrypt hashes, lockout after 5 wrong passwords, signed session cookie | done |
| **T**ampering | a changed cookie gives the admin role | cookie is signed with `SESSION_SECRET`; the role is read from the database, not from the cookie | done |
| Tampering | another site submits our forms (CSRF) | CSRF token on every form and API POST, `SameSite=Lax` | done |
| Tampering | SQL injection through a domain name | domain validation + `?` placeholders only | done |
| **R**epudiation | "I did not start that scan" / "I did not change that role" | every scan stores `startedBy`; the activity log (`audit_log`) keeps logins, scans, exports and every admin change with time and address | done |
| **R**epudiation | an admin reads the activity log for no good reason | reading needs a stated reason; the reading itself is logged; users are told in the terms and can see their own entries | done |
| **I**nformation disclosure | results read over the network | HTTPS + HSTS; `Cache-Control: no-store` | done (self-signed on a laptop) |
| Information disclosure | keys leak through logs, git or error messages | keys only in `.env`; fixed error texts without URLs; the original `requests` error (URL with `?key=`) is not chained into tracebacks; tests empty all keys | done |
| Information disclosure | XSS steals the session | Jinja2 escaping, strict CSP without scripts on server pages; React escapes text, no `dangerouslySetInnerHTML`, CSP `script-src 'self'` on `/app`; `HttpOnly` cookie | done |
| Information disclosure | the activity log is read for curiosity | admins only, panel password again, a reason for every reading, the reading is logged, 90-day retention, users see their own entries | done |
| Information disclosure | data sent to the AI provider | only finding titles, scores and reasons; only on button press | accepted risk, documented |
| **D**enial of service | many scans exhaust API quotas | 10 scans per 10 minutes per user, one running scan per domain, per-scan lookup limits, timeouts | done |
| **E**levation of privilege | a viewer starts scans or creates users | `require_role` on the server for every write action | done |
| **E**levation of privilege | someone uses an admin's unlocked computer | the admin panel needs the password again; it stays open 15 minutes, "İndi kilidlə" closes it; wrong passwords count toward the lockout | done |
| **E**levation of privilege | a stranger registers and gets access | registered accounts are pending viewers; an admin approves and picks the role; registration can be turned off (`ALLOW_REGISTRATION=0`) | done |
| **I**nformation disclosure | the register form tells whether a name exists | names are not secret here, but every attempt counts toward 5 per hour per address; the login form says "pending" only after the right password | accepted |
| Abuse of the tool | scanning a company without permission | passive only (no packets to targets), analysts limited to `SCOPE_ALLOWLIST`, private IPs never looked up | done |
| Untrusted provider data | a provider returns broken or hostile data | parsers keep only expected fields; future times are dropped; HTML escaped on display; redirects blocked | done |
| Command injection | domain passed to subfinder | validated domain, argument list, no shell | done |

## Not done yet (honest list)

- No multi-factor login; no password reset by e-mail (an admin creates or approves accounts).
- SQLite file is not encrypted at rest: keep the server disk protected. It also holds the activity log (IP addresses).
- The old server-rendered `/users` page (Rüfət's HTML) needs the admin role but not the panel password; the React admin panel does.
- The terms text says 90 days: if you change `AUDIT_RETENTION_DAYS`, change `frontend/src/lib/terms.ts` and both terms versions too.
- Rate limits are kept in memory: they reset when the server restarts.
- On a laptop the HTTPS certificate is self-signed; a real deployment needs a CA certificate.
