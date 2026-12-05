# Architecture

One Python application (FastAPI). It makes the HTML pages on the server (Jinja2 templates, no
JavaScript) and offers the same data as a JSON API. Only the server talks to the outside world,
and only to public passive APIs.

```
Browser --HTTPS--> app/main.py  (security headers, signed session cookie)
                    |-- app/web/pages.py      HTML pages: login, scans, 7 result views, users, exports
                    |-- app/api/routes.py     JSON API /api/v1
                    |        both use ->  app/core/scan_requests.py  (validation, role, scope, rate limit)
                    |
                    |   background:  app/core/scan_runner.py  -> collect_results()
                    |        |-- app/sources/   live_sources.py (15 APIs) or demo_sources.py (demo_data/)
                    |        |-- app/core/      assets, certificates, services, risk, changes
                    |        |-- app/brand/     lookalike domains
                    |-- app/ai/assistant.py   optional Groq action plan
                    |-- app/security/         passwords, users, sessions + CSRF, rate limits, headers
                    `-- app/core/database.py  SQLite (users, scans as JSON)
```

## One scan, step by step (`core/scan_runner.py -> collect_results`)

1. **Check the request** (`core/scan_requests.py`): valid domain, valid aliases, may this user scan it,
   not too many scans, not already running.
2. **Pick the sources.** A demo domain uses `demo_data/` (`DemoSources`), any other domain the real APIs
   (`LiveSources`). Both classes have the same methods, so the scan code does not care which it gets.
3. **Discovery.** Certificate logs, Netlas, OTX and Subfinder give names and IPs -> `core/assets.py`
   (with ownership OWNED / ALIAS / THIRD_PARTY) and `core/certificates.py`.
4. **Services.** Shodan and Censys give open ports of our IPs; NVD gives CVSS, CISA KEV says if a CVE is
   exploited now, AbuseIPDB rates the IP -> `core/services.py` cleans and merges them.
5. **Reputation and lookalikes.** URLhaus / Pulsedive check our own domain; `brand/` makes typo variants
   and checks the top ones for certificates and threat reports.
6. **Risk.** Every finding is a sum of named rules (`docs/RISK_RULES.md`), sorted by risk.
7. **Changes.** Compared with the previous scan (`core/changes.py`).
8. **Save.** Results are stored as JSON; the "running" page refreshes itself until the scan is done.

## Rules we keep

- **Passive only.** No packets to the target or to lookalike domains. No port scans, no brute force.
- **A failing source never breaks the scan.** It is shown in "Source status"; the scan becomes PARTIAL.
- **Data quality is visible.** Every cleaning step (duplicates, internal, future times ...) is a note on the Overview.
- **Explainable risk.** Every score is a sum of named rules with a reason text.
- **Security first.** See `SECURITY_CHECKLIST.md` and `THREAT_MODEL.md`.

## Who owns what

| Folder / file | Owner |
|---|---|
| `app/main.py`, `app/web/`, `app/ai/`, `run.py`, `scripts/make_dev_cert.py`, `README.md`, `docs/ARCHITECTURE.md` | Rufat |
| `app/config.py`, `app/security/`, `app/core/`, `app/api/`, `scripts/create_user.py`, `docs/API.md`, `docs/CHANGE_RULES.md`, `docs/SECURITY_CHECKLIST.md` | Kənan |
| `app/sources/`, `demo_data/northstar.json`, `docs/DATA_SOURCES.md`, `docs/RISK_RULES.md` | Simral |
| `app/brand/`, `demo_data/lumorabank.json`, `selviaclinic.json`, `zirvon.json`, `tests/data/`, `docs/LOOKALIKE_RULES.md`, `docs/QA_TEST_REPORT.md`, `docs/THREAT_MODEL.md` | Aysun |
