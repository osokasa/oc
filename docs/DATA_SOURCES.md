# Data sources: which function calls which API

All sources are **passive**: we ask a public database what it already knows. Omicron never sends
a packet to the target domain or to a lookalike domain. Every provider URL is `https://`.

## The table to answer "which function calls which API?"

| # | API | File -> function | Key in `.env` | Scan step (in `core/scan_runner.py`) | What we keep |
|---|---|---|---|---|---|
| 1 | crt.sh | `sources/crtsh.py` -> `find_certificates()` | none | 1. discovery | certificates -> subdomain names |
| 2 | Cert Spotter (SSLMate) | `sources/certspotter.py` -> `find_certificates()` | `CERTSPOTTER_API_KEY` | 1. discovery, 3. lookalikes | certificates; exact-name check for lookalikes |
| 3 | Netlas | `sources/netlas.py` -> `find_hosts()` | `NETLAS_API_KEY` | 1. discovery | subdomains + their IPs (A records) + date |
| 4 | AlienVault OTX | `sources/otx.py` -> `find_hosts()`, `count_threat_reports()` | `OTX_API_KEY` | 1. discovery, 3. lookalikes | passive DNS; threat reports |
| 5 | Subfinder (program) | `sources/subfinder.py` -> `find_hosts()` | `SUBFINDER_PATH` (optional) | 1. discovery | subdomains from many passive sources |
| 6 | Shodan | `sources/shodan.py` -> `find_services()` | `SHODAN_API_KEY` | 2. services | open ports, product, CVEs, scan time, HSTS |
| 7 | Shodan InternetDB | `sources/shodan.py` -> `find_services()` (fallback) | none | 2. services | ports + CVEs when the plan cannot open an IP |
| 8 | Censys Platform | `sources/censys.py` -> `find_services()` | `CENSYS_API_TOKEN` | 2. services | ports + scan time (second opinion) |
| 9 | NVD (NIST) | `sources/nvd.py` -> `get_cve()` | `NVD_API_KEY` | 2. services | CVSS score of each CVE |
| 10 | CISA KEV | `sources/cisa_kev.py` -> `find_exploited()` | none (public file, cached 24 h) | 2. services | is the CVE exploited in real attacks? ransomware? |
| 11 | AbuseIPDB | `sources/abuseipdb.py` -> `get_abuse_score()` | `ABUSEIPDB_API_KEY` | 2. services | abuse score of the IP (0-100) |
| 12 | URLhaus (abuse.ch) | `sources/urlhaus.py` -> `check_host()` | `URLHAUS_AUTH_KEY` | 3. own domain + lookalikes | malware / phishing URLs on the domain |
| 13 | Pulsedive | `sources/pulsedive.py` -> `get_risk()` | `PULSEDIVE_API_KEY` | 3. own domain + lookalikes | risk level none ... critical |
| 14 | VirusTotal | `sources/virustotal.py` -> `count_detections()` | `VIRUSTOTAL_API_KEY` | 3. lookalikes | how many antivirus engines flag it |
| 15 | Groq (AI) | `ai/assistant.py` -> `ask_groq()` | `GROQ_API_KEY` | after the scan, only on button press | a short "fix this first" plan |

All HTTP calls go through **one** function: `sources/http_client.py -> send()`. It adds the timeout,
blocks redirects and turns every problem into a status (see below).
`sources/live_sources.py` (class `LiveSources`) decides which providers to call and asks independent
ones **at the same time** (`run_parallel`), so a scan waits for the slowest provider, not for the sum.

## Limits per scan (free plans)

| What | Limit | Why |
|---|---|---|
| IPs looked up in Shodan / Censys / AbuseIPDB | 10 | free quotas; Shodan free = 1 request per second |
| CVEs looked up in NVD | 15 | NVD rate limit |
| Lookalikes checked in Cert Spotter | 15 (the most dangerous first) | Cert Spotter hourly quota |
| Lookalikes checked in threat feeds | 4 (only those with a certificate) | VirusTotal free = 4 requests per minute |
| Netlas pages | 3 x 20 names | Netlas daily quota |

## How the data is cleaned (every step is shown in "Data quality notes")

- **Same name from several sources** -> one asset that lists every source (more sources = more confidence).
- **Same certificate from crt.sh and Cert Spotter** -> one certificate (same names + same start date).
- **crt.sh lists every certificate twice** (pre-certificate + certificate) -> kept once by serial number.
- **Names outside the domain** (`example.com.evil.net`, `evil-example.com`) are dropped (`belongs_to`).
- **Approved alias domains** you enter count as yours, and are never reported as lookalikes.
- **A foreign name in our certificate** (vendor, hosting) -> THIRD_PARTY asset, not scored as ours.
  A shared CDN certificate with more than 10 names is ignored for this.
- **A certificate with none of our names** (a lookalike's) adds no asset; it is listed as "Not ours".
- **TXT / MX / `_dmarc` records** are not hosts and are dropped.
- **Private and reserved IPs** (10.x, 127.x, 169.254.x ...) are never looked up.
- **Wildcard names** (`*.cdn.example.com`) are WILDCARD, not a real host.
- **Same host and port twice** -> merged; the newest time and the higher confidence are kept.
- **Observation from an internal scan** -> ignored: it is not visible from the internet.
- **A time in the future** -> a broken source; the time becomes unknown.
- **No time at all** -> `observedAt = null`, shown as "Time unknown"; it is never replaced by "now".
- **Service on an IP shared by more than 3 names** -> INDIRECT (probably a CDN), lower risk.

## When a source fails

`http_client.py`: 404 -> no data, 429 -> RATE_LIMITED, 401/403 -> FAILED, timeout -> TIMEOUT.
The error text never contains the URL, because some URLs carry the key. Missing key -> NOT_CONFIGURED.
The scan continues with the other sources and is marked PARTIAL. Every source is listed on the
Overview page under "Source status" with its result.

## Demo data (`demo_data/`, no internet needed)

| File | Organization | Format | What it tests |
|---|---|---|---|
| `northstar.json` | northstar.example | two scans | changes, CVEs, KEV, homograph lookalike |
| `lumorabank.json` | lumorabank.test (bank) | one snapshot | every ownership level and data quality problem |
| `selviaclinic.json` | selviaclinic.test (clinic) | one snapshot | medical imaging (DICOM), appointment phishing |
| `zirvon.json` | zirvon.test (logistics) | two runs | expected answers in `expected_for_review_only` |

`sources/demo_formats.py` turns each format into the same snapshot. Times are moved so the file's
"now" becomes today: old stays old, future stays future. Only `.example` / `.test` names and
documentation IPs (RFC 5737) are used.
