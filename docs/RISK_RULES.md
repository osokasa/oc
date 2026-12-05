# Risk rules

**Risk score** = sum of the points of the rules that matched, kept between 0 and 100.
**Confidence** = how sure we are that the data is right (0.0 - 0.9). It is kept separate from risk:
an old observation is not less dangerous, we are just less sure about it.

| Score | Severity |
|---|---|
| 85-100 | CRITICAL |
| 70-84 | HIGH |
| 40-69 | MEDIUM |
| 0-39 | LOW |

## Exposed services (`app/core/risk.py`)

A service becomes a finding only if it is sensitive, a management interface, or has CVEs.
Services of third-party hosts are never scored as ours.

| Rule | Points | Confidence | When |
|---|---|---|---|
| R0 | 0 | +0.8 / +0.6 / +0.4 | base: how sure the observation is (high / medium / low; indexes = medium) |
| R3 | +70 | | sensitive service open to the internet: remote access (RDP, VNC, Telnet), file sharing (SMB), database (MySQL, PostgreSQL, MS SQL, Redis, Elasticsearch, MongoDB, Memcached), medical imaging (DICOM 104), Modbus, Docker API |
| R14 | +50 | | admin / management interface (cPanel, Webmin, 8443, names with admin, panel, jenkins, grafana ...) |
| R4 | +25 | -0.1 | the index reports CVEs for it (not verified by us) |
| R10 | +15 | | NVD rates the worst CVE critical (CVSS >= 9.0) |
| R13 | +45 | +0.1 | the CVE is in CISA KEV: exploited in real attacks now (ransomware use is mentioned) |
| R11 | +10 | | AbuseIPDB score of the IP >= 50 |
| R16 | +10 | | the name looks forgotten: dev, test, staging, old, legacy, backup, temp, beta |
| R5 | 0 | +0.15 | two or more sources report it (e.g. Shodan and Censys) |
| R6 | 0 | -0.2, max 0.5 | observation older than 30 days, or time unknown |
| R7 | -20 | max 0.4 | IP shared by more than 3 names (CDN / shared hosting) -> NEEDS_REVIEW |
| R9 | +10 | | new since the previous scan |

Examples:
- RDP on `api.lumorabank.test`: R3 70 -> **HIGH 70**.
- `old-admin` on port 8443: R14 50 + R16 10 -> **MEDIUM 60**.
- Apache with a KEV CVE: R4 25 + R13 45 -> **HIGH 70** (an exploited CVE is always at least HIGH).
- Elasticsearch with a critical CVE on a reported IP, new: 70 + 25 + 15 + 10 + 10 -> **CRITICAL 100**.

## Our own domain in a threat feed (`app/core/risk.py -> reputation_finding`)

| Rule | Points | When |
|---|---|---|
| R18 | +60 | URLhaus or Pulsedive lists our domain |
| R19 | +20 | the listing is still active (online malware URL, or Pulsedive high/critical) |

## Lookalike domains (`app/brand/lookalike_risk.py`)

| Rule | Points | Confidence | When | Score cap |
|---|---|---|---|---|
| R1 | +40 | +0.35 | made from the brand name (status UNVERIFIED) | 69: at most MEDIUM |
| R2 | +25 | +0.25 | it exists: a certificate in CT logs or a passive DNS record (EXISTS) | 84: at most HIGH |
| R12 | +20 | +0.15 | a threat feed reports it: OTX, VirusTotal, URLhaus, Pulsedive (REPORTED) | 100 |
| RS | +10 | | a phishing word in the name (login, pay, secure, giris, odenis, kart, randevu, kargo ...) | |
| R9 | +10 | | new evidence since the previous scan | |

A generated name alone can never be HIGH. Only lookalikes that exist become findings.
We never call anything "confirmed phishing": a person must check it.
