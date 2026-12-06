# Decision model: queue, risk index, T·E·C·K and Gözətçi

Code: `app/core/decision.py`. Tests: `tests/test_decision.py`.

Most attack-surface tools answer *"what did we find?"*. This layer answers *"what do I do first, and why?"*.
It **adds no new score**: it reads the findings that [RISK_RULES.md](RISK_RULES.md) already scored.
One finding has one risk score; everything below only orders, explains or groups those scores.

It is computed when results are read (`GET /api/v1/scans/{id}/results` → `decision`), not stored,
so older scans get it too and a change here never needs a new scan.

## 1. The funnel and the decision queue

A scan of a real domain finds dozens of names and ports and generates 60-80 lookalike names.
Most of that is context, not work. The dashboard shows the funnel and then only the work:

```
assets → services → certificates → lookalike names → findings → decisions
```

| | Rule |
|---|---|
| Decision threshold | `riskScore >= 40` (MEDIUM and above) |
| Queue | findings at or above the threshold, highest risk first (equal risk: higher confidence first) |
| Hidden | findings below the threshold: **counted and one click away**, never deleted |

Lookalike names without outside evidence (UNVERIFIED) never become findings ([RISK_RULES.md](RISK_RULES.md)),
so they are part of the funnel, not of the queue.

## 2. Risk index

One number for the whole queue: the weighted average of the five highest risk scores.

```
top     = the 5 highest risk scores
weights = 5, 4, 3, 2, 1
index   = round_half_up( Σ(score × weight) / Σ(weight) )
```

Example: 92, 80, 80, 74, 60 → (460 + 320 + 240 + 148 + 60) / 15 = 81.87 → **82**.
It is not a 'max': one 100 among many lows does not look like a burning house, and five 80s are worse than one.

## 3. T·E·C·K: one finding in four lines

Every finding gets four lines. Each has a level (`high`, `medium`, `low`) and a sentence built from the
finding's own data (rule hits, the service, the lookalike). The four lines explain the score; they are not added up.

| Key | Name (UI) | Question | Built from |
|---|---|---|---|
| **T** | Təhdid / Threat | What is the heaviest reason? | the rule hit with the most points. Lookalikes: the strongest outside evidence (R12, then R2), because R1 is the same on every candidate |
| **E** | Görünürlük / Exposure | How reachable is it, and how fresh is the data? | service: port and protocol, DIRECT or shared IP (R7), days between observation and scan (R6). Lookalike: REPORTED (feeds see it in use) or EXISTS (CT / passive DNS), mixed alphabets. Own domain in a feed: active or not (R19) |
| **C** | Etibarlılıq / Confidence | How sure are we? | the finding's `confidenceScore` (computed by the risk rules, 0.0-0.9) and every rule that moved it: R0, R1, R2, R4, R5, R6, R12, R13, R18, R19. Shared IP → "a person must confirm it is yours" |
| **K** | Kritiklik / Criticality | What does the business lose? | service context (database, file sharing, remote access, DICOM, admin panel, Modbus, Docker API), the main domain, critical words in the host name (pay, odenis, login, giris, auth, sso, api, portal, bank, kart, card), forgotten names (R16). Lookalike: phishing word, mixed alphabets |

Levels:

| Line | high | medium | low |
|---|---|---|---|
| T | finding is CRITICAL or HIGH | MEDIUM | LOW |
| E (service) | sensitive or admin service, DIRECT IP, fresh observation | other DIRECT fresh service, or a sensitive one that is shared / old | non-sensitive and shared / old |
| E (lookalike) | REPORTED, or mixed alphabets | EXISTS | |
| C | confidence >= 0.7 | >= 0.4 | < 0.4 |
| K | sensitive context, main domain, critical name word, lookalike with a phishing word or mixed alphabets | other | |

## 4. Gözətçi: attack paths

A list of findings is a queue. When findings line up, the attacker already knows the path.
Gözətçi groups findings into paths with a **title, story, steps and one action**.

| Path (`kind`) | Starts when | Lead finding |
|---|---|---|
| `PHISHING` Active phishing path | a lookalike finding (EXISTS or REPORTED) with risk >= 70 | the highest such lookalike; other existing lookalikes are added as one step |
| `EXPLOITED_CVE` Initial access: exploited CVE | a service finding with R13 (CISA KEV) | the highest one |
| `DATA_EXPOSURE` Data exposure | a database, file share or DICOM service, not on a shared IP | the highest one; other open data services are added as one step |
| `INITIAL_ACCESS` Remote access / admin interface | remote access or admin interface, not on a shared IP | the highest one |
| `FORGOTTEN` Forgotten environment | a finding with R16 and risk >= 40 | the highest one |
| `REPUTATION` Own domain used against you | a DOMAIN_REPUTATION finding | it |

Rules:

- A path's score is **the score of its lead finding**: no number is made up.
- Paths are built in the order above, and **a finding belongs to one path only**
  (an RDP server with a KEV CVE becomes `EXPLOITED_CVE`, not also `INITIAL_ACCESS`).
- Paths are sorted by score; **at most 4** are shown.
- Steps say what passive data cannot prove ("Passive data cannot tell whether a password is set").

Not yet: a mail-spoofing path (lookalike with MX + weak SPF/DMARC) and a subdomain-takeover path
(dangling CNAME) need DNS records that Omicron does not collect today, because it never queries
the DNS of a target or a lookalike. See "Next" below.

## 5. Evidence pack

`GET /api/v1/scans/{id}/findings/{findingId}/evidence-pack` (any logged-in role) downloads one finding
as JSON for a takedown request or a ticket: scan, finding (rule hits, reasons, evidence, action,
limitations), T·E·C·K, the attack paths it belongs to, and the lookalike or service behind it.

```
seal.value = SHA-256( JSON of every field except "seal", keys sorted, no spaces, UTF-8 )
```

Anyone can check it: remove `seal`, serialize the same way, hash. Any edit changes the hash.
`generatedAt` is inside the sealed content, so two downloads have different seals.

## Next

- DNS signals through a passive source (e.g. Netlas DNS records): MX of lookalikes, SPF / DMARC of
  the own domain, CNAME of subdomains → `MAIL_SPOOF` and `TAKEOVER` paths.
- Logo / favicon match on lookalikes as one more step of the `PHISHING` path.
