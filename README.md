# Omicron — External Attack Surface & Brand Protection

FireWall 26 hackathon, topic **A2**. Team Omicron.

You type a company domain and Omicron shows how the company looks from the outside, the way an
attacker sees it: subdomains, open services, certificates, lookalike (typosquatting) domains,
everything ranked by risk, plus alerts when something changes between two scans.

Omicron is **passive**. It only asks public databases (certificate logs, Netlas, OTX, Shodan,
Censys, NVD, CISA KEV, threat feeds). It never sends a packet to the company's servers or to the
lookalike domains.

## Quraşdırma: VS Code ilə addım-addım

Layihə iki hissədən ibarətdir və **iki terminal** lazımdır:

| Hissə | Qovluq | Ünvan |
|---|---|---|
| Backend (Python, FastAPI) | layihənin kökü | http://127.0.0.1:8000 |
| Frontend (React, Vite) | `frontend/` | **https://localhost:5173**: brauzerdə bunu açırsan (sertifikat yoxdursa http://) |

### 0. Lazım olanlar

- **Python 3.11** və ya daha yeni
- **Node.js 20.19+** və ya **22.12+** (Vite 8 köhnə Node ilə işləmir)
- **Git** və **VS Code**

Yoxlamaq üçün:
```powershell
python --version
node --version
```

### 1. Repo-nu yüklə və VS Code-da aç

```powershell
git clone https://github.com/osokasa/oc.git
cd oc
code .
```

`code .` işləməsə: VS Code → **File → Open Folder** → `oc` qovluğunu seç (`frontend`-i yox, kök qovluğu).

### 2. Backend: 1-ci terminal

VS Code-da terminalı aç: ``Ctrl + ` ``. Bu əmrlər Windows PowerShell üçündür:

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
copy .env.example .env
python scripts/create_user.py rufat admin
python scripts/make_dev_cert.py
python run.py
```

- `create_user.py` şifrə soruşur: ən az 10 simvol, böyük və kiçik hərf, rəqəm. Bu ad və şifrə ilə daxil olacaqsan. `rufat` əvəzinə öz adını yaza bilərsən.
- İlk **admin**-i həmişə bu skript yaradır. Qalanlar saytdakı **Qeydiyyat** tabından sorğu göndərir, admin **İstifadəçilər** səhifəsində təsdiqləyib rol seçir.
- VS Code "We noticed a new environment… select it?" soruşsa, **Yes** bas.
- `make_dev_cert.py` bir dəfəlik HTTPS sertifikatı yaradır (`certs/`, GitHub-a getmir). Bundan sonra backend **https://127.0.0.1:8443**-də açılır, frontend də onu özü tapır: bütün yol şifrəlidir (brauzer → frontend → backend → API-lər).
- Bu terminalı bağlama, backend orada işləyir.

`Activate.ps1` xəta versə ("running scripts is disabled"), bir dəfə bunu yaz və yenidən cəhd et:
```powershell
Set-ExecutionPolicy -Scope CurrentUser RemoteSigned
```

Mac/Linux-da: `source .venv/bin/activate` və `cp .env.example .env`.

### 3. Frontend: 2-ci terminal

Terminal panelinin sağ yuxarı küncündəki **+** ilə ikinci terminal aç (və ya ⫿ ilə yan-yana böl):

```powershell
cd frontend
npm install
npm run dev
```

Terminalda çıxan **https://localhost:5173** linkinə `Ctrl + klik` et, 2-ci addımda yaratdığın ad və şifrə ilə daxil ol.

Brauzer "bağlantı məxfi deyil" deyəcək: sertifikatı öz kompüterimizdə özümüz yaratmışıq, bu normaldır. **Advanced → Proceed to localhost** bas (bir dəfə). Real serverdə Let's Encrypt kimi rəsmi sertifikat qoyulur və xəbərdarlıq olmur.

**Tək server (münsiflərə göstərmək üçün):** `cd frontend` → `npm run build`, sonra yalnız `python run.py` kifayətdir. Sayt **https://127.0.0.1:8443/app/** ünvanında açılır, Vite lazım olmur.

Sonra demo domenlərdən birinə bas (`northstar.example`, `lumorabank.test`, `selviaclinic.test`, `zirvon.test`). İnternet və API açarı lazım deyil. Eyni domeni iki dəfə scan etsən, **Changes** səhifəsi dolur.

### 4. Növbəti dəfələr

Quraşdırma bir dəfəlikdir. Sonra yalnız bunlar:

| Terminal | Əmrlər |
|---|---|
| 1 (backend) | `.venv\Scripts\Activate.ps1` → `python run.py` |
| 2 (frontend) | `cd frontend` → `npm run dev` |

### Backend-siz baxmaq (mock data)

Yalnız dizayna baxmaq istəyirsənsə, backend lazım deyil: 3-cü addımı et, login səhifəsində **"Backend yoxdur? Mock data ilə bax"** linkinə bas. Sağ yuxarıdakı **mock data** düyməsi də eyni işi görür. Data backend-in öz demo scan-larından götürülüb.

### API açarları (istəyə görə)

Demo üçün heç bir açar lazım deyil. Real domen scan etmək üçün kök qovluqdakı `.env` faylına açarları yaz (cədvəl aşağıda, "Settings" bölməsində) və backend-i yenidən başlat.

- `.env` **heç vaxt** GitHub-a getmir (`.gitignore`-dadır). Açarı heç vaxt koda, README-yə və ya mesaja yazma.
- `SESSION_SECRET`-i doldur, yoxsa backend hər dəfə yenidən başlayanda hamı yenidən login olmalı olur:
  ```powershell
  python -c "import secrets; print(secrets.token_hex(32))"
  ```

### Problemlər

| Nə görürsən | Səbəb və həll |
|---|---|
| Login səhifəsində "Backend-ə qoşulmaq olmadı" | 1-ci terminalda backend işləmir: `python run.py`. 2-ci terminalda `http proxy error` görünəcək |
| `npm run dev` Node versiyası xətası verir | Node.js-i 20.19+ və ya 22.12+ versiyaya yenilə |
| Brauzer "Your connection is not private" deyir | Öz yaratdığımız sertifikatdır: **Advanced → Proceed** |
| Frontend backend-i tapmır | `certs/` varsa backend 8443-də (https), yoxdursa 8000-də (http) açılır; frontend bunu özü seçir. Başqa ünvan üçün `frontend/.env.local` → `BACKEND_URL=...` |
| "Too many wrong passwords" | 5 səhv cəhddən sonra 10 dəqiqəlik blok olur. Gözlə və ya backend-i yenidən başlat |
| AI fəaliyyət planı `GROQ_API_KEY` deyir | `.env`-ə Groq açarını yaz, backend-i yenidən başlat |
| AI chat "qoşulmayıb" yazır | Normaldır: chat bot-un endpoint-i (`POST /api/v1/ai/chat`) hələ yazılmayıb, bax: [frontend/README.md](frontend/README.md) |
| Şifrəni unutmusan | `python scripts/create_user.py yeniad admin` ilə yeni istifadəçi yarat |
| Qeydiyyatdan keçdim, amma daxil ola bilmirəm | Hesab admin təsdiqini gözləyir. Admin: sağ yuxarıdakı menyu → **Admin panel** → **İstifadəçilər** → **Təsdiqlə** |
| Qeydiyyatı bağlamaq istəyirəm | `.env`-ə `ALLOW_REGISTRATION=0` yaz, backend-i yenidən başlat |

Frontend-in quruluşu, mock data və AI chat-ın qoşulması: [frontend/README.md](frontend/README.md).

**Repo-nun tarixçəsi, nə əlavə etdiyimiz və Rüfətin AI chat bot repo-su ilə necə birləşdirəcəyimiz: [docs/TEAM_GUIDE.md](docs/TEAM_GUIDE.md).**

## What it does

- **Subdomains and IPs** from certificate logs (crt.sh, Cert Spotter), Netlas, OTX passive DNS and Subfinder
- **Open services** from Shodan and Censys, with CVSS scores (NVD), "exploited right now" (CISA KEV) and IP reputation (AbuseIPDB)
- **New certificates** compared with the previous scan
- **Lookalike domains**: typo variants T1-T8, also with local phishing words (giris, odenis, kart, randevu, kargo ...),
  checked against certificate logs and threat feeds (OTX, URLhaus, Pulsedive, VirusTotal)
- **Our own domain in threat feeds** (URLhaus, Pulsedive)
- **Risk ranking you can explain**: every score is a sum of named rules ([docs/RISK_RULES.md](docs/RISK_RULES.md))
- **Decision layer** ([docs/DECISION_MODEL.md](docs/DECISION_MODEL.md)): from "what did we find?" to "what do I do first?"
  - a decision queue (risk >= 40) and a risk index (weighted top 5), no second score
  - **T·E·C·K**: every finding read in four lines: Threat, Exposure, Confidence, Criticality
  - **Gözətçi**: findings joined into attack paths (phishing, exploited CVE, data exposure, initial access ...)
  - **Evidence pack**: one finding as a JSON file sealed with SHA-256, for a takedown request
- **Change alerts**: new host, new port, changed version, new certificate, HSTS on/off, lookalike got evidence ...
- **Data quality notes**: duplicates merged, internal-scan data ignored, broken timestamps caught
- **Approved alias domains**: other official domains of the company count as ours, never as lookalikes
- **AI action plan** (optional, Groq): "what to fix first" in English or Azerbaijani
- **Login with roles** (admin / analyst / viewer), **self-registration with admin approval**, HTTPS, CSV / JSON export
- **Admin panel** (admin role + password again, 15 minutes): approve accounts, roles and permissions, every scan (who, when, what was found, delete), **activity log** (read only with a stated reason, itself logged)
- **Terms of use** at registration: users accept that their activity is logged and why; everyone sees their own log in Settings
- **My scans**: each user's own scans collect in the left menu, grouped by day

## Quick start

You need **Python 3.11 or newer**.

```bash
python -m venv .venv
.venv\Scripts\activate              # Mac/Linux: source .venv/bin/activate
pip install -r requirements.txt
copy .env.example .env              # Mac/Linux: cp .env.example .env  -> then fill in .env
python scripts/create_user.py rufat admin      # asks for a password
python scripts/make_dev_cert.py                # HTTPS certificate for your laptop (certs/, not committed)
python run.py
```

Open https://127.0.0.1:8443 (or http://127.0.0.1:8000 if you skipped the certificate) and log in.
React dashboard: `cd frontend && npm install && npm run dev` → https://localhost:5173 (it finds `certs/` itself),
or `npm run build` once and open https://127.0.0.1:8443/app/ (one HTTPS server, strict CSP).
The browser warns about the self-signed certificate on a laptop; that is expected.

No keys yet? Click one of the demo organizations: `northstar.example`, `lumorabank.test`,
`selviaclinic.test`, `zirvon.test`. They use fictional data from `demo_data/` and need no internet.
Scan one twice to see the change alerts.

## Settings (`.env`)

`.env` is in `.gitignore`. Never commit it. Every API key is optional: without a key that source
shows "Not configured" in "Source status" and the rest still works.

| Variable | What for |
|---|---|
| `SESSION_SECRET` | signs the login cookie (make one: `python -c "import secrets; print(secrets.token_hex(32))"`) |
| `SCOPE_ALLOWLIST` | real domains analysts may scan (comma separated, `*` = any). Admins may scan any domain. |
| `NETLAS_API_KEY`, `OTX_API_KEY`, `CERTSPOTTER_API_KEY` | finding subdomains |
| `SHODAN_API_KEY`, `CENSYS_API_TOKEN` | open ports |
| `NVD_API_KEY`, `ABUSEIPDB_API_KEY` | CVE scores, IP reputation |
| `URLHAUS_AUTH_KEY`, `PULSEDIVE_API_KEY`, `VIRUSTOTAL_API_KEY` | threat feeds |
| `GROQ_API_KEY` | AI action plan |
| `SUBFINDER_PATH` | path to subfinder.exe, if it is not on the PATH |

crt.sh, Shodan InternetDB and the CISA KEV list need no key.

Which function calls which API, and when: [docs/DATA_SOURCES.md](docs/DATA_SOURCES.md).

### Subfinder (optional)

Subfinder is a separate free program (ProjectDiscovery). Download it from
https://github.com/projectdiscovery/subfinder/releases, then put it on the PATH or write its path in
`SUBFINDER_PATH`. Omicron finds it by itself; without it the source shows "Not configured".

## Tests

```bash
pip install -r requirements-dev.txt
python -m pytest                 # 230 tests, no real API is called
pip-audit -r requirements.txt    # known vulnerabilities in our dependencies
bandit -r app scripts run.py     # static security check of our code
```

The demo files are also test data: `zirvon.json` contains its own expected answers
(`expected_for_review_only`), and `tests/test_demo_templates.py` checks every one of them.

## Project structure

```
app/
  main.py        builds the application (pages, API, security middleware)
  config.py      reads .env
  web/           HTML pages (Jinja2 templates + one CSS file, no JavaScript)
  api/           JSON API /api/v1
  security/      passwords, users and roles, sessions + CSRF, rate limits, HTTP headers
  core/          scan steps: domain check, assets, certificates, services, risk, changes, database
  sources/       one file per data provider + demo data loaders
  brand/         lookalike domains
  ai/            Groq action plan
frontend/        React + Vite dashboard (see frontend/README.md)
demo_data/       4 fictional organizations
scripts/         create_user.py, make_dev_cert.py
tests/           pytest tests
docs/            how it works
run.py           starts the server
```

## Docs

- [Team guide (AZ): what we added, how to merge with the AI chat bot repo](docs/TEAM_GUIDE.md)
- [Architecture](docs/ARCHITECTURE.md) and [API](docs/API.md)
- [Data sources](docs/DATA_SOURCES.md), [Risk rules](docs/RISK_RULES.md), [Decision model](docs/DECISION_MODEL.md), [Change rules](docs/CHANGE_RULES.md), [Lookalike rules](docs/LOOKALIKE_RULES.md)
- [Security checklist](docs/SECURITY_CHECKLIST.md), [Threat model](docs/THREAT_MODEL.md), [QA report](docs/QA_TEST_REPORT.md)

## Team

| Who | Part |
|---|---|
| Rufat Jabrayilli | team lead, dashboard pages, project setup, AI action plan |
| Kənan | backend core: login and roles, API, scan steps, risk, changes, database |
| Simral | data sources (all API integrations), risk rules, northstar demo |
| Aysun | brand protection (lookalike domains, IDN), QA tests, threat model, demo organizations |

## Limits

- One scan of a real domain takes about a minute (free API plans are slow and limited).
- Passive data can be old. Every service shows when it was seen; "Time unknown" when the source does not say.
- A lookalike that exists is **not** proven phishing. A person must check it.
- Free Shodan plans open only some IPs; for the others we use the free Shodan InternetDB.
- VirusTotal blocked requests from our network during testing; it shows as "Failed".
- Next steps from the topic: scheduled monitoring, fake mobile app and social media account tracking.
