# Komanda bələdçisi: bu repo nədir, nə əlavə etmişik, necə birləşdirəcəyik

Bu sənəd Rüfət və komandanın qalanı üçündür. Üç suala cavab verir:

1. Bu repo (`osokasa/oc`) haradan gəlib?
2. Rüfətin backend-inin üstünə nə əlavə etmişik?
3. Rüfətin AI chat bot-u ilə bu işi bir repoda necə birləşdirək?

## 1. Qısaca

- **Əsas** Rüfətin repo-sudur: [`rufatj/ancaq-kanan-cyber`](https://github.com/rufatj/ancaq-kanan-cyber). Backend (FastAPI), server HTML səhifələri, data mənbələri, risk qaydaları, demo data, testlər oradadır.
- Biz həmin backend-in **5 dekabr 2026** tarixli vəziyyətini ZIP kimi götürdük (git tarixçəsi gəlmədi) və üstünə:
  - **React frontend** (`frontend/`, tamamilə yeni),
  - **qərar qatı** (qərar növbəsi, risk indeksi, T·E·C·K, Gözətçi hücum yolları, sübut paketi),
  - **qeydiyyat + admin təsdiqi** (JSON login API, istifadəçilərin idarəsi),
  - **admin panel** (şifrə ilə təkrar təsdiq; istifadəçilər, səlahiyyətlər, bütün scan-lar, fəaliyyət jurnalı),
  - **istifadə şərtləri** (qeydiyyatda jurnal bildirişinə razılıq) və **fəaliyyət jurnalı**,
  - **Mənim scan-larım**: hər istifadəçinin öz scan-ları soldakı menyuda yığılır,
  - **rəng palitrası** və loqo əlavə etdik.
- Rüfətin backend-ində heç nə silinməyib. Köhnə HTML səhifələr (`/login`, `/users`, `/scans/...`) olduğu kimi işləyir.
- Chat bot üçün frontend **artıq hazırdır**: sağ aşağıdakı **AI** düyməsi `POST /api/v1/ai/chat` gözləyir. Rüfət bu endpoint-i əlavə edən kimi chat işləyir, frontend-də dəyişiklik lazım deyil (bölmə 5).

## 2. Tarixçə

| Commit | Branch | Nə var |
|---|---|---|
| `ee943b4` | `main` | Rüfətin backend-i (ZIP snapshot) + React frontend + README-də VS Code quraşdırması (Azərbaycanca) |
| `0be3e88` | `feature/qerar-modeli` | Qərar qatı: `app/core/decision.py`, sübut paketi endpoint-i, 11 test |
| `31368c6` | `feature/qerar-modeli` | Omicron loqosu, favicon |
| `7e2e14a` | `feature/qerar-modeli` | Login/qeydiyyat API, admin təsdiqi, İstifadəçilər səhifəsi, yeni palitra, bu sənəd |
| `406ef15` | `feature/qerar-modeli` | Admin panel: Scan-lar bölməsi (siyahı, statistika, silmə) |
| (bu commit) | `feature/qerar-modeli` | Fəaliyyət jurnalı, istifadə şərtləri, admin panel kilidi, Səlahiyyətlər, Mənim scan-larım |

**Vacib:** `osokasa/oc`-un tarixçəsi Rüfətin repo-sunun tarixçəsi ilə **əlaqəli deyil** (ZIP-dən başladı). Ona görə `git merge` birbaşa işləmir, bölmə 6-dakı yolu izləyin.

## 3. Nə əlavə etmişik

### 3.1 Frontend (`frontend/`)

React 19 + TypeScript + Vite. Yalnız backend-in JSON API-si ilə danışır (`/api/v1`). Quraşdırma: [README](../README.md#quraşdırma-vs-code-ilə-addım-addım).

| Səhifə | Nə göstərir |
|---|---|
| Giriş / Qeydiyyat | Solda brend paneli, sağda iki tab. Qeydiyyatda şifrə qaydaları yazdıqca yoxlanır |
| Ana səhifə | Mərkəzdə domen axtarışı + modul checkbox-ları (Subdomain, Açıq portlar, Sertifikat, Lookalike), demo domenlər, son scan-lar |
| Overview | Risk indeksi, "səs-küydən qərara" hunisi, Gözətçi hücum yolları, severity qrafikləri, AI fəaliyyət planı, CSV/JSON export |
| Assets, Services, Certificates, Lookalikes, Changes | Axtarış, filtr, sıralama olan cədvəllər |
| Findings | Qərar növbəsi / səs-küy / hamısı. Tapıntı açılanda: T·E·C·K, qaydalar, sübutlar, sübut paketi (JSON) |
| Giriş → Admin panel | Admin rolu kifayət deyil: şifrə yenidən yazılır, panel 15 dəqiqə açıq qalır, "İndi kilidlə" ilə bağlanır |
| Admin panel → İstifadəçilər | Qeydiyyat sorğularını təsdiqlə və rol seç, rədd et, rol dəyiş, hesab yarat və sil |
| Admin panel → Səlahiyyətlər | Hər rol nə edə bilər (serverdəki yoxlamaların xəritəsi), hər roldan neçə hesab, admin panelə giriş qaydaları |
| Admin panel → Scan-lar | Bütün scan-lar: kim, nə vaxt, nə qədər çəkib, neçə tapıntı və qərar, maks risk. Status, istifadəçi və domenə görə filtr, tək və toplu silmə |
| Admin panel → Fəaliyyət jurnalı | Əvvəl səbəb seçilir (hadisə, sui-istifadə, müraciət, qanuni tələb, planlı yoxlama), sonra kim, nə vaxt, hansı IP-dən, nə etdi. Baxışın özü də yazılır |
| Sol menyu → Mənim scan-larım | İstifadəçinin öz scan-ları günlərə görə (Bu gün, Dünən, Son 7 gün ...), işləyən scan-ın statusu özü yenilənir |
| Şərtlər (`#/terms`) | Qeydiyyatda məcburi checkbox; admin yaradan hesab ilk girişdə qəbul edir |
| Ayarlar | Hesab, mock data, backend-in vəziyyəti, menyu görünüşü, **Mənim fəaliyyətim** (jurnalda öz qeydləriniz) |

Əlavə: sağ yuxarıda **mock data** (backend-siz demo, data backend-in öz demo scan-larındandır) və **PASSIVE MODE**, hesab menyusu (ad, rol, çıxış), sağ aşağıda **AI chat** düyməsi. Mobil görünüş tam işləyir.

### 3.2 Qərar qatı (backend)

`app/core/decision.py`. Hər `/scans/{id}/results` cavabına `decision` sahəsi əlavə olunur. **Bazada heç nə dəyişmir**, ikinci bal yoxdur: hər şey mövcud `riskScore` və `ruleHits`-dən oxunarkən hesablanır. Təfsilat: [DECISION_MODEL.md](DECISION_MODEL.md).

- **Qərar növbəsi**: risk ≥ 40 olan tapıntılar; qalanı "səs-küy" (sayılır, silinmir).
- **Risk indeksi**: ən riskli 5 tapıntının çəkili ortası (5, 4, 3, 2, 1).
- **T·E·C·K**: hər tapıntı 4 sətirdə: Təhdid, Görünürlük, Etibarlılıq, Kritiklik.
- **Gözətçi**: tapıntıları hücum yollarına birləşdirir (fişinq, istismar olunan CVE, data sızması, giriş nöqtəsi, unudulmuş aktiv, reputasiya).
- **Sübut paketi**: `GET /scans/{id}/findings/{fid}/evidence-pack`, SHA-256 möhürlü JSON (takedown və tiket üçün).

### 3.3 Login, qeydiyyat, istifadəçilər (backend)

Əvvəl hesabı yalnız admin `scripts/create_user.py` ilə yaradırdı. İndi:

1. İstifadəçi **Qeydiyyat** tabında sorğu göndərir → hesab `pending` statusunda **viewer** kimi yaranır.
2. `pending` hesab **daxil ola bilmir**. Düzgün şifrə ilə girəndə "admin təsdiqini gözləyir" görür; səhv şifrə ilə adi "səhv şifrə" xətası (ad mövcuddurmu, bilinmir).
3. Admin **Admin panel → İstifadəçilər**-də sorğunu görür (menyuda narıncı nişan), rolu seçib **Təsdiqlə** basır.
4. İlk admin yenə `python scripts/create_user.py <ad> admin` ilə yaranır.

Qorumalar: şifrə 10+ simvol, böyük + kiçik hərf, rəqəm (scrypt hash); qeydiyyat hər IP üçün saatda 5 sorğu; ən çox 50 gözləyən sorğu; 5 səhv şifrə → 10 dəqiqə blok; hər POST/PATCH/DELETE-də CSRF token; admin öz hesabını silə və ya admin rolunu götürə bilməz; sonuncu admin qalır; silinən hesabın sessiyası dərhal bağlanır, rol dəyişikliyi növbəti sorğuda qüvvəyə minir. `.env`-də `ALLOW_REGISTRATION=0` qeydiyyatı bağlayır.

Endpoint-lər: [API.md → Login, registration, users](API.md#login-registration-users).

**Admin panel → Scan-lar** üçün yeni `app/api/admin_api.py`: `GET /api/v1/admin/scans` (hər scan + qısa xülasə + statistika), `DELETE /api/v1/admin/scans/{id}` və toplu `POST /api/v1/admin/scans/delete`. İşləyən scan silinmir (arxa fondakı iş onu geri yazardı). Silinən hər scan server loguna admin adı ilə yazılır. Köhnə users cədvəli olan baza avtomatik yenilənir (`status`, `note` sütunları əlavə olunur, köhnə hesablar `active` qalır).

### 3.4 Fəaliyyət jurnalı, şərtlər, admin kilidi

Yeni `app/security/audit.py` və `audit_log` cədvəli. Nə yazılır: giriş/çıxış, uğursuz giriş (yalnız IP, yazılan ad yox), qeydiyyat, şərtlərin qəbulu, scan başlatma və **rədd edilən** scan cəhdləri, export, sübut paketi, AI planı, bütün admin əməliyyatları, admin panelin açılışı, rolu çatmayan hər sorğu (`ACCESS_DENIED`) və jurnala hər baxış. Şifrə, açar və scan nəticəsi yazılmır. 90 gündən köhnə qeydlər silinir (`AUDIT_RETENTION_DAYS`).

**Niyə belə qurulub (şərtlərdə istifadəçiyə də deyilir):**
- Jurnal hesabın təhlükəsizliyi, sui-istifadəni (icazəsiz domen scan-ı) aşkar etmək və hesabatlılıq üçündür; performans qiymətləndirməsi və iş vaxtına nəzarət üçün deyil.
- Ona yalnız admin baxır, yalnız zəruri halda və **səbəb seçərək**. Səbəb və baxış da jurnala yazılır, yəni nəzarət edənə də nəzarət var.
- Hər istifadəçi öz qeydlərini Ayarlar-da görür.
- Qeydiyyatda bu bildirişə razılıq məcburidir: server `acceptTerms` + düzgün `termsVersion` olmadan hesab yaratmır. Qəbul edilən versiya və vaxt `users` cədvəlində saxlanır. Şərtlər dəyişəndə (`TERMS_VERSION`) hamıdan növbəti girişdə yenidən soruşulur.

**Admin panel kilidi:** admin rolu kifayət deyil, `POST /api/v1/admin/unlock` ilə şifrə yenidən yazılır və panel 15 dəqiqə açıq qalır (`ADMIN_UNLOCK_MINUTES`). Admin API-ləri (`/api/v1/users*`, `/api/v1/admin/*`) bunsuz 403 `ADMIN_LOCKED` qaytarır. Admin-in kompüteri açıq qalsa belə başqası panelə girə bilmir.

**Mənim scan-larım:** `GET /api/v1/scans?mine=true`. Scan nəticələri komanda üçün ortaq qalır (Rüfətin dizaynı), sadəcə hər kəs öz scan tarixçəsini ayrıca görür.

### 3.5 Rənglər

Komandanın palitrası (`frontend/src/index.css`, `:root`):

| Rəng | Harada |
|---|---|
| `#0A0C12` | fon |
| `#023661` navy | aktiv menyu, vurğu kartları, chat-da istifadəçi mesajı |
| `#3F3A42` | sərhədlər |
| `#76828E` | ikinci dərəcəli mətn, LOW severity |
| `#DB5227` narıncı | düymələr, fokus, aktiv vəziyyət, nişanlar |

Severity rəngləri ayrıdır (`frontend/src/lib/format.ts`): CRITICAL qırmızı, HIGH sarı-narıncı (düymə narıncısından fərqli), MEDIUM sarı, LOW slate. Loqo (`frontend/public/logo-*.png`) mavi-yaşıl qalıb.

### 3.6 Rüfətin backend-ində dəyişən fayllar

Birləşdirmə zamanı yalnız bu fayllarda konflikt ola bilər:

| Fayl | Yeni / dəyişib | Nə |
|---|---|---|
| `app/core/decision.py` | yeni | qərar qatı |
| `app/api/auth_api.py` | yeni | `/auth/state`, `/auth/login`, `/auth/register`, `/auth/logout`, `/users` API |
| `app/api/admin_api.py` | yeni | admin panel: kilid, scan siyahısı və silmə, fəaliyyət jurnalı |
| `app/security/audit.py` | yeni | fəaliyyət jurnalı: yazmaq, oxumaq, köhnələri silmək |
| `app/security/login_flow.py` | yeni | login qaydası (blok + pending), HTML forma və JSON API eyni kodu işlədir |
| `app/api/routes.py` | dəyişib | `results`-ə `decision`, sübut paketi endpoint-i, `/session`-da şərtlər və admin kilidi, `/scans?mine=`, jurnal qeydləri |
| `app/core/scan_requests.py` | dəyişib | `start_scan(..., request)`: başlayan və rədd edilən scan jurnala yazılır |
| `app/web/scan_pages.py` | dəyişib | export və AI planı jurnala yazılır, `start_scan`-a `request` ötürülür |
| `app/security/users.py` | dəyişib | `status`, `note`, qeydiyyat, təsdiq, rol dəyişmə, silmə |
| `app/security/sessions.py` | dəyişib | yalnız `active` hesab; `termsAccepted`; rədd edilən rol yoxlaması jurnala; admin kilidi (`require_unlocked_admin`) |
| `app/security/rate_limit.py` | 1 sətir | `registrations` limiti |
| `app/core/database.py` | dəyişib | users: `status`, `note`, `terms_version`, `terms_accepted_at` + miqrasiya; `audit_log` cədvəli; `recent_jobs(started_by=)`; `all_scans`, `delete_scan` |
| `app/config.py` | dəyişib | `ALLOW_REGISTRATION`, `TERMS_VERSION`, `AUDIT_RETENTION_DAYS`, `ADMIN_UNLOCK_MINUTES` |
| `app/main.py` | 4 sətir | `auth_api_router` və `admin_api_router` qoşulur |
| `app/web/auth_pages.py` | dəyişib | HTML login də `login_flow`-u işlədir; çıxış və hesab yaratma jurnala yazılır |
| `app/web/templates/users.html` | dəyişib | Status sütunu |
| `.env.example` | dəyişib | `ALLOW_REGISTRATION=1` |
| `tests/conftest.py` | 1 sətir | `registrations` limitini sıfırlayır |
| `tests/test_decision.py`, `tests/test_auth_api.py`, `tests/test_admin_api.py`, `tests/test_audit_terms.py` | yeni | 39 test |
| `docs/*`, `README.md` | dəyişib | API, qərar modeli, təhlükəsizlik, bu sənəd |

Hər şey: 230 test keçir (`python -m pytest`), `npm run build` və `npm run lint` təmizdir.

## 4. Arxitektura

```mermaid
flowchart LR
  U[Brauzer] -->|https://localhost:5173| FE[React frontend]
  FE -->|"/api/v1/* + session cookie + X-CSRF-Token"| VP[Vite proxy]
  VP --> BE[FastAPI backend :8000]
  U -.->|"köhnə HTML səhifələr"| BE
  BE --> DB[(SQLite: users, scans)]
  BE --> SRC[Açıq mənbələr: crt.sh, Netlas, OTX, Shodan, Censys, NVD, KEV ...]
  BE --> AI[Groq: AI plan + chat bot]
```

- Frontend heç bir açar saxlamır, heç bir xarici API-yə özü getmir. Hər şey backend-dən keçir.
- Session cookie + CSRF eyni origin-dən işləsin deyə Vite `/api`-ni backend-ə ötürür (CORS lazım deyil).
- Rol yoxlaması həmişə serverdədir; frontend sadəcə düymələri gizlədir.

## 5. AI chat bot-un qoşulması (Rüfət üçün)

Frontend (`frontend/src/components/ChatWidget.tsx`) bu sorğunu göndərir:

```
POST /api/v1/ai/chat
Header:  X-CSRF-Token: <token>          (session cookie brauzerdən avtomatik gedir)
Body:    { "messages": [{"role": "user" | "assistant", "content": "..."}], "scanId": "scan-..." | null }
Cavab:   { "reply": "..." }
Xəta:    { "code": "...", "message": "..." }   (qalan API ilə eyni forma)
```

- `messages`: bütün söhbət, ən sonuncu istifadəçinin sualıdır. `scanId`: istifadəçi hansı scan-a baxırsa o (yoxdursa `null`).
- Endpoint 404 qaytarırsa panel "chat bot hələ qoşulmayıb" yazır. Başqa xətada `message` göstərilir.
- **Fəaliyyət planı** düyməsi artıq mövcud `/scans/{id}/ai-summary` ilə işləyir.

### Variant A: bot bu backend-in içindədir (tövsiyə)

Yeni fayl `app/api/chat_api.py`. Mövcud `app/ai/assistant.py`-dakı `ask_groq` və `describe_scan`-i işlədir, yəni açar (`GROQ_API_KEY`) və model eyni yerdədir:

```python
"""AI chat bot: POST /api/v1/ai/chat {messages: [{role, content}], scanId} -> {reply}."""
from typing import Literal

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from app import config
from app.ai.assistant import AssistantError, ask_groq, describe_scan
from app.core import database
from app.security.sessions import check_csrf, require_role

router = APIRouter(prefix="/api/v1")
can_write = require_role("admin", "analyst")  # AI pullu xidmətdir: ai-summary kimi viewer-ə bağlı

SYSTEM_PROMPT = (
    "You are the Omicron assistant inside an external attack surface dashboard. "
    "Answer in the language of the user's last message (Azerbaijani or English). "
    "Use ONLY the scan data you are given; never invent hosts, ports or CVEs. Plain text, no Markdown."
)


class ChatMessage(BaseModel):
    role: Literal["user", "assistant"]
    content: str = Field(min_length=1, max_length=4000)


class ChatBody(BaseModel):
    messages: list[ChatMessage] = Field(min_length=1, max_length=40)
    scanId: str | None = Field(default=None, max_length=64)


def error(status_code, code, message):
    return JSONResponse(status_code=status_code, content={"code": code, "message": message})


@router.post("/ai/chat")
def chat(request: Request, body: ChatBody, user=Depends(can_write)):
    check_csrf(request, request.headers.get("X-CSRF-Token"))
    api_key = config.get_api_key("GROQ_API_KEY")
    if api_key is None:
        return error(503, "AI_NOT_CONFIGURED", "Add GROQ_API_KEY to .env to use the AI assistant.")
    context = "No scan is selected."
    if body.scanId:
        results = database.get_results(body.scanId)
        if results is None:
            return error(404, "NOT_FOUND", "This scan has no results yet.")
        context = describe_scan(results)
    messages = [{"role": "system", "content": f"{SYSTEM_PROMPT}\n\nScan data:\n{context}"}]
    messages += [message.model_dump() for message in body.messages[-12:]]  # son 12 mesaj kifayətdir
    try:
        return {"reply": ask_groq(messages, api_key)}
    except AssistantError as problem:
        return error(502, problem.code, problem.message)
```

`app/main.py`-da digər router-ların yanına:

```python
from app.api.chat_api import router as chat_router
app.include_router(chat_router)
```

### Variant B: bot ayrıca servisdir (başqa repo, başqa port)

Frontend-i birbaşa bot-a **bağlamayın**: o zaman login, rol, CSRF və açarlar iki yerdə olmalıdır, üstəlik CORS problemi çıxır. Əvəzinə backend-ə kiçik ötürücü (proxy) endpoint əlavə edin; frontend yenə `/api/v1/ai/chat`-a gedir. Variant A-dakı faylda yalnız `chat` funksiyasını bununla əvəz edin (`.env`-ə `CHATBOT_URL=http://127.0.0.1:9000/chat` yazılır):

```python
import os

import requests

CHATBOT_URL = os.getenv("CHATBOT_URL", "").strip()


@router.post("/ai/chat")
def chat(request: Request, body: ChatBody, user=Depends(can_write)):
    check_csrf(request, request.headers.get("X-CSRF-Token"))
    if not CHATBOT_URL:
        return error(503, "AI_NOT_CONFIGURED", "Set CHATBOT_URL in .env.")
    results = database.get_results(body.scanId) if body.scanId else None
    payload = {"messages": [m.model_dump() for m in body.messages[-12:]], "scan": results, "user": user["username"]}
    try:
        answer = requests.post(CHATBOT_URL, json=payload, timeout=60)
        answer.raise_for_status()
        return {"reply": str(answer.json()["reply"])}
    except (requests.RequestException, ValueError, KeyError):
        return error(502, "AI_FAILED", "The chat bot did not answer.")
```

Bot servisinin `POST /chat` endpoint-i `{"reply": "..."}` qaytarmalıdır. Bot portunu internetə açmayın, yalnız backend ona çatsın.

### Yoxlama

1. Backend və frontend-i işə sal, **analyst** və ya **admin** ilə daxil ol, demo scan aç.
2. Sağ aşağıda **AI** → "Ən riskli 3 tapıntı hansıdır?" yaz. Cavab scan-dakı real host adlarını çəkməlidir.
3. Viewer ilə yoxla: "icazəniz yoxdur" mesajı gəlməlidir.
4. Test əlavə edin (`tests/test_ai_assistant.py`-dakı kimi Groq-u monkeypatch edin, real API çağırılmasın).

## 6. İki repo-nu birləşdirmək

**Tövsiyə:** son repo Rüfətin `rufatj/ancaq-kanan-cyber`-i olsun (tam tarixçə, bütün komanda orada). Bizim iş ora ayrıca branch + Pull Request kimi gedir. Repo private-dir, ona görə əmrləri Rüfət işlədir (və ya bizi collaborator kimi əlavə edir).

`--allow-unrelated-histories` ilə birbaşa merge **etməyin**: ortaq baza olmadığı üçün git hər fərqli faylı tam konflikt kimi göstərir, hətta dəyişikliyi yalnız bir tərəf edibsə belə. Aşağıdakı yol bizim işi Rüfətin 5 dekabr commit-inin **üstünə** qoyur, sonra adi merge olur və konflikt yalnız hər iki tərəfin dəyişdiyi sətirlərdə çıxır.

### Addım 0. Hər iki tərəf işini push edir

Rüfət chat bot işini öz repo-sunda branch-a push edir (məs. `chatbot`). Biz `feature/qerar-modeli`-ni `osokasa/oc`-a push edirik.

### Addım 1. Rüfətin repo-sunda bizim branch-ı gətir

```bash
cd ancaq-kanan-cyber
git switch main && git pull
git fetch https://github.com/osokasa/oc.git feature/qerar-modeli:oc-isi
```

### Addım 2. ZIP-in götürüldüyü commit-i tap

ZIP 5 dekabr 2026, təxminən 21:32 UTC-də yüklənib:

```bash
git log --until="2026-12-05 21:33 +0000" -1 --format="%H %ad %s" main
```

Yoxla: bu commit ilə `oc-isi` arasında backend-də yalnız bölmə 3.6-dakı fayllar fərqli olmalıdır:

```bash
git diff --stat <SNAPSHOT_SHA> oc-isi -- app tests scripts demo_data requirements.txt
```

Siyahıda başqa backend faylı da varsa, bir commit əvvələ və ya sonraya bax (`git log --oneline -5 <SNAPSHOT_SHA>`).

### Addım 3. Bizim işi həmin commit-in üstünə qoy

```bash
git switch -c omicron-frontend <SNAPSHOT_SHA>
git read-tree -u --reset oc-isi          # iş qovluğu = tam olaraq bizim branch (.env, .venv toxunulmur)
git commit -m "Omicron frontend, decision layer, registration with admin approval (from osokasa/oc)"
git diff --stat <SNAPSHOT_SHA> HEAD      # yalnız bizim dəyişikliklər görünməlidir
```

### Addım 4. Rüfətin yeni işi ilə birləşdir

```bash
git merge main            # 5 dekabrdan sonra main-ə gələnlər
git merge chatbot         # chat bot branch-ı (main-dədirsə, bu addım lazım deyil)
```

Ehtimal olunan konfliktlər və həlli:

| Fayl | Necə həll etmək |
|---|---|
| `app/main.py` | bütün `include_router` sətirlərini saxla (`auth_api_router`, `admin_api_router` + chat router) |
| `app/api/routes.py` | bizim `decision` + `evidence-pack`, Rüfətin chat və ya digər dəyişiklikləri: hamısını saxla |
| `app/config.py`, `.env.example` | hər iki tərəfin yeni dəyişənlərini saxla |
| `app/core/scan_requests.py`, `app/web/scan_pages.py` | bizim jurnal sətirlərini (`audit.record`) və `request` parametrini saxla |
| `app/security/users.py`, `database.py` | Rüfət də dəyişibsə, bizim `status` / `note` sütunlarını və miqrasiyanı itirməyin |
| `README.md`, `docs/API.md` | hər iki tərəfin bölmələrini saxla |
| `requirements.txt` | hər iki siyahını birləşdir, versiyası yüksək olanı saxla |

### Addım 5. Yoxla və PR aç

```bash
pip install -r requirements.txt -r requirements-dev.txt
python -m pytest
cd frontend && npm install && npm run lint && npm run build && cd ..
git push -u origin omicron-frontend
```

Sonra GitHub-da `omicron-frontend` → `main` Pull Request. Əl ilə yoxlama: qeydiyyat (şərtlər) → admin təsdiqi → giriş, demo scan (soldakı tarixçə), Admin panel (şifrə) → Scan-lar və Fəaliyyət jurnalı, Findings-də sübut paketi, AI chat.

PR merge olandan sonra `osokasa/oc`-da işləməyi dayandırırıq (arxivləmək olar), hamı Rüfətin repo-sunda işləyir.

### Chat bot ayrıca repodadırsa

- Ayrıca servis kimi qalırsa: Variant B (backend-də proxy). Repolar ayrı qalır, yalnız `CHATBOT_URL` ilə bağlanır.
- Bir repoya köçürmək istəsəniz, tarixçəsi ilə birlikdə alt qovluğa gətirin:
  ```bash
  git subtree add --prefix=chatbot https://github.com/<owner>/<bot-repo>.git main
  ```

## 7. Açıq məsələlər

- **Scan modulları**: frontend `modules` göndərir, backend hələ nəzərə almır və bütün addımları işlədir (bax: [frontend/README.md](../frontend/README.md#for-kənan-scan-modules)).
- **HTTPS**: `python scripts/make_dev_cert.py` bir dəfə işlədilir; backend 8443-də, frontend https://localhost:5173-də açılır və bir-birini özü tapır. Real serverdə rəsmi sertifikat lazımdır.
- **Qeydiyyat**: e-poçt təsdiqi və şifrə bərpası yoxdur; şifrəni unudan üçün admin yeni hesab yaradır.
- **Köhnə HTML `/users` səhifəsi** (Rüfətin): admin rolu istəyir, amma panel şifrəsini yox. React admin paneli şifrə istəyir. Ehtiyac yoxdursa, HTML səhifəni söndürmək olar.
- **Saxlama müddəti**: şərtlərdə 90 gün yazılıb. `AUDIT_RETENTION_DAYS` dəyişsə, `frontend/src/lib/terms.ts` mətnini və hər iki `TERMS_VERSION`-ı da dəyişin.
- **Production**: `npm run build`-dən sonra backend frontend-i özü verir: https://127.0.0.1:8443/app/ (öz CSP-si ilə).
- **Loqo** mavi-yaşıldır, palitra narıncı-navy. Loqonun rənglərini dəyişmək istəsəniz `frontend/public/logo-*.png` faylları dəyişdirilməlidir.
