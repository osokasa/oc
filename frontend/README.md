# Omicron — Frontend

React + TypeScript + Vite dashboard for the Omicron backend (`app/api/routes.py`, `/api/v1`).
It talks only to the JSON API: login, registration and user management use `/api/v1/auth/*` and `/api/v1/users`
(see [docs/API.md](../docs/API.md)). The old server-rendered pages (`/login`, `/users` ...) still work next to it.

## Running

Backend first (from the project root):

```bash
python run.py            # http://127.0.0.1:8000
```

Then the frontend:

```bash
cd frontend
npm install
npm run dev              # http://localhost:5173
```

Vite forwards `/api` and `/scans/*/export` to the backend, so the session cookie and CSRF work from the same origin. If the backend runs on HTTPS (`make_dev_cert.py` → 8443), create `frontend/.env.local`:

```
BACKEND_URL=https://127.0.0.1:8443
```

Production build: `npm run build` → `dist/`, `npm run preview` (the same proxy works there too).

## Login and registration

- **Daxil ol**: `POST /api/v1/auth/login`. Wrong password, lockout (5 tries → 10 min) and "account pending" each get their own message.
- **Qeydiyyat**: `POST /api/v1/auth/register`. The account is created as a *pending viewer*: it cannot log in
  until an admin approves it. The form checks the same rules as the server (name 3–32 `a-z 0-9 . _ -`,
  password 10+ with upper case, lower case and a digit).
- **Admin panel** (`#/admin`, admins only, badge = waiting requests):
  - **İstifadəçilər**: approve with a role, reject, change roles, create or delete accounts. An admin cannot delete
    or demote themselves; the last admin stays admin.
  - **Scan-lar**: every scan with who started it, when, how long it took, findings, decisions and the highest risk;
    filter by status, user or domain; delete one or several (`/api/v1/admin/scans`). Running scans cannot be deleted;
    while one runs the page refreshes every 5 seconds.
- `ALLOW_REGISTRATION=0` in the backend `.env` closes registration; the tab then says so.

## Mock data

The **mock data** button in the top-right corner (or Settings) works without a backend. In mock mode any name and
password logs in, registration and the users page work in memory (reset on reload). The data comes from the backend's own
demo scans (`demo_data/*.json` → real scan → `src/mock/fixtures.json`), so it is in exactly the API format.
Handy for presentations. To open in mock mode by default: `VITE_DEFAULT_MOCK=true`.

## Structure

```
src/
  api/types.ts        response types of the backend (field names match the backend)
  api/client.ts       real API: auth (state, login, register, logout), users, scans, results, ai-summary, chat
  api/mock.ts         the same interface, from fixtures and an in-memory account list
  components/         Layout (sidebar, topbar, user menu), ScanBox, ChatWidget, FindingDrawer, Decision, AuthFields, ui.tsx
  pages/              Home, Overview, Assets, Services, Certificates, Lookalikes, Findings, Changes, Settings,
                      Login (login + register tabs), AdminShell, Users, AdminScans
  lib/format.ts       labels, severity colours
  lib/decision.ts     T·E·C·K / Gözətçi labels
  lib/auth.ts         name and password rules (same as the server), role names, Azerbaijani error messages
```

## For Rüfət: connecting the AI chat bot

The AI button in the bottom-right corner opens the chat panel (`src/components/ChatWidget.tsx`). The frontend sends this request:

```
POST /api/v1/ai/chat
Headers: X-CSRF-Token (as with other POSTs)
Body:    { "messages": [{"role": "user"|"assistant", "content": "..."}], "scanId": "scan-..." | null }
Answer:  { "reply": "..." }
```

Once you add this endpoint to the backend, the chat works by itself, with no frontend change. Until the endpoint exists, the panel says
"not connected yet". The "Fəaliyyət planı" button already works with the existing `/scans/{id}/ai-summary` endpoint.

## For Kənan: scan modules

The 4 checkboxes under the search (Subdomain, Açıq portlar, Sertifikat, Lookalike domenlər) are sent with `POST /scans` as
`modules: ["subdomains","ports","certificates","lookalikes"]`. For now the backend ignores this field
(Pydantic ignores extra fields) and runs every module. To make the selection actually work, add
`modules: list[str]` to `ScanRequest` and skip the steps in `collect_results()`.

## Colours

The palette lives in `src/index.css` (`:root`): `#0A0C12` background, `#023661` navy (active menu, highlight cards),
`#3F3A42` borders, `#76828E` secondary text and LOW severity, `#DB5227` orange (buttons, focus, active state).
Severity colours stay separate (`src/lib/format.ts`). Risk index, decision queue and attack paths come from the backend
(`decision` in `/results`, see [docs/DECISION_MODEL.md](../docs/DECISION_MODEL.md)); the frontend computes no score.
