# Omicron — Frontend

React + TypeScript + Vite dashboard for the Omicron backend (`app/api/routes.py`, `/api/v1`).
**No change to the backend is needed**: the frontend uses the existing JSON API and the existing `/login` form.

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

Vite forwards `/api`, `/login`, `/logout` and `/scans/*/export` to the backend, so the session cookie and CSRF work
just like on the old pages. If the backend runs on HTTPS (`make_dev_cert.py` → 8443), create `frontend/.env.local`:

```
BACKEND_URL=https://127.0.0.1:8443
```

Production build: `npm run build` → `dist/`, `npm run preview` (the same proxy works there too).

## Mock data

The **mock data** button in the top-right corner (or Settings) works without a backend. The data comes from the backend's own
demo scans (`demo_data/*.json` → real scan → `src/mock/fixtures.json`), so it is in exactly the API format.
Handy for presentations. To open in mock mode by default: `VITE_DEFAULT_MOCK=true`.

## Structure

```
src/
  api/types.ts        response types of the backend (field names match the backend)
  api/client.ts       real API: session, login (via the /login form), scans, results, ai-summary, chat
  api/mock.ts         the same interface, from fixtures
  components/         Layout (sidebar + topbar), ScanBox, ChatWidget, FindingDrawer, ui.tsx (table, drawer, pill...)
  pages/              Home, Overview, Assets, Services, Certificates, Lookalikes, Findings, Changes, Settings, Login
  lib/format.ts       labels, colours, risk index / hackability calculation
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

## Indicators computed on the frontend

The backend does not give one overall score, so the Overview has 2 indicators computed on the frontend (`src/lib/format.ts`):
- **Risk indeksi**: the average risk score of the 5 riskiest findings.
- **Hackability**: critical exposed services ×15 + services with a CVE in KEV ×20 + services with a CVE ×6 + existing lookalikes ×8 (max 100).
