// Real backend client. Brauzer session cookie-ni özü göndərir (credentials: 'include').
// Dev rejimdə Vite /api, /login, /logout, /scans/*/export sorğularını backend-ə proxy edir (vite.config.ts),
// ona görə hər şey eyni origin-dən gəlir və cookie problemi olmur.
import { ApiError } from './types'
import type { AiSummary, Api, ChatMessage, EvidencePack, ScanJob, ScanResults, SessionInfo } from './types'

const BASE = (import.meta.env.VITE_API_BASE as string | undefined) ?? ''
const API = `${BASE}/api/v1`

let csrfToken = ''

async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  const headers = new Headers(init.headers)
  if (init.method && init.method !== 'GET') {
    headers.set('Content-Type', 'application/json')
    if (csrfToken) headers.set('X-CSRF-Token', csrfToken)
  }
  let response: Response
  try {
    response = await fetch(`${API}${path}`, { ...init, headers, credentials: 'include' })
  } catch {
    throw new ApiError(0, 'NETWORK', 'Backend-ə qoşulmaq olmadı. Server işləyir?')
  }
  const text = await response.text()
  let body: unknown = null
  try {
    body = text ? JSON.parse(text) : null
  } catch {
    body = null
  }
  if (!response.ok) {
    const err = (body ?? {}) as { code?: string; message?: string }
    throw new ApiError(response.status, err.code ?? `HTTP_${response.status}`, err.message ?? `Server HTTP ${response.status} qaytardı.`)
  }
  return body as T
}

/** Backend-in /login HTML formasından CSRF token-i oxuyur (login üçün JSON endpoint yoxdur). */
async function loginFormToken(): Promise<string> {
  const html = await fetch(`${BASE}/login`, { credentials: 'include' }).then((r) => r.text())
  const match = html.match(/name="csrf" value="([^"]+)"/)
  return match?.[1] ?? ''
}

export const realApi: Api = {
  demoDomains: ['northstar.example', 'lumorabank.test', 'selviaclinic.test', 'zirvon.test'],

  async session() {
    const info = await request<SessionInfo>('/session')
    csrfToken = info.csrfToken
    return info
  },

  async login(username, password) {
    const token = await loginFormToken()
    const form = new URLSearchParams({ username, password, csrf: token })
    let response: Response
    try {
      response = await fetch(`${BASE}/login`, { method: 'POST', body: form, credentials: 'include', redirect: 'follow' })
    } catch {
      throw new ApiError(0, 'NETWORK', 'Backend-ə qoşulmaq olmadı. Server işləyir?')
    }
    if (response.status === 429) throw new ApiError(429, 'RATE_LIMITED', 'Çox səhv cəhd. 10 dəqiqə gözləyin.')
    if (response.status === 401) throw new ApiError(401, 'BAD_LOGIN', 'İstifadəçi adı və ya şifrə səhvdir.')
    if (!response.ok) throw new ApiError(response.status, 'LOGIN_FAILED', 'Giriş alınmadı.')
    await realApi.session() // session cookie işləyirmi? + yeni CSRF token
  },

  async logout() {
    const form = new URLSearchParams({ csrf: csrfToken })
    await fetch(`${BASE}/logout`, { method: 'POST', body: form, credentials: 'include' }).catch(() => undefined)
    csrfToken = ''
  },

  listScans: () => request<ScanJob[]>('/scans'),
  getScan: (id) => request<ScanJob>(`/scans/${encodeURIComponent(id)}`),
  getResults: (id) => request<ScanResults>(`/scans/${encodeURIComponent(id)}/results`),

  // `modules` hazırda backend-də oxunmur (Pydantic artıq sahəni ignore edir, scan bütün modulları işlədir).
  // Backend ScanRequest-ə `modules: list[str]` əlavə olunanda seçim avtomatik işləyəcək.
  startScan: (rootDomain, aliases, modules) =>
    request<ScanJob>('/scans', {
      method: 'POST',
      body: JSON.stringify({ rootDomain, aliases, mode: 'PASSIVE', modules }),
    }),

  aiSummary: (id, language) =>
    request<AiSummary>(`/scans/${encodeURIComponent(id)}/ai-summary`, {
      method: 'POST',
      body: JSON.stringify({ language }),
    }),

  /**
   * AI chat bot (Rüfət). Gözlənilən endpoint:
   *   POST /api/v1/ai/chat   body: { messages: [{role, content}], scanId: string | null }
   *   cavab: { reply: string }
   * Endpoint hələ yoxdursa 404 gəlir və chat paneli bunu istifadəçiyə göstərir.
   */
  async chat(messages: ChatMessage[], scanId: string | null) {
    const data = await request<{ reply: string }>('/ai/chat', {
      method: 'POST',
      body: JSON.stringify({ messages, scanId }),
    })
    return data.reply
  },

  exportUrl: (id, type) => `${BASE}/scans/${encodeURIComponent(id)}/export/${type}`,

  evidencePack: (scanId, findingId) =>
    request<EvidencePack>(`/scans/${encodeURIComponent(scanId)}/findings/${encodeURIComponent(findingId)}/evidence-pack`),
}
