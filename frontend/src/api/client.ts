// Real backend client. Brauzer session cookie-ni özü göndərir (credentials: 'include').
// Dev rejimdə Vite /api və /scans/*/export sorğularını backend-ə proxy edir (vite.config.ts),
// ona görə hər şey eyni origin-dən gəlir və cookie problemi olmur.
import { azMessage } from '../lib/auth'
import { ApiError } from './types'
import type {
  AdminScanList, AiSummary, Api, AuditEntry, AuditList, AuthState, ChatMessage, DeleteScansResult, EvidencePack, ScanJob,
  ScanResults, SessionInfo, UserAccount,
} from './types'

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
    // Vite proxy backend-ə çata bilməyəndə 502/503/504 qaytarır, amma bizim JSON formamızda yox
    if (!err.code && response.status >= 502 && response.status <= 504) {
      throw new ApiError(0, 'BACKEND_DOWN', 'Backend-ə qoşulmaq olmadı. Backend işləyir? (python run.py)')
    }
    const code = err.code ?? `HTTP_${response.status}`
    // Admin panelin kilidi vaxt bitəndə bağlanıb: AppContext sessiyanı yeniləyir və kilid ekranı çıxır
    if (code === 'ADMIN_LOCKED') window.dispatchEvent(new Event('omicron:admin-locked'))
    throw new ApiError(response.status, code, azMessage(code, err.message ?? `Server HTTP ${response.status} qaytardı.`))
  }
  return body as T
}

const post = (body?: unknown, method = 'POST'): RequestInit => ({ method, body: body === undefined ? undefined : JSON.stringify(body) })
const user = (name: string) => `/users/${encodeURIComponent(name)}`

export const realApi: Api = {
  demoDomains: ['northstar.example', 'lumorabank.test', 'selviaclinic.test', 'zirvon.test'],

  async session() {
    const info = await request<SessionInfo>('/session')
    csrfToken = info.csrfToken
    return info
  },

  async authState() {
    const state = await request<AuthState>('/auth/state')
    csrfToken = state.csrfToken
    return state
  },

  // Login yeni session açır, ona görə cavabdakı yeni CSRF token-i saxlayırıq.
  async login(username, password) {
    await realApi.authState() // təzə CSRF token (köhnə tab-da token köhnəlmiş ola bilər)
    const data = await request<{ csrfToken: string }>('/auth/login', post({ username, password }))
    csrfToken = data.csrfToken
  },

  async register(username, password, note, termsVersion) {
    await realApi.authState()
    await request('/auth/register', post({ username, password, note, acceptTerms: true, termsVersion }))
  },

  acceptTerms: async (termsVersion) => { await request('/auth/accept-terms', post({ termsVersion })) },
  myActivity: () => request<AuditEntry[]>('/me/activity'),
  unlockAdmin: async (password) => { await request('/admin/unlock', post({ password })) },
  lockAdmin: async () => { await request('/admin/lock', post()) },
  audit: (params) => {
    const query = new URLSearchParams(Object.entries(params).filter(([, v]) => v) as [string, string][])
    return request<AuditList>(`/admin/audit?${query}`)
  },

  async logout() {
    await request('/auth/logout', post()).catch(() => undefined)
    csrfToken = ''
  },

  listUsers: () => request<UserAccount[]>('/users'),
  createUser: async (username, password, role) => { await request('/users', post({ username, password, role })) },
  approveUser: async (username, role) => { await request(`${user(username)}/approve`, post({ role })) },
  setRole: async (username, role) => { await request(user(username), post({ role }, 'PATCH')) },
  deleteUser: async (username) => { await request(user(username), post(undefined, 'DELETE')) },
  adminScans: () => request<AdminScanList>('/admin/scans'),
  deleteScans: (ids) => request<DeleteScansResult>('/admin/scans/delete', post({ ids })),

  listScans: (options = {}) => request<ScanJob[]>(`/scans?mine=${options.mine ? 'true' : 'false'}&limit=${options.limit ?? 20}`),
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
