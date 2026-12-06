// Mock data rejimi: backend olmadan işləyir. Data backend-in özünün demo scan-larından götürülüb
// (demo_data/*.json -> real scan -> src/mock/fixtures.json), yəni format real API ilə eynidir.
import { normalizeName, passwordChecks, USERNAME_RE } from '../lib/auth'
import { TERMS_VERSION } from '../lib/terms'
import { ApiError } from './types'
import type { AdminScan, Api, AuditEntry, EvidencePack, Role, ScanJob, ScanResults, SessionInfo, UserAccount } from './types'

let fixtures: ScanResults[] | null = null
const runtime: ScanResults[] = [] // mock rejimdə "başladılan" scan-lar

async function load(): Promise<ScanResults[]> {
  if (!fixtures) {
    const mod = await import('../mock/fixtures.json')
    fixtures = mod.default as unknown as ScanResults[]
  }
  return fixtures
}

const wait = (ms: number) => new Promise((r) => setTimeout(r, ms))

const removed = new Set<string>() // admin panelində silinən scan-lar

async function all(): Promise<ScanResults[]> {
  const base = await load()
  return [...runtime, ...base].filter((r) => !removed.has(r.scan.id)).sort((a, b) => b.scan.createdAt.localeCompare(a.scan.createdAt))
}

/** Backend-dəki app/api/admin_api.py -> summary ilə eyni sahələr. */
function adminRow(r: ScanResults, running: boolean): AdminScan {
  const worst = running ? undefined : r.findings.reduce<ScanResults['findings'][number] | undefined>((w, f) => (!w || f.riskScore > w.riskScore ? f : w), undefined)
  const seconds = r.scan.completedAt ? Math.round((Date.parse(r.scan.completedAt) - Date.parse(r.scan.createdAt)) / 1000) : null
  return {
    id: r.scan.id, rootDomain: r.scan.rootDomain, aliases: r.scan.aliases, status: running ? 'RUNNING' : r.scan.status,
    dataOrigin: r.scan.dataOrigin, startedBy: r.scan.startedBy, createdAt: r.scan.createdAt,
    completedAt: running ? null : r.scan.completedAt, durationSeconds: running ? null : seconds, error: r.scan.error,
    sourceProblems: r.scan.sourceRuns.filter((s) => ['FAILED', 'TIMEOUT', 'RATE_LIMITED'].includes(s.status)).length,
    assets: running ? 0 : r.assets.length, services: running ? 0 : r.services.length, lookalikes: running ? 0 : r.lookalikes.length,
    findings: running ? 0 : r.findings.length, decisions: running ? 0 : r.findings.filter((f) => f.riskScore >= 40).length,
    maxRisk: worst?.riskScore ?? null, maxSeverity: worst?.severity ?? null, hasAiSummary: false,
  }
}

const pending = new Map<string, number>() // scanId -> bitmə vaxtı

function jobOf(r: ScanResults): ScanJob {
  const done = (pending.get(r.scan.id) ?? 0) <= Date.now()
  return done ? r.scan : { ...r.scan, status: 'RUNNING', completedAt: null }
}

// Mock hesablar yaddaşda saxlanır (səhifə yenilənəndə sıfırlanır). Backend-in qaydaları ilə eyni davranır:
// qeydiyyat "pending" hesab yaradır, admin təsdiqləyənə qədər həmin hesabla daxil olmaq olmur.
interface MockAccount extends UserAccount { password: string }
const accounts: MockAccount[] = [
  { username: 'demo', role: 'admin', status: 'active', note: '', createdAt: '2026-12-01T09:00:00Z', password: '', termsAccepted: true, termsAcceptedAt: '2026-12-01T09:00:00Z' },
  { username: 'aysel', role: 'analyst', status: 'active', note: '', createdAt: '2026-12-02T10:30:00Z', password: '', termsAccepted: false, termsAcceptedAt: null },
  { username: 'nihad.soc', role: 'viewer', status: 'pending', note: 'SOC komandası. Nəticələrə baxmaq üçün giriş istəyirəm.', createdAt: '2026-12-05T14:12:00Z', password: '', termsAccepted: true, termsAcceptedAt: '2026-12-05T14:12:00Z' },
]
let current: SessionInfo | null = { username: 'demo', role: 'admin', csrfToken: 'mock', termsAccepted: true }
let adminUntil = 0

// Mock fəaliyyət jurnalı (yaddaşda). Real backend-dəki kimi: şifrə yox, uğursuz girişdə ad yox.
const log: AuditEntry[] = []
function record(action: string, username: string, target = '', detail = '', outcome: AuditEntry['outcome'] = 'ok') {
  log.unshift({ id: log.length + 1, at: new Date().toISOString().replace(/\.\d+Z$/, 'Z'), username, action, target, detail, ip: '127.0.0.1', outcome })
}
record('LOGIN_OK', 'aysel'); record('SCAN_STARTED', 'aysel', 'northstar.example'); record('LOGIN_FAILED', '', '', '', 'failed')
record('REGISTER', 'nihad.soc', '', `terms ${TERMS_VERSION}`); record('LOGIN_OK', 'demo')

function sessionOf(username: string, role: Role): SessionInfo {
  const account = accounts.find((a) => a.username === username)
  const info: SessionInfo = { username, role, csrfToken: 'mock', termsAccepted: account?.termsAccepted ?? true }
  if (role === 'admin') {
    info.pendingCount = accounts.filter((a) => a.status === 'pending').length
    info.adminUnlockedUntil = adminUntil > Date.now() / 1000 ? adminUntil : null
  }
  return info
}

function requireUnlocked() {
  requireAdmin()
  if (adminUntil <= Date.now() / 1000) {
    window.dispatchEvent(new Event('omicron:admin-locked'))
    fail(403, 'ADMIN_LOCKED', 'Admin paneli üçün şifrənizi yenidən yazın.')
  }
}

const fail = (status: number, code: string, message: string): never => { throw new ApiError(status, code, message) }
const stamp = () => new Date().toISOString().replace(/\.\d+Z$/, 'Z')
const find = (name: string) => accounts.find((a) => a.username === normalizeName(name))
const admins = () => accounts.filter((a) => a.status === 'active' && a.role === 'admin').length

function requireAdmin() {
  if (!current) fail(401, 'LOGIN_REQUIRED', 'Daxil olun.')
  if (current?.role !== 'admin') fail(403, 'FORBIDDEN', 'Bu əməliyyat yalnız admin üçündür.')
}

function newAccount(username: string, password: string, role: Role, status: MockAccount['status'], note = '', terms = false) {
  const name = normalizeName(username)
  if (!USERNAME_RE.test(name)) fail(400, 'INVALID_USER', 'İstifadəçi adı: 3–32 simvol; kiçik hərf, rəqəm, nöqtə, tire və ya alt xətt.')
  if (!passwordChecks(password).every((c) => c.ok)) fail(400, 'INVALID_USER', 'Şifrə qaydalara uyğun deyil.')
  if (find(name)) fail(400, 'INVALID_USER', 'Bu istifadəçi adı artıq tutulub.')
  accounts.push({ username: name, role, status, note: note.trim().slice(0, 200), createdAt: stamp(), password, termsAccepted: terms, termsAcceptedAt: terms ? stamp() : null })
}

export const mockApi: Api = {
  demoDomains: ['northstar.example', 'lumorabank.test', 'selviaclinic.test', 'zirvon.test'],

  async session() {
    if (!current) fail(401, 'LOGIN_REQUIRED', 'Daxil olun.')
    current = sessionOf(current!.username, current!.role)
    return current
  },

  async authState() {
    return { csrfToken: 'mock', registrationOpen: true, termsVersion: TERMS_VERSION, user: current ? sessionOf(current.username, current.role) : null }
  },

  /** Mock: tanınmayan ad + istənilən şifrə = admin kimi daxil ol (backend-siz demo üçün). */
  async login(username, password) {
    await wait(300)
    const account = find(username)
    if (account?.status === 'pending') {
      // Nümunə hesabın şifrəsi yoxdur: mock-da təsdiq gözləyən hesab hər şifrə ilə "gözləyir" cavabı alır
      if (!account.password || account.password === password) fail(403, 'ACCOUNT_PENDING', 'Hesabınız hələ admin təsdiqini gözləyir. Təsdiqdən sonra daxil ola bilərsiniz.')
      record('LOGIN_FAILED', '', '', '', 'failed')
      fail(401, 'BAD_LOGIN', 'İstifadəçi adı və ya şifrə səhvdir.')
    }
    const name = account?.username ?? (normalizeName(username) || 'demo')
    adminUntil = 0
    current = sessionOf(name, account?.role ?? 'admin')
    record('LOGIN_OK', name)
  },

  async register(username, password, note, termsVersion) {
    await wait(400)
    if (termsVersion !== TERMS_VERSION) fail(400, 'TERMS_REQUIRED', 'Şərtləri qəbul edin.')
    newAccount(username, password, 'viewer', 'pending', note, true)
    record('REGISTER', normalizeName(username), '', `terms ${termsVersion}`)
  },

  async acceptTerms(termsVersion) {
    const account = accounts.find((a) => a.username === current?.username)
    if (account) Object.assign(account, { termsAccepted: true, termsAcceptedAt: stamp() })
    if (current) current = { ...current, termsAccepted: true }
    record('TERMS_ACCEPTED', current?.username ?? '', '', `terms ${termsVersion}`)
  },

  async logout() {
    if (current) record('LOGOUT', current.username)
    current = null
    adminUntil = 0
  },

  async myActivity() {
    return log.filter((e) => e.username === current?.username).slice(0, 100)
  },

  async unlockAdmin(password) {
    requireAdmin()
    await wait(250)
    if (!password) fail(401, 'BAD_PASSWORD', 'Şifrə səhvdir.')
    adminUntil = Date.now() / 1000 + 15 * 60
    record('ADMIN_UNLOCK', current!.username, '', '15 min')
  },

  async lockAdmin() {
    adminUntil = 0
  },

  async audit({ reason, note, user, action, q }) {
    requireUnlocked()
    await wait(200)
    if (!log.some((e) => e.action === 'AUDIT_VIEWED' && e.username === current?.username && e.detail.startsWith(reason))) {
      record('AUDIT_VIEWED', current!.username, '', `${reason} ${note ?? ''}`.trim())
    }
    const text = (q ?? '').toLowerCase()
    return {
      entries: log.filter((e) => (!user || e.username === user) && (!action || e.action === action)
        && (!text || `${e.target} ${e.detail} ${e.ip}`.toLowerCase().includes(text))),
      users: [...new Set(log.map((e) => e.username).filter(Boolean))].sort(),
      actions: [...new Set(log.map((e) => e.action))].sort(),
      retentionDays: 90,
    }
  },

  async listUsers() {
    requireUnlocked()
    await wait(150)
    return [...accounts]
      .sort((a, b) => Number(b.status === 'pending') - Number(a.status === 'pending') || a.username.localeCompare(b.username))
      .map(({ password: _password, ...rest }) => rest)
  },

  async createUser(username, password, role) {
    requireUnlocked()
    newAccount(username, password, role, 'active')
  },

  async approveUser(username, role) {
    requireUnlocked()
    const account = find(username) ?? fail(404, 'NOT_FOUND', 'Belə istifadəçi yoxdur.')
    if (account.status !== 'pending') fail(400, 'INVALID_CHANGE', 'Bu hesab artıq təsdiqlənib.')
    Object.assign(account, { status: 'active', role })
    record('USER_APPROVED', current!.username, account.username, `role ${role}`)
  },

  async setRole(username, role) {
    requireUnlocked()
    const account = find(username) ?? fail(404, 'NOT_FOUND', 'Belə istifadəçi yoxdur.')
    if (account.role === 'admin' && role !== 'admin' && admins() <= 1) fail(400, 'INVALID_CHANGE', 'Ən az bir admin qalmalıdır.')
    if (account.username === current?.username && role !== 'admin') fail(400, 'INVALID_CHANGE', 'Öz admin rolunuzu götürə bilməzsiniz.')
    record('ROLE_CHANGED', current!.username, account.username, `${account.role} -> ${role}`)
    account.role = role
  },

  async adminScans() {
    requireUnlocked()
    await wait(200)
    const scans = (await all()).map((r) => adminRow(r, (pending.get(r.scan.id) ?? 0) > Date.now()))
    const count = (status: string) => scans.filter((x) => x.status === status).length
    const weekAgo = Date.now() - 7 * 864e5
    return {
      scans,
      stats: {
        total: scans.length, completed: count('COMPLETED'), partial: count('PARTIAL'), failed: count('FAILED'), running: count('RUNNING'),
        domains: new Set(scans.map((x) => x.rootDomain)).size, users: new Set(scans.map((x) => x.startedBy)).size,
        lastWeek: scans.filter((x) => Date.parse(x.createdAt) > weekAgo).length,
      },
    }
  },

  async deleteScans(ids) {
    requireUnlocked()
    const known = new Set((await all()).map((r) => r.scan.id))
    const result = { deleted: [] as string[], running: [] as string[], missing: [] as string[] }
    for (const id of new Set(ids)) {
      if (!known.has(id)) result.missing.push(id)
      else if ((pending.get(id) ?? 0) > Date.now()) result.running.push(id)
      else { removed.add(id); result.deleted.push(id); record('SCAN_DELETED', current!.username, id) }
    }
    return result
  },

  async deleteUser(username) {
    requireUnlocked()
    const account = find(username) ?? fail(404, 'NOT_FOUND', 'Belə istifadəçi yoxdur.')
    if (account.username === current?.username) fail(400, 'INVALID_CHANGE', 'Öz hesabınızı silə bilməzsiniz.')
    accounts.splice(accounts.indexOf(account), 1)
    record(account.status === 'pending' ? 'REQUEST_REJECTED' : 'USER_DELETED', current!.username, account.username)
  },

  async listScans(options = {}) {
    await wait(150)
    const jobs = (await all()).map(jobOf)
    return (options.mine ? jobs.filter((j) => j.startedBy === current?.username) : jobs).slice(0, options.limit ?? 20)
  },

  async getScan(id) {
    const found = (await all()).find((r) => r.scan.id === id)
    if (!found) throw new ApiError(404, 'NOT_FOUND', 'Scan tapılmadı.')
    return jobOf(found)
  },

  async getResults(id) {
    await wait(200)
    const found = (await all()).find((r) => r.scan.id === id)
    if (!found || (pending.get(id) ?? 0) > Date.now()) throw new ApiError(404, 'NOT_FOUND', 'Bu scan-ın hələ nəticəsi yoxdur.')
    return found
  },

  async startScan(rootDomain) {
    const domain = rootDomain.trim().toLowerCase()
    const base = await load()
    const template = base.filter((r) => r.scan.rootDomain === domain).at(-1) ?? base[0]
    const id = 'scan-mock' + Math.random().toString(16).slice(2, 8)
    const now = new Date().toISOString().replace(/\.\d+Z$/, 'Z')
    const copy: ScanResults = JSON.parse(JSON.stringify(template))
    copy.scan = { ...copy.scan, id, createdAt: now, completedAt: now, startedBy: current?.username ?? 'demo' }
    record('SCAN_STARTED', current?.username ?? 'demo', domain, id)
    if (domain !== template.scan.rootDomain) copy.scan.rootDomain = domain
    runtime.unshift(copy)
    pending.set(id, Date.now() + 2500)
    return jobOf(copy)
  },

  async aiSummary(_id, language) {
    await wait(900)
    const text =
      language === 'az'
        ? 'Mock rejim: bu yerdə backend-in Groq əsaslı fəaliyyət planı görünəcək. Real cavab üçün "mock data" rejimini söndürün və .env faylına GROQ_API_KEY əlavə edin.'
        : 'Mock mode: the Groq action plan from the backend appears here. Turn off "mock data" and set GROQ_API_KEY in .env for a real answer.'
    return { summary: text, model: 'mock', generatedAt: new Date().toISOString() }
  },

  async chat(messages) {
    await wait(700)
    const last = messages.at(-1)?.content ?? ''
    return `Mock cavab. Rüfətin chat bot-u qoşulanda burada real cavab olacaq.\n\nSualınız: “${last.slice(0, 120)}”`
  },

  exportUrl: () => null,

  /** Backend-dəki app/core/decision.py -> evidence_pack ilə eyni quruluş və eyni möhür qaydası. */
  async evidencePack(scanId, findingId) {
    const r = (await all()).find((x) => x.scan.id === scanId)
    const f = r?.findings.find((x) => x.id === findingId)
    if (!r || !f) throw new ApiError(404, 'NOT_FOUND', 'Finding not found.')
    const pick = <T extends object>(obj: T | undefined, keys: string[]) =>
      obj ? Object.fromEntries(keys.map((k) => [k, (obj as Record<string, unknown>)[k] ?? null])) : null
    const like = r.lookalikes.find((l) => l.id === f.lookalikeId)
    const [host, port] = [f.target.slice(0, f.target.lastIndexOf(':')), f.target.slice(f.target.lastIndexOf(':') + 1)]
    const svc = f.category === 'EXPOSED_SERVICE' ? r.services.find((s) => s.hostname === host && String(s.port) === port) : undefined
    const content = {
      product: 'Omicron', kind: 'evidence-pack', version: 1,
      generatedAt: new Date().toISOString().replace(/\.\d+Z$/, 'Z'),
      scan: pick(r.scan, ['id', 'rootDomain', 'mode', 'dataOrigin', 'createdAt', 'completedAt']),
      finding: pick(f, ['id', 'title', 'category', 'riskScore', 'severity', 'confidence', 'confidenceScore', 'status', 'target',
        'ruleHits', 'reasons', 'evidence', 'recommendedAction', 'limitations', 'firstSeenAt', 'lastSeenAt']),
      teck: r.decision.teck[f.id] ?? [],
      attackPaths: r.decision.chains.filter((c) => c.findingIds.includes(f.id)).map((c) => c.title),
      lookalike: pick(like, ['domain', 'displayDomain', 'matchedDomain', 'techniques', 'similarity', 'signals', 'mixedScript',
        'candidateStatus', 'existsBecause', 'reportedBy', 'evidence']),
      service: pick(svc, ['hostname', 'ip', 'port', 'protocol', 'serviceName', 'product', 'context', 'vulnerabilities',
        'exploitedCves', 'providers', 'observedAt', 'retrievedAt']),
    }
    const bytes = new TextEncoder().encode(canonicalJson(content))
    const digest = await crypto.subtle.digest('SHA-256', bytes)
    const value = [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, '0')).join('')
    return { ...content, seal: { algorithm: 'SHA-256', value, covers: "every field except 'seal', as JSON with sorted keys, no spaces, UTF-8" } } as unknown as EvidencePack
  },
}

/** Açarları sıralanmış, boşluqsuz JSON (Python: json.dumps(sort_keys=True, separators=(",", ":"), ensure_ascii=False)). */
function canonicalJson(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`
  if (value && typeof value === 'object') {
    const obj = value as Record<string, unknown>
    return `{${Object.keys(obj).sort().map((k) => `${JSON.stringify(k)}:${canonicalJson(obj[k])}`).join(',')}}`
  }
  return JSON.stringify(value ?? null)
}
