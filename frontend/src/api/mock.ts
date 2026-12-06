// Mock data rejimi: backend olmadan işləyir. Data backend-in özünün demo scan-larından götürülüb
// (demo_data/*.json -> real scan -> src/mock/fixtures.json), yəni format real API ilə eynidir.
import { ApiError } from './types'
import type { Api, EvidencePack, ScanJob, ScanResults } from './types'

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

async function all(): Promise<ScanResults[]> {
  const base = await load()
  return [...runtime, ...base].sort((a, b) => b.scan.createdAt.localeCompare(a.scan.createdAt))
}

const pending = new Map<string, number>() // scanId -> bitmə vaxtı

function jobOf(r: ScanResults): ScanJob {
  const done = (pending.get(r.scan.id) ?? 0) <= Date.now()
  return done ? r.scan : { ...r.scan, status: 'RUNNING', completedAt: null }
}

export const mockApi: Api = {
  demoDomains: ['northstar.example', 'lumorabank.test', 'selviaclinic.test', 'zirvon.test'],

  async session() {
    return { username: 'demo', role: 'admin', csrfToken: 'mock' }
  },
  async login() {},
  async logout() {},

  async listScans() {
    await wait(150)
    return (await all()).map(jobOf)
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
    copy.scan = { ...copy.scan, id, createdAt: now, completedAt: now, startedBy: 'demo' }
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
