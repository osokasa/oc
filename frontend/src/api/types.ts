// Backend-in (app/api/routes.py, docs/API.md) qaytardığı JSON-un tipləri.
// Sahə adları backend-dəki kimidir, heç bir map yoxdur.

export type Severity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW'
export type JobStatus = 'RUNNING' | 'COMPLETED' | 'PARTIAL' | 'FAILED'
export type ScanModule = 'subdomains' | 'ports' | 'certificates' | 'lookalikes'
export type Role = 'admin' | 'analyst' | 'viewer'

export interface SessionInfo {
  username: string
  role: Role
  csrfToken: string
  /** Şərtlərin hazırkı versiyasını qəbul edibmi (admin yaradan hesablar ilk girişdə qəbul edir). */
  termsAccepted: boolean
  /** Yalnız admin: təsdiq gözləyən qeydiyyatlar. */
  pendingCount?: number
  /** Yalnız admin: admin panel bu vaxta qədər açıqdır (unix saniyə), bağlıdırsa null. */
  adminUnlockedUntil?: number | null
}

export type AccountStatus = 'active' | 'pending'

/** GET /api/v1/auth/state: login/qeydiyyat formaları üçün (hamıya açıq). */
export interface AuthState {
  csrfToken: string
  registrationOpen: boolean
  termsVersion: string
  user: Omit<SessionInfo, 'csrfToken'> | null
}

/** Fəaliyyət jurnalının bir qeydi (app/security/audit.py). Şifrə heç vaxt yazılmır. */
export interface AuditEntry {
  id: number
  at: string
  username: string
  action: string
  target: string
  detail: string
  ip: string
  outcome: 'ok' | 'failed' | 'denied'
}

export type AuditReason = 'SECURITY_INCIDENT' | 'ABUSE_SUSPECTED' | 'USER_REQUEST' | 'LEGAL_REQUEST' | 'SECURITY_REVIEW'

export interface AuditList {
  entries: AuditEntry[]
  users: string[]
  actions: string[]
  retentionDays: number
}

/** GET /api/v1/users (yalnız admin). Şifrə hash-i heç vaxt gəlmir. */
export interface UserAccount {
  username: string
  role: Role
  status: AccountStatus
  note: string
  createdAt: string
  termsAccepted: boolean
  termsAcceptedAt: string | null
}

/** GET /api/v1/admin/scans: bir sətir. Hələ işləyən scan-da saylar 0, maxRisk null olur. */
export interface AdminScan {
  id: string
  rootDomain: string
  aliases: string[]
  status: JobStatus
  dataOrigin: 'SYNTHETIC' | 'LIVE'
  startedBy: string
  createdAt: string
  completedAt: string | null
  durationSeconds: number | null
  error: { code: string; message: string } | null
  sourceProblems: number
  assets: number
  services: number
  lookalikes: number
  findings: number
  decisions: number
  maxRisk: number | null
  maxSeverity: Severity | null
  hasAiSummary: boolean
}

export interface AdminScanList {
  scans: AdminScan[]
  stats: { total: number; completed: number; partial: number; failed: number; running: number; domains: number; users: number; lastWeek: number }
}

/** POST /api/v1/admin/scans/delete: hər id üçün nə oldu. İşləyən scan silinmir. */
export interface DeleteScansResult {
  deleted: string[]
  running: string[]
  missing: string[]
}

export interface SourceRun {
  source: string
  kind: string
  status: string // OK, NO_DATA, NOT_CONFIGURED, FAILED, TIMEOUT, RATE_LIMITED
  detail?: string | null
}

export interface ScanJob {
  id: string
  rootDomain: string
  aliases: string[]
  status: JobStatus
  mode: 'PASSIVE'
  dataOrigin: 'SYNTHETIC' | 'LIVE'
  startedBy: string
  createdAt: string
  completedAt: string | null
  sourceRuns: SourceRun[]
  error: { code: string; message: string } | null
}

export interface Evidence {
  source: string
  provider: string
  observedAt: string | null
  retrievedAt: string | null
  detail: string
}

export interface RuleHit {
  ruleId: string
  points: number
  confidenceDelta: number
  reason: string
}

export interface Asset {
  id: string
  hostname: string
  assetType: 'ROOT_DOMAIN' | 'SUBDOMAIN' | 'WILDCARD' | 'THIRD_PARTY'
  ownership: 'OWNED' | 'ALIAS' | 'THIRD_PARTY'
  relationshipStatus: 'CONFIRMED' | 'LIKELY' | 'UNVERIFIED'
  relationshipEvidence: string
  confidence: string
  confidenceScore: number
  sources: string[]
  ipAddresses: string[]
  firstSeenAt: string
  lastSeenAt: string
}

export interface Service {
  id: string
  assetId: string | null
  hostname: string
  ip: string | null
  port: number
  protocol: string
  serviceName: string
  product: string | null
  context: string
  vulnerabilities: string[]
  providers: string[]
  observationConfidence: number
  attribution: 'DIRECT' | 'INDIRECT' | string
  hsts: boolean | null
  observedAt: string | null
  retrievedAt: string | null
  freshness: 'FRESH' | 'STALE' | 'UNKNOWN'
  worstCvss: number | null
  exploitedCves: string[]
  ransomwareCves: string[]
  abuseScore: number | null
}

export interface Certificate {
  id: string
  commonName: string
  dnsNames: string[]
  issuer: string
  notBefore: string
  notAfter: string
  status: 'VALID' | 'EXPIRING_SOON' | 'EXPIRED' | 'UNKNOWN'
  relation: 'OWNED' | 'OTHER'
  isNew: boolean
  providers: string[]
}

export interface Lookalike {
  id: string
  domain: string
  displayDomain: string
  matchedDomain: string
  techniques: string[]
  similarity: number
  signals: string[]
  mixedScript: boolean
  evidence: Evidence[]
  candidateStatus: 'UNVERIFIED' | 'EXISTS' | 'REPORTED'
  existsBecause: string[]
  reportedBy: string[]
  riskScore: number
  severity: Severity
  confidence: string
  confidenceScore: number
  ruleHits: RuleHit[]
}

export interface Finding {
  id: string
  title: string
  category: string
  riskScore: number
  severity: Severity
  ruleHits: RuleHit[]
  confidence: string
  confidenceScore: number
  status: string
  target: string
  assetId: string | null
  lookalikeId?: string | null
  reasons: string[]
  evidence: Evidence[]
  recommendedAction: string
  limitations: string[]
  firstSeenAt: string | null
  lastSeenAt: string | null
}

export interface Alert {
  id: string
  type: string
  severity: Severity
  title: string
  target: string
  detail: string
  entity?: { kind: string; id: string }
  detectedAt: string
}

export interface ScanResults {
  scan: ScanJob
  comparedWithScanId: string | null
  aliases: string[]
  assets: Asset[]
  services: Service[]
  certificates: Certificate[]
  lookalikes: Lookalike[]
  findings: Finding[]
  alerts: Alert[]
  notes: string[]
  /** Qərar qatı: backend oxuma zamanı hesablayır (docs/DECISION_MODEL.md). Yeni bal yaratmır. */
  decision: Decision
}

// ---------- Qərar qatı: növbə, risk indeksi, T·E·C·K, Gözətçi ----------

export type Level = 'high' | 'medium' | 'low'

export interface TeckLine {
  key: 'T' | 'E' | 'C' | 'K'
  level: Level
  text: string
  ruleId?: string | null
}

export type ChainKind = 'PHISHING' | 'EXPLOITED_CVE' | 'DATA_EXPOSURE' | 'INITIAL_ACCESS' | 'FORGOTTEN' | 'REPUTATION'

export interface Chain {
  id: string
  kind: ChainKind
  title: string
  narrative: string
  riskScore: number // aparıcı tapıntının balı, yeni rəqəm deyil
  severity: Severity
  steps: string[]
  action: string
  leadFindingId: string
  findingIds: string[]
}

export interface Decision {
  threshold: number
  riskIndex: number
  queue: string[]
  hiddenCount: number
  funnel: { assets: number; services: number; certificates: number; lookalikeNames: number; findings: number; decisions: number }
  chains: Chain[]
  teck: Record<string, TeckLine[]>
}

/** Bir tapıntının sübut paketi (SHA-256 möhürü ilə). */
export interface EvidencePack {
  finding: { id: string; target: string }
  seal: { algorithm: 'SHA-256'; value: string; covers: string }
  [key: string]: unknown
}

export interface AiSummary {
  summary: string
  model: string
  generatedAt: string
}

export interface ChatMessage {
  role: 'user' | 'assistant'
  content: string
}

/** Frontend-in istifadə etdiyi bütün backend əməliyyatları. Real və mock eyni interfeysi verir. */
export interface Api {
  session(): Promise<SessionInfo>
  authState(): Promise<AuthState>
  login(username: string, password: string): Promise<void>
  /** Hesab "pending" yaranır: admin təsdiqləyənə qədər daxil olmaq olmur. termsVersion = oxunan şərtlərin versiyası. */
  register(username: string, password: string, note: string, termsVersion: string): Promise<void>
  acceptTerms(termsVersion: string): Promise<void>
  logout(): Promise<void>
  myActivity(): Promise<AuditEntry[]>
  unlockAdmin(password: string): Promise<void>
  lockAdmin(): Promise<void>
  audit(params: { reason: AuditReason; note?: string; user?: string; action?: string; q?: string }): Promise<AuditList>
  listUsers(): Promise<UserAccount[]>
  createUser(username: string, password: string, role: Role): Promise<void>
  approveUser(username: string, role: Role): Promise<void>
  setRole(username: string, role: Role): Promise<void>
  deleteUser(username: string): Promise<void>
  adminScans(): Promise<AdminScanList>
  deleteScans(ids: string[]): Promise<DeleteScansResult>
  /** mine: yalnız bu istifadəçinin scan-ları (soldakı tarixçə). */
  listScans(options?: { mine?: boolean; limit?: number }): Promise<ScanJob[]>
  getScan(id: string): Promise<ScanJob>
  getResults(id: string): Promise<ScanResults>
  startScan(rootDomain: string, aliases: string, modules: ScanModule[]): Promise<ScanJob>
  aiSummary(id: string, language: 'en' | 'az'): Promise<AiSummary>
  chat(messages: ChatMessage[], scanId: string | null): Promise<string>
  exportUrl(id: string, type: 'json' | 'csv'): string | null
  evidencePack(scanId: string, findingId: string): Promise<EvidencePack>
  demoDomains: string[]
}

export class ApiError extends Error {
  status: number
  code: string
  constructor(status: number, code: string, message: string) {
    super(message)
    this.status = status
    this.code = code
  }
}
