// Fəaliyyət jurnalı: hadisə adları və baxış səbəbləri (backend: app/security/audit.py).
import type { AuditEntry, AuditReason } from '../api/types'
import type { Tone } from './format'

export const ACTION_LABEL: Record<string, string> = {
  LOGIN_OK: 'Giriş',
  LOGIN_FAILED: 'Uğursuz giriş',
  LOGIN_BLOCKED: 'Bloklanmış giriş',
  LOGIN_PENDING: 'Təsdiqsiz hesabla giriş',
  LOGOUT: 'Çıxış',
  REGISTER: 'Qeydiyyat',
  TERMS_ACCEPTED: 'Şərtlər qəbul edildi',
  USER_CREATED: 'Hesab yaradıldı',
  USER_APPROVED: 'Hesab təsdiqləndi',
  REQUEST_REJECTED: 'Sorğu rədd edildi',
  ROLE_CHANGED: 'Rol dəyişdi',
  USER_DELETED: 'Hesab silindi',
  SCAN_STARTED: 'Scan başladı',
  SCAN_REFUSED: 'Scan rədd edildi',
  SCAN_DELETED: 'Scan silindi',
  EXPORT: 'Export',
  EVIDENCE_PACK: 'Sübut paketi',
  AI_SUMMARY: 'AI planı',
  ADMIN_UNLOCK: 'Admin panel açılışı',
  ACCESS_DENIED: 'İcazəsiz cəhd',
  AUDIT_VIEWED: 'Jurnala baxış',
}

export const actionLabel = (action: string) => ACTION_LABEL[action] ?? action

export const OUTCOME: Record<AuditEntry['outcome'], { text: string; tone: Tone }> = {
  ok: { text: 'uğurlu', tone: 'ok' },
  failed: { text: 'uğursuz', tone: 'danger' },
  denied: { text: 'rədd edildi', tone: 'warn' },
}

/** "SECURITY_REVIEW INC-14" kimi təfərrüatda səbəb kodunu Azərbaycanca adı ilə əvəz edir. */
export function detailText(entry: AuditEntry) {
  if (entry.action !== 'AUDIT_VIEWED') return entry.detail
  const [code, ...rest] = entry.detail.split(' ')
  const reason = REASONS.find((r) => r.value === code)
  return reason ? [reason.label, ...rest].join(' · ') : entry.detail
}

export const REASONS: { value: AuditReason; label: string; hint: string }[] = [
  { value: 'SECURITY_INCIDENT', label: 'Təhlükəsizlik hadisəsi', hint: 'şübhəli giriş, oğurlanmış hesab, sızma' },
  { value: 'ABUSE_SUSPECTED', label: 'Sui-istifadə şübhəsi', hint: 'icazəsiz domen scan-ı, qəribə fəaliyyət' },
  { value: 'USER_REQUEST', label: 'İstifadəçinin müraciəti', hint: 'istifadəçi öz fəaliyyəti barədə soruşub' },
  { value: 'LEGAL_REQUEST', label: 'Qanuni tələb', hint: 'rəsmi sorğu' },
  { value: 'SECURITY_REVIEW', label: 'Planlı təhlükəsizlik yoxlaması', hint: 'dövri audit, məsələn ayda bir' },
]
