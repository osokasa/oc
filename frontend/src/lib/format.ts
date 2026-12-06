import type { Severity } from '../api/types'

export const SEVERITIES: Severity[] = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']

export const SEVERITY_LABEL: Record<Severity, string> = {
  CRITICAL: 'Kritik',
  HIGH: 'Yüksək',
  MEDIUM: 'Orta',
  LOW: 'Aşağı',
}

export const SEVERITY_COLOR: Record<Severity, string> = {
  CRITICAL: '#e5484d',
  HIGH: '#f2a03d', // brend narıncısından (#DB5227) açıq və sarıya yaxın: düymə ilə qarışmasın
  MEDIUM: '#e9c046',
  LOW: '#76828E', // palitradakı slate: aşağı risk sakit görünsün
}

// Backend kodlarının oxunaqlı adları (app/web/view_helpers.py LABELS ilə eyni məna)
const LABELS: Record<string, string> = {
  ROOT_DOMAIN: 'Kök domen', SUBDOMAIN: 'Subdomen', WILDCARD: 'Wildcard', THIRD_PARTY: 'Üçüncü tərəf',
  OWNED: 'Bizim', ALIAS: 'Təsdiqli alias', CONFIRMED: 'Təsdiqlənib', LIKELY: 'Ehtimal', UNVERIFIED: 'Yoxlanmayıb',
  FRESH: 'Təzə', STALE: 'Köhnə', UNKNOWN: 'Vaxt bilinmir', DIRECT: 'Hosta bağlı', INDIRECT: 'Ortaq IP (CDN?)',
  EXISTS: 'Mövcuddur', REPORTED: 'Feed-lərdə var', VALID: 'Etibarlı', EXPIRING_SOON: 'Bitir',
  EXPIRED: 'Bitib', OTHER: 'Bizim deyil', OK: 'OK', NO_DATA: 'Data yoxdur', NOT_CONFIGURED: 'Qoşulmayıb',
  FAILED: 'Xəta', TIMEOUT: 'Timeout', RATE_LIMITED: 'Limit', OPEN: 'Açıq', NEEDS_REVIEW: 'Yoxlanmalı',
  EXPOSED_SERVICE: 'Açıq servis', LOOKALIKE_DOMAIN: 'Lookalike domen', DOMAIN_REPUTATION: 'Domen reputasiyası',
  remote_access: 'Uzaq giriş', file_sharing: 'Fayl paylaşımı', database: 'Verilənlər bazası',
  medical_imaging: 'Tibbi görüntü', management_interface: 'İdarəetmə paneli', web: 'Web', mail: 'Mail', other: 'Digər',
  RUNNING: 'Gedir', COMPLETED: 'Bitdi', PARTIAL: 'Qismən', SYNTHETIC: 'Demo', LIVE: 'Canlı',
  NEW_ASSET: 'Yeni asset', REMOVED_ASSET: 'Asset itdi', NEW_SERVICE: 'Yeni servis', REMOVED_SERVICE: 'Servis itdi',
  CHANGED_SERVICE: 'Servis dəyişdi', NEW_CERTIFICATE: 'Yeni sertifikat', RISK_INCREASED: 'Risk artdı',
  LOOKALIKE_EVIDENCE: 'Lookalike sübutu', SECURITY_HEADER: 'Təhlükəsizlik header-i',
}

export const label = (code: string | null | undefined) => (code ? LABELS[code] ?? code : '—')

export type Tone = 'ok' | 'warn' | 'danger' | 'muted' | 'accent' | 'cyan'

const TONES: Record<string, Tone> = {
  OK: 'ok', VALID: 'ok', FRESH: 'ok', CONFIRMED: 'ok', COMPLETED: 'ok',
  EXPIRING_SOON: 'warn', STALE: 'warn', RATE_LIMITED: 'warn', EXISTS: 'warn', LIKELY: 'cyan', PARTIAL: 'warn',
  NEEDS_REVIEW: 'warn', RUNNING: 'cyan',
  EXPIRED: 'danger', FAILED: 'danger', TIMEOUT: 'danger', REPORTED: 'danger', OPEN: 'danger',
}
export const tone = (code: string) => TONES[code] ?? 'muted'

export function shortTime(iso: string | null | undefined): string {
  if (!iso) return 'Bilinmir'
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return 'Bilinmir'
  return d.toLocaleString('az-AZ', { year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit' })
}

export function shortDate(iso: string | null | undefined): string {
  if (!iso) return '—'
  const d = new Date(iso)
  return Number.isNaN(d.getTime()) ? '—' : d.toLocaleDateString('az-AZ', { day: '2-digit', month: 'short' })
}

export function daysUntil(iso: string): number | null {
  const d = new Date(iso).getTime()
  return Number.isNaN(d) ? null : Math.round((d - Date.now()) / 86_400_000)
}

export function bySeverity<T extends { severity: Severity }>(items: T[]): Record<Severity, number> {
  const out: Record<Severity, number> = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 }
  for (const item of items) out[item.severity] += 1
  return out
}

export function scoreSeverity(score: number): Severity {
  if (score >= 85) return 'CRITICAL'
  if (score >= 70) return 'HIGH'
  if (score >= 40) return 'MEDIUM'
  return 'LOW'
}

export function countBy<T>(items: T[], key: (item: T) => string): { name: string; value: number }[] {
  const map = new Map<string, number>()
  for (const item of items) map.set(key(item), (map.get(key(item)) ?? 0) + 1)
  return [...map.entries()].map(([name, value]) => ({ name, value })).sort((a, b) => b.value - a.value)
}

export function matches(query: string, ...values: unknown[]): boolean {
  const q = query.trim().toLowerCase()
  if (!q) return true
  return values.some((v) => String(Array.isArray(v) ? v.join(' ') : v ?? '').toLowerCase().includes(q))
}
