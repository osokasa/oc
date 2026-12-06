// Qərar qatının UI adları (docs/DECISION_MODEL.md).
import type { ChainKind, Level, TeckLine } from '../api/types'

export const TECK_LABEL: Record<TeckLine['key'], { name: string; question: string }> = {
  T: { name: 'Təhdid', question: 'Ən ağır səbəb nədir?' },
  E: { name: 'Görünürlük', question: 'Kənardan nə qədər açıqdır?' },
  C: { name: 'Etibarlılıq', question: 'Buna nə qədər əminik?' },
  K: { name: 'Kritiklik', question: 'Biznes nəyi itirər?' },
}

export const LEVEL_LABEL: Record<Level, string> = { high: 'yüksək', medium: 'orta', low: 'aşağı' }

export const CHAIN_LABEL: Record<ChainKind, string> = {
  PHISHING: 'Fişinq',
  EXPLOITED_CVE: 'İstismar olunan CVE',
  DATA_EXPOSURE: 'Data sızması',
  INITIAL_ACCESS: 'İlkin giriş',
  FORGOTTEN: 'Unudulmuş mühit',
  REPUTATION: 'Reputasiya',
}
