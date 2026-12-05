import { useState } from 'react'
import type { FormEvent } from 'react'
import { useNavigate } from 'react-router-dom'
import { Check, Search } from 'lucide-react'
import type { ScanModule } from '../api/types'
import { useApp } from '../context/AppContext'
import { Spinner } from './ui'

const MODULES: { key: ScanModule; label: string }[] = [
  { key: 'subdomains', label: 'Subdomain' },
  { key: 'ports', label: 'Açıq portlar' },
  { key: 'certificates', label: 'Sertifikat' },
  { key: 'lookalikes', label: 'Lookalike domenlər' },
]

export default function ScanBox({ compact = false, initialDomain = '' }: { compact?: boolean; initialDomain?: string }) {
  const { api, user } = useApp()
  const navigate = useNavigate()
  const [domain, setDomain] = useState(initialDomain)
  const [aliases, setAliases] = useState('')
  const [showAliases, setShowAliases] = useState(false)
  const [modules, setModules] = useState<ScanModule[]>(MODULES.map((m) => m.key))
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const canWrite = user?.role === 'admin' || user?.role === 'analyst'

  async function start(target: string) {
    if (!target.trim() || busy) return
    setBusy(true)
    setError(null)
    try {
      const job = await api.startScan(target.trim(), aliases, modules)
      navigate(`/scan/${job.id}`)
    } catch (e) {
      setError((e as Error).message)
    } finally {
      setBusy(false)
    }
  }

  function onSubmit(e: FormEvent) {
    e.preventDefault()
    void start(domain)
  }

  const toggle = (key: ScanModule) =>
    setModules((m) => (m.includes(key) ? (m.length > 1 ? m.filter((x) => x !== key) : m) : [...m, key]))

  return (
    <div className={`hero ${compact ? 'hero--compact' : ''}`}>
      {!compact && (
        <>
          <h2 className="hero__title">Şirkətinizi <em>hücumçunun gözü</em> ilə görün</h2>
          <p className="hero__sub">Domeni yazın: subdomenlər, açıq servislər, sertifikatlar və saxta (lookalike) domenlər yalnız açıq mənbələrdən toplanır. Şirkətin serverlərinə heç bir paket göndərilmir.</p>
        </>
      )}
      <form className="scanbox" onSubmit={onSubmit}>
        <div className="scanbox__bar">
          <input value={domain} onChange={(e) => setDomain(e.target.value)} placeholder="example.az" maxLength={253}
            aria-label="Kök domen" autoComplete="off" spellCheck={false} disabled={!canWrite} />
          <button className="scanbox__go" type="submit" disabled={busy || !domain.trim() || !canWrite} aria-label="Scan et">
            {busy ? <Spinner size={20} /> : <Search size={21} strokeWidth={2.4} />}
          </button>
        </div>

        <div className="scanbox__modules" role="group" aria-label="Modullar">
          {MODULES.map((m) => (
            <label className="check" key={m.key}>
              <input type="checkbox" checked={modules.includes(m.key)} onChange={() => toggle(m.key)} />
              <span className="check__box">{modules.includes(m.key) && <Check size={14} strokeWidth={3} />}</span>
              <span>{m.label}</span>
            </label>
          ))}
        </div>

        {showAliases && (
          <input className="input" style={{ width: '100%', marginTop: 14 }} value={aliases} onChange={(e) => setAliases(e.target.value)}
            placeholder="Şirkətin digər rəsmi domenləri, vergüllə: example-pay.com, example.com" maxLength={600} aria-label="Alias domenlər" />
        )}

        {canWrite && (
          <div className="scanbox__extra">
            <button type="button" className="link-btn" onClick={() => setShowAliases(!showAliases)}>
              {showAliases ? '− alias domenləri gizlət' : '+ digər rəsmi domenlər'}
            </button>
            <span className="faint small">Demo:</span>
            {api.demoDomains.map((d) => (
              <button type="button" key={d} className="demo-chip" onClick={() => { setDomain(d); void start(d) }} disabled={busy}>{d}</button>
            ))}
          </div>
        )}
        {!canWrite && user && <p className="form-error" style={{ color: 'var(--text-2)' }}>Rolunuz <b>viewer</b>-dir: nəticələrə baxa bilərsiniz, scan başlada bilməzsiniz.</p>}
        {error && <p className="form-error" role="alert">{error}</p>}
      </form>
    </div>
  )
}
