import { useMemo, useState } from 'react'
import { Award, Copy, Fingerprint, Minus, Plus, RefreshCw, Server, ShieldAlert, TrendingUp } from 'lucide-react'
import type { Alert } from '../api/types'
import { Empty, Notice, Panel, SearchInput, Sev } from '../components/ui'
import { useResults } from '../context/ScanContext'
import { countBy, label, matches, SEVERITY_COLOR, shortTime } from '../lib/format'

const ICONS: Record<string, typeof Plus> = {
  NEW_ASSET: Fingerprint, REMOVED_ASSET: Minus, NEW_SERVICE: Server, REMOVED_SERVICE: Minus, CHANGED_SERVICE: RefreshCw,
  NEW_CERTIFICATE: Award, RISK_INCREASED: TrendingUp, LOOKALIKE_EVIDENCE: Copy, SECURITY_HEADER: ShieldAlert,
}

export default function Changes() {
  const r = useResults()
  const [q, setQ] = useState('')
  const [type, setType] = useState('all')
  const types = countBy(r.alerts, (a) => a.type)
  const rows = useMemo(() => r.alerts.filter((a) => (type === 'all' || a.type === type) && matches(q, a.type, a.title, a.target, a.detail)), [r.alerts, q, type])

  return (
    <>
      <div className="page-head">
        <div><h2>Dəyişikliklər</h2><p>{r.scan.rootDomain} domeninin əvvəlki scan-ı ilə müqayisə. Mənbə cavab verməyibsə, itən şeylər "silinib" yox, "təsdiqlənməyib" sayılır.</p></div>
      </div>
      {!r.comparedWithScanId && <Notice>Bu domenin ilk scan-ıdır, müqayisə ediləcək şey yoxdur. Eyni domeni yenidən scan edin.</Notice>}
      <div className="toolbar">
        <SearchInput value={q} onChange={setQ} placeholder="Dəyişiklik axtar" />
        <select className="input select" value={type} onChange={(e) => setType(e.target.value)} aria-label="Növ">
          <option value="all">Bütün növlər ({r.alerts.length})</option>
          {types.map((t) => <option key={t.name} value={t.name}>{label(t.name)} ({t.value})</option>)}
        </select>
      </div>
      <Panel>
        {rows.length ? (
          <ul className="timeline">
            {rows.map((a: Alert) => {
              const Icon = ICONS[a.type] ?? Plus
              return (
                <li key={a.id}>
                  <span className="timeline__icon" style={{ color: SEVERITY_COLOR[a.severity] }}><Icon size={17} /></span>
                  <div className="timeline__body">
                    <div className="timeline__title">{a.title}</div>
                    {a.detail && <div className="muted small" style={{ marginTop: 2 }}>{a.detail}</div>}
                    <div className="timeline__meta"><Sev value={a.severity} /><span>{label(a.type)}</span><span className="mono">{a.target}</span><span>{shortTime(a.detectedAt)}</span></div>
                  </div>
                </li>
              )
            })}
          </ul>
        ) : <Empty text="Dəyişiklik yoxdur." />}
      </Panel>
    </>
  )
}
