import { useMemo, useState } from 'react'
import type { Finding, Severity } from '../api/types'
import FindingDrawer from '../components/FindingDrawer'
import { DataTable, Pill, Risk, Seg, SearchInput, Sev } from '../components/ui'
import { useResults } from '../context/ScanContext'
import { bySeverity, countBy, label, matches, SEVERITIES, SEVERITY_LABEL } from '../lib/format'

export default function Findings() {
  const r = useResults()
  const [q, setQ] = useState('')
  const [sev, setSev] = useState<Severity | 'all'>('all')
  const [cat, setCat] = useState('all')
  const [view, setView] = useState<'queue' | 'noise' | 'all'>('queue')
  const queue = useMemo(() => new Set(r.decision.queue), [r.decision.queue])
  const [open, setOpen] = useState<Finding | null>(null)
  const counts = bySeverity(r.findings)
  const cats = countBy(r.findings, (f) => f.category)

  const rows = useMemo(() => r.findings.filter((f) =>
    (view === 'all' || (view === 'queue') === queue.has(f.id)) &&
    (sev === 'all' || f.severity === sev) && (cat === 'all' || f.category === cat) &&
    matches(q, f.title, f.target, f.category, f.reasons)), [r.findings, q, sev, cat, view, queue])

  return (
    <>
      <div className="page-head">
        <div><h2>Tapıntılar</h2><p>Riskə görə sıralanıb. Birini açın: T·E·C·K izahı, bal verən hər qayda, sübutlar, nə etməli və sübut paketi.</p></div>
      </div>
      <div className="toolbar">
        <Seg<'queue' | 'noise' | 'all'> value={view} onChange={setView} options={[
          { value: 'queue', label: 'Qərar növbəsi', n: r.decision.queue.length },
          { value: 'noise', label: 'Səs-küy', n: r.decision.hiddenCount },
          { value: 'all', label: 'Hamısı', n: r.findings.length },
        ]} />
      </div>
      <div className="toolbar">
        <SearchInput value={q} onChange={setQ} placeholder="Başlıq, hədəf axtar" />
        <Seg<Severity | 'all'> value={sev} onChange={setSev} options={[
          { value: 'all', label: 'Hamısı', n: r.findings.length },
          ...SEVERITIES.map((s) => ({ value: s, label: SEVERITY_LABEL[s], n: counts[s] })),
        ]} />
        <select className="input select" value={cat} onChange={(e) => setCat(e.target.value)} aria-label="Kateqoriya">
          <option value="all">Bütün kateqoriyalar</option>
          {cats.map((c) => <option key={c.name} value={c.name}>{label(c.name)} ({c.value})</option>)}
        </select>
      </div>
      <DataTable<Finding>
        rows={rows}
        onRowClick={setOpen}
        initialSort={{ key: 'risk', dir: -1 }}
        empty={view === 'noise' ? `Risk ${r.decision.threshold}-dan aşağı tapıntı yoxdur.` : 'Bu filtrə uyğun tapıntı yoxdur.'}
        columns={[
          { key: 'risk', header: 'Risk', render: (f) => <Risk score={f.riskScore} severity={f.severity} />, sort: (f) => f.riskScore, width: 70 },
          { key: 't', header: 'Tapıntı', render: (f) => <><div style={{ fontWeight: 500 }}>{f.title}</div><div className="sub mono">{f.target}</div></>, sort: (f) => f.title },
          { key: 's', header: 'Səviyyə', render: (f) => <Sev value={f.severity} /> },
          { key: 'c', header: 'Kateqoriya', render: (f) => label(f.category), sort: (f) => f.category },
          { key: 'st', header: 'Status', render: (f) => <Pill code={f.status} /> },
          { key: 'conf', header: 'Etibar', render: (f) => <span className="mono small">{f.confidenceScore}</span>, sort: (f) => f.confidenceScore },
        ]}
      />
      <FindingDrawer finding={open} onClose={() => setOpen(null)} />
    </>
  )
}
