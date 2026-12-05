import { useMemo, useState } from 'react'
import { TriangleAlert } from 'lucide-react'
import type { Lookalike } from '../api/types'
import { DataTable, Drawer, EvidenceList, Meter, Notice, Pill, Risk, RuleTable, Seg, SearchInput, Sev } from '../components/ui'
import { useResults } from '../context/ScanContext'
import { label, matches, SEVERITY_COLOR } from '../lib/format'

type Filter = 'evidence' | 'all' | 'REPORTED' | 'EXISTS' | 'UNVERIFIED'

export default function Lookalikes() {
  const r = useResults()
  const [q, setQ] = useState('')
  const withEvidence = r.lookalikes.filter((l) => l.candidateStatus !== 'UNVERIFIED').length
  const [filter, setFilter] = useState<Filter>(withEvidence ? 'evidence' : 'all')
  const [open, setOpen] = useState<Lookalike | null>(null)

  const rows = useMemo(() => r.lookalikes.filter((l) =>
    (filter === 'all' || (filter === 'evidence' ? l.candidateStatus !== 'UNVERIFIED' : l.candidateStatus === filter)) &&
    matches(q, l.domain, l.displayDomain, l.techniques, l.candidateStatus, l.signals)), [r.lookalikes, q, filter])
  const n = (s: string) => r.lookalikes.filter((l) => l.candidateStatus === s).length

  return (
    <>
      <div className="page-head">
        <div><h2>Lookalike domenlər</h2><p>Brend adından düzəldilmiş typosquatting adları. Onlara heç vaxt daxil olmuruq: yalnız sertifikat logları və threat feed-lər yoxlanır.</p></div>
      </div>
      <Notice kind="warn" icon={<TriangleAlert size={18} />}>Mövcud olan lookalike fişinq sübutu deyil. "Mövcud" və "Feed-lərdə var" olanları takedown sorğusundan əvvəl insan yoxlamalıdır.</Notice>
      <div className="toolbar">
        <SearchInput value={q} onChange={setQ} placeholder="Domen, texnika, status axtar" />
        <Seg value={filter} onChange={setFilter} options={[
          { value: 'evidence', label: 'Sübutlu', n: withEvidence },
          { value: 'REPORTED', label: 'Feed-lərdə', n: n('REPORTED') },
          { value: 'EXISTS', label: 'Mövcud', n: n('EXISTS') },
          { value: 'UNVERIFIED', label: 'Yoxlanmayıb', n: n('UNVERIFIED') },
          { value: 'all', label: 'Hamısı', n: r.lookalikes.length },
        ]} />
      </div>
      <DataTable<Lookalike>
        rows={rows}
        onRowClick={setOpen}
        initialSort={{ key: 'risk', dir: -1 }}
        columns={[
          { key: 'risk', header: 'Risk', render: (l) => <Risk score={l.riskScore} severity={l.severity} />, sort: (l) => l.riskScore, width: 70 },
          { key: 'd', header: 'Domen', render: (l) => <><span className="mono">{l.displayDomain}</span>{l.displayDomain !== l.domain && <div className="sub mono">{l.domain}</div>}</>, sort: (l) => l.domain },
          { key: 't', header: 'Necə düzəlib', render: (l) => l.techniques.join(', ') },
          { key: 's', header: 'Oxşarlıq', render: (l) => <span style={{ display: 'inline-flex', gap: 8, alignItems: 'center' }}><Meter value={l.similarity} color={SEVERITY_COLOR[l.severity]} /><span className="mono small">{l.similarity}</span></span>, sort: (l) => l.similarity },
          { key: 'st', header: 'Status', render: (l) => <><Pill code={l.candidateStatus} />{l.reportedBy.length > 0 && <div className="sub">{l.reportedBy.join(', ')}</div>}</>, sort: (l) => l.candidateStatus },
          { key: 'sig', header: 'Siqnallar', render: (l) => <span className="small muted">{l.signals.slice(0, 2).join('; ') || '—'}</span> },
        ]}
      />
      <Drawer open={!!open} onClose={() => setOpen(null)} title={open?.displayDomain} head={open && <Risk score={open.riskScore} severity={open.severity} />}>
        {open && (
          <>
            <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center' }}>
              <Sev value={open.severity} /><Pill code={open.candidateStatus} />{open.mixedScript && <Pill t="danger" text="Qarışıq əlifba" />}
            </div>
            <dl className="meta">
              <dt>Punycode</dt><dd className="mono">{open.domain}</dd>
              <dt>Kimi təqlid edir</dt><dd className="mono">{open.matchedDomain}</dd>
              <dt>Texnika</dt><dd>{open.techniques.join(', ')}</dd>
              <dt>Oxşarlıq</dt><dd>{open.similarity}/100</dd>
              <dt>Etibar</dt><dd>{label(open.confidence)} ({open.confidenceScore})</dd>
            </dl>
            {open.existsBecause.length > 0 && <section><h4>Niyə mövcuddur</h4><ul className="bullets">{open.existsBecause.map((x, i) => <li key={i}>{x}</li>)}</ul></section>}
            <section><h4>Siqnallar</h4>{open.signals.length ? <ul className="bullets">{open.signals.map((x, i) => <li key={i}>{x}</li>)}</ul> : <p className="faint">—</p>}</section>
            <section><h4>Niyə bu bal</h4><RuleTable hits={open.ruleHits} total={open.riskScore} /></section>
            <section><h4>Sübutlar</h4><EvidenceList items={open.evidence} /></section>
          </>
        )}
      </Drawer>
    </>
  )
}
