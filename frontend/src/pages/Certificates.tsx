import { useMemo, useState } from 'react'
import type { Certificate } from '../api/types'
import { Chips, DataTable, Pill, Seg, SearchInput } from '../components/ui'
import { useResults } from '../context/ScanContext'
import { daysUntil, label, matches, shortTime } from '../lib/format'

type Filter = 'all' | 'new' | 'risk' | 'OWNED' | 'OTHER'

export default function Certificates() {
  const r = useResults()
  const [q, setQ] = useState('')
  const [filter, setFilter] = useState<Filter>('all')
  const certs = r.certificates

  const isRisk = (c: Certificate) => c.status === 'EXPIRED' || c.status === 'EXPIRING_SOON'
  const rows = useMemo(() => certs.filter((c) =>
    (filter === 'all' || (filter === 'new' && c.isNew) || (filter === 'risk' && isRisk(c)) || c.relation === filter) &&
    matches(q, c.commonName, c.dnsNames, c.issuer, c.status)), [certs, q, filter])

  return (
    <>
      <div className="page-head">
        <div><h2>Sertifikatlar</h2><p>Certificate Transparency loglarından. "Yeni" — əvvəlki scan-da olmayan sertifikat.</p></div>
      </div>
      <div className="grid grid-kpi" style={{ marginBottom: 16 }}>
        <div className="panel kpi"><span className="kpi__label">Cəmi</span><span className="kpi__value">{certs.length}</span></div>
        <div className="panel kpi"><span className="kpi__label">Etibarlı</span><span className="kpi__value" style={{ color: 'var(--good)' }}>{certs.filter((c) => c.status === 'VALID').length}</span></div>
        <div className="panel kpi"><span className="kpi__label">Bitir / bitib</span><span className="kpi__value" style={{ color: 'var(--yellow)' }}>{certs.filter(isRisk).length}</span></div>
        <div className="panel kpi"><span className="kpi__label">Yeni</span><span className="kpi__value" style={{ color: 'var(--accent-2)' }}>{certs.filter((c) => c.isNew).length}</span></div>
      </div>
      <div className="toolbar">
        <SearchInput value={q} onChange={setQ} placeholder="Ad, issuer axtar" />
        <Seg value={filter} onChange={setFilter} options={[
          { value: 'all', label: 'Hamısı', n: certs.length },
          { value: 'new', label: 'Yeni', n: certs.filter((c) => c.isNew).length },
          { value: 'risk', label: 'Bitən', n: certs.filter(isRisk).length },
          { value: 'OWNED', label: 'Bizim', n: certs.filter((c) => c.relation === 'OWNED').length },
          { value: 'OTHER', label: 'Digər', n: certs.filter((c) => c.relation === 'OTHER').length },
        ]} />
      </div>
      <DataTable<Certificate>
        rows={rows}
        initialSort={{ key: 'to', dir: 1 }}
        columns={[
          { key: 'n', header: 'Adlar', render: (c) => <><span className="mono">{c.dnsNames.join(', ') || c.commonName}</span> {c.isNew && <Pill t="accent" text="Yeni" />}</>, sort: (c) => c.commonName },
          { key: 'i', header: 'Issuer', render: (c) => c.issuer, sort: (c) => c.issuer },
          { key: 'from', header: 'Başlayır', render: (c) => <span className="mono">{shortTime(c.notBefore)}</span>, sort: (c) => c.notBefore },
          { key: 'to', header: 'Bitir', sort: (c) => c.notAfter, render: (c) => {
            const d = daysUntil(c.notAfter)
            return <><span className="mono">{shortTime(c.notAfter)}</span>{d !== null && <div className="sub">{d >= 0 ? `${d} gün qalıb` : `${-d} gün əvvəl bitib`}</div>}</>
          } },
          { key: 's', header: 'Status', render: (c) => <Pill code={c.status} />, sort: (c) => c.status },
          { key: 'w', header: 'Kimin', render: (c) => label(c.relation) },
          { key: 'p', header: 'Mənbə', render: (c) => <Chips items={c.providers} /> },
        ]}
      />
    </>
  )
}
