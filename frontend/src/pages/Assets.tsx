import { useMemo, useState } from 'react'
import type { Asset } from '../api/types'
import { Chips, DataTable, Drawer, Meter, Pill, Seg, SearchInput } from '../components/ui'
import { useResults } from '../context/ScanContext'
import { label, matches, shortTime } from '../lib/format'

type Filter = 'all' | 'OWNED' | 'ALIAS' | 'THIRD_PARTY'

export default function Assets() {
  const r = useResults()
  const [q, setQ] = useState('')
  const [filter, setFilter] = useState<Filter>('all')
  const [open, setOpen] = useState<Asset | null>(null)

  const rows = useMemo(
    () => r.assets.filter((a) => (filter === 'all' || a.ownership === filter) && matches(q, a.hostname, a.assetType, a.ownership, a.sources, a.ipAddresses)),
    [r.assets, q, filter],
  )
  const n = (o: string) => r.assets.filter((a) => a.ownership === o).length

  return (
    <>
      <div className="page-head">
        <div><h2>Assets</h2><p>{r.scan.rootDomain} domeninə aid hostlar və bunu niyə düşündüyümüz.</p></div>
      </div>
      <div className="toolbar">
        <SearchInput value={q} onChange={setQ} placeholder="Host, mənbə, IP axtar" />
        <Seg value={filter} onChange={setFilter} options={[
          { value: 'all', label: 'Hamısı', n: r.assets.length },
          { value: 'OWNED', label: 'Bizim', n: n('OWNED') },
          { value: 'ALIAS', label: 'Alias', n: n('ALIAS') },
          { value: 'THIRD_PARTY', label: '3-cü tərəf', n: n('THIRD_PARTY') },
        ]} />
      </div>
      <DataTable<Asset>
        rows={rows}
        onRowClick={setOpen}
        columns={[
          { key: 'h', header: 'Host', render: (a) => <><span className="mono">{a.hostname}</span><div className="sub">{label(a.assetType)}</div></>, sort: (a) => a.hostname },
          { key: 'o', header: 'Sahib', render: (a) => label(a.ownership), sort: (a) => a.ownership },
          { key: 'l', header: 'Əlaqə', render: (a) => <Pill code={a.relationshipStatus} />, sort: (a) => a.relationshipStatus },
          { key: 'c', header: 'Etibar', render: (a) => <span style={{ display: 'inline-flex', gap: 8, alignItems: 'center' }}><Meter value={a.confidenceScore} max={1} /><span className="mono small">{a.confidenceScore}</span></span>, sort: (a) => a.confidenceScore },
          { key: 's', header: 'Mənbələr', render: (a) => <Chips items={a.sources} /> },
          { key: 'ip', header: 'IP', render: (a) => <span className="mono">{a.ipAddresses.join(', ') || '—'}</span> },
        ]}
      />
      <Drawer open={!!open} onClose={() => setOpen(null)} title={open?.hostname}>
        {open && (
          <>
            <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}><Pill code={open.relationshipStatus} /><Pill t="muted" text={label(open.assetType)} /><Pill t="muted" text={label(open.ownership)} /></div>
            <section><h4>Niyə bizimdir</h4><p>{open.relationshipEvidence}</p></section>
            <dl className="meta">
              <dt>Etibar</dt><dd>{label(open.confidence)} ({open.confidenceScore})</dd>
              <dt>IP ünvanlar</dt><dd className="mono">{open.ipAddresses.join(', ') || '—'}</dd>
              <dt>Mənbələr</dt><dd><Chips items={open.sources} /></dd>
              <dt>İlk görülüb</dt><dd>{shortTime(open.firstSeenAt)}</dd>
              <dt>Son görülüb</dt><dd>{shortTime(open.lastSeenAt)}</dd>
            </dl>
            <section>
              <h4>Bu hostdakı servislər</h4>
              {r.services.filter((s) => s.hostname === open.hostname).map((s) => (
                <div key={s.id} className="evidence" style={{ marginBottom: 6 }}><li style={{ listStyle: 'none' }}><span className="mono">{s.port}/{s.protocol}</span> · {s.product ?? s.serviceName} {s.vulnerabilities.length > 0 && <Pill t="danger" text={`${s.vulnerabilities.length} CVE`} />}</li></div>
              ))}
              {!r.services.some((s) => s.hostname === open.hostname) && <p className="faint">Açıq servis görünməyib.</p>}
            </section>
          </>
        )}
      </Drawer>
    </>
  )
}
