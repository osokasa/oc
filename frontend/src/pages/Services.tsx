import { useMemo, useState } from 'react'
import type { Service } from '../api/types'
import { Chips, DataTable, Drawer, Pill, SearchInput } from '../components/ui'
import { useResults } from '../context/ScanContext'
import { countBy, label, matches, shortTime } from '../lib/format'

export default function Services() {
  const r = useResults()
  const [q, setQ] = useState('')
  const [ctx, setCtx] = useState('all')
  const [open, setOpen] = useState<Service | null>(null)

  const contexts = countBy(r.services, (s) => s.context)
  const rows = useMemo(
    () => r.services.filter((s) => (ctx === 'all' || s.context === ctx) &&
      matches(q, s.hostname, s.ip, s.port, s.serviceName, s.product, s.context, s.vulnerabilities, s.providers)),
    [r.services, q, ctx],
  )

  return (
    <>
      <div className="page-head">
        <div><h2>Açıq servislər</h2><p>İnternet-scan indekslərinin açıq gördüyü portlar. "Görülüb" mənbənin müşahidə vaxtıdır, sorğu vaxtı deyil.</p></div>
      </div>
      <div className="toolbar">
        <SearchInput value={q} onChange={setQ} placeholder="Host, port, məhsul, CVE axtar" />
        <select className="input select" value={ctx} onChange={(e) => setCtx(e.target.value)} aria-label="Növ">
          <option value="all">Bütün növlər ({r.services.length})</option>
          {contexts.map((c) => <option key={c.name} value={c.name}>{label(c.name)} ({c.value})</option>)}
        </select>
      </div>
      <DataTable<Service>
        rows={rows}
        onRowClick={setOpen}
        initialSort={{ key: 'cvss', dir: -1 }}
        columns={[
          { key: 'h', header: 'Host : port', render: (s) => <><span className="mono">{s.hostname}:{s.port}</span><div className="sub mono">{s.ip ?? 'IP bilinmir'}</div></>, sort: (s) => s.hostname },
          { key: 's', header: 'Servis', render: (s) => <>{s.product ?? s.serviceName}<div className="sub">{s.protocol}/{s.port}</div></> },
          { key: 'k', header: 'Növ', render: (s) => label(s.context), sort: (s) => s.context },
          { key: 'cvss', header: 'CVE', sort: (s) => (s.exploitedCves.length ? 100 : 0) + (s.worstCvss ?? 0), render: (s) => s.vulnerabilities.length ? (
            <span className="chips">{s.vulnerabilities.slice(0, 3).map((c) => <Pill key={c} t={s.exploitedCves.includes(c) ? 'danger' : 'warn'} text={`${c}${s.exploitedCves.includes(c) ? ' · KEV' : ''}`} />)}
              {s.vulnerabilities.length > 3 && <span className="chip">+{s.vulnerabilities.length - 3}</span>}
              {s.worstCvss != null && <div className="sub" style={{ width: '100%' }}>ən pis CVSS {s.worstCvss}</div>}</span>
          ) : <span className="faint">—</span> },
          { key: 'f', header: 'Görülüb', render: (s) => <><Pill code={s.freshness} /><div className="sub">{shortTime(s.observedAt)}</div></>, sort: (s) => s.observedAt ?? '' },
          { key: 'p', header: 'Mənbə', render: (s) => <Chips items={s.providers} /> },
          { key: 'hsts', header: 'HSTS', render: (s) => (s.hsts === true ? <Pill t="ok" text="var" /> : s.hsts === false ? <Pill t="warn" text="yox" /> : <span className="faint">—</span>) },
        ]}
      />
      <Drawer open={!!open} onClose={() => setOpen(null)} title={open && `${open.hostname}:${open.port}`}>
        {open && (
          <>
            <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}><Pill t="muted" text={label(open.context)} /><Pill code={open.freshness} /><Pill t="muted" text={label(open.attribution)} /></div>
            <dl className="meta">
              <dt>Məhsul</dt><dd>{open.product ?? '—'}</dd>
              <dt>Servis</dt><dd>{open.serviceName} ({open.protocol}/{open.port})</dd>
              <dt>IP</dt><dd className="mono">{open.ip ?? '—'}</dd>
              <dt>Ən pis CVSS</dt><dd>{open.worstCvss ?? '—'}</dd>
              <dt>AbuseIPDB</dt><dd>{open.abuseScore != null ? `${open.abuseScore}/100` : '—'}</dd>
              <dt>HSTS</dt><dd>{open.hsts === null ? '—' : open.hsts ? 'var' : 'yox'}</dd>
              <dt>Görülüb</dt><dd>{shortTime(open.observedAt)}</dd>
              <dt>Mənbələr</dt><dd><Chips items={open.providers} /></dd>
            </dl>
            <section>
              <h4>CVE-lər</h4>
              {open.vulnerabilities.length ? (
                <div className="chips">{open.vulnerabilities.map((c) => (
                  <a key={c} className={`pill pill--${open.exploitedCves.includes(c) ? 'danger' : 'warn'}`} href={`https://nvd.nist.gov/vuln/detail/${c}`} target="_blank" rel="noreferrer noopener">
                    {c}{open.exploitedCves.includes(c) ? ' · aktiv istismar (KEV)' : ''}{open.ransomwareCves.includes(c) ? ' · ransomware' : ''}
                  </a>
                ))}</div>
              ) : <p className="faint">Məlum CVE yoxdur.</p>}
            </section>
          </>
        )}
      </Drawer>
    </>
  )
}
