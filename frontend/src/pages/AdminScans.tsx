import { useEffect, useMemo, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { AlertTriangle, Check, ExternalLink, RefreshCw, X } from 'lucide-react'
import type { AdminScan, JobStatus } from '../api/types'
import { ConfirmButton, DataTable, Notice, Pill, Risk, SearchInput, Seg } from '../components/ui'
import { useApp } from '../context/AppContext'
import { useAsync } from '../hooks/useAsync'
import { shortTime } from '../lib/format'

type Filter = 'ALL' | JobStatus
type Flash = { kind: 'ok' | 'error'; text: string } | null

function duration(seconds: number | null) {
  if (seconds === null) return '—'
  if (seconds < 60) return `${seconds} san`
  const m = Math.floor(seconds / 60)
  return m < 60 ? `${m} dəq ${seconds % 60} san` : `${Math.floor(m / 60)} saat ${m % 60} dəq`
}

/** Admin: bütün scan-lar, kim nə vaxt başladıb, nə tapılıb; köhnələri silmək. */
export default function AdminScans() {
  const { api, lastScanId, setLastScanId } = useApp()
  const navigate = useNavigate()
  const list = useAsync(() => api.adminScans(), [api])
  const [query, setQuery] = useState('')
  const [status, setStatus] = useState<Filter>('ALL')
  const [who, setWho] = useState('')
  const [selected, setSelected] = useState<Set<string>>(new Set())
  const [flash, setFlash] = useState<Flash>(null)
  const [busy, setBusy] = useState(false)

  const scans = useMemo(() => list.data?.scans ?? [], [list.data])
  const stats = list.data?.stats
  const running = stats?.running ?? 0

  // İşləyən scan varsa, 5 saniyədən bir səssiz yenilə
  const reload = list.reload
  useEffect(() => {
    if (!running) return
    const t = setInterval(() => void reload(true), 5000)
    return () => clearInterval(t)
  }, [running, reload])

  useEffect(() => {
    if (!flash) return
    const t = setTimeout(() => setFlash(null), 5000)
    return () => clearTimeout(t)
  }, [flash])

  const users = useMemo(() => [...new Set(scans.map((s) => s.startedBy))].sort(), [scans])
  const rows = useMemo(() => {
    const q = query.trim().toLowerCase()
    return scans.filter((s) => (status === 'ALL' || s.status === status) && (!who || s.startedBy === who)
      && (!q || s.rootDomain.includes(q) || s.id.toLowerCase().includes(q)))
  }, [scans, query, status, who])

  const deletable = rows.filter((s) => s.status !== 'RUNNING')
  const allChecked = deletable.length > 0 && deletable.every((s) => selected.has(s.id))
  const toggle = (id: string) => setSelected((cur) => {
    const next = new Set(cur)
    if (next.has(id)) next.delete(id)
    else next.add(id)
    return next
  })

  async function remove(ids: string[]) {
    setBusy(true)
    try {
      const res = await api.deleteScans(ids)
      if (lastScanId && res.deleted.includes(lastScanId)) setLastScanId(null)
      const parts = [`${res.deleted.length} scan silindi.`]
      if (res.running.length) parts.push(`${res.running.length} scan hələ işləyir, silinmədi.`)
      if (res.missing.length) parts.push(`${res.missing.length} scan artıq yox idi.`)
      setFlash({ kind: res.running.length ? 'error' : 'ok', text: parts.join(' ') })
      setSelected(new Set())
    } catch (e) {
      setFlash({ kind: 'error', text: (e as Error).message })
    } finally {
      setBusy(false)
      await list.reload(true)
    }
  }

  const count = (s: JobStatus) => scans.filter((x) => x.status === s).length

  return (
    <>
      <div className="section-head">
        <p>Kim, nə vaxt, hansı domeni scan edib və nə tapılıb. Köhnə və ya səhv scan-ları buradan silin; işləyən scan silinmir.</p>
        <div className="page-head__tools">
          <button className="icon-btn" onClick={() => void list.reload()} aria-label="Yenilə"><RefreshCw size={16} /></button>
        </div>
      </div>

      {flash && <div className={`toast toast--${flash.kind}`} role="status">{flash.kind === 'ok' ? <Check size={16} /> : <AlertTriangle size={16} />}{flash.text}</div>}
      {list.error && <Notice kind="danger">{list.error.message}</Notice>}

      <div className="grid grid-kpi" style={{ marginBottom: 16 }}>
        <div className="panel kpi"><span className="kpi__label">Cəmi scan</span><span className="kpi__value">{stats?.total ?? '—'}</span><span className="kpi__detail">son 7 gündə {stats?.lastWeek ?? 0}</span></div>
        <div className="panel kpi"><span className="kpi__label">İşləyir</span><span className="kpi__value">{running}</span><span className="kpi__detail">{running ? 'avtomatik yenilənir' : 'hamısı bitib'}</span></div>
        <div className={`panel kpi ${stats?.failed ? 'kpi--warn' : ''}`}><span className="kpi__label">Uğursuz / qismən</span><span className="kpi__value">{stats ? `${stats.failed} / ${stats.partial}` : '—'}</span><span className="kpi__detail">qismən = bəzi mənbələr cavab verməyib</span></div>
        <div className="panel kpi"><span className="kpi__label">Domen</span><span className="kpi__value">{stats?.domains ?? '—'}</span><span className="kpi__detail">{stats?.users ?? 0} istifadəçi scan edib</span></div>
      </div>

      <div className="toolbar">
        <SearchInput value={query} onChange={setQuery} placeholder="Domen və ya scan id" />
        <Seg<Filter> value={status} onChange={setStatus} options={[
          { value: 'ALL', label: 'Hamısı', n: scans.length },
          { value: 'COMPLETED', label: 'Bitdi', n: count('COMPLETED') },
          { value: 'PARTIAL', label: 'Qismən', n: count('PARTIAL') },
          { value: 'RUNNING', label: 'İşləyir', n: count('RUNNING') },
          { value: 'FAILED', label: 'Uğursuz', n: count('FAILED') },
        ]} />
        <select className="input select" value={who} onChange={(e) => setWho(e.target.value)} aria-label="İstifadəçi">
          <option value="">Bütün istifadəçilər</option>
          {users.map((u) => <option key={u} value={u}>{u}</option>)}
        </select>
      </div>

      {selected.size > 0 && (
        <div className="bulkbar" role="region" aria-label="Seçilən scan-lar">
          <span><b>{selected.size}</b> scan seçilib</span>
          <button className="btn btn--sm btn--ghost" onClick={() => setSelected(new Set())}><X size={14} />Seçimi təmizlə</button>
          <ConfirmButton label="Seçilənləri sil" confirmLabel={`${selected.size} scan silinsin?`} disabled={busy} onConfirm={() => remove([...selected])} />
        </div>
      )}

      <DataTable<AdminScan>
        rows={rows}
        pageSize={15}
        initialSort={{ key: 't', dir: -1 }}
        empty={list.loading ? 'Yüklənir…' : 'Bu filtrə uyğun scan yoxdur.'}
        columns={[
          {
            key: 'sel', width: 36,
            header: <input type="checkbox" className="tick" checked={allChecked} disabled={!deletable.length} aria-label="Hamısını seç"
              onChange={() => setSelected(allChecked ? new Set() : new Set(deletable.map((s) => s.id)))} />,
            render: (s) => <input type="checkbox" className="tick" checked={selected.has(s.id)} disabled={s.status === 'RUNNING'}
              aria-label={`${s.rootDomain} seç`} onChange={() => toggle(s.id)} />,
          },
          {
            key: 'd', header: 'Domen', sort: (s) => s.rootDomain,
            render: (s) => (
              <div>
                <span className="mono">{s.rootDomain}</span>{s.dataOrigin === 'SYNTHETIC' && <> <Pill t="warn" text="demo" /></>}
                <div className="sub mono">{s.id}</div>
              </div>
            ),
          },
          {
            key: 's', header: 'Status', sort: (s) => s.status,
            render: (s) => (
              <div>
                <Pill code={s.status} />
                {s.error && <div className="sub" title={s.error.message}>{s.error.code}</div>}
                {!s.error && s.sourceProblems > 0 && <div className="sub">{s.sourceProblems} mənbə xətası</div>}
              </div>
            ),
          },
          { key: 'u', header: 'Kim', sort: (s) => s.startedBy, render: (s) => s.startedBy },
          {
            key: 't', header: 'Başlayıb', sort: (s) => s.createdAt,
            render: (s) => <div><span className="mono">{shortTime(s.createdAt)}</span><div className="sub">{s.status === 'RUNNING' ? 'işləyir…' : duration(s.durationSeconds)}</div></div>,
          },
          {
            key: 'f', header: 'Tapıntı', sort: (s) => s.findings,
            render: (s) => s.status === 'RUNNING' ? <span className="faint">—</span> : (
              <div><span className="mono">{s.findings}</span><div className="sub">{s.decisions} qərar · {s.lookalikes} lookalike</div></div>
            ),
          },
          {
            key: 'r', header: 'Maks risk', sort: (s) => s.maxRisk ?? -1,
            render: (s) => s.maxRisk !== null && s.maxSeverity ? <Risk score={s.maxRisk} severity={s.maxSeverity} /> : <span className="faint">—</span>,
          },
          {
            key: 'a', header: '',
            render: (s) => (
              <div className="row-actions">
                <button className="icon-btn icon-btn--sm" title="Scan-ı aç" aria-label={`${s.rootDomain} scan-ını aç`}
                  onClick={() => navigate(`/scan/${s.id}`)}><ExternalLink size={14} /></button>
                <ConfirmButton label="Sil" confirmLabel="Silinsin?" disabled={busy || s.status === 'RUNNING'}
                  title={s.status === 'RUNNING' ? 'İşləyən scan silinmir' : undefined} onConfirm={() => remove([s.id])} />
              </div>
            ),
          },
        ]}
      />
    </>
  )
}
