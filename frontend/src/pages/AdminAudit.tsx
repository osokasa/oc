import { useMemo, useState } from 'react'
import type { FormEvent } from 'react'
import { Eye, RefreshCw, ScrollText } from 'lucide-react'
import type { AuditEntry, AuditReason } from '../api/types'

type Row = Omit<AuditEntry, 'id'> & { id: string }
import { DataTable, Notice, Panel, Pill, SearchInput, Spinner } from '../components/ui'
import { useApp } from '../context/AppContext'
import { useAsync } from '../hooks/useAsync'
import { actionLabel, detailText, OUTCOME, REASONS } from '../lib/audit'
import { shortTime } from '../lib/format'

/** Fəaliyyət jurnalı: əvvəl səbəb seçilir (məqsədlə məhdud giriş), sonra qeydlər görünür. */
export default function AdminAudit() {
  const [reason, setReason] = useState<{ value: AuditReason; note: string } | null>(null)
  if (!reason) return <ReasonStep onDone={setReason} />
  return <AuditTable reason={reason} onChangeReason={() => setReason(null)} />
}

function ReasonStep({ onDone }: { onDone: (r: { value: AuditReason; note: string }) => void }) {
  const [value, setValue] = useState<AuditReason | null>(null)
  const [note, setNote] = useState('')
  const submit = (e: FormEvent) => { e.preventDefault(); if (value) onDone({ value, note: note.trim() }) }
  return (
    <form className="reason" onSubmit={submit}>
      <Panel title={<span className="title-count"><Eye size={16} />Jurnala niyə baxırsınız?</span>}
        hint="Jurnal istifadəçilərin şəxsi məlumatıdır (IP ünvanı, vaxt, hərəkətlər). Ona yalnız zəruri hallarda baxılır.">
        <div className="reason__list" role="radiogroup" aria-label="Səbəb">
          {REASONS.map((r) => (
            <label key={r.value} className={`reason__item ${value === r.value ? 'is-on' : ''}`}>
              <input type="radio" name="reason" value={r.value} checked={value === r.value} onChange={() => setValue(r.value)} />
              <span><b>{r.label}</b><span className="faint small">{r.hint}</span></span>
            </label>
          ))}
        </div>
        <label className="field" style={{ marginTop: 14 }}>Qeyd <span className="faint">(istəyə bağlı: tiket nömrəsi, kimin müraciəti)</span>
          <input className="input" value={note} onChange={(e) => setNote(e.target.value.slice(0, 200))} placeholder="məs. INC-2026-014" />
        </label>
        <div className="reason__foot">
          <p className="faint small">Seçdiyiniz səbəb və bu baxış adınızla jurnala yazılır. Bunu istifadəçilər də şərtlərdə oxuyub.</p>
          <button className="btn btn--primary" disabled={!value}><ScrollText size={15} />Jurnalı aç</button>
        </div>
      </Panel>
    </form>
  )
}

function AuditTable({ reason, onChangeReason }: { reason: { value: AuditReason; note: string }; onChangeReason: () => void }) {
  const { api } = useApp()
  const [who, setWho] = useState('')
  const [action, setAction] = useState('')
  const [query, setQuery] = useState('')
  const [search, setSearch] = useState('')
  const list = useAsync(
    () => api.audit({ reason: reason.value, note: reason.note, user: who || undefined, action: action || undefined, q: search || undefined }),
    [api, reason, who, action, search],
  )
  const data = list.data
  const label = REASONS.find((r) => r.value === reason.value)?.label
  const rows = useMemo<Row[]>(() => (data?.entries ?? []).map((e) => ({ ...e, id: String(e.id) })), [data])
  const failed = rows.filter((e) => e.outcome !== 'ok').length

  return (
    <>
      <div className="reason-banner">
        <Eye size={15} />
        <span>Səbəb: <b>{label}</b>{reason.note && <> · {reason.note}</>}</span>
        <button className="link-btn" onClick={onChangeReason}>Dəyiş</button>
        <span className="faint small reason-banner__end">Qeydlər {data?.retentionDays ?? 90} gün saxlanır</span>
      </div>
      {list.error && <Notice kind="danger">{list.error.message}</Notice>}
      <form className="toolbar" onSubmit={(e) => { e.preventDefault(); setSearch(query.trim()) }}>
        <SearchInput value={query} onChange={setQuery} placeholder="Hədəf, IP və ya təfərrüat (Enter)" />
        <select className="input select" value={who} onChange={(e) => setWho(e.target.value)} aria-label="İstifadəçi">
          <option value="">Bütün istifadəçilər</option>
          {data?.users.map((u) => <option key={u} value={u}>{u}</option>)}
        </select>
        <select className="input select" value={action} onChange={(e) => setAction(e.target.value)} aria-label="Hadisə">
          <option value="">Bütün hadisələr</option>
          {data?.actions.map((a) => <option key={a} value={a}>{actionLabel(a)}</option>)}
        </select>
        <button type="button" className="icon-btn" onClick={() => void list.reload()} aria-label="Yenilə"><RefreshCw size={16} /></button>
        {list.loading && <Spinner />}
        <span className="faint small toolbar__end">{rows.length} qeyd{failed ? ` · ${failed} uğursuz/rədd` : ''}</span>
      </form>
      <DataTable<Row>
        rows={rows}
        pageSize={25}
        empty={list.loading ? 'Yüklənir…' : 'Bu filtrə uyğun qeyd yoxdur.'}
        columns={[
          { key: 't', header: 'Vaxt', sort: (e) => e.at, render: (e) => <span className="mono">{shortTime(e.at)}</span> },
          { key: 'u', header: 'İstifadəçi', sort: (e) => e.username, render: (e) => e.username ? <span className="mono">{e.username}</span> : <span className="faint" title="Uğursuz girişdə yazılan ad saxlanmır">—</span> },
          { key: 'a', header: 'Hadisə', sort: (e) => e.action, render: (e) => <Pill t={e.outcome === 'ok' ? 'muted' : OUTCOME[e.outcome].tone} text={actionLabel(e.action)} /> },
          { key: 'g', header: 'Hədəf', render: (e) => e.target ? <span className="mono">{e.target}</span> : <span className="faint">—</span> },
          { key: 'd', header: 'Təfərrüat', render: (e) => <span className="muted small">{detailText({ ...e, id: 0 }) || '—'}</span> },
          { key: 'i', header: 'IP', sort: (e) => e.ip, render: (e) => <span className="mono faint">{e.ip || '—'}</span> },
          { key: 'o', header: 'Nəticə', render: (e) => <Pill t={OUTCOME[e.outcome].tone} text={OUTCOME[e.outcome].text} /> },
        ]}
      />
    </>
  )
}
