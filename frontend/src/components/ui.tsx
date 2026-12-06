import { useEffect, useMemo, useState } from 'react'
import type { ReactNode } from 'react'
import { ArrowDown, ArrowUp, Inbox, LoaderCircle, Search as SearchIcon, Trash2, X } from 'lucide-react'
import type { Evidence, RuleHit, Severity } from '../api/types'
import { label, SEVERITY_COLOR, SEVERITY_LABEL, shortTime, tone } from '../lib/format'
import type { Tone } from '../lib/format'

export function Pill({ code, text, t }: { code?: string; text?: ReactNode; t?: Tone }) {
  return <span className={`pill pill--${t ?? tone(code ?? '')}`}>{text ?? label(code)}</span>
}

export function Sev({ value }: { value: Severity }) {
  return (
    <span className="sev">
      <span className="sev__bar" style={{ background: SEVERITY_COLOR[value] }} />
      {SEVERITY_LABEL[value]}
    </span>
  )
}

export function Risk({ score, severity }: { score: number; severity: Severity }) {
  return <span className="risk" style={{ background: SEVERITY_COLOR[severity] }} title={`Risk ${score}/100`}>{score}</span>
}

export function Chips({ items }: { items: string[] }) {
  if (!items.length) return <span className="faint">—</span>
  return <span className="chips">{items.map((i) => <span className="chip" key={i}>{i}</span>)}</span>
}

export function Meter({ value, max = 100, color = 'var(--accent-2)' }: { value: number; max?: number; color?: string }) {
  return <span className="meter"><span style={{ width: `${Math.max(0, Math.min(100, (value / max) * 100))}%`, background: color }} /></span>
}

export function Panel({ title, hint, action, children, className = '' }: { title?: ReactNode; hint?: ReactNode; action?: ReactNode; children: ReactNode; className?: string }) {
  return (
    <section className={`panel ${className}`}>
      {(title || action) && (
        <div className="panel__head">
          <div>
            {title && <h3>{title}</h3>}
            {hint && <div className="hint">{hint}</div>}
          </div>
          {action}
        </div>
      )}
      {children}
    </section>
  )
}

export function Empty({ text, icon }: { text: ReactNode; icon?: ReactNode }) {
  return <div className="empty">{icon ?? <Inbox size={28} />}<div>{text}</div></div>
}

export function Notice({ children, kind, icon }: { children: ReactNode; kind?: 'warn' | 'danger'; icon?: ReactNode }) {
  return <div className={`notice ${kind ? `notice--${kind}` : ''}`}>{icon}<div>{children}</div></div>
}

export function Spinner({ size = 18 }: { size?: number }) {
  return <LoaderCircle size={size} className="spin" />
}

export function Loading() {
  return (
    <div className="stack" aria-busy="true">
      <div className="grid grid-kpi">{[0, 1, 2, 3].map((i) => <div className="panel" key={i}><div className="skeleton" style={{ width: '50%' }} /><div className="skeleton" style={{ height: 30, marginTop: 14, width: '35%' }} /></div>)}</div>
      <div className="panel">{[0, 1, 2, 3, 4].map((i) => <div className="skeleton" key={i} style={{ margin: '12px 0', width: `${90 - i * 9}%` }} />)}</div>
    </div>
  )
}

export function Gauge({ value, title, text, color }: { value: number; title: string; text: string; color: string }) {
  const r = 56
  const c = 2 * Math.PI * r
  return (
    <div className="panel gauge-card">
      <div className="gauge">
        <svg width="132" height="132" viewBox="0 0 132 132" aria-hidden>
          <circle cx="66" cy="66" r={r} fill="none" stroke="var(--surface-3)" strokeWidth="12" />
          <circle cx="66" cy="66" r={r} fill="none" stroke={color} strokeWidth="12" strokeLinecap="round"
            strokeDasharray={c} strokeDashoffset={c * (1 - value / 100)} style={{ transition: 'stroke-dashoffset 0.6s ease' }} />
        </svg>
        <div className="gauge__value"><div><strong>{value}</strong><span>/ 100</span></div></div>
      </div>
      <div>
        <h3>{title}</h3>
        <p>{text}</p>
      </div>
    </div>
  )
}

export function Seg<T extends string>({ value, onChange, options }: { value: T; onChange: (v: T) => void; options: { value: T; label: ReactNode; n?: number }[] }) {
  return (
    <div className="seg" role="tablist">
      {options.map((o) => (
        <button key={o.value} role="tab" aria-selected={value === o.value} className={value === o.value ? 'is-active' : ''} onClick={() => onChange(o.value)}>
          {o.label}{o.n !== undefined && <span className="n">{o.n}</span>}
        </button>
      ))}
    </div>
  )
}

export function SearchInput({ value, onChange, placeholder }: { value: string; onChange: (v: string) => void; placeholder: string }) {
  return (
    <label className="search">
      <SearchIcon size={16} />
      <input className="input" type="search" value={value} onChange={(e) => onChange(e.target.value)} placeholder={placeholder} maxLength={100} aria-label={placeholder} />
    </label>
  )
}

export function Drawer({ open, onClose, title, head, children }: { open: boolean; onClose: () => void; title: ReactNode; head?: ReactNode; children: ReactNode }) {
  useEffect(() => {
    if (!open) return
    const onKey = (e: KeyboardEvent) => e.key === 'Escape' && onClose()
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [open, onClose])
  if (!open) return null
  return (
    <>
      <div className="drawer-scrim" onClick={onClose} />
      <aside className="drawer" role="dialog" aria-modal="true">
        <div className="drawer__head">
          {head}
          <div style={{ flex: 1, minWidth: 0 }}><h3>{title}</h3></div>
          <button className="icon-btn" onClick={onClose} aria-label="Bağla"><X size={18} /></button>
        </div>
        <div className="drawer__body">{children}</div>
      </aside>
    </>
  )
}

export function RuleTable({ hits, total }: { hits: RuleHit[]; total: number }) {
  return (
    <table className="rules">
      <thead><tr><th>Qayda</th><th>Səbəb</th><th className="num">Bal</th><th className="num">Etibar</th></tr></thead>
      <tbody>
        {hits.map((h, i) => (
          <tr key={i}><td className="mono">{h.ruleId}</td><td>{h.reason}</td><td className="num">{h.points > 0 ? '+' : ''}{h.points}</td><td className="num">{h.confidenceDelta >= 0 ? '+' : ''}{h.confidenceDelta.toFixed(2)}</td></tr>
        ))}
      </tbody>
      <tfoot><tr><td colSpan={2}>Risk balı (limitdən sonra)</td><td className="num">{total}</td><td /></tr></tfoot>
    </table>
  )
}

export function EvidenceList({ items }: { items: Evidence[] }) {
  if (!items.length) return <p className="faint">Sübut yoxdur.</p>
  return (
    <ul className="evidence">
      {items.map((e, i) => (
        <li key={i}>
          <div className="ev-meta"><span>{e.provider} · {label(e.source)}</span><span>görülüb {shortTime(e.observedAt)}</span></div>
          {e.detail}
        </li>
      ))}
    </ul>
  )
}

// ---------- Generic table ----------
export interface Column<T> {
  key: string
  header: ReactNode
  render: (row: T) => ReactNode
  sort?: (row: T) => string | number
  width?: number | string
}

export function DataTable<T extends { id: string }>({ rows, columns, onRowClick, pageSize = 25, empty = 'Heç nə tapılmadı.', initialSort }: {
  rows: T[]; columns: Column<T>[]; onRowClick?: (row: T) => void; pageSize?: number; empty?: ReactNode; initialSort?: { key: string; dir: 1 | -1 }
}) {
  const [sort, setSort] = useState<{ key: string; dir: 1 | -1 } | null>(initialSort ?? null)
  const [page, setPage] = useState(0)

  const sorted = useMemo(() => {
    if (!sort) return rows
    const col = columns.find((c) => c.key === sort.key)
    if (!col?.sort) return rows
    const get = col.sort
    return [...rows].sort((a, b) => {
      const x = get(a), y = get(b)
      return (x < y ? -1 : x > y ? 1 : 0) * sort.dir
    })
  }, [rows, columns, sort])

  useEffect(() => setPage(0), [rows])
  const pages = Math.max(1, Math.ceil(sorted.length / pageSize))
  const visible = sorted.slice(page * pageSize, page * pageSize + pageSize)

  return (
    <>
      <div className="table-wrap">
        <table className="table">
          <thead>
            <tr>
              {columns.map((c) => (
                <th key={c.key} style={{ width: c.width }} className={c.sort ? 'sortable' : ''}
                  onClick={() => c.sort && setSort((s) => (s?.key === c.key ? { key: c.key, dir: (s.dir * -1) as 1 | -1 } : { key: c.key, dir: -1 }))}>
                  <span style={{ display: 'inline-flex', alignItems: 'center', gap: 4 }}>
                    {c.header}
                    {sort?.key === c.key && (sort.dir === 1 ? <ArrowUp size={12} /> : <ArrowDown size={12} />)}
                  </span>
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {visible.map((row) => (
              <tr key={row.id} className={onRowClick ? 'clickable' : ''} onClick={() => onRowClick?.(row)}>
                {columns.map((c) => <td key={c.key}>{c.render(row)}</td>)}
              </tr>
            ))}
            {!visible.length && <tr><td colSpan={columns.length}><Empty text={empty} /></td></tr>}
          </tbody>
        </table>
      </div>
      {sorted.length > pageSize && (
        <div className="pager">
          <span>{page * pageSize + 1}–{Math.min(sorted.length, (page + 1) * pageSize)} / {sorted.length}</span>
          <span style={{ display: 'flex', gap: 6 }}>
            <button className="btn btn--sm btn--ghost" disabled={page === 0} onClick={() => setPage(page - 1)}>Əvvəlki</button>
            <button className="btn btn--sm btn--ghost" disabled={page >= pages - 1} onClick={() => setPage(page + 1)}>Növbəti</button>
          </span>
        </div>
      )}
    </>
  )
}

/** Brauzer confirm() əvəzinə: birinci klik düyməni "silah"layır, 3 saniyə ərzində ikinci klik təsdiqdir. */
export function ConfirmButton({ label, confirmLabel, onConfirm, disabled, title }: { label: string; confirmLabel: string; onConfirm: () => void | Promise<void>; disabled?: boolean; title?: string }) {
  const [armed, setArmed] = useState(false)
  useEffect(() => {
    if (!armed) return
    const t = setTimeout(() => setArmed(false), 3000)
    return () => clearTimeout(t)
  }, [armed])
  return (
    <button className={`btn btn--sm btn--danger ${armed ? 'is-armed' : ''}`} disabled={disabled} title={title}
      onClick={() => { if (armed) { setArmed(false); void onConfirm() } else setArmed(true) }}>
      <Trash2 size={14} />{armed ? confirmLabel : label}
    </button>
  )
}
