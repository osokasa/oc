import { useEffect, useMemo } from 'react'
import { NavLink, useLocation } from 'react-router-dom'
import { History } from 'lucide-react'
import type { ScanJob } from '../api/types'
import { useApp } from '../context/AppContext'
import { useAsync } from '../hooks/useAsync'

const DAY = 864e5

function groupOf(iso: string, now: Date) {
  const start = new Date(now.getFullYear(), now.getMonth(), now.getDate()).getTime()
  const t = Date.parse(iso)
  if (t >= start) return 'Bu gün'
  if (t >= start - DAY) return 'Dünən'
  if (t >= start - 6 * DAY) return 'Son 7 gün'
  if (t >= start - 29 * DAY) return 'Son 30 gün'
  return 'Daha əvvəl'
}

const time = (iso: string, group: string) => {
  const d = new Date(iso)
  return group === 'Bu gün' || group === 'Dünən'
    ? d.toLocaleTimeString('az-AZ', { hour: '2-digit', minute: '2-digit' })
    : d.toLocaleDateString('az-AZ', { day: '2-digit', month: '2-digit' })
}

/** Soldakı "Mənim scan-larım": istifadəçinin öz scan-ları, günlərə görə qruplaşdırılmış (chat tarixçəsi kimi). */
export default function ScanHistory() {
  const { api, user } = useApp()
  const location = useLocation()
  const history = useAsync<ScanJob[]>(() => (user ? api.listScans({ mine: true, limit: 50 }) : Promise.resolve([])),
    [api, user?.username, location.pathname])
  const jobs = useMemo(() => history.data ?? [], [history.data])
  const running = jobs.some((j) => j.status === 'RUNNING')
  const reload = history.reload

  // İşləyən scan varsa statusu 4 saniyədən bir yenilə
  useEffect(() => {
    if (!running) return
    const t = setInterval(() => void reload(true), 4000)
    return () => clearInterval(t)
  }, [running, reload])

  const groups = useMemo(() => {
    const now = new Date()
    const out: { label: string; items: ScanJob[] }[] = []
    for (const job of jobs) {
      const label = groupOf(job.createdAt, now)
      const last = out.at(-1)
      if (last?.label === label) last.items.push(job)
      else out.push({ label, items: [job] })
    }
    return out
  }, [jobs])

  return (
    <div className="history" aria-label="Mənim scan-larım">
      <div className="history__head"><History size={14} />Mənim scan-larım{jobs.length > 0 && <span className="history__n">{jobs.length}</span>}</div>
      {!jobs.length && !history.loading && (
        <p className="history__empty">
          {user?.role === 'viewer' ? 'Baxış rolu scan başlatmır. Komandanın scan-ları ana səhifədədir.' : 'Başlatdığınız scan-lar burada yığılacaq.'}
        </p>
      )}
      {groups.map((group) => (
        <div key={group.label} className="history__group">
          <div className="history__label">{group.label}</div>
          {group.items.map((job) => (
            <NavLink key={job.id} to={`/scan/${job.id}`} title={`${job.rootDomain} · ${job.status}`}
              className={({ isActive }) => `history__item ${isActive || location.pathname.startsWith(`/scan/${job.id}/`) ? 'is-active' : ''}`}>
              <span className={`sdot sdot--${job.status.toLowerCase()}`} aria-hidden />
              <span className="history__domain">{job.rootDomain}</span>
              <span className="history__time">{time(job.createdAt, group.label)}</span>
            </NavLink>
          ))}
        </div>
      ))}
    </div>
  )
}
