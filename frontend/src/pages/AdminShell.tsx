import { useEffect, useState } from 'react'
import type { FormEvent } from 'react'
import { NavLink, Outlet } from 'react-router-dom'
import { KeyRound, Lock, ScanSearch, ScrollText, ShieldAlert, ShieldCheck, Users } from 'lucide-react'
import { PasswordInput } from '../components/AuthFields'
import { Notice, Spinner } from '../components/ui'
import { useApp } from '../context/AppContext'

const clock = (unix: number) => new Date(unix * 1000).toLocaleTimeString('az-AZ', { hour: '2-digit', minute: '2-digit' })

/** Admin panel: yalnız admin rolu + şifrə ilə təkrar təsdiq (15 dəq). Server hər iki şərti hər sorğuda yoxlayır. */
export default function AdminShell() {
  const { user, pendingCount, api, refreshPending } = useApp()
  const until = user?.adminUnlockedUntil ?? null

  // Kilid vaxtı bitəndə ekranı özü bağlasın (server onsuz da 403 ADMIN_LOCKED qaytarır)
  useEffect(() => {
    if (!until) return
    const ms = until * 1000 - Date.now()
    const t = setTimeout(() => void refreshPending(), Math.max(ms, 0) + 500)
    return () => clearTimeout(t)
  }, [until, refreshPending])

  if (user?.role !== 'admin') {
    return (
      <Notice kind="warn" icon={<ShieldAlert size={16} />}>
        Admin panel yalnız admin rolu üçündür. Server-ə birbaşa göndərilən sorğular da rədd edilir və fəaliyyət jurnalına yazılır.
      </Notice>
    )
  }
  if (!until) return <Unlock />

  return (
    <>
      <div className="page-head">
        <div>
          <h2>Admin panel</h2>
          <p>Hesablar, səlahiyyətlər, scan-lar və fəaliyyət jurnalı.</p>
        </div>
        <div className="page-head__tools">
          <span className="unlock-pill"><ShieldCheck size={14} />{clock(until)}-ə qədər açıqdır</span>
          <button className="btn btn--sm btn--ghost" onClick={async () => { await api.lockAdmin(); await refreshPending() }}>
            <Lock size={14} />İndi kilidlə
          </button>
        </div>
      </div>
      <nav className="admin-tabs" aria-label="Admin bölmələri">
        <NavLink to="/admin/users" className={({ isActive }) => (isActive ? 'is-active' : '')}>
          <Users size={16} />İstifadəçilər{pendingCount > 0 && <span className="nav__badge">{pendingCount}</span>}
        </NavLink>
        <NavLink to="/admin/permissions" className={({ isActive }) => (isActive ? 'is-active' : '')}>
          <KeyRound size={16} />Səlahiyyətlər
        </NavLink>
        <NavLink to="/admin/scans" className={({ isActive }) => (isActive ? 'is-active' : '')}>
          <ScanSearch size={16} />Scan-lar
        </NavLink>
        <NavLink to="/admin/audit" className={({ isActive }) => (isActive ? 'is-active' : '')}>
          <ScrollText size={16} />Fəaliyyət jurnalı
        </NavLink>
      </nav>
      <Outlet />
    </>
  )
}

/** Şifrəni yenidən yaz: kompüteriniz açıq qalsa belə başqası admin panelinə girə bilməsin. */
function Unlock() {
  const { api, user, refreshPending } = useApp()
  const [password, setPassword] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

  async function onSubmit(e: FormEvent) {
    e.preventDefault()
    setBusy(true)
    setError(null)
    try {
      await api.unlockAdmin(password)
      await refreshPending()
    } catch (err) {
      setError((err as Error).message)
      setBusy(false)
    }
  }

  return (
    <div className="unlock">
      <form className="unlock__card" onSubmit={onSubmit}>
        <span className="unlock__icon"><Lock size={22} /></span>
        <h2>Admin panel kilidlidir</h2>
        <p className="muted">
          Davam etmək üçün <b className="mono">{user?.username}</b> hesabının şifrəsini yenidən yazın. Panel 15 dəqiqə açıq qalır.
          Kompüteriniz açıq qalsa belə başqası admin panelinə girə bilməsin deyə belədir.
        </p>
        <label className="field">Şifrə
          <PasswordInput value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="current-password" required autoFocus />
        </label>
        {error && <p className="form-error" role="alert">{error}</p>}
        <button className="btn btn--primary btn--lg" disabled={busy || !password}>{busy ? <Spinner /> : 'Paneli aç'}</button>
        <p className="faint small">Hər açılış və hər səhv şifrə fəaliyyət jurnalına yazılır. 5 səhv cəhddən sonra 10 dəqiqə blok.</p>
      </form>
    </div>
  )
}
