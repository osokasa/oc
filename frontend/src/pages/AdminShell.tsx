import { NavLink, Outlet } from 'react-router-dom'
import { ScanSearch, ShieldAlert, Users } from 'lucide-react'
import { Notice } from '../components/ui'
import { useApp } from '../context/AppContext'

/** Admin panel: başlıq + tablar (İstifadəçilər, Scan-lar). Yalnız admin görür; server də yoxlayır. */
export default function AdminShell() {
  const { user, pendingCount } = useApp()
  if (user?.role !== 'admin') {
    return <Notice kind="warn" icon={<ShieldAlert size={16} />}>Bu səhifə yalnız admin üçündür.</Notice>
  }
  return (
    <>
      <div className="page-head">
        <div>
          <h2>Admin panel</h2>
          <p>Hesablar və scan-lar. Hər dəyişiklik serverdə yoxlanır və server loguna yazılır.</p>
        </div>
      </div>
      <nav className="admin-tabs" aria-label="Admin bölmələri">
        <NavLink to="/admin/users" className={({ isActive }) => (isActive ? 'is-active' : '')}>
          <Users size={16} />İstifadəçilər{pendingCount > 0 && <span className="nav__badge">{pendingCount}</span>}
        </NavLink>
        <NavLink to="/admin/scans" className={({ isActive }) => (isActive ? 'is-active' : '')}>
          <ScanSearch size={16} />Scan-lar
        </NavLink>
      </nav>
      <Outlet />
    </>
  )
}
