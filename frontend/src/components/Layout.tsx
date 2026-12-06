import { useEffect, useRef, useState } from 'react'
import { NavLink, Outlet, useLocation, useNavigate } from 'react-router-dom'
import {
  Award, ChevronDown, ChevronsLeft, Copy, Fingerprint, GitCompareArrows, LayoutDashboard, LogOut, Menu, Server, Settings,
  ShieldAlert, ShieldCheck,
} from 'lucide-react'
import { useApp } from '../context/AppContext'
import { useCurrentScan } from '../context/ScanContext'
import { ROLE_LABEL } from '../lib/auth'
import { label } from '../lib/format'
import { Avatar } from './AuthFields'
import ChatWidget from './ChatWidget'
import ScanHistory from './ScanHistory'

const NAV = [
  { key: '', name: 'Overview', icon: LayoutDashboard },
  { key: 'assets', name: 'Assets', icon: Fingerprint, count: 'assets' },
  { key: 'services', name: 'Services', icon: Server, count: 'services' },
  { key: 'certificates', name: 'Certificates', icon: Award, count: 'certificates' },
  { key: 'lookalikes', name: 'Lookalikes', icon: Copy, count: 'lookalikes' },
  { key: 'findings', name: 'Findings', icon: ShieldAlert, count: 'findings' },
  { key: 'changes', name: 'Changes', icon: GitCompareArrows, count: 'alerts' },
] as const

const TITLES: Record<string, string> = {
  '': 'Overview', assets: 'Assets', services: 'Services', certificates: 'Certificates', lookalikes: 'Lookalikes',
  findings: 'Findings', changes: 'Changes', settings: 'Ayarlar', admin: 'Admin panel',
}

export default function Layout() {
  const { collapsed, setCollapsed, mock, setMock, lastScanId, user, pendingCount } = useApp()
  const { job, results } = useCurrentScan()
  const [mobileOpen, setMobileOpen] = useState(false)
  const location = useLocation()

  useEffect(() => setMobileOpen(false), [location.pathname])

  const scanId = job?.id ?? lastScanId
  const top = location.pathname.split('/')[1]
  const view = top === 'settings' || top === 'admin' ? top : (location.pathname.split('/')[3] ?? '')
  const domain = job?.rootDomain

  return (
    <div className={`app ${collapsed ? 'is-collapsed' : ''} ${mobileOpen ? 'is-mobile-open' : ''}`}>
      <aside className="sidebar" aria-label="Menyu">
        <NavLink to="/" className="brand" title="Omicron">
          <span className="brand__mark"><img src={`${import.meta.env.BASE_URL}logo-mark.png`} alt="" /></span>
          <span className="brand__text"><span className="brand__name" lang="en">OMICRON</span><span className="brand__tag" lang="en">Attack surface &amp; brand</span></span>
        </NavLink>

        {domain && (
          <div className="sidebar__scope">
            <span className="faint small">Cari scope</span>
            <span className="mono" title={domain}>{domain}</span>
          </div>
        )}

        <nav className="nav">
          {NAV.map((item) => {
            const to = scanId ? `/scan/${scanId}${item.key ? `/${item.key}` : ''}` : '/'
            const disabled = !scanId && item.key !== ''
            const count = 'count' in item && results ? results[item.count].length : null
            const Icon = item.icon
            if (disabled) {
              return (
                <span key={item.name} className="nav__item is-disabled" title={`${item.name}: əvvəlcə scan seçin`} aria-disabled="true">
                  <Icon size={19} /><span className="nav__label">{item.name}</span>
                </span>
              )
            }
            return (
              <NavLink key={item.name} to={to} end={item.key === ''} title={item.name}
                className={({ isActive }) => `nav__item ${isActive || (item.key === '' && location.pathname === '/') ? 'is-active' : ''}`}>
                <Icon size={19} />
                <span className="nav__label">{item.name}</span>
                {count !== null && <span className="nav__count">{count}</span>}
              </NavLink>
            )
          })}
        </nav>

        <ScanHistory />

        <div className="sidebar__bottom">
          <button className="collapse-btn collapse-btn--desktop" onClick={() => setCollapsed(!collapsed)} aria-label="Menyunu yığ">
            <ChevronsLeft size={19} /><span className="nav__label">Yığ</span>
          </button>
          {user?.role === 'admin' && (
            <NavLink to="/admin" title={pendingCount ? `Admin panel: ${pendingCount} sorğu gözləyir` : 'Admin panel'}
              className={({ isActive }) => `nav__item ${isActive ? 'is-active' : ''}`}>
              <ShieldCheck size={19} /><span className="nav__label">Admin panel</span>
              {pendingCount > 0 && <span className="nav__badge" aria-label={`${pendingCount} sorğu gözləyir`}>{pendingCount}</span>}
            </NavLink>
          )}
          <NavLink to="/settings" title="Ayarlar" className={({ isActive }) => `nav__item ${isActive ? 'is-active' : ''}`}>
            <Settings size={19} /><span className="nav__label">Ayarlar</span>
          </NavLink>
        </div>
      </aside>
      <div className="scrim" onClick={() => setMobileOpen(false)} />

      <div className="main">
        <header className="topbar">
          <button className="icon-btn topbar__menu" onClick={() => setMobileOpen(true)} aria-label="Menyunu aç"><Menu size={18} /></button>
          <div className="topbar__title">
            <h1>{TITLES[view] ?? 'Omicron'}</h1>
            <p>{domain ? `${domain} · ${label(job?.status)}` : 'External Attack Surface Management'}</p>
          </div>
          <div className="topbar__flags">
            {job?.dataOrigin === 'SYNTHETIC' && <span className="flag flag--demo">DEMO<span className="flag__long">&nbsp;DATA</span></span>}
            <button className={`flag flag--toggle ${mock ? 'is-on' : ''}`} onClick={() => setMock(!mock)}
              title={mock ? 'Mock data aktivdir: backend-ə sorğu getmir' : 'Real backend istifadə olunur'} aria-pressed={mock}>
              <span className="dot" />mock<span className="flag__long">&nbsp;data</span>
            </button>
            <span className="flag flag--passive" title="Omicron yalnız passiv mənbələrdən istifadə edir">PASSIVE<span className="flag__long">&nbsp;MODE</span></span>
          </div>
          <UserMenu />
        </header>
        <main className="content" id="main">
          <Outlet />
        </main>
      </div>

      <ChatWidget />
    </div>
  )
}

/** Sağ yuxarı küncdə: ad, rol, Ayarlar / İstifadəçilər / Çıxış. */
function UserMenu() {
  const { user, signOut, pendingCount } = useApp()
  const navigate = useNavigate()
  const location = useLocation()
  const [open, setOpen] = useState(false)
  const ref = useRef<HTMLDivElement>(null)

  useEffect(() => setOpen(false), [location.pathname])
  useEffect(() => {
    if (!open) return
    const onDown = (e: MouseEvent) => { if (!ref.current?.contains(e.target as Node)) setOpen(false) }
    const onKey = (e: KeyboardEvent) => { if (e.key === 'Escape') setOpen(false) }
    document.addEventListener('mousedown', onDown)
    document.addEventListener('keydown', onKey)
    return () => { document.removeEventListener('mousedown', onDown); document.removeEventListener('keydown', onKey) }
  }, [open])

  if (!user) return null
  return (
    <div className="usermenu" ref={ref}>
      <button className="usermenu__btn" onClick={() => setOpen(!open)} aria-expanded={open} aria-haspopup="menu" aria-label="Hesab menyusu">
        <Avatar name={user.username} />
        <span className="usermenu__name">{user.username}</span>
        <ChevronDown size={15} className="usermenu__chev" />
        {user.role === 'admin' && pendingCount > 0 && <span className="usermenu__dot" aria-hidden />}
      </button>
      {open && (
        <div className="usermenu__pop" role="menu">
          <div className="usermenu__who">
            <Avatar name={user.username} size={40} />
            <div><strong className="mono">{user.username}</strong><span>{ROLE_LABEL[user.role]}</span></div>
          </div>
          {user.role === 'admin' && (
            <button role="menuitem" onClick={() => navigate('/admin')}><ShieldCheck size={16} />Admin panel
              {pendingCount > 0 && <span className="nav__badge">{pendingCount}</span>}</button>
          )}
          <button role="menuitem" onClick={() => navigate('/settings')}><Settings size={16} />Ayarlar</button>
          <button role="menuitem" className="danger" onClick={async () => { await signOut(); navigate('/login', { replace: true }) }}>
            <LogOut size={16} />Çıxış
          </button>
        </div>
      )}
    </div>
  )
}
