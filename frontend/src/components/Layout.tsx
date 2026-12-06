import { useEffect, useState } from 'react'
import { NavLink, Outlet, useLocation } from 'react-router-dom'
import {
  Award, ChevronsLeft, Copy, Fingerprint, GitCompareArrows, LayoutDashboard, Menu, Server, Settings, ShieldAlert,
} from 'lucide-react'
import { useApp } from '../context/AppContext'
import { useCurrentScan } from '../context/ScanContext'
import { label } from '../lib/format'
import ChatWidget from './ChatWidget'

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
  findings: 'Findings', changes: 'Changes', settings: 'Ayarlar',
}

export default function Layout() {
  const { collapsed, setCollapsed, mock, setMock, lastScanId } = useApp()
  const { job, results } = useCurrentScan()
  const [mobileOpen, setMobileOpen] = useState(false)
  const location = useLocation()

  useEffect(() => setMobileOpen(false), [location.pathname])

  const scanId = job?.id ?? lastScanId
  const view = location.pathname.startsWith('/settings') ? 'settings' : (location.pathname.split('/')[3] ?? '')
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

        <div className="sidebar__bottom">
          <button className="collapse-btn collapse-btn--desktop" onClick={() => setCollapsed(!collapsed)} aria-label="Menyunu yığ">
            <ChevronsLeft size={19} /><span className="nav__label">Yığ</span>
          </button>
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
        </header>
        <main className="content" id="main">
          <Outlet />
        </main>
      </div>

      <ChatWidget />
    </div>
  )
}
