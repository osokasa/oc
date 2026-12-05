import { useNavigate } from 'react-router-dom'
import { LogOut } from 'lucide-react'
import { Panel, Pill } from '../components/ui'
import { useApp } from '../context/AppContext'
import { useAsync } from '../hooks/useAsync'

const API_BASE = (import.meta.env.VITE_API_BASE as string | undefined) || '(eyni origin / Vite proxy)'

export default function Settings() {
  const { user, mock, setMock, collapsed, setCollapsed, signOut } = useApp()
  const navigate = useNavigate()
  const health = useAsync(async () => {
    const res = await fetch(`${(import.meta.env.VITE_API_BASE as string | undefined) ?? ''}/api/v1/health`)
    return res.ok
  }, [])

  return (
    <>
      <div className="page-head"><div><h2>Ayarlar</h2><p>Hesab, data rejimi və görünüş.</p></div></div>
      <div className="grid grid-2" style={{ alignItems: 'start' }}>
        <Panel title="Hesab">
          <div className="setting"><div><h4>{user?.username ?? '—'}</h4><p>Rol: {user?.role ?? '—'}</p></div>
            <button className="btn btn--sm btn--ghost" onClick={async () => { await signOut(); navigate('/login') }}><LogOut size={14} />Çıxış</button></div>
          <div className="setting"><div><h4>Rollar</h4><p>admin: hər şey · analyst: scan + AI · viewer: yalnız baxış. İstifadəçiləri admin backend-dəki /users səhifəsindən idarə edir.</p></div></div>
        </Panel>

        <Panel title="Data">
          <div className="setting">
            <div><h4>Mock data</h4><p>Backend-siz işləyir: backend-in öz demo scan-larından götürülmüş nəticələr göstərilir. Təqdimat üçün rahatdır.</p></div>
            <button className={`switch ${mock ? 'is-on' : ''}`} onClick={() => setMock(!mock)} aria-pressed={mock} aria-label="Mock data" />
          </div>
          <div className="setting">
            <div><h4>Backend</h4><p className="mono">{API_BASE}</p></div>
            {health.loading ? <Pill t="muted" text="yoxlanır" /> : health.data ? <Pill t="ok" text="işləyir" /> : <Pill t="danger" text="cavab yoxdur" />}
          </div>
          <div className="setting"><div><h4>Scan rejimi</h4><p>Omicron yalnız passiv mənbələrdən istifadə edir. Aktiv scan backend-də bağlıdır.</p></div><span className="flag flag--passive">PASSIVE</span></div>
        </Panel>

        <Panel title="Görünüş">
          <div className="setting">
            <div><h4>Yığılmış menyu</h4><p>Sol menyu yalnız ikonları göstərsin.</p></div>
            <button className={`switch ${collapsed ? 'is-on' : ''}`} onClick={() => setCollapsed(!collapsed)} aria-pressed={collapsed} aria-label="Yığılmış menyu" />
          </div>
        </Panel>

        <Panel title="Haqqında">
          <p className="muted">Omicron — External Attack Surface & Brand Protection. FireWall 26, mövzu A2. Data yalnız açıq bazalardan gəlir (CT logları, Netlas, OTX, Shodan, Censys, NVD, CISA KEV, threat feed-lər).</p>
        </Panel>
      </div>
    </>
  )
}
