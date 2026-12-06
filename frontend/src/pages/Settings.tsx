import { useNavigate } from 'react-router-dom'
import { Link } from 'react-router-dom'
import { FileText, LogOut, ShieldCheck } from 'lucide-react'
import { Panel, Pill } from '../components/ui'
import { useApp } from '../context/AppContext'
import { useAsync } from '../hooks/useAsync'
import { ROLE_HINT, ROLE_LABEL, ROLES } from '../lib/auth'
import { actionLabel, OUTCOME } from '../lib/audit'
import { shortTime } from '../lib/format'
import { TERMS_VERSION } from '../lib/terms'

const API_BASE = (import.meta.env.VITE_API_BASE as string | undefined) || '(eyni origin / Vite proxy)'

export default function Settings() {
  const { api, user, mock, setMock, collapsed, setCollapsed, signOut } = useApp()
  const activity = useAsync(() => api.myActivity(), [api, user?.username])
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
          <div className="setting"><div><h4>{user?.username ?? '—'}</h4><p>Rol: {user ? ROLE_LABEL[user.role] : '—'}</p></div>
            <button className="btn btn--sm btn--ghost" onClick={async () => { await signOut(); navigate('/login') }}><LogOut size={14} />Çıxış</button></div>
          <div className="setting"><div><h4>Rollar</h4><p>{ROLES.map((r) => `${ROLE_LABEL[r]}: ${ROLE_HINT[r]}`).join(' · ')}.</p></div></div>
          {user?.role === 'admin' && (
            <div className="setting"><div><h4>Admin panel</h4><p>Qeydiyyat sorğuları, rollar, bütün scan-lar.</p></div>
              <button className="btn btn--sm" onClick={() => navigate('/admin')}><ShieldCheck size={14} />Aç</button></div>
          )}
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

        <Panel title="Mənim fəaliyyətim" hint="Jurnalda sizin barənizdə yazılanlar (son 20). Admin bunlara yalnız zəruri hallarda baxır."
          action={<Link to="/terms" className="btn btn--sm btn--ghost"><FileText size={14} />Şərtlər</Link>}>
          {activity.error && <p className="form-error">{activity.error.message}</p>}
          <ul className="activity">
            {(activity.data ?? []).slice(0, 20).map((e) => (
              <li key={e.id}>
                <span className="mono faint">{shortTime(e.at)}</span>
                <span>{actionLabel(e.action)}{e.target && <span className="mono faint"> · {e.target}</span>}</span>
                {e.outcome !== 'ok' ? <Pill t={OUTCOME[e.outcome].tone} text={OUTCOME[e.outcome].text} /> : <span className="mono faint small">{e.ip}</span>}
              </li>
            ))}
            {activity.data?.length === 0 && <li className="faint">Hələ qeyd yoxdur.</li>}
          </ul>
          <p className="faint small" style={{ marginTop: 10 }}>Qəbul etdiyiniz şərtlər: versiya {TERMS_VERSION}</p>
        </Panel>

        <Panel title="Haqqında">
          <p className="muted">Omicron — External Attack Surface & Brand Protection. FireWall 26, mövzu A2. Data yalnız açıq bazalardan gəlir (CT logları, Netlas, OTX, Shodan, Censys, NVD, CISA KEV, threat feed-lər).</p>
        </Panel>
      </div>
    </>
  )
}
