import { Link } from 'react-router-dom'
import { Check, KeyRound, Lock, Minus, ShieldCheck, UserPlus } from 'lucide-react'
import type { Role } from '../api/types'
import { Panel } from '../components/ui'
import { useApp } from '../context/AppContext'
import { useAsync } from '../hooks/useAsync'
import { ROLE_LABEL, ROLES } from '../lib/auth'

type Cell = boolean | string

/** Serverdəki yoxlamaların xəritəsi (require_role, app/core/scope.py). Frontend yalnız göstərir, qərarı server verir. */
const MATRIX: { action: string; cells: Record<Role, Cell> }[] = [
  { action: 'Scan nəticələrinə baxmaq, CSV/JSON export', cells: { viewer: true, analyst: true, admin: true } },
  { action: 'Sübut paketi yükləmək', cells: { viewer: true, analyst: true, admin: true } },
  { action: 'Öz fəaliyyət jurnalını görmək', cells: { viewer: true, analyst: true, admin: true } },
  { action: 'Demo domenləri scan etmək', cells: { viewer: false, analyst: true, admin: true } },
  { action: 'Real domen scan etmək', cells: { viewer: false, analyst: 'yalnız SCOPE_ALLOWLIST', admin: true } },
  { action: 'AI fəaliyyət planı və chat', cells: { viewer: false, analyst: true, admin: true } },
  { action: 'Admin panel (şifrə ilə təkrar təsdiq)', cells: { viewer: false, analyst: false, admin: true } },
  { action: 'Hesabları təsdiqləmək, rol dəyişmək, silmək', cells: { viewer: false, analyst: false, admin: true } },
  { action: 'Scan silmək', cells: { viewer: false, analyst: false, admin: true } },
  { action: 'Bütün istifadəçilərin fəaliyyət jurnalı (səbəb ilə)', cells: { viewer: false, analyst: false, admin: true } },
]

const RULES = [
  { icon: ShieldCheck, text: 'Rol hər sorğuda serverdə bazadan oxunur. Düyməni gizlətmək yox, server rədd edir; rolu dəyişən istifadəçinin hüququ dərhal dəyişir.' },
  { icon: Lock, text: 'Admin panel üçün admin rolu kifayət deyil: şifrə yenidən yazılır, panel 15 dəqiqə açıq qalır. Çıxışda və ya "İndi kilidlə" ilə bağlanır.' },
  { icon: KeyRound, text: 'Admin öz admin rolunu götürə və öz hesabını silə bilməz; sonuncu admin həmişə qalır.' },
  { icon: UserPlus, text: 'Qeydiyyatla gələn hesab həmişə "Baxış" roludur və admin təsdiqləyənə qədər daxil ola bilmir. Admin rolunu yalnız başqa admin verə bilər.' },
  { icon: ShieldCheck, text: 'Rolu çatmayan hər sorğu jurnala "İcazəsiz cəhd", səhv admin şifrəsi isə uğursuz "Admin panel açılışı" kimi yazılır.' },
]

export default function AdminPermissions() {
  const { api } = useApp()
  const users = useAsync(() => api.listUsers(), [api])
  const active = (users.data ?? []).filter((u) => u.status === 'active')
  const count = (role: Role) => active.filter((u) => u.role === role).length
  const admins = active.filter((u) => u.role === 'admin').map((u) => u.username)

  return (
    <div className="stack">
      <div className="grid grid-3">
        {ROLES.map((role) => (
          <div className="panel kpi" key={role}>
            <span className="kpi__label">{ROLE_LABEL[role]}</span>
            <span className="kpi__value">{users.data ? count(role) : '—'}</span>
            <span className="kpi__detail">{role === 'admin' ? admins.join(', ') || '—' : 'aktiv hesab'}</span>
          </div>
        ))}
      </div>

      <Panel title="Səlahiyyət xəritəsi" hint="Hər rol nə edə bilər. Rolu dəyişmək üçün: İstifadəçilər bölməsi."
        action={<Link to="/admin/users" className="btn btn--sm">Rolları dəyiş</Link>}>
        <div className="table-wrap table-wrap--flat">
          <table className="table perm">
            <thead><tr><th>Əməliyyat</th>{ROLES.map((r) => <th key={r} className="center">{ROLE_LABEL[r]}</th>)}</tr></thead>
            <tbody>
              {MATRIX.map((row) => (
                <tr key={row.action}>
                  <td>{row.action}</td>
                  {ROLES.map((r) => {
                    const cell = row.cells[r]
                    return (
                      <td key={r} className="center">
                        {cell === true ? <span className="perm__yes" aria-label="bəli"><Check size={15} strokeWidth={3} /></span>
                          : cell === false ? <span className="perm__no" aria-label="xeyr"><Minus size={15} /></span>
                            : <span className="small muted">{cell}</span>}
                      </td>
                    )
                  })}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Panel>

      <Panel title="Admin panelə giriş qaydaları">
        <ul className="rules-list">
          {RULES.map((rule) => <li key={rule.text}><rule.icon size={16} /><span>{rule.text}</span></li>)}
        </ul>
      </Panel>
    </div>
  )
}
