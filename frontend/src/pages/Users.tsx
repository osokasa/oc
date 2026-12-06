import { useEffect, useState } from 'react'
import type { FormEvent } from 'react'
import { Check, RefreshCw, ShieldAlert, Trash2, UserPlus, X } from 'lucide-react'
import type { Role, UserAccount } from '../api/types'
import { Avatar, PasswordInput, PasswordRules } from '../components/AuthFields'
import { Empty, Notice, Panel, Pill, Spinner } from '../components/ui'
import { useApp } from '../context/AppContext'
import { useAsync } from '../hooks/useAsync'
import { normalizeName, passwordOk, ROLE_HINT, ROLE_LABEL, ROLES, USERNAME_RE } from '../lib/auth'
import { shortTime } from '../lib/format'

type Flash = { kind: 'ok' | 'error'; text: string } | null

/** Admin: qeydiyyat sorğularını təsdiqlə / rədd et, rolları dəyiş, hesab yarat və ya sil. */
export default function Users() {
  const { api, user, refreshPending } = useApp()
  const list = useAsync(() => (user?.role === 'admin' ? api.listUsers() : Promise.resolve([])), [api, user?.role])
  const [flash, setFlash] = useState<Flash>(null)
  const [creating, setCreating] = useState(false)

  useEffect(() => {
    if (!flash) return
    const t = setTimeout(() => setFlash(null), 4500)
    return () => clearTimeout(t)
  }, [flash])

  if (user?.role !== 'admin') {
    return <Notice kind="warn" icon={<ShieldAlert size={16} />}>Bu səhifə yalnız admin üçündür.</Notice>
  }

  /** Bir dəyişikliyi et, siyahını və menyudakı nişanı yenilə. */
  async function run(action: () => Promise<void>, ok: string) {
    try {
      await action()
      setFlash({ kind: 'ok', text: ok })
    } catch (e) {
      setFlash({ kind: 'error', text: (e as Error).message })
    }
    await Promise.all([list.reload(true), refreshPending()])
  }

  const all = list.data ?? []
  const pending = all.filter((u) => u.status === 'pending')
  const active = all.filter((u) => u.status === 'active')

  return (
    <>
      <div className="page-head">
        <div>
          <h2>İstifadəçilər</h2>
          <p>Qeydiyyatdan keçən hər kəs əvvəlcə <b>təsdiq gözləyir</b>. Rolu siz seçirsiniz: {ROLES.map((r) => `${ROLE_LABEL[r].toLowerCase()} (${ROLE_HINT[r]})`).join(', ')}.</p>
        </div>
        <div className="page-head__tools">
          <button className="icon-btn" onClick={() => void list.reload()} aria-label="Yenilə"><RefreshCw size={16} /></button>
          <button className="btn btn--primary" onClick={() => setCreating(!creating)}><UserPlus size={16} />Yeni istifadəçi</button>
        </div>
      </div>

      {flash && <div className={`toast toast--${flash.kind}`} role="status">{flash.kind === 'ok' ? <Check size={16} /> : <X size={16} />}{flash.text}</div>}
      {list.error && <Notice kind="danger">{list.error.message}</Notice>}

      <div className="stack">
        {creating && <CreateUser onCreated={async (text) => { setCreating(false); setFlash({ kind: 'ok', text }); await list.reload(true) }} />}

        <Panel title={<span className="title-count">Təsdiq gözləyən sorğular <span className={`count ${pending.length ? 'count--hot' : ''}`}>{pending.length}</span></span>}
          hint="Yeni qeydiyyatlar burada görünür. Təsdiq edəndə rolu seçin.">
          {list.loading && !list.data ? <Spinner /> : pending.length === 0 ? (
            <Empty text="Gözləyən sorğu yoxdur." icon={<Check size={26} />} />
          ) : (
            <div className="req-list">
              {pending.map((u) => (
                <Request key={u.username} account={u}
                  onApprove={(role) => run(() => api.approveUser(u.username, role), `${u.username} təsdiqləndi: ${ROLE_LABEL[role]}.`)}
                  onReject={() => run(() => api.deleteUser(u.username), `${u.username} sorğusu rədd edildi.`)} />
              ))}
            </div>
          )}
        </Panel>

        <Panel title={<span className="title-count">Aktiv hesablar <span className="count">{active.length}</span></span>}>
          <div className="table-wrap table-wrap--flat">
            <table className="table">
              <thead><tr><th>İstifadəçi</th><th>Rol</th><th className="hide-sm">Yaradılıb</th><th aria-label="Əməliyyat" /></tr></thead>
              <tbody>
                {active.map((u) => {
                  const self = u.username === user.username
                  return (
                    <tr key={u.username}>
                      <td><span className="who"><Avatar name={u.username} /><span><span className="mono">{u.username}</span>{self && <> <Pill t="accent" text="siz" /></>}</span></span></td>
                      <td>
                        <select className="input select input--sm" value={u.role} disabled={self} aria-label={`${u.username} rolu`}
                          title={self ? 'Öz rolunuzu dəyişə bilməzsiniz' : undefined}
                          onChange={(e) => {
                            const role = e.target.value as Role
                            void run(() => api.setRole(u.username, role), `${u.username}: rol ${ROLE_LABEL[role]} oldu.`)
                          }}>
                          {ROLES.map((r) => <option key={r} value={r}>{ROLE_LABEL[r]}</option>)}
                        </select>
                      </td>
                      <td className="mono faint hide-sm">{shortTime(u.createdAt)}</td>
                      <td className="right">
                        {!self && <ConfirmButton label="Sil" confirmLabel="Silinsin?" onConfirm={() => run(() => api.deleteUser(u.username), `${u.username} silindi.`)} />}
                      </td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </div>
        </Panel>
      </div>
    </>
  )
}

function Request({ account, onApprove, onReject }: { account: UserAccount; onApprove: (role: Role) => Promise<void>; onReject: () => Promise<void> }) {
  const [role, setRole] = useState<Role>('viewer')
  const [busy, setBusy] = useState(false)
  const act = async (fn: () => Promise<void>) => { setBusy(true); await fn(); setBusy(false) }
  return (
    <article className="req">
      <div className="req__head">
        <Avatar name={account.username} />
        <div className="req__who">
          <span className="mono">{account.username}</span>
          <span className="faint small">{shortTime(account.createdAt)}</span>
        </div>
        <Pill t="warn" text="gözləyir" />
      </div>
      <p className={`req__note ${account.note ? '' : 'faint'}`}>{account.note || 'Qeyd yazılmayıb.'}</p>
      <div className="req__actions">
        <select className="input select input--sm" value={role} onChange={(e) => setRole(e.target.value as Role)} aria-label={`${account.username} üçün rol`}>
          {ROLES.map((r) => <option key={r} value={r}>{ROLE_LABEL[r]}</option>)}
        </select>
        <button className="btn btn--sm btn--primary" disabled={busy} onClick={() => act(() => onApprove(role))}><Check size={14} />Təsdiqlə</button>
        <ConfirmButton label="Rədd et" confirmLabel="Rədd edilsin?" disabled={busy} onConfirm={() => act(onReject)} />
      </div>
    </article>
  )
}

/** Brauzer confirm() əvəzinə: birinci klik düyməni "silah"layır, 3 saniyə ərzində ikinci klik təsdiqdir. */
function ConfirmButton({ label, confirmLabel, onConfirm, disabled }: { label: string; confirmLabel: string; onConfirm: () => void | Promise<void>; disabled?: boolean }) {
  const [armed, setArmed] = useState(false)
  useEffect(() => {
    if (!armed) return
    const t = setTimeout(() => setArmed(false), 3000)
    return () => clearTimeout(t)
  }, [armed])
  return (
    <button className={`btn btn--sm btn--danger ${armed ? 'is-armed' : ''}`} disabled={disabled}
      onClick={() => { if (armed) { setArmed(false); void onConfirm() } else setArmed(true) }}>
      <Trash2 size={14} />{armed ? confirmLabel : label}
    </button>
  )
}

function CreateUser({ onCreated }: { onCreated: (text: string) => Promise<void> }) {
  const { api } = useApp()
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [role, setRole] = useState<Role>('viewer')
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const name = normalizeName(username)
  const ready = USERNAME_RE.test(name) && passwordOk(password)

  async function onSubmit(e: FormEvent) {
    e.preventDefault()
    setBusy(true)
    setError(null)
    try {
      await api.createUser(name, password, role)
      await onCreated(`${name} yaradıldı: ${ROLE_LABEL[role]}. Şifrəni ona təhlükəsiz yolla çatdırın.`)
    } catch (err) {
      setError((err as Error).message)
    } finally {
      setBusy(false)
    }
  }

  return (
    <Panel title="Yeni istifadəçi" hint="Admin yaradan hesab təsdiq gözləmir, dərhal aktivdir.">
      <form className="create-user" onSubmit={onSubmit} noValidate>
        <label className="field">İstifadəçi adı
          <input className="input" value={username} onChange={(e) => setUsername(e.target.value.toLowerCase())} maxLength={32}
            autoCapitalize="none" spellCheck={false} autoComplete="off" autoFocus />
        </label>
        <label className="field">Şifrə
          <PasswordInput value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="new-password" />
        </label>
        <label className="field">Rol
          <select className="input select" value={role} onChange={(e) => setRole(e.target.value as Role)}>
            {ROLES.map((r) => <option key={r} value={r}>{ROLE_LABEL[r]}: {ROLE_HINT[r]}</option>)}
          </select>
        </label>
        <div className="create-user__foot">
          <PasswordRules password={password} />
          <button className="btn btn--primary" disabled={!ready || busy}>{busy ? <Spinner /> : 'Yarat'}</button>
        </div>
        {error && <p className="form-error" role="alert">{error}</p>}
      </form>
    </Panel>
  )
}
