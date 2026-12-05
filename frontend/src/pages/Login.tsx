import { useState } from 'react'
import type { FormEvent } from 'react'
import { Navigate, useNavigate } from 'react-router-dom'
import { Spinner } from '../components/ui'
import { useApp } from '../context/AppContext'

export default function Login() {
  const { api, user, refreshSession, mock, setMock } = useApp()
  const navigate = useNavigate()
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

  if (user) return <Navigate to="/" replace />

  async function onSubmit(e: FormEvent) {
    e.preventDefault()
    setBusy(true)
    setError(null)
    try {
      await api.login(username, password)
      await refreshSession()
      navigate('/', { replace: true })
    } catch (err) {
      setError((err as Error).message)
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="login">
      <form className="login__card" onSubmit={onSubmit}>
        <div className="brand"><span className="brand__mark"><span /></span><span><span className="brand__name">Omicron</span><span className="brand__tag">Attack surface</span></span></div>
        <div>
          <h1>Daxil ol</h1>
          <p className="muted" style={{ marginTop: 6 }}>Omicron həssas təhlükəsizlik datası göstərir, ona görə hər səhifə hesab tələb edir. Hesabı admin yaradır.</p>
        </div>
        <label>İstifadəçi adı<input className="input" value={username} onChange={(e) => setUsername(e.target.value)} autoComplete="username" required maxLength={64} /></label>
        <label>Şifrə<input className="input" type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="current-password" required maxLength={256} /></label>
        {error && <p className="form-error" role="alert" style={{ margin: 0 }}>{error}</p>}
        <button className="btn btn--primary" style={{ height: 44 }} disabled={busy}>{busy ? <Spinner /> : 'Daxil ol'}</button>
        {!mock && <button type="button" className="link-btn" onClick={() => setMock(true)}>Backend yoxdur? Mock data ilə bax →</button>}
      </form>
    </div>
  )
}
