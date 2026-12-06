import { useState } from 'react'
import type { FormEvent } from 'react'
import { Link, Navigate, useLocation, useNavigate } from 'react-router-dom'
import { CheckCircle2, Clock, FileCheck2, Radar, ShieldCheck } from 'lucide-react'
import type { ApiError } from '../api/types'
import { PasswordInput, PasswordRules } from '../components/AuthFields'
import { TermsConsent, TermsContent } from '../components/Terms'
import { Drawer, Notice, Spinner } from '../components/ui'
import { useApp } from '../context/AppContext'
import { useAsync } from '../hooks/useAsync'
import { normalizeName, NOTE_MAX, passwordOk, USERNAME_RE } from '../lib/auth'
import { TERMS_VERSION } from '../lib/terms'

const LOGO = `${import.meta.env.BASE_URL}logo-full.png`

/** /login və /register: solda brend paneli, sağda iki tab (Daxil ol / Qeydiyyat). */
export default function Login() {
  const { api, user, mock, setMock } = useApp()
  const location = useLocation()
  const tab = location.pathname === '/register' ? 'register' : 'login'
  const state = useAsync(() => api.authState(), [api])
  const registrationOpen = state.data?.registrationOpen ?? true

  if (user) return <Navigate to="/" replace />

  return (
    <div className="auth">
      <aside className="auth__side">
        <img className="auth__logo" src={LOGO} alt="Omicron: External Attack Surface & Brand Protection" />
        <div className="auth__pitch">
          <h2>Hücum səthinizi <em>hücumçudan əvvəl</em> görün</h2>
          <p>Omicron subdomenləri, açıq servisləri, sertifikatları və saxta domenləri yalnız açıq mənbələrdən toplayır və hansına əvvəl baxmaq lazım olduğunu deyir.</p>
          <ul className="auth__points">
            <li><Radar size={18} /><span><b>Yalnız passiv.</b> Şirkətin serverlərinə bir paket də göndərilmir.</span></li>
            <li><ShieldCheck size={18} /><span><b>Qərar növbəsi.</b> Hər tapıntı T·E·C·K ilə izah olunur, səs-küy ayrılır.</span></li>
            <li><FileCheck2 size={18} /><span><b>Sübut paketi.</b> SHA-256 möhürlü JSON: takedown və tiket üçün hazır.</span></li>
          </ul>
        </div>
        <p className="auth__foot" lang="en">FireWall 26 · A2 · Passive EASM</p>
      </aside>

      <main className="auth__main">
        <div className="auth__card">
          <img className="auth__mobile-logo" src={LOGO} alt="Omicron" />
          <nav className="tabs" aria-label="Giriş və ya qeydiyyat">
            <Link to="/login" replace className={tab === 'login' ? 'is-active' : ''} aria-current={tab === 'login' ? 'page' : undefined}>Daxil ol</Link>
            <Link to="/register" replace className={tab === 'register' ? 'is-active' : ''} aria-current={tab === 'register' ? 'page' : undefined}>Qeydiyyat</Link>
          </nav>

          {state.error && !mock && (
            <Notice kind="danger">
              {state.error.message}{' '}
              <button type="button" className="link-btn link-btn--inline" onClick={() => setMock(true)}>Mock data ilə bax →</button>
            </Notice>
          )}

          {tab === 'login' ? <LoginForm /> : registrationOpen ? <RegisterForm /> : (
            <Notice kind="warn">Qeydiyyat bu serverdə bağlıdır (<span className="mono">ALLOW_REGISTRATION=0</span>). Hesab üçün admin-ə yazın.</Notice>
          )}

          <div className="auth__mode">
            {mock ? (
              <>
                <span className="faint small">Mock rejim: istənilən ad və şifrə ilə daxil olmaq olar.</span>
                <button type="button" className="link-btn" onClick={() => setMock(false)}>Real backend-ə qayıt</button>
              </>
            ) : (
              <button type="button" className="link-btn" onClick={() => setMock(true)}>Backend yoxdur? Mock data ilə bax →</button>
            )}
            <Link to="/terms" className="link-btn">İstifadə şərtləri və fəaliyyət jurnalı</Link>
          </div>
        </div>
      </main>
    </div>
  )
}

function LoginForm() {
  const { api, refreshSession } = useApp()
  const navigate = useNavigate()
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [error, setError] = useState<ApiError | null>(null)
  const [busy, setBusy] = useState(false)

  async function onSubmit(e: FormEvent) {
    e.preventDefault()
    setBusy(true)
    setError(null)
    try {
      await api.login(username, password)
      await refreshSession()
      navigate('/', { replace: true })
    } catch (err) {
      setError(err as ApiError)
    } finally {
      setBusy(false)
    }
  }

  return (
    <form className="auth__form" onSubmit={onSubmit}>
      <div>
        <h1>Xoş gəldiniz</h1>
        <p className="muted">Hesabınızla daxil olun. Nəticələr həssas datadır, ona görə hər səhifə giriş tələb edir.</p>
      </div>
      <label className="field">İstifadəçi adı
        <input className="input" value={username} onChange={(e) => setUsername(e.target.value)} autoComplete="username"
          autoCapitalize="none" spellCheck={false} required maxLength={64} autoFocus />
      </label>
      <label className="field">Şifrə
        <PasswordInput value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="current-password" required />
      </label>
      {error && (error.code === 'ACCOUNT_PENDING'
        ? <Notice kind="warn" icon={<Clock size={16} />}>{error.message}</Notice>
        : <p className="form-error" role="alert">{error.message}</p>)}
      <button className="btn btn--primary btn--lg" disabled={busy}>{busy ? <Spinner /> : 'Daxil ol'}</button>
      <p className="faint small center">Hesabınız yoxdur? <Link to="/register" replace className="text-link">Qeydiyyatdan keçin</Link></p>
    </form>
  )
}

function RegisterForm() {
  const { api } = useApp()
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [confirm, setConfirm] = useState('')
  const [note, setNote] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const [sentAs, setSentAs] = useState<string | null>(null)
  const [agreed, setAgreed] = useState(false)
  const [termsOpen, setTermsOpen] = useState(false)

  const name = normalizeName(username)
  const nameOk = USERNAME_RE.test(name)
  const match = confirm.length > 0 && confirm === password
  const ready = nameOk && passwordOk(password) && match && agreed

  async function onSubmit(e: FormEvent) {
    e.preventDefault()
    if (!ready) return
    setBusy(true)
    setError(null)
    try {
      await api.register(name, password, note, TERMS_VERSION)
      setSentAs(name)
    } catch (err) {
      setError((err as Error).message)
    } finally {
      setBusy(false)
    }
  }

  if (sentAs) {
    return (
      <div className="auth__done" role="status">
        <CheckCircle2 size={44} />
        <h1>Sorğu göndərildi</h1>
        <p className="muted"><span className="mono">{sentAs}</span> hesabı yaradıldı və admin təsdiqini gözləyir. Admin rolunuzu (baxış, analitik və ya admin) seçib təsdiqləyəndən sonra daxil ola bilərsiniz.</p>
        <Link to="/login" replace className="btn btn--primary btn--lg">Daxil ol səhifəsinə qayıt</Link>
      </div>
    )
  }

  return (
    <form className="auth__form" onSubmit={onSubmit} noValidate>
      <div>
        <h1>Hesab istəyi</h1>
        <p className="muted">Qeydiyyatdan sonra hesab <b>təsdiq gözləyir</b>: admin rolunuzu seçib təsdiqləyənə qədər daxil olmaq olmur.</p>
      </div>
      <label className="field">İstifadəçi adı
        <input className="input" value={username} onChange={(e) => setUsername(e.target.value.toLowerCase())} autoComplete="username"
          autoCapitalize="none" spellCheck={false} required maxLength={32} aria-invalid={username.length > 0 && !nameOk} autoFocus />
        <span className={`field__hint ${username && !nameOk ? 'is-bad' : ''}`}>3–32 simvol: kiçik hərf, rəqəm, nöqtə, tire, alt xətt</span>
      </label>
      <label className="field">Şifrə
        <PasswordInput value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="new-password" required />
      </label>
      <PasswordRules password={password} />
      <label className="field">Şifrəni təkrarla
        <PasswordInput value={confirm} onChange={(e) => setConfirm(e.target.value)} autoComplete="new-password" required
          aria-invalid={confirm.length > 0 && !match} />
        {confirm.length > 0 && !match && <span className="field__hint is-bad">Şifrələr eyni deyil</span>}
      </label>
      <label className="field"><span>Kimsiniz? <span className="faint">(istəyə bağlı)</span></span>
        <textarea className="input textarea" value={note} onChange={(e) => setNote(e.target.value.slice(0, NOTE_MAX))} rows={2}
          placeholder="Məs: SOC komandası, nəticələrə baxmaq üçün" />
        <span className="field__hint">Admin bunu təsdiq edərkən görür · {note.length}/{NOTE_MAX}</span>
      </label>
      <TermsConsent checked={agreed} onChange={setAgreed} onOpen={() => setTermsOpen(true)} />
      {error && <p className="form-error" role="alert">{error}</p>}
      <button className="btn btn--primary btn--lg" disabled={busy || !ready}>{busy ? <Spinner /> : 'Sorğu göndər'}</button>
      <p className="faint small center">Hesabınız var? <Link to="/login" replace className="text-link">Daxil olun</Link></p>
      <Drawer open={termsOpen} onClose={() => setTermsOpen(false)} title="İstifadə şərtləri və fəaliyyət jurnalı">
        <TermsContent />
        <button type="button" className="btn btn--primary" onClick={() => { setAgreed(true); setTermsOpen(false) }}>Oxudum, qəbul edirəm</button>
      </Drawer>
    </form>
  )
}
