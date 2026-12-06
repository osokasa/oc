import { useState } from 'react'
import { Link } from 'react-router-dom'
import { FileText, LogOut, ScrollText } from 'lucide-react'
import { useApp } from '../context/AppContext'
import { TERMS, TERMS_SUMMARY, TERMS_VERSION } from '../lib/terms'
import { Spinner } from './ui'

const LOGO = `${import.meta.env.BASE_URL}logo-full.png`

/** Şərtlərin tam mətni (qeydiyyat drawer-i, /terms səhifəsi və ilk giriş ekranı eyni mətni göstərir). */
export function TermsContent() {
  return (
    <div className="terms">
      <p className="terms__version">Versiya {TERMS_VERSION}</p>
      {TERMS.map((section) => (
        <section key={section.title}>
          <h3>{section.title}</h3>
          <ul>{section.items.map((item) => <li key={item}>{item}</li>)}</ul>
        </section>
      ))}
    </div>
  )
}

/** Qeydiyyatda və ilk girişdə: qısa xülasə + məcburi checkbox. */
export function TermsConsent({ checked, onChange, onOpen }: { checked: boolean; onChange: (v: boolean) => void; onOpen?: () => void }) {
  return (
    <div className="consent">
      <p><ScrollText size={15} />{TERMS_SUMMARY}</p>
      <label className="consent__check">
        <input type="checkbox" className="tick" checked={checked} onChange={(e) => onChange(e.target.checked)} required />
        <span>
          <b>İstifadə şərtlərini</b> və <b>fəaliyyət jurnalı qaydalarını</b> oxudum, qəbul edirəm.
          {onOpen && <> <button type="button" className="text-link link-btn--inline" onClick={onOpen}>Tam mətni oxu</button></>}
        </span>
      </label>
    </div>
  )
}

/** Public səhifə: /#/terms (girişsiz oxumaq olar). */
export function TermsPage() {
  return (
    <div className="terms-page">
      <div className="terms-page__card">
        <img src={LOGO} alt="Omicron" className="terms-page__logo" />
        <h1><FileText size={22} />İstifadə şərtləri və fəaliyyət jurnalı</h1>
        <TermsContent />
        <Link to="/register" className="btn btn--primary">Qeydiyyata qayıt</Link>
      </div>
    </div>
  )
}

/** Şərtləri hələ qəbul etməyən hesab (admin yaradıb və ya şərtlər yenilənib) davam etməzdən əvvəl görür. */
export function TermsGate() {
  const { api, refreshSession, signOut } = useApp()
  const [checked, setChecked] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)

  async function accept() {
    setBusy(true)
    setError(null)
    try {
      await api.acceptTerms(TERMS_VERSION)
      await refreshSession()
    } catch (e) {
      setError((e as Error).message)
      setBusy(false)
    }
  }

  return (
    <div className="terms-page">
      <div className="terms-page__card">
        <img src={LOGO} alt="Omicron" className="terms-page__logo" />
        <h1><FileText size={22} />Davam etməzdən əvvəl</h1>
        <p className="muted">Hesabınız admin tərəfindən yaradılıb və ya şərtlər yenilənib. Omicron-dan istifadə üçün aşağıdakıları qəbul etməlisiniz.</p>
        <div className="terms-page__scroll"><TermsContent /></div>
        <TermsConsent checked={checked} onChange={setChecked} />
        {error && <p className="form-error" role="alert">{error}</p>}
        <div className="terms-page__actions">
          <button className="btn btn--ghost" onClick={() => void signOut()}><LogOut size={15} />Çıxış</button>
          <button className="btn btn--primary" disabled={!checked || busy} onClick={accept}>{busy ? <Spinner /> : 'Qəbul edirəm'}</button>
        </div>
      </div>
    </div>
  )
}
