import { useState } from 'react'
import type { InputHTMLAttributes } from 'react'
import { Check, Eye, EyeOff, X } from 'lucide-react'
import { passwordChecks } from '../lib/auth'

/** Şifrə sahəsi + göstər/gizlət düyməsi. */
export function PasswordInput(props: InputHTMLAttributes<HTMLInputElement>) {
  const [shown, setShown] = useState(false)
  return (
    <span className="pw">
      <input className="input" maxLength={256} {...props} type={shown ? 'text' : 'password'} />
      <button type="button" onClick={() => setShown(!shown)} aria-label={shown ? 'Şifrəni gizlət' : 'Şifrəni göstər'} title={shown ? 'Gizlət' : 'Göstər'}>
        {shown ? <EyeOff size={16} /> : <Eye size={16} />}
      </button>
    </span>
  )
}

/** Backend-in şifrə qaydaları, yazdıqca yaşıl olur. */
export function PasswordRules({ password }: { password: string }) {
  return (
    <ul className="pw-rules" aria-label="Şifrə qaydaları">
      {passwordChecks(password).map((c) => (
        <li key={c.key} className={c.ok ? 'ok' : ''}>
          {c.ok ? <Check size={13} strokeWidth={3} /> : <X size={13} />}{c.label}
        </li>
      ))}
    </ul>
  )
}

export function Avatar({ name, size }: { name: string; size?: number }) {
  return <span className="avatar" style={size ? { width: size, height: size, fontSize: size * 0.4 } : undefined} aria-hidden>{name.slice(0, 1) || '?'}</span>
}
