// Login / qeydiyyat qaydaları. Backend-dəki app/security/users.py və passwords.py ilə eynidir:
// burada yoxlamaq sadəcə istifadəçiyə tez cavab vermək üçündür, əsl yoxlama serverdədir.
import type { Role } from '../api/types'

export const USERNAME_RE = /^[a-z0-9_.-]{3,32}$/
export const NOTE_MAX = 200
export const ROLES: Role[] = ['viewer', 'analyst', 'admin']

export const ROLE_LABEL: Record<Role, string> = { admin: 'Admin', analyst: 'Analitik', viewer: 'Baxış' }
export const ROLE_HINT: Record<Role, string> = {
  admin: 'hər şey + istifadəçiləri idarə edir',
  analyst: 'scan başladır, AI planı alır',
  viewer: 'yalnız nəticələrə baxır',
}

export function passwordChecks(password: string) {
  return [
    { key: 'len', label: '10+ simvol', ok: password.length >= 10 },
    { key: 'upper', label: 'Böyük hərf', ok: password.toLowerCase() !== password },
    { key: 'lower', label: 'Kiçik hərf', ok: password.toUpperCase() !== password },
    { key: 'digit', label: 'Rəqəm', ok: /\d/.test(password) },
  ]
}

export const passwordOk = (password: string) => passwordChecks(password).every((c) => c.ok)

/** " Rufat.J " -> "rufat.j": server də adı belə saxlayır. */
export const normalizeName = (name: string) => name.trim().toLowerCase()

/** Serverin ingiliscə mesajlarını Azərbaycan dilinə çevirir (kod və ya mətnə görə). */
const BY_CODE: Record<string, string> = {
  BAD_LOGIN: 'İstifadəçi adı və ya şifrə səhvdir.',
  ACCOUNT_PENDING: 'Hesabınız hələ admin təsdiqini gözləyir. Təsdiqdən sonra daxil ola bilərsiniz.',
  REGISTRATION_CLOSED: 'Qeydiyyat bağlıdır. Hesab üçün admin-ə yazın.',
  FORBIDDEN: 'Bu əməliyyat üçün icazəniz yoxdur (və ya sessiya köhnəlib, səhifəni yeniləyin).',
  INVALID_REQUEST: 'Sahələrdən biri boşdur və ya çox uzundur.',
  BAD_PASSWORD: 'Şifrə səhvdir.',
  ADMIN_LOCKED: 'Admin panelin vaxtı bitdi. Şifrənizi yenidən yazın.',
  REASON_REQUIRED: 'Jurnala niyə baxdığınızı seçin.',
  TERMS_REQUIRED: 'Şərtləri qəbul edin. Səhifə köhnədirsə, yeniləyin.',
  TERMS_OUTDATED: 'Şərtlər yenilənib. Səhifəni yeniləyib yenidən oxuyun.',
  SCAN_RUNNING: 'Scan hələ işləyir, bitəndən sonra silin.',
}
const BY_TEXT: [RegExp, string][] = [
  [/^Username/i, 'İstifadəçi adı: 3–32 simvol; kiçik hərf, rəqəm, nöqtə, tire və ya alt xətt.'],
  [/No such user/i, 'Belə istifadəçi yoxdur.'],
  [/already exists/i, 'Bu istifadəçi adı artıq tutulub.'],
  [/at least \d+ characters/i, 'Şifrə ən az 10 simvol olmalıdır.'],
  [/upper-case and lower-case/i, 'Şifrədə həm böyük, həm kiçik hərf olsun.'],
  [/one digit/i, 'Şifrədə ən az bir rəqəm olsun.'],
  [/Too many requests are waiting/i, 'Hazırda çox sorğu təsdiq gözləyir. Bir az sonra yenidən yoxlayın.'],
  [/registration requests/i, 'Bu ünvandan çox qeydiyyat sorğusu gəlib. Bir saat sonra yenidən yoxlayın.'],
  [/wrong passwords/i, 'Çox səhv cəhd. 10 dəqiqə gözləyin.'],
  [/own admin role/i, 'Öz admin rolunuzu götürə bilməzsiniz.'],
  [/own account/i, 'Öz hesabınızı silə bilməzsiniz.'],
  [/at least one admin/i, 'Ən az bir admin qalmalıdır.'],
  [/not waiting for approval/i, 'Bu hesab artıq təsdiqlənib.'],
  [/Approve the account first/i, 'Əvvəlcə hesabı təsdiqləyin.'],
]

export function azMessage(code: string, message: string) {
  for (const [re, text] of BY_TEXT) if (re.test(message)) return text
  return BY_CODE[code] ?? message
}
