import { existsSync, readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { defineConfig, loadEnv } from 'vite'
import react from '@vitejs/plugin-react'

// HTTPS: `python scripts/make_dev_cert.py` certs/cert.pem + certs/key.pem yaradır. Onlar varsa:
//   - Vite özü https://localhost:5173-də açılır (brauzer -> Vite şifrələnir),
//   - backend-ə https://127.0.0.1:8443 ilə gedir və onun sertifikatını yoxlayır (Vite -> backend şifrələnir).
// Sertifikat yoxdursa, köhnə kimi http (yalnız öz kompüterində inkişaf üçün).
// Başqa ünvan lazımdırsa: frontend/.env.local -> BACKEND_URL=...
const certFile = fileURLToPath(new URL('../certs/cert.pem', import.meta.url))
const keyFile = fileURLToPath(new URL('../certs/key.pem', import.meta.url))
const tls = existsSync(certFile) && existsSync(keyFile) ? { cert: readFileSync(certFile), key: readFileSync(keyFile) } : undefined

export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, process.cwd(), '')
  const backend = new URL(env.BACKEND_URL || (tls ? 'https://127.0.0.1:8443' : 'http://127.0.0.1:8000'))
  const target = backend.protocol === 'https:' && tls
    // öz sertifikatımızı CA kimi veririk: əlaqə şifrəlidir VƏ sertifikat yoxlanılır (secure: true)
    ? { protocol: 'https:', host: backend.hostname, port: Number(backend.port || 443), ca: tls.cert.toString() }
    : backend.origin
  // Frontend eyni origin-dən işləsin deyə bu yollar backend-ə ötürülür (session cookie + CSRF üçün vacibdir)
  const proxy = Object.fromEntries(
    ['/api', '^/scans/[^/]+/export'].map((path) => [path, { target, changeOrigin: true, secure: backend.protocol === 'https:' && Boolean(tls) }]),
  )
  return {
    base: './',
    plugins: [react()],
    server: { port: 5173, proxy, https: tls },
    preview: { port: 4173, proxy, https: tls },
  }
})
