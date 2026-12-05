import { defineConfig, loadEnv } from 'vite'
import react from '@vitejs/plugin-react'

// Backend (python run.py) default: http://127.0.0.1:8000, sertifikatla: https://127.0.0.1:8443
// Fərqlidirsə: frontend/.env.local -> BACKEND_URL=https://127.0.0.1:8443
export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, process.cwd(), '')
  const target = env.BACKEND_URL || 'http://127.0.0.1:8000'
  // Frontend eyni origin-dən işləsin deyə bu yollar backend-ə ötürülür (session cookie + CSRF üçün vacibdir)
  const proxy = Object.fromEntries(
    ['/api', '/login', '/logout', '^/scans/[^/]+/export'].map((path) => [path, { target, changeOrigin: true, secure: false }]),
  )
  return {
    base: './',
    plugins: [react()],
    server: { port: 5173, proxy },
    preview: { port: 4173, proxy },
  }
})
