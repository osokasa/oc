import { createContext, useCallback, useContext, useEffect, useMemo, useState } from 'react'
import type { ReactNode } from 'react'
import { realApi } from '../api/client'
import { mockApi } from '../api/mock'
import type { Api, SessionInfo } from '../api/types'

function read(key: string, fallback: string) {
  try {
    return localStorage.getItem(key) ?? fallback
  } catch {
    return fallback
  }
}
function write(key: string, value: string) {
  try {
    localStorage.setItem(key, value)
  } catch {
    /* private mode və s. */
  }
}

// VITE_DEFAULT_MOCK=true olarsa ilk açılışda mock rejim aktiv olur (məs. backend-siz demo üçün).
const DEFAULT_MOCK = String(import.meta.env.VITE_DEFAULT_MOCK ?? 'false') === 'true'

interface AppState {
  api: Api
  mock: boolean
  setMock: (on: boolean) => void
  user: SessionInfo | null
  authChecked: boolean
  refreshSession: () => Promise<void>
  signOut: () => Promise<void>
  collapsed: boolean
  setCollapsed: (v: boolean) => void
  lastScanId: string | null
  setLastScanId: (id: string | null) => void
  /** Admin üçün: təsdiq gözləyən qeydiyyat sorğularının sayı (menyudakı nişan). Sessiyadan gəlir. */
  pendingCount: number
  /** Sessiyanı səssiz yenilə (nişan, admin kilidi, şərtlər). */
  refreshPending: () => Promise<void>
}

const Ctx = createContext<AppState | null>(null)

export function AppProvider({ children }: { children: ReactNode }) {
  const [mock, setMockState] = useState(read('omicron.mock', String(DEFAULT_MOCK)) === 'true')
  const [collapsed, setCollapsedState] = useState(read('omicron.collapsed', 'false') === 'true')
  const [lastScanId, setLastScanIdState] = useState<string | null>(read('omicron.lastScan', '') || null)
  const [user, setUser] = useState<SessionInfo | null>(null)
  const [authChecked, setAuthChecked] = useState(false)
  const api = mock ? mockApi : realApi
  const pendingCount = user?.pendingCount ?? 0

  const refreshPending = useCallback(async () => {
    try {
      setUser(await api.session())
    } catch {
      setUser(null)
    }
  }, [api])

  // Admin panelin kilidi bağlananda (vaxt bitib) API 403 ADMIN_LOCKED qaytarır: sessiyanı yenilə, kilid ekranı çıxsın
  useEffect(() => {
    const onLocked = () => void refreshPending()
    window.addEventListener('omicron:admin-locked', onLocked)
    return () => window.removeEventListener('omicron:admin-locked', onLocked)
  }, [refreshPending])

  const refreshSession = useCallback(async () => {
    try {
      setUser(await api.session())
    } catch {
      setUser(null)
    } finally {
      setAuthChecked(true)
    }
  }, [api])

  useEffect(() => {
    setAuthChecked(false)
    void refreshSession()
  }, [refreshSession])

  const value = useMemo<AppState>(
    () => ({
      api,
      mock,
      setMock: (on) => {
        write('omicron.mock', String(on))
        write('omicron.lastScan', '')
        setLastScanIdState(null)
        setMockState(on)
      },
      user,
      authChecked,
      refreshSession,
      signOut: async () => {
        await api.logout()
        setUser(null)
      },
      collapsed,
      setCollapsed: (v) => {
        write('omicron.collapsed', String(v))
        setCollapsedState(v)
      },
      lastScanId,
      setLastScanId: (id) => {
        write('omicron.lastScan', id ?? '')
        setLastScanIdState(id)
      },
      pendingCount,
      refreshPending,
    }),
    [api, mock, user, authChecked, refreshSession, collapsed, lastScanId, pendingCount, refreshPending],
  )

  return <Ctx.Provider value={value}>{children}</Ctx.Provider>
}

export function useApp() {
  const ctx = useContext(Ctx)
  if (!ctx) throw new Error('useApp must be inside AppProvider')
  return ctx
}
