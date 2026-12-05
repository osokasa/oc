import { createContext, useContext, useState } from 'react'
import type { ReactNode } from 'react'
import type { ScanJob, ScanResults } from '../api/types'

// Hal-hazırda açıq olan scan: Sidebar (saylar), Topbar (domen) və AI chat (kontekst) bunu oxuyur.
interface CurrentScan {
  job: ScanJob | null
  results: ScanResults | null
  set: (job: ScanJob | null, results: ScanResults | null) => void
}

const Ctx = createContext<CurrentScan | null>(null)

export function CurrentScanProvider({ children }: { children: ReactNode }) {
  const [state, setState] = useState<{ job: ScanJob | null; results: ScanResults | null }>({ job: null, results: null })
  return (
    <Ctx.Provider value={{ ...state, set: (job, results) => setState({ job, results }) }}>
      {children}
    </Ctx.Provider>
  )
}

export function useCurrentScan() {
  const ctx = useContext(Ctx)
  if (!ctx) throw new Error('useCurrentScan must be inside CurrentScanProvider')
  return ctx
}

/** Scan səhifələrində nəticələr həmişə var (ScanShell yalnız hazır olanda render edir). */
export function useResults(): ScanResults {
  const { results } = useCurrentScan()
  if (!results) throw new Error('No scan results loaded')
  return results
}
