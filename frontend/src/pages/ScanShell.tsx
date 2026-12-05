import { useEffect, useState } from 'react'
import { Link, Outlet, useParams } from 'react-router-dom'
import { TriangleAlert } from 'lucide-react'
import { useApp } from '../context/AppContext'
import { useCurrentScan } from '../context/ScanContext'
import { Loading, Notice } from '../components/ui'

/** /scan/:scanId altındakı bütün səhifələr: scan-ı yükləyir, RUNNING-dirsə gözləyir (polling). */
export default function ScanShell() {
  const { scanId = '' } = useParams()
  const { api, setLastScanId } = useApp()
  const { job, results, set } = useCurrentScan()
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    let alive = true
    let timer: number | undefined
    setError(null)

    async function tick() {
      try {
        const j = await api.getScan(scanId)
        if (!alive) return
        if (j.status === 'RUNNING') {
          set(j, null)
          timer = window.setTimeout(tick, 2500)
          return
        }
        if (j.status === 'FAILED') {
          set(j, null)
          return
        }
        const r = await api.getResults(scanId)
        if (!alive) return
        set(r.scan, r)
        setLastScanId(scanId)
      } catch (e) {
        if (alive) setError((e as Error).message)
      }
    }
    void tick()
    return () => {
      alive = false
      window.clearTimeout(timer)
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [api, scanId])

  // Səhifədən çıxanda topbar/sidebar köhnə scan-ı göstərməsin
  // eslint-disable-next-line react-hooks/exhaustive-deps
  useEffect(() => () => set(null, null), [])

  if (error) return <Notice kind="danger" icon={<TriangleAlert size={18} />}>{error} <Link to="/" style={{ textDecoration: 'underline' }}>Ana səhifəyə qayıt</Link></Notice>

  if (job?.id === scanId && job.status === 'RUNNING') {
    return (
      <div className="running">
        <div className="radar" />
        <h2>{job.rootDomain} scan olunur…</h2>
        <p className="muted">Sertifikat logları, passiv DNS, Shodan, Censys və threat feed-lər eyni anda sorğulanır. Real domen təxminən 1 dəqiqə çəkir; səhifə özü yenilənəcək.</p>
        <div className="progress"><span /></div>
      </div>
    )
  }

  if (job?.id === scanId && job.status === 'FAILED') {
    return <Notice kind="danger" icon={<TriangleAlert size={18} />}>Scan alınmadı: {job.error?.message ?? 'naməlum xəta'}. <Link to="/" style={{ textDecoration: 'underline' }}>Yenidən cəhd et</Link></Notice>
  }

  if (!results || results.scan.id !== scanId) return <Loading />
  return <Outlet />
}
