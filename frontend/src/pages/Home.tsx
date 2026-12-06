import { useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { RefreshCw } from 'lucide-react'
import ScanBox from '../components/ScanBox'
import { DataTable, Notice, Panel, Pill, Seg } from '../components/ui'
import { useApp } from '../context/AppContext'
import { useAsync } from '../hooks/useAsync'
import { label, shortTime } from '../lib/format'
import type { ScanJob } from '../api/types'

export default function Home() {
  const { api, user } = useApp()
  const navigate = useNavigate()
  const [scope, setScope] = useState<'mine' | 'team'>(user?.role === 'viewer' ? 'team' : 'mine')
  const scans = useAsync(() => api.listScans({ mine: scope === 'mine' }), [api, scope])

  return (
    <>
      <ScanBox />
      <div className="recent" style={{ margin: '0 auto' }}>
        <Panel title="Son scan-lar" hint={scope === 'mine' ? 'Sizin başlatdığınız son 20 scan' : 'Komandanın son 20 scan-ı'} action={
          <div className="page-head__tools">
            <Seg<'mine' | 'team'> value={scope} onChange={setScope} options={[{ value: 'mine', label: 'Mənim' }, { value: 'team', label: 'Komanda' }]} />
            <button className="icon-btn" onClick={() => scans.reload()} aria-label="Yenilə"><RefreshCw size={16} /></button>
          </div>
        }>
          {scans.error && <Notice kind="danger">{scans.error.message}</Notice>}
          <DataTable<ScanJob>
            rows={scans.data ?? []}
            pageSize={8}
            onRowClick={(j) => navigate(`/scan/${j.id}`)}
            empty={scans.loading ? 'Yüklənir…' : 'Hələ scan yoxdur. Yuxarıda domen yazın və ya demo seçin.'}
            columns={[
              { key: 'd', header: 'Domen', render: (j) => <span className="mono">{j.rootDomain}</span>, sort: (j) => j.rootDomain },
              { key: 's', header: 'Status', render: (j) => <Pill code={j.status} /> },
              { key: 'o', header: 'Data', render: (j) => label(j.dataOrigin) },
              { key: 't', header: 'Başlayıb', render: (j) => <span className="mono">{shortTime(j.createdAt)}</span>, sort: (j) => j.createdAt },
              { key: 'u', header: 'Kim', render: (j) => j.startedBy },
            ]}
          />
        </Panel>
      </div>
    </>
  )
}
