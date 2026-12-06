import { useMemo, useState } from 'react'
import { Link } from 'react-router-dom'
import { Bar, BarChart, Cell, CartesianGrid, Line, LineChart, Pie, PieChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import { Download, Route, Sparkles, TriangleAlert } from 'lucide-react'
import type { Finding, ScanResults } from '../api/types'
import { ChainCard, Funnel } from '../components/Decision'
import FindingDrawer from '../components/FindingDrawer'
import ScanBox from '../components/ScanBox'
import { Empty, Gauge, Notice, Panel, Pill, Risk, Sev, Spinner } from '../components/ui'
import { useApp } from '../context/AppContext'
import { useResults } from '../context/ScanContext'
import { useAsync } from '../hooks/useAsync'
import {
  bySeverity, countBy, label, scoreSeverity, SEVERITIES, SEVERITY_COLOR, SEVERITY_LABEL, shortDate, shortTime,
} from '../lib/format'

const tooltipStyle = {
  contentStyle: { background: '#121a29', border: '1px solid #2a3850', borderRadius: 10, fontSize: 12 },
  itemStyle: { color: '#eef3fb' },
  labelStyle: { color: '#9fb0c8' },
  cursor: { fill: 'rgba(255,255,255,0.04)' },
}

export default function Overview() {
  const r = useResults()
  const { api, user } = useApp()
  const [open, setOpen] = useState<Finding | null>(null)
  const id = r.scan.id

  const sev = bySeverity(r.findings)
  const ours = r.assets.filter((a) => a.ownership !== 'THIRD_PARTY')
  const decision = r.decision
  const index = decision.riskIndex
  const highPriority = sev.CRITICAL + sev.HIGH
  const openById = (findingId: string) => setOpen(r.findings.find((f) => f.id === findingId) ?? null)

  const sevData = SEVERITIES.map((s) => ({ name: SEVERITY_LABEL[s], value: sev[s], color: SEVERITY_COLOR[s] }))
  const contextData = countBy(r.services, (s) => label(s.context))
  const lookalikeData = [
    { name: 'Feed-lərdə', value: r.lookalikes.filter((l) => l.candidateStatus === 'REPORTED').length, color: SEVERITY_COLOR.CRITICAL },
    { name: 'Mövcud', value: r.lookalikes.filter((l) => l.candidateStatus === 'EXISTS').length, color: SEVERITY_COLOR.HIGH },
    { name: 'Yoxlanmayıb', value: r.lookalikes.filter((l) => l.candidateStatus === 'UNVERIFIED').length, color: '#2a3850' },
  ]
  const certData = countBy(r.certificates, (c) => label(c.status))

  // Eyni domenin əvvəlki scan-ları -> trend
  const history = useAsync(async () => {
    const jobs = (await api.listScans())
      .filter((j) => j.rootDomain === r.scan.rootDomain && (j.status === 'COMPLETED' || j.status === 'PARTIAL') && j.createdAt <= r.scan.createdAt)
      .slice(0, 6)
      .reverse()
    const all = await Promise.all(jobs.map((j) => (j.id === id ? Promise.resolve(r) : api.getResults(j.id).catch(() => null))))
    return all.filter((x): x is ScanResults => !!x).map((x, i) => ({
      name: `#${i + 1} ${shortDate(x.scan.createdAt)}`,
      exposure: x.decision?.riskIndex ?? 0,
      findings: x.findings.length,
      assets: x.assets.filter((a) => a.ownership !== 'THIRD_PARTY').length,
    }))
  }, [api, id])

  const [aiLang, setAiLang] = useState<'az' | 'en'>('az')
  const ai = useAiPlan(id, aiLang)
  const canWrite = user?.role === 'admin' || user?.role === 'analyst'
  const csv = api.exportUrl(id, 'csv')
  const json = api.exportUrl(id, 'json')

  const queue = useMemo(
    () => decision.queue.map((qid) => r.findings.find((f) => f.id === qid)).filter((f): f is Finding => !!f),
    [decision.queue, r.findings],
  )

  return (
    <>
      <ScanBox compact initialDomain={r.scan.rootDomain} />

      <div className="page-head">
        <div>
          <h2>{r.scan.rootDomain}</h2>
          <p>Passiv snapshot · {shortTime(r.scan.completedAt)} · {label(r.scan.status)}{r.aliases.length ? ` · alias: ${r.aliases.join(', ')}` : ''}</p>
        </div>
        <div className="page-head__tools">
          {csv && <a className="btn btn--sm btn--ghost" href={csv}><Download size={14} />CSV</a>}
          {json && <a className="btn btn--sm btn--ghost" href={json}><Download size={14} />JSON</a>}
        </div>
      </div>

      {r.scan.status === 'PARTIAL' && (
        <Notice kind="warn" icon={<TriangleAlert size={18} />}>Bəzi mənbələr cavab vermədi, nəticələr natamam ola bilər. Aşağıda "Mənbə statusu"na baxın.</Notice>
      )}

      <div className="stack">
        <div className="grid grid-2">
          <Gauge value={index} color={SEVERITY_COLOR[scoreSeverity(index)]} title="Risk indeksi"
            text={`Ən yüksək 5 tapıntının çəkili ortası (5, 4, 3, 2, 1): tək bir maksimum yox, növbənin ümumi yükü. ${SEVERITY_LABEL[scoreSeverity(index)]} səviyyə.`} />
          <Panel title="Səs-küydən qərara" hint="Hər şey toplanır, yalnız qərar tələb edən önə çıxır">
            <Funnel decision={decision} />
          </Panel>
        </div>

        <Panel title={<span style={{ display: 'inline-flex', gap: 8, alignItems: 'center' }}><Route size={16} color="var(--accent-2)" />Gözətçi: hücum yolları</span>}
          hint="Tapıntılar birləşəndə hücumçu yolu artıq bilir. Bal aparıcı tapıntınındır, yeni rəqəm yoxdur.">
          {decision.chains.length ? (
            <div className="chains">
              {decision.chains.map((c) => <ChainCard key={c.id} chain={c} onOpen={openById} />)}
            </div>
          ) : <Empty text="Tapıntılar hələ bir hücum yoluna düzülmür." />}
        </Panel>

        <div className="grid grid-kpi">
          <Link to="assets" className="panel kpi"><span className="kpi__label">Assets</span><span className="kpi__value">{ours.length}</span>
            <span className="kpi__detail">{ours.filter((a) => a.relationshipStatus === 'CONFIRMED').length} təsdiqli · {r.assets.length - ours.length} 3-cü tərəf</span></Link>
          <Link to="services" className="panel kpi"><span className="kpi__label">Açıq servislər</span><span className="kpi__value">{r.services.length}</span>
            <span className="kpi__detail">{r.services.filter((s) => s.vulnerabilities.length).length} CVE ilə · {r.services.filter((s) => s.exploitedCves.length).length} KEV</span></Link>
          <Link to="certificates" className="panel kpi"><span className="kpi__label">Sertifikatlar</span><span className="kpi__value">{r.certificates.length}</span>
            <span className="kpi__detail">{r.certificates.filter((c) => c.isNew).length} yeni · {r.certificates.filter((c) => c.status === 'EXPIRED' || c.status === 'EXPIRING_SOON').length} bitən</span></Link>
          <Link to="lookalikes" className="panel kpi"><span className="kpi__label">Lookalike domenlər</span><span className="kpi__value">{r.lookalikes.length}</span>
            <span className="kpi__detail">{r.lookalikes.filter((l) => l.candidateStatus !== 'UNVERIFIED').length} həqiqətən mövcuddur</span></Link>
          <Link to="findings" className="panel kpi kpi--alert"><span className="kpi__label">Yüksək prioritet</span><span className="kpi__value">{highPriority}</span>
            <span className="kpi__detail">{sev.CRITICAL} kritik, {sev.HIGH} yüksək / {r.findings.length}</span></Link>
        </div>

        <div className="grid grid-main">
          <Panel title="Qərar növbəsi" hint={`Risk ≥ ${decision.threshold}, riskə görə sıralanıb${decision.hiddenCount ? ` · ${decision.hiddenCount} səs-küy gizlədilib` : ''}`}
            action={<Link className="btn btn--sm btn--ghost" to="findings">Hamısı</Link>}>
            {queue.length ? (
              <ul className="prio">
                {queue.slice(0, 8).map((f) => (
                  <li key={f.id}>
                    <button className="prio__item" onClick={() => setOpen(f)}>
                      <Risk score={f.riskScore} severity={f.severity} />
                      <span className="prio__body"><span className="prio__title">{f.title}</span><span className="prio__target">{f.target}</span></span>
                      <Sev value={f.severity} />
                    </button>
                  </li>
                ))}
              </ul>
            ) : <Empty text="Qərar tələb edən tapıntı yoxdur." />}
          </Panel>

          <Panel title="Tapıntılar səviyyəyə görə">
            <div style={{ height: 180 }}>
              <ResponsiveContainer>
                <PieChart>
                  <Pie data={sevData.filter((d) => d.value)} dataKey="value" nameKey="name" innerRadius={52} outerRadius={80} paddingAngle={3} stroke="none">
                    {sevData.filter((d) => d.value).map((d) => <Cell key={d.name} fill={d.color} />)}
                  </Pie>
                  <Tooltip {...tooltipStyle} />
                </PieChart>
              </ResponsiveContainer>
            </div>
            <ul className="legend" style={{ marginTop: 12 }}>
              {sevData.map((d) => <li key={d.name}><i style={{ background: d.color }} /><span>{d.name}</span><span className="mono">{d.value}</span></li>)}
            </ul>
          </Panel>
        </div>

        <div className="grid grid-3">
          <Panel title="Servislər növünə görə">
            {contextData.length ? (
              <div style={{ height: 220 }}>
                <ResponsiveContainer>
                  <BarChart data={contextData} layout="vertical" margin={{ left: 0, right: 12 }}>
                    <XAxis type="number" hide allowDecimals={false} />
                    <YAxis type="category" dataKey="name" width={110} tick={{ fill: '#9fb0c8', fontSize: 12 }} axisLine={false} tickLine={false} />
                    <Tooltip {...tooltipStyle} />
                    <Bar dataKey="value" name="Servis" fill="var(--accent-2)" radius={[0, 6, 6, 0]} barSize={16} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            ) : <Empty text="Açıq servis yoxdur." />}
          </Panel>
          <Panel title="Lookalike statusu" hint="Mövcud olmaq fişinq sübutu deyil">
            <ul className="legend">
              {lookalikeData.map((d) => (
                <li key={d.name} style={{ gridTemplateColumns: '12px 1fr 90px auto' }}>
                  <i style={{ background: d.color }} /><span>{d.name}</span>
                  <span className="meter" style={{ width: 90 }}><span style={{ width: `${(d.value / Math.max(1, r.lookalikes.length)) * 100}%`, background: d.color }} /></span>
                  <span className="mono">{d.value}</span>
                </li>
              ))}
            </ul>
            <h4 className="small faint" style={{ margin: '20px 0 10px', textTransform: 'uppercase', letterSpacing: '0.06em' }}>Sertifikatlar</h4>
            <div className="chips">{certData.map((c) => <span className="chip" key={c.name}>{c.name}: {c.value}</span>)}</div>
          </Panel>
          <Panel title="Trend" hint="Eyni domenin son scan-ları">
            {history.loading ? <div className="empty"><Spinner /></div> : (history.data?.length ?? 0) > 1 ? (
              <div style={{ height: 220 }}>
                <ResponsiveContainer>
                  <LineChart data={history.data ?? []} margin={{ left: -20, right: 8, top: 8 }}>
                    <CartesianGrid stroke="#1c2638" vertical={false} />
                    <XAxis dataKey="name" tick={{ fill: '#64748f', fontSize: 11 }} axisLine={false} tickLine={false} />
                    <YAxis tick={{ fill: '#64748f', fontSize: 11 }} axisLine={false} tickLine={false} />
                    <Tooltip {...tooltipStyle} />
                    <Line type="monotone" dataKey="exposure" name="Risk indeksi" stroke="var(--accent)" strokeWidth={2.5} dot={{ r: 4 }} />
                    <Line type="monotone" dataKey="findings" name="Tapıntılar" stroke="var(--accent-2)" strokeWidth={2} dot={{ r: 3 }} />
                    <Line type="monotone" dataKey="assets" name="Assets" stroke="#64748f" strokeWidth={1.5} dot={false} strokeDasharray="4 4" />
                  </LineChart>
                </ResponsiveContainer>
              </div>
            ) : <Empty text="Trend üçün bu domeni ən az 2 dəfə scan edin." />}
          </Panel>
        </div>

        <div className="grid grid-main">
          <div className="stack">
            <Panel title={<span style={{ display: 'inline-flex', gap: 8, alignItems: 'center' }}><Sparkles size={16} color="var(--accent-2)" />AI fəaliyyət planı</span>}
              hint="Yalnız tapıntı başlıqları, balları və səbəbləri göndərilir"
              action={canWrite && (
                <div style={{ display: 'flex', gap: 6 }}>
                  <select className="input select" style={{ height: 32 }} value={aiLang} onChange={(e) => setAiLang(e.target.value as 'az' | 'en')} aria-label="Dil">
                    <option value="az">AZ</option><option value="en">EN</option>
                  </select>
                  <button className="btn btn--sm btn--cyan" onClick={ai.run} disabled={ai.busy}>{ai.busy ? <Spinner size={14} /> : <Sparkles size={14} />}{ai.text ? 'Yenidən' : 'Nəyi birinci düzəldim?'}</button>
                </div>
              )}>
              {ai.error && <Notice kind="danger">{ai.error}</Notice>}
              {ai.text ? <p className="ai-text">{ai.text}</p> : <p className="muted">AI tapıntıları qısa "əvvəlcə bunu düzəlt" planına çevirir. AI yazır, qərardan əvvəl yoxlayın.</p>}
            </Panel>
            {r.notes.length > 0 && (
              <Panel title="Data keyfiyyəti qeydləri">
                <ul className="bullets">{r.notes.map((n, i) => <li key={i}>{n}</li>)}</ul>
              </Panel>
            )}
          </div>

          <div className="stack">
            <Panel title="Əvvəlki scan-dan dəyişikliklər" action={r.comparedWithScanId && <Link className="btn btn--sm btn--ghost" to="changes">Hamısı</Link>}>
              {!r.comparedWithScanId ? <p className="muted">Bu domenin ilk scan-ıdır. Dəyişikliklər növbəti scan-dan sonra görünəcək.</p>
                : !r.alerts.length ? <p className="muted">Heç nə dəyişməyib.</p> : (
                  <ul className="timeline">
                    {r.alerts.slice(0, 5).map((a) => (
                      <li key={a.id}><div className="timeline__body"><div className="timeline__title">{a.title}</div>
                        <div className="timeline__meta"><Sev value={a.severity} /><span className="mono">{a.target}</span></div></div></li>
                    ))}
                  </ul>
                )}
            </Panel>
            <Panel title="Mənbə statusu">
              <ul className="sources">
                {r.scan.sourceRuns.map((s, i) => <li key={i} title={s.detail ?? ''}><span>{s.source}</span><Pill code={s.status} /></li>)}
              </ul>
            </Panel>
            <Panel title="Scan">
              <dl className="meta">
                <dt>ID</dt><dd className="mono">{r.scan.id}</dd>
                <dt>Data</dt><dd>{r.scan.dataOrigin === 'SYNTHETIC' ? 'Demo data' : 'Canlı passiv API-lər'}</dd>
                <dt>Başladan</dt><dd>{r.scan.startedBy}</dd>
                <dt>Başlayıb</dt><dd>{shortTime(r.scan.createdAt)}</dd>
                <dt>Bitib</dt><dd>{shortTime(r.scan.completedAt)}</dd>
              </dl>
            </Panel>
          </div>
        </div>
      </div>

      <FindingDrawer finding={open} onClose={() => setOpen(null)} />
    </>
  )
}

function useAiPlan(scanId: string, language: 'az' | 'en') {
  const { api } = useApp()
  const [state, setState] = useState<{ text: string | null; error: string | null; busy: boolean }>({ text: null, error: null, busy: false })
  return {
    ...state,
    run: async () => {
      setState((s) => ({ ...s, busy: true, error: null }))
      try {
        const res = await api.aiSummary(scanId, language)
        setState({ text: res.summary, error: null, busy: false })
      } catch (e) {
        setState((s) => ({ ...s, error: (e as Error).message, busy: false }))
      }
    },
  }
}
