// Qərar qatının UI hissələri (docs/DECISION_MODEL.md): T·E·C·K, Gözətçi hücum yolu kartı, huni.
import { useState } from 'react'
import { ArrowRight, Download, ShieldCheck } from 'lucide-react'
import type { Chain, Decision, Finding, Level, TeckLine } from '../api/types'
import { CHAIN_LABEL, LEVEL_LABEL, TECK_LABEL } from '../lib/decision'
import { useApp } from '../context/AppContext'
import { useResults } from '../context/ScanContext'
import { Risk, Spinner } from './ui'

/** 3 xətli səviyyə göstəricisi. C (etibar) üçün yüksək = yaxşıdır, ona görə rəngi cyan-dır. */
function LevelBars({ level, good }: { level: Level; good: boolean }) {
  const filled = level === 'high' ? 3 : level === 'medium' ? 2 : 1
  return (
    <span className={`level ${good ? 'level--good' : ''}`} title={LEVEL_LABEL[level]}>
      {[0, 1, 2].map((i) => <i key={i} className={i < filled ? 'on' : ''} />)}
      <span>{LEVEL_LABEL[level]}</span>
    </span>
  )
}

export function TeckView({ lines }: { lines: TeckLine[] }) {
  return (
    <ul className="teck">
      {lines.map((line) => (
        <li key={line.key}>
          <span className="teck__key" title={TECK_LABEL[line.key].question}>{line.key}</span>
          <div className="teck__body">
            <div className="teck__head">
              <strong>{TECK_LABEL[line.key].name}</strong>
              {line.ruleId && <span className="chip mono">{line.ruleId}</span>}
              <LevelBars level={line.level} good={line.key === 'C'} />
            </div>
            <p>{line.text}</p>
          </div>
        </li>
      ))}
    </ul>
  )
}

export function ChainCard({ chain, onOpen }: { chain: Chain; onOpen: (findingId: string) => void }) {
  return (
    <article className="chain">
      <header className="chain__head">
        <Risk score={chain.riskScore} severity={chain.severity} />
        <div style={{ minWidth: 0 }}>
          <span className="chain__kind">{CHAIN_LABEL[chain.kind]}</span>
          <h4 className="chain__title">{chain.title}</h4>
        </div>
      </header>
      <p className="chain__story">{chain.narrative}</p>
      <ol className="path">
        {chain.steps.map((step, i) => <li key={i}>{step}</li>)}
      </ol>
      <p className="chain__action"><strong>Nə etməli:</strong> {chain.action}</p>
      <footer className="chain__foot">
        <span className="faint small">{chain.findingIds.length} tapıntı · bal aparıcı tapıntınındır</span>
        <button className="btn btn--sm btn--ghost" onClick={() => onOpen(chain.leadFindingId)}>Tapıntını aç <ArrowRight size={14} /></button>
      </footer>
    </article>
  )
}

export function Funnel({ decision }: { decision: Decision }) {
  const f = decision.funnel
  const steps = [
    { n: f.assets, label: 'Asset' },
    { n: f.services, label: 'Servis' },
    { n: f.certificates, label: 'Sertifikat' },
    { n: f.lookalikeNames, label: 'Lookalike adı' },
    { n: f.findings, label: 'Tapıntı' },
  ]
  return (
    <div className="funnel">
      <ol>
        {steps.map((s) => <li key={s.label}><strong>{s.n}</strong><span>{s.label}</span></li>)}
        <li className="funnel__end"><strong>{f.decisions}</strong><span>Qərar</span></li>
      </ol>
      <p className="faint small">
        Qərar həddi: risk ≥ {decision.threshold}.{' '}
        {decision.hiddenCount > 0
          ? `${decision.hiddenCount} tapıntı həddən aşağıdır: silinmir, "Tapıntılar → Səs-küy" bölməsindədir.`
          : 'Həddən aşağı tapıntı yoxdur: yoxlanmamış lookalike adları və risksiz servislər tapıntıya çevrilmir.'}
      </p>
    </div>
  )
}

/** Tapıntının sübut paketini JSON fayl kimi yükləyir (SHA-256 möhürü ilə). */
export function EvidencePackButton({ finding }: { finding: Finding }) {
  const { api } = useApp()
  const r = useResults()
  const [state, setState] = useState<{ busy: boolean; error: string | null; seal: string | null }>({ busy: false, error: null, seal: null })

  async function download() {
    setState({ busy: true, error: null, seal: null })
    try {
      const pack = await api.evidencePack(r.scan.id, finding.id)
      const blob = new Blob([JSON.stringify(pack, null, 2)], { type: 'application/json' })
      const url = URL.createObjectURL(blob)
      const a = document.createElement('a')
      a.href = url
      a.download = `omicron-evidence-${finding.target.toLowerCase().replace(/[^a-z0-9.-]+/g, '-').slice(0, 60)}.json`
      a.click()
      setTimeout(() => URL.revokeObjectURL(url), 1000)
      setState({ busy: false, error: null, seal: pack.seal.value })
    } catch (e) {
      setState({ busy: false, error: (e as Error).message, seal: null })
    }
  }

  return (
    <div className="evpack">
      <button className="btn btn--sm" onClick={download} disabled={state.busy}>
        {state.busy ? <Spinner size={14} /> : <Download size={14} />}Sübut paketi (JSON)
      </button>
      {state.seal && <span className="small faint" title={state.seal}><ShieldCheck size={13} /> SHA-256: <span className="mono">{state.seal.slice(0, 16)}…</span></span>}
      {state.error && <span className="small" style={{ color: '#ff8a8a' }}>{state.error}</span>}
    </div>
  )
}
