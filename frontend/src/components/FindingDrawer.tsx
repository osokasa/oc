import type { Finding } from '../api/types'
import { useResults } from '../context/ScanContext'
import { label, shortTime } from '../lib/format'
import { CHAIN_LABEL } from '../lib/decision'
import { EvidencePackButton, TeckView } from './Decision'
import { Drawer, EvidenceList, Pill, Risk, RuleTable, Sev } from './ui'

export default function FindingDrawer({ finding, onClose }: { finding: Finding | null; onClose: () => void }) {
  const r = useResults()
  const teck = finding ? r.decision.teck[finding.id] : undefined
  const chains = finding ? r.decision.chains.filter((c) => c.findingIds.includes(finding.id)) : []
  const inQueue = finding ? r.decision.queue.includes(finding.id) : false

  return (
    <Drawer open={!!finding} onClose={onClose} title={finding?.title} head={finding && <Risk score={finding.riskScore} severity={finding.severity} />}>
      {finding && (
        <>
          <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center' }}>
            <Sev value={finding.severity} />
            <Pill code={finding.status} />
            <Pill t="muted" text={label(finding.category)} />
            {!inQueue && <Pill t="muted" text="Səs-küy (həddən aşağı)" />}
            {chains.map((c) => <Pill key={c.id} t="accent" text={`Gözətçi: ${CHAIN_LABEL[c.kind]}`} />)}
            <span className="mono faint">{finding.target}</span>
          </div>
          {teck && (
            <section>
              <h4>T·E·C·K: bu bal necə oxunur</h4>
              <TeckView lines={teck} />
              <p className="small faint" style={{ marginTop: 8 }}>Dörd sətir eyni balı izah edir, toplanmır: ikinci rəqəm yoxdur.</p>
            </section>
          )}
          <section>
            <h4>Nə etməli</h4>
            <p className="ai-text" style={{ borderLeftColor: 'var(--accent)' }}>{finding.recommendedAction}</p>
            <div style={{ marginTop: 10 }}><EvidencePackButton finding={finding} /></div>
          </section>
          <section>
            <h4>Niyə bu bal</h4>
            <RuleTable hits={finding.ruleHits} total={finding.riskScore} />
          </section>
          <section>
            <h4>Səbəblər</h4>
            <ul className="bullets">{finding.reasons.map((reason, i) => <li key={i}>{reason}</li>)}</ul>
          </section>
          <section>
            <h4>Sübutlar</h4>
            <EvidenceList items={finding.evidence} />
          </section>
          <section>
            <h4>Bu tapıntının limitləri</h4>
            <ul className="bullets">{finding.limitations.map((limit, i) => <li key={i}>{limit}</li>)}</ul>
          </section>
          <dl className="meta">
            <dt>Etibar</dt><dd>{label(finding.confidence)} ({finding.confidenceScore})</dd>
            <dt>İlk görülüb</dt><dd>{shortTime(finding.firstSeenAt)}</dd>
            <dt>Son görülüb</dt><dd>{shortTime(finding.lastSeenAt)}</dd>
            <dt>ID</dt><dd className="mono">{finding.id}</dd>
          </dl>
        </>
      )}
    </Drawer>
  )
}
