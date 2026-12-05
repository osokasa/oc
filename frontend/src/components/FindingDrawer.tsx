import type { Finding } from '../api/types'
import { label, shortTime } from '../lib/format'
import { Drawer, EvidenceList, Pill, Risk, RuleTable, Sev } from './ui'

export default function FindingDrawer({ finding, onClose }: { finding: Finding | null; onClose: () => void }) {
  return (
    <Drawer open={!!finding} onClose={onClose} title={finding?.title} head={finding && <Risk score={finding.riskScore} severity={finding.severity} />}>
      {finding && (
        <>
          <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center' }}>
            <Sev value={finding.severity} />
            <Pill code={finding.status} />
            <Pill t="muted" text={label(finding.category)} />
            <span className="mono faint">{finding.target}</span>
          </div>
          <section>
            <h4>Nə etməli</h4>
            <p className="ai-text" style={{ borderLeftColor: 'var(--orange)' }}>{finding.recommendedAction}</p>
          </section>
          <section>
            <h4>Niyə bu bal</h4>
            <RuleTable hits={finding.ruleHits} total={finding.riskScore} />
          </section>
          <section>
            <h4>Səbəblər</h4>
            <ul className="bullets">{finding.reasons.map((r, i) => <li key={i}>{r}</li>)}</ul>
          </section>
          <section>
            <h4>Sübutlar</h4>
            <EvidenceList items={finding.evidence} />
          </section>
          <section>
            <h4>Bu tapıntının limitləri</h4>
            <ul className="bullets">{finding.limitations.map((r, i) => <li key={i}>{r}</li>)}</ul>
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
