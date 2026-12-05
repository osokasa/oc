// AI chat bot üçün yer (sağ aşağı künc). Bot-un özünü Rüfət yazır.
// Qoşulma nöqtəsi: src/api/client.ts -> chat()  (POST /api/v1/ai/chat).
// "Fəaliyyət planı" düyməsi isə backend-də artıq olan /scans/{id}/ai-summary endpoint-ini çağırır.
import { useEffect, useRef, useState } from 'react'
import type { FormEvent, KeyboardEvent } from 'react'
import { Send, X } from 'lucide-react'
import { ApiError } from '../api/types'
import type { ChatMessage } from '../api/types'
import { useApp } from '../context/AppContext'
import { useCurrentScan } from '../context/ScanContext'

type Msg = ChatMessage & { error?: boolean }

const WELCOME: Msg = {
  role: 'assistant',
  content: 'Salam! Mən Omicron AI köməkçisiyəm. Açıq olan scan haqqında soruşa bilərsiniz: nəyi birinci düzəltmək lazımdır, bu CVE nə deməkdir və s.',
}

export default function ChatWidget() {
  const { api, user } = useApp()
  const { job } = useCurrentScan()
  const [open, setOpen] = useState(false)
  const [messages, setMessages] = useState<Msg[]>([WELCOME])
  const [text, setText] = useState('')
  const [busy, setBusy] = useState(false)
  const listRef = useRef<HTMLDivElement>(null)

  useEffect(() => {
    listRef.current?.scrollTo({ top: listRef.current.scrollHeight, behavior: 'smooth' })
  }, [messages, busy, open])

  const scanId = job && job.status !== 'RUNNING' && job.status !== 'FAILED' ? job.id : null
  const canWrite = user?.role === 'admin' || user?.role === 'analyst'

  async function send(content: string) {
    const trimmed = content.trim()
    if (!trimmed || busy) return
    const history = [...messages.filter((m) => !m.error && m !== WELCOME), { role: 'user' as const, content: trimmed }]
    setMessages((m) => [...m, { role: 'user', content: trimmed }])
    setText('')
    setBusy(true)
    try {
      const reply = await api.chat(history.map(({ role, content: c }) => ({ role, content: c })), scanId)
      setMessages((m) => [...m, { role: 'assistant', content: reply }])
    } catch (e) {
      const err = e as ApiError
      const msg = err.status === 404 || err.status === 405
        ? 'Chat bot hələ backend-ə qoşulmayıb (POST /api/v1/ai/chat). Rüfət əlavə edəndə burada işləyəcək. Hələlik "Fəaliyyət planı" düyməsini yoxlayın.'
        : err.message
      setMessages((m) => [...m, { role: 'assistant', content: msg, error: true }])
    } finally {
      setBusy(false)
    }
  }

  async function plan() {
    if (!scanId || busy) return
    setMessages((m) => [...m, { role: 'user', content: 'Bu scan üçün fəaliyyət planı ver.' }])
    setBusy(true)
    try {
      const res = await api.aiSummary(scanId, 'az')
      setMessages((m) => [...m, { role: 'assistant', content: res.summary }])
    } catch (e) {
      setMessages((m) => [...m, { role: 'assistant', content: (e as Error).message, error: true }])
    } finally {
      setBusy(false)
    }
  }

  function onSubmit(e: FormEvent) {
    e.preventDefault()
    void send(text)
  }
  function onKey(e: KeyboardEvent<HTMLTextAreaElement>) {
    if (e.key === 'Enter' && !e.shiftKey) {
      e.preventDefault()
      void send(text)
    }
  }

  return (
    <>
      {open && (
        <section className="ai-panel" aria-label="AI köməkçi">
          <div className="ai-panel__head">
            <span className="ai-panel__avatar">AI</span>
            <div style={{ flex: 1, minWidth: 0 }}>
              <strong>Omicron AI</strong>
              <div className="small faint" style={{ whiteSpace: 'nowrap', overflow: 'hidden', textOverflow: 'ellipsis' }}>
                {job ? `Kontekst: ${job.rootDomain}` : 'Scan seçilməyib'}
              </div>
            </div>
            <button className="icon-btn" onClick={() => setOpen(false)} aria-label="Bağla"><X size={18} /></button>
          </div>
          <div className="ai-panel__msgs" ref={listRef}>
            {messages.map((m, i) => (
              <div key={i} className={`msg msg--${m.error ? 'error' : m.role}`}>{m.content}</div>
            ))}
            {busy && <div className="msg msg--assistant"><span className="typing"><i /><i /><i /></span></div>}
          </div>
          <div className="ai-panel__quick">
            {scanId && canWrite && <button onClick={plan} disabled={busy}>Fəaliyyət planı</button>}
            <button onClick={() => send('Ən kritik problem hansıdır?')} disabled={busy}>Ən kritik problem?</button>
            <button onClick={() => send('Lookalike domenləri necə yoxlayım?')} disabled={busy}>Lookalike-lar</button>
          </div>
          <form className="ai-panel__form" onSubmit={onSubmit}>
            <textarea value={text} onChange={(e) => setText(e.target.value)} onKeyDown={onKey} placeholder="Sual yazın…" maxLength={2000} aria-label="Mesaj" />
            <button className="scanbox__go" style={{ width: 42, height: 42 }} disabled={busy || !text.trim()} aria-label="Göndər"><Send size={17} /></button>
          </form>
        </section>
      )}
      <button className="ai-fab" onClick={() => setOpen(!open)} aria-label={open ? 'AI çatı bağla' : 'AI çatı aç'} aria-expanded={open}>
        {open ? <X size={22} style={{ margin: 'auto', display: 'block' }} /> : 'AI'}
      </button>
    </>
  )
}
