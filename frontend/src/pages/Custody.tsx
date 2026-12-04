import { useParams, Link } from 'react-router-dom'
import { useState } from 'react'
import { CheckCircle2, AlertOctagon } from 'lucide-react'
import { api, errMsg } from '../api/client'
import type { CustodyEvent, Evidence } from '../api/types'
import { useFetch } from '../hooks'
import { ErrorBox, PageHeader, Spinner, StatusBadge, TableWrap, fmtDate } from '../components/ui'

interface History { chain: { valid: boolean; events: number; broken_at_sequence: number | null; reason: string | null }; events: CustodyEvent[]; note: string }

export default function Custody() {
  const { id } = useParams()
  const ev = useFetch(() => api.get<Evidence>(`/evidence/${id}`).then((r) => r.data), [id])
  const h = useFetch(() => api.get<History>(`/evidence/${id}/custody`).then((r) => r.data), [id])
  const [to, setTo] = useState(''); const [remarks, setRemarks] = useState(''); const [msg, setMsg] = useState<string | null>(null)
  const transfer = async () => { setMsg(null); try { await api.post(`/evidence/${id}/transfer`, { to_user_email: to, remarks }); setTo(''); setRemarks(''); h.reload() } catch (e) { setMsg(errMsg(e)) } }
  if (h.loading || ev.loading) return <Spinner />
  if (h.error || !h.data) return <ErrorBox message={h.error ?? 'Not found'} onRetry={h.reload} />
  const c = h.data.chain
  return (
    <>
      <PageHeader title="Chain of Custody" subtitle={ev.data ? `${ev.data.filename} · ` : ''} actions={<Link className="btn-ghost" to={`/integrity?evidence=${id}`}>Verify integrity</Link>} />
      {ev.data && <div className="card mb-4 flex flex-wrap items-center gap-3 text-sm"><StatusBadge status={ev.data.status} /><span className="mono">{ev.data.sha256_original}</span></div>}
      <div className={`mb-4 flex items-center gap-2 rounded-md p-3 text-sm ${c.valid ? 'bg-emerald-500/10 text-emerald-600 dark:text-emerald-300' : 'bg-red-500/10 text-red-600 dark:text-red-300'}`} role="status">
        {c.valid ? <CheckCircle2 className="h-4 w-4" /> : <AlertOctagon className="h-4 w-4" />}
        {c.valid ? `Hash chain intact (${c.events} events).` : `Custody chain BROKEN at event #${c.broken_at_sequence}: ${c.reason}`}</div>
      <TableWrap><thead><tr><th className="th">#</th><th className="th">Action</th><th className="th">Time</th><th className="th">Remarks</th><th className="th">Previous hash</th><th className="th">Event hash</th></tr></thead>
        <tbody className="divide-y divide-slate-200 dark:divide-slate-800">{h.data.events.map((e) => (
          <tr key={e.event_id}><td className="td">{e.sequence}</td><td className="td font-medium">{e.action}</td><td className="td text-xs">{fmtDate(e.timestamp)}</td><td className="td text-xs">{e.remarks}</td>
            <td className="td mono">{e.previous_hash.slice(0, 16)}…</td><td className="td mono">{e.current_hash.slice(0, 16)}…</td></tr>))}</tbody></TableWrap>
      <p className="mt-2 text-xs text-slate-500">{h.data.note} Events are append-only at the application level; direct database access could alter records, which the hash chain is designed to reveal.</p>
      <div className="card mt-4"><h2 className="mb-2 font-semibold">Record custody transfer</h2>{msg && <ErrorBox message={msg} />}
        <div className="grid gap-2 md:grid-cols-[1fr_1fr_auto]"><input className="input" placeholder="Recipient's registered email" value={to} onChange={(e) => setTo(e.target.value)} aria-label="Recipient email" />
          <input className="input" placeholder="Remarks (optional)" value={remarks} onChange={(e) => setRemarks(e.target.value)} /><button className="btn-primary" disabled={!to} onClick={transfer}>Transfer</button></div></div>
    </>
  )
}
