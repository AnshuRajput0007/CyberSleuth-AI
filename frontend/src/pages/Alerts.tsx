import { useState } from 'react'
import { Link } from 'react-router-dom'
import { api } from '../api/client'
import type { Alert } from '../api/types'
import { useFetch } from '../hooks'
import { Empty, ErrorBox, PageHeader, SeverityBadge, Spinner, fmtDate } from '../components/ui'

export default function Alerts() {
  const [open, setOpen] = useState(true)
  const { data, loading, error, reload } = useFetch(() => api.get<Alert[]>('/alerts', { params: open ? { acknowledged: false } : {} }).then((r) => r.data), [open])
  const ack = async (id: string) => { await api.post(`/alerts/${id}/acknowledge`); reload() }
  return (
    <>
      <PageHeader title="Alerts and Notifications" subtitle="Tampering alerts and high-severity threats" actions={<label className="flex items-center gap-2 text-sm"><input type="checkbox" checked={open} onChange={(e) => setOpen(e.target.checked)} />Unacknowledged only</label>} />
      {loading ? <Spinner /> : error ? <ErrorBox message={error} onRetry={reload} /> : !data?.length ? <div className="card"><Empty title="No alerts" hint="Alerts appear when evidence is tampered with or serious threats are found." /></div> : (
        <div className="space-y-2">{data.map((a) => (
          <div key={a.id} className={`card flex flex-wrap items-start justify-between gap-3 ${a.acknowledged ? 'opacity-60' : ''} ${a.type.startsWith('EVIDENCE_') && !a.acknowledged ? 'border-red-500/60' : ''}`}>
            <div><div className="flex items-center gap-2"><SeverityBadge level={a.severity} /><span className="font-medium">{a.title}</span>{a.occurrences > 1 && <span className="text-xs text-slate-500">×{a.occurrences}</span>}</div>
              <p className="mt-1 text-sm">{a.message}</p><div className="mt-1 text-xs text-slate-500">{fmtDate(a.created_at)} · <Link className="text-brand-500" to={`/investigations/${a.investigation_id}`}>investigation</Link>{a.evidence_id && <> · <Link className="text-brand-500" to={`/integrity?evidence=${a.evidence_id}`}>evidence</Link></>}</div></div>
            {!a.acknowledged && <button className="btn-ghost" onClick={() => ack(a.id)}>Acknowledge</button>}</div>))}</div>)}
    </>
  )
}
