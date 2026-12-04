import { Link, useParams } from 'react-router-dom'
import { useState } from 'react'
import { api, errMsg } from '../api/client'
import type { Evidence, Investigation, Threat } from '../api/types'
import { useFetch } from '../hooks'
import { Empty, ErrorBox, PageHeader, SeverityBadge, Spinner, StatusBadge, TableWrap, fmtDate, fmtSize } from '../components/ui'
import { STATUSES } from './Investigations'

interface Risk { risk_score: number; risk_level: string; evidence_compromised: number; method: string }

export default function InvestigationDetail() {
  const { id } = useParams()
  const inv = useFetch(() => api.get<Investigation>(`/investigations/${id}`).then((r) => r.data), [id])
  const ev = useFetch(() => api.get<Evidence[]>('/evidence', { params: { investigation_id: id } }).then((r) => r.data), [id])
  const th = useFetch(() => api.get<Threat[]>('/threats', { params: { investigation_id: id } }).then((r) => r.data), [id])
  const risk = useFetch(() => api.get<Risk>(`/investigations/${id}/risk`).then((r) => r.data), [id, th.data?.length])
  const [msg, setMsg] = useState<string | null>(null)
  const setStatus = async (status: string) => { try { await api.patch(`/investigations/${id}`, { status }); inv.reload() } catch (e) { setMsg(errMsg(e)) } }
  if (inv.loading) return <Spinner />
  if (inv.error || !inv.data) return <ErrorBox message={inv.error ?? 'Not found'} onRetry={inv.reload} />
  const i = inv.data
  return (
    <>
      <PageHeader title={i.title} subtitle={`${i.investigation_id} · created ${fmtDate(i.created_at)}`}
        actions={<><Link className="btn-ghost" to={`/timeline?investigation=${i.id}`}>Timeline</Link><Link className="btn-ghost" to={`/reports?investigation=${i.id}`}>Reports</Link></>} />
      {msg && <ErrorBox message={msg} />}
      <div className="grid gap-4 lg:grid-cols-3">
        <div className="card lg:col-span-2"><div className="mb-2 flex items-center gap-3"><StatusBadge status={i.status} />
          <select className="input !w-auto" value={i.status} onChange={(e) => setStatus(e.target.value)} disabled={i.archived} aria-label="Change status">{STATUSES.map((s) => <option key={s}>{s}</option>)}</select></div>
          <p className="whitespace-pre-wrap text-sm">{i.description || <span className="text-slate-500">No description.</span>}</p></div>
        <div className="card"><div className="text-xs uppercase tracking-wide text-slate-500">Risk assessment (heuristic)</div>
          {risk.data ? <><div className="mt-1 flex items-center gap-2"><SeverityBadge level={risk.data.risk_level} /><span className="text-2xl font-semibold">{risk.data.risk_score}/100</span></div>
            <p className="mt-2 text-xs text-slate-500">{risk.data.method}</p></> : <Spinner />}</div>
      </div>
      <h2 className="mb-2 mt-6 font-semibold">Evidence</h2>
      {ev.loading ? <Spinner /> : !ev.data?.length ? <div className="card"><Empty title="No evidence" hint="Upload files from the Evidence page." action={<Link to="/evidence" className="btn-primary">Go to Evidence</Link>} /></div> : (
        <TableWrap><thead><tr><th className="th">File</th><th className="th">Size</th><th className="th">Status</th><th className="th">Original SHA-256</th><th className="th" /></tr></thead>
          <tbody className="divide-y divide-slate-200 dark:divide-slate-800">{ev.data.map((e) => <tr key={e.id}><td className="td">{e.filename}</td><td className="td">{fmtSize(e.size_bytes)}</td><td className="td"><StatusBadge status={e.status} /></td><td className="td mono">{e.sha256_original}</td><td className="td"><Link className="text-brand-500" to={`/evidence/${e.id}/custody`}>Custody</Link></td></tr>)}</tbody></TableWrap>)}
      <h2 className="mb-2 mt-6 font-semibold">Threats</h2>
      {!th.data?.length ? <div className="card"><Empty title="No threats recorded" hint="Run log or phishing analysis." /></div> : (
        <TableWrap><thead><tr><th className="th">ID</th><th className="th">Type</th><th className="th">Severity</th><th className="th">Title</th></tr></thead>
          <tbody className="divide-y divide-slate-200 dark:divide-slate-800">{th.data.map((t) => <tr key={t.id}><td className="td mono">{t.threat_id}</td><td className="td">{t.type}</td><td className="td"><SeverityBadge level={t.severity} /></td><td className="td"><Link className="text-brand-500" to={`/threats/${t.id}`}>{t.title}</Link></td></tr>)}</tbody></TableWrap>)}
      <h2 className="mb-2 mt-6 font-semibold">Investigation history</h2>
      <div className="card"><ul className="divide-y divide-slate-200 text-sm dark:divide-slate-800">{[...i.history].reverse().map((h, k) => <li key={k} className="flex justify-between py-1.5"><span>{h.action.replace(/_/g, ' ')}</span><span className="text-xs text-slate-500">{fmtDate(h.timestamp)}</span></li>)}</ul></div>
    </>
  )
}
