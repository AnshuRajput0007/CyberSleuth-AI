import { useState } from 'react'
import { Link } from 'react-router-dom'
import { Play } from 'lucide-react'
import { api, errMsg } from '../api/client'
import type { Evidence, Threat } from '../api/types'
import { useFetch } from '../hooks'
import { Empty, ErrorBox, PageHeader, SeverityBadge, SourceBadge, Spinner, TableWrap } from '../components/ui'

interface Result {
  evidence_integrity: string; analysis_source: string
  summary: { format: string; lines_total: number; events_parsed: number; lines_skipped: number; unique_ips: number; first_event: string | null; last_event: string | null }
  ml_anomaly: { available: boolean; reason?: string; anomalous_ips?: { ip: string; anomaly_score: number }[] }
  new_threats: Threat[]; already_recorded_threats: Threat[]
  top_ips: { ip: string; events: number; failures: number; distinct_users: number }[]
}
const isLog = (e: Evidence) => /\.(csv|json|log|txt)$/i.test(e.filename)

export default function LogAnalysis() {
  const ev = useFetch(() => api.get<Evidence[]>('/evidence').then((r) => r.data.filter(isLog)))
  const [sel, setSel] = useState(''); const [res, setRes] = useState<Result | null>(null)
  const [busy, setBusy] = useState(false); const [err, setErr] = useState<string | null>(null)
  const run = async () => {
    setBusy(true); setErr(null); setRes(null)
    try { setRes((await api.post<Result>('/analysis/logs', { evidence_id: sel })).data) } catch (e) { setErr(errMsg(e)) } finally { setBusy(false) }
  }
  const all = res ? [...res.new_threats, ...res.already_recorded_threats] : []
  return (
    <>
      <PageHeader title="Log Analysis" subtitle="Detects brute-force, password spraying, suspicious logins, flooding and malware command patterns in uploaded log evidence (CSV, JSON, syslog/auth, web access logs)." />
      <div className="card mb-4 flex flex-wrap items-end gap-3">
        <div className="min-w-[16rem] flex-1"><label className="label">Log evidence</label>
          {ev.loading ? <Spinner /> : <select className="input" value={sel} onChange={(e) => setSel(e.target.value)} aria-label="Evidence"><option value="">Select evidence…</option>{ev.data?.map((e) => <option key={e.id} value={e.id}>{e.filename}</option>)}</select>}</div>
        <button className="btn-primary" disabled={!sel || busy} onClick={run}><Play className="h-4 w-4" />{busy ? 'Analyzing…' : 'Analyze'}</button></div>
      {!ev.loading && !ev.data?.length && <div className="card"><Empty title="No log evidence uploaded" hint="Upload a .log, .csv or .json file on the Evidence page first." action={<Link to="/evidence" className="btn-primary">Upload evidence</Link>} /></div>}
      {err && <ErrorBox message={err} />}
      {res && <div className="space-y-4">
        {res.evidence_integrity !== 'MATCHES_ORIGINAL_HASH' && <ErrorBox message="This file no longer matches its original hash. Results may be unreliable — verify integrity." />}
        <div className="card text-sm"><div className="mb-2 flex items-center gap-2"><span className="font-semibold">Parsing summary</span><SourceBadge source={res.analysis_source} /></div>
          Format <b>{res.summary.format}</b> · {res.summary.events_parsed} events parsed of {res.summary.lines_total} lines ({res.summary.lines_skipped} skipped) · {res.summary.unique_ips} unique IPs
          {res.summary.first_event && <> · {res.summary.first_event} → {res.summary.last_event}</>}
          <div className="mt-2 text-xs text-slate-500">ML anomaly model: {res.ml_anomaly.available ? `active — ${res.ml_anomaly.anomalous_ips?.length ?? 0} anomalous IP(s)` : res.ml_anomaly.reason}</div></div>
        <h2 className="font-semibold">Findings ({all.length})</h2>
        {!all.length ? <div className="card"><Empty title="No suspicious patterns matched" hint="This only means the built-in rules did not match; it is not proof of safety." /></div> : (
          <TableWrap><thead><tr><th className="th">Severity</th><th className="th">Type</th><th className="th">Finding</th><th className="th">Why flagged</th></tr></thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800">{all.map((t) => <tr key={t.id}><td className="td"><SeverityBadge level={t.severity} /></td><td className="td">{t.type}</td>
              <td className="td"><Link className="text-brand-500" to={`/threats/${t.id}`}>{t.title}</Link></td><td className="td text-xs">{t.explanation}</td></tr>)}</tbody></TableWrap>)}
        <h2 className="font-semibold">Most active source IPs</h2>
        <TableWrap><thead><tr><th className="th">IP</th><th className="th">Events</th><th className="th">Failed auth</th><th className="th">Distinct users</th></tr></thead>
          <tbody className="divide-y divide-slate-200 dark:divide-slate-800">{res.top_ips.map((i) => <tr key={i.ip}><td className="td mono">{i.ip}</td><td className="td">{i.events}</td><td className="td">{i.failures}</td><td className="td">{i.distinct_users}</td></tr>)}</tbody></TableWrap>
      </div>}
    </>
  )
}
