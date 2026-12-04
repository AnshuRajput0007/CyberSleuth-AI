import { useState } from 'react'
import { Link } from 'react-router-dom'
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import { api } from '../api/client'
import type { Threat } from '../api/types'
import { useFetch } from '../hooks'
import { Empty, ErrorBox, PageHeader, SeverityBadge, SourceBadge, Spinner, TableWrap, fmtDate } from '../components/ui'

const TYPES = ['PHISHING', 'BRUTE_FORCE', 'DDOS', 'MALWARE', 'SUSPICIOUS_LOGIN']
export default function Threats() {
  const [sev, setSev] = useState(''); const [type, setType] = useState('')
  const { data, loading, error, reload } = useFetch(() => api.get<Threat[]>('/threats', { params: { severity: sev || undefined, type: type || undefined } }).then((r) => r.data), [sev, type])
  const chart = TYPES.map((t) => ({ type: t.replace('_', ' '), count: data?.filter((x) => x.type === t).length ?? 0 }))
  return (
    <>
      <PageHeader title="Threat Intelligence" subtitle="Threats recorded from your own evidence and analyses. Confidence is shown only when a trained model supplied it." />
      <div className="mb-3 flex gap-3">
        <select className="input !w-auto" value={sev} onChange={(e) => setSev(e.target.value)} aria-label="Severity"><option value="">All severities</option>{['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'].map((s) => <option key={s}>{s}</option>)}</select>
        <select className="input !w-auto" value={type} onChange={(e) => setType(e.target.value)} aria-label="Type"><option value="">All types</option>{TYPES.map((s) => <option key={s}>{s}</option>)}</select></div>
      {loading ? <Spinner /> : error ? <ErrorBox message={error} onRetry={reload} /> : !data?.length ? <div className="card"><Empty title="No threats detected" hint="Run Log Analysis or Phishing Detection." /></div> : (
        <>
          <div className="card mb-4 h-56"><ResponsiveContainer><BarChart data={chart}><CartesianGrid strokeDasharray="3 3" stroke="#64748b33" /><XAxis dataKey="type" tick={{ fontSize: 11 }} /><YAxis allowDecimals={false} tick={{ fontSize: 11 }} /><Tooltip /><Bar dataKey="count" fill="#06b6d4" radius={[3, 3, 0, 0]} /></BarChart></ResponsiveContainer></div>
          <TableWrap><thead><tr><th className="th">Threat</th><th className="th">Type</th><th className="th">Severity</th><th className="th">Source</th><th className="th">Detected</th></tr></thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800">{data.map((t) => <tr key={t.id}><td className="td"><Link className="text-brand-500" to={`/threats/${t.id}`}>{t.title}</Link><div className="mono text-slate-500">{t.threat_id}</div></td>
              <td className="td">{t.type}</td><td className="td"><SeverityBadge level={t.severity} /></td><td className="td"><SourceBadge source={t.analysis_source} /></td><td className="td text-xs">{fmtDate(t.created_at)}</td></tr>)}</tbody></TableWrap></>)}
    </>
  )
}
