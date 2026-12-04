import { Link } from 'react-router-dom'
import { Bar, BarChart, CartesianGrid, Cell, Pie, PieChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import { AlertOctagon } from 'lucide-react'
import { api } from '../api/client'
import type { Stats } from '../api/types'
import { useFetch } from '../hooks'
import { Empty, ErrorBox, PageHeader, SEV_COLORS, SeverityBadge, Spinner, Stat, fmtDate } from '../components/ui'

export default function Dashboard() {
  const { data: s, loading, error, reload } = useFetch(() => api.get<Stats>('/dashboard/stats').then((r) => r.data))
  if (loading) return <Spinner />
  if (error || !s) return <ErrorBox message={error ?? 'No data'} onRetry={reload} />
  const pie = Object.entries(s.threats.by_severity).filter(([, v]) => v > 0).map(([name, value]) => ({ name, value }))
  const noData = s.investigations.total === 0 && s.evidence.total === 0
  return (
    <>
      <PageHeader title="Dashboard" subtitle="Live overview of your investigations, evidence integrity and detected threats" />
      {s.evidence.tampered > 0 && (
        <div className="mb-4 flex items-center gap-3 rounded-md border border-red-500/50 bg-red-500/10 p-3 text-sm text-red-600 dark:text-red-300">
          <AlertOctagon className="h-5 w-5" />Evidence modification detected in {s.evidence.tampered} file(s). <Link className="underline" to="/integrity">Review integrity status</Link></div>)}
      {noData && <div className="card mb-4"><Empty title="No investigations yet" hint="Create your first investigation to start collecting evidence." action={<Link to="/investigations" className="btn-primary">Create investigation</Link>} /></div>}
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        <Stat label="Total investigations" value={s.investigations.total} /><Stat label="Open" value={s.investigations.open} />
        <Stat label="Under investigation" value={s.investigations.under_investigation} /><Stat label="Evidence files" value={s.evidence.total} />
        <Stat label="Verified evidence" value={s.evidence.verified} tone="green" /><Stat label="Tampered evidence" value={s.evidence.tampered} tone={s.evidence.tampered ? 'red' : undefined} />
        <Stat label="Detected threats" value={s.threats.total} /><Stat label="Critical alerts" value={s.alerts.critical_unacknowledged} tone={s.alerts.critical_unacknowledged ? 'red' : undefined} />
      </div>
      <div className="mt-4 grid gap-4 lg:grid-cols-2">
        <div className="card"><h2 className="mb-2 font-semibold">Threat severity distribution</h2>
          {pie.length === 0 ? <Empty title="No threats detected" hint="Run log or phishing analysis on your evidence." /> : (
            <div className="h-64"><ResponsiveContainer><PieChart><Pie data={pie} dataKey="value" nameKey="name" innerRadius={55} outerRadius={85} label>
              {pie.map((p) => <Cell key={p.name} fill={SEV_COLORS[p.name]} />)}</Pie><Tooltip /></PieChart></ResponsiveContainer></div>)}
          <div className="mt-2 flex flex-wrap gap-2">{pie.map((p) => <span key={p.name} className="text-xs"><SeverityBadge level={p.name} /> {p.value}</span>)}</div></div>
        <div className="card"><h2 className="mb-2 font-semibold">Investigation activity (last 14 days)</h2>
          {s.activity_by_day.length === 0 ? <Empty title="No activity yet" /> : (
            <div className="h-64"><ResponsiveContainer><BarChart data={s.activity_by_day}><CartesianGrid strokeDasharray="3 3" stroke="#64748b33" />
              <XAxis dataKey="date" tick={{ fontSize: 11 }} /><YAxis allowDecimals={false} tick={{ fontSize: 11 }} /><Tooltip />
              <Bar dataKey="events" fill="#06b6d4" radius={[3, 3, 0, 0]} /></BarChart></ResponsiveContainer></div>)}</div>
        <div className="card"><h2 className="mb-2 font-semibold">Recent investigation activity</h2>
          {s.recent_activity.length === 0 ? <Empty title="Nothing yet" /> : <ul className="divide-y divide-slate-200 text-sm dark:divide-slate-800">
            {s.recent_activity.map((a, i) => <li key={i} className="flex justify-between gap-2 py-2"><span><b>{a.action.replace(/_/g, ' ')}</b> — {a.title}</span><span className="shrink-0 text-xs text-slate-500">{fmtDate(a.timestamp)}</span></li>)}</ul>}</div>
        <div className="card"><h2 className="mb-2 font-semibold">Recent security events</h2>
          {s.recent_security_events.length === 0 ? <Empty title="No security events" /> : <ul className="divide-y divide-slate-200 text-sm dark:divide-slate-800">
            {s.recent_security_events.map((e, i) => <li key={i} className="flex items-center justify-between gap-2 py-2"><span className="flex items-center gap-2"><SeverityBadge level={e.severity} />{e.title}</span><span className="shrink-0 text-xs text-slate-500">{fmtDate(e.timestamp)}</span></li>)}</ul>}</div>
      </div>
    </>
  )
}
