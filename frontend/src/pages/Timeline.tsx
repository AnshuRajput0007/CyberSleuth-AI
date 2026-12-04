import { useState } from 'react'
import { useSearchParams } from 'react-router-dom'
import { Activity, AlertTriangle, Bell, FolderLock, ShieldCheck, Terminal, Briefcase } from 'lucide-react'
import { api } from '../api/client'
import type { TimelineEvent } from '../api/types'
import { useFetch } from '../hooks'
import InvestigationSelect from '../components/InvestigationSelect'
import { Empty, ErrorBox, PageHeader, Spinner, fmtDate } from '../components/ui'

const CAT: Record<string, { icon: typeof Activity; cls: string }> = {
  INVESTIGATION: { icon: Briefcase, cls: 'text-cyan-500' }, EVIDENCE: { icon: FolderLock, cls: 'text-blue-500' }, INTEGRITY: { icon: ShieldCheck, cls: 'text-emerald-500' },
  THREAT: { icon: AlertTriangle, cls: 'text-orange-500' }, ALERT: { icon: Bell, cls: 'text-red-500' }, LOG_ACTIVITY: { icon: Terminal, cls: 'text-violet-500' },
}
export default function Timeline() {
  const [params, setParams] = useSearchParams(); const inv = params.get('investigation') ?? ''
  const [cat, setCat] = useState('')
  const { data, loading, error, reload } = useFetch(() => inv ? api.get<{ events: TimelineEvent[] }>(`/investigations/${inv}/timeline`).then((r) => r.data.events) : Promise.resolve([] as TimelineEvent[]), [inv])
  const shown = data?.filter((e) => !cat || e.category === cat) ?? []
  return (
    <>
      <PageHeader title="Attack Timeline" subtitle="Chronological reconstruction from stored events. All times are UTC; LOG_ACTIVITY entries use timestamps found inside the evidence itself." />
      <div className="mb-4 flex flex-wrap gap-3"><div className="min-w-[16rem] flex-1"><InvestigationSelect value={inv} onChange={(v) => setParams(v ? { investigation: v } : {})} /></div>
        <select className="input !w-auto" value={cat} onChange={(e) => setCat(e.target.value)} aria-label="Category"><option value="">All categories</option>{Object.keys(CAT).map((c) => <option key={c}>{c}</option>)}</select></div>
      {!inv ? <div className="card"><Empty title="Select an investigation" /></div> : loading ? <Spinner /> : error ? <ErrorBox message={error} onRetry={reload} /> : !shown.length ? <div className="card"><Empty title="No events" /></div> : (
        <ol className="relative ml-3 border-l border-slate-300 dark:border-slate-700">{shown.map((e, i) => { const c = CAT[e.category] ?? CAT.INVESTIGATION; const Icon = c.icon
          return <li key={i} className="mb-4 ml-6"><span className={`absolute -left-3 grid h-6 w-6 place-items-center rounded-full bg-white dark:bg-slate-900 ${c.cls}`}><Icon className="h-4 w-4" /></span>
            <div className="card !p-3"><div className="flex flex-wrap justify-between gap-2 text-xs text-slate-500"><span className="font-semibold uppercase">{e.category.replace('_', ' ')} · {e.action.replace(/_/g, ' ')}</span><span>{fmtDate(e.timestamp)}</span></div>
              <div className="mt-1 text-sm">{e.description}</div>{e.user && <div className="mt-1 text-xs text-slate-500">By {e.user}</div>}</div></li> })}</ol>)}
    </>
  )
}
