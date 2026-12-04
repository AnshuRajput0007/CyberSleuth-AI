import { API_URL, api } from '../api/client'
import { useFetch, useTheme } from '../hooks'
import { PageHeader, Spinner } from '../components/ui'

interface Models { [k: string]: { available: boolean; reason?: string; trained_at?: string; metrics?: Record<string, unknown> | null } }
export default function Settings() {
  const { dark, toggle } = useTheme()
  const m = useFetch(() => api.get<Models>('/analysis/models').then((r) => r.data))
  return (
    <>
      <PageHeader title="Settings" />
      <div className="grid max-w-3xl gap-4">
        <div className="card flex items-center justify-between"><div><div className="font-medium">Appearance</div><div className="text-sm text-slate-500">Currently {dark ? 'dark' : 'light'} mode</div></div><button className="btn-ghost" onClick={toggle}>Switch to {dark ? 'light' : 'dark'}</button></div>
        <div className="card"><div className="font-medium">API server</div><div className="mono mt-1">{API_URL}</div><div className="mt-1 text-xs text-slate-500">Set VITE_API_URL in frontend/.env to change.</div></div>
        <div className="card"><div className="mb-2 font-medium">AI/ML model status</div>
          {m.loading ? <Spinner /> : m.data && Object.entries(m.data).map(([k, v]) => (
            <div key={k} className="border-t border-slate-200 py-2 text-sm first:border-0 dark:border-slate-800"><b>{k}</b>: {v.available ? <span className="text-emerald-500">installed (trained {v.trained_at})</span> : <span className="text-slate-500">not installed — {v.reason}</span>}</div>))}</div>
      </div>
    </>
  )
}
