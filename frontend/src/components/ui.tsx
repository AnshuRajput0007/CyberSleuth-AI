import { Loader2, AlertTriangle, Inbox, X } from 'lucide-react'
import type { ReactNode } from 'react'

export const fmtDate = (iso?: string | null) => {
  if (!iso) return '—'
  const d = new Date(iso)
  return isNaN(d.getTime()) ? iso : d.toISOString().replace('T', ' ').slice(0, 19) + ' UTC'
}
export const fmtSize = (n: number) => (n < 1024 ? `${n} B` : n < 1048576 ? `${(n / 1024).toFixed(1)} KB` : `${(n / 1048576).toFixed(1)} MB`)

export const SEV_COLORS: Record<string, string> = { LOW: '#3b82f6', MEDIUM: '#eab308', HIGH: '#f97316', CRITICAL: '#ef4444' }
const sevCls: Record<string, string> = {
  LOW: 'bg-blue-500/15 text-blue-600 dark:text-blue-300', MEDIUM: 'bg-yellow-500/15 text-yellow-700 dark:text-yellow-300',
  HIGH: 'bg-orange-500/15 text-orange-700 dark:text-orange-300', CRITICAL: 'bg-red-500/20 text-red-700 dark:text-red-300',
}
const statusCls: Record<string, string> = {
  VERIFIED: 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300', TAMPERED: 'bg-red-500/20 text-red-700 dark:text-red-300',
  MISSING: 'bg-orange-500/15 text-orange-700 dark:text-orange-300', PENDING: 'bg-slate-500/20 text-slate-600 dark:text-slate-300',
  OPEN: 'bg-cyan-500/15 text-cyan-700 dark:text-cyan-300', 'UNDER INVESTIGATION': 'bg-violet-500/15 text-violet-700 dark:text-violet-300',
  RESOLVED: 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300', CLOSED: 'bg-slate-500/20 text-slate-600 dark:text-slate-300',
}
const base = 'inline-block rounded px-2 py-0.5 text-xs font-semibold'
export const SeverityBadge = ({ level }: { level: string }) => <span className={`${base} ${sevCls[level] ?? ''}`}>{level}</span>
export const StatusBadge = ({ status }: { status: string }) => <span className={`${base} ${statusCls[status] ?? statusCls.PENDING}`}>{status}</span>
export const SourceBadge = ({ source }: { source: string }) => (
  <span className={`${base} ${source === 'trained_model' ? 'bg-fuchsia-500/15 text-fuchsia-700 dark:text-fuchsia-300' : 'bg-slate-500/20 text-slate-600 dark:text-slate-300'}`}>
    {source === 'trained_model' ? 'Trained ML model' : 'Rule-based heuristic'}
  </span>
)

export const Spinner = ({ label }: { label?: string }) => (
  <div className="flex items-center gap-2 py-6 text-sm text-slate-500"><Loader2 className="h-4 w-4 animate-spin" />{label ?? 'Loading…'}</div>
)
export const ErrorBox = ({ message, onRetry }: { message: string; onRetry?: () => void }) => (
  <div role="alert" className="flex items-center gap-3 rounded-md border border-red-500/40 bg-red-500/10 p-3 text-sm text-red-700 dark:text-red-300">
    <AlertTriangle className="h-4 w-4 shrink-0" /><span className="flex-1">{message}</span>
    {onRetry && <button className="btn-ghost" onClick={onRetry}>Retry</button>}
  </div>
)
export const Empty = ({ title, hint, action }: { title: string; hint?: string; action?: ReactNode }) => (
  <div className="flex flex-col items-center gap-2 py-10 text-center text-slate-500">
    <Inbox className="h-8 w-8 opacity-60" /><div className="font-medium">{title}</div>
    {hint && <div className="max-w-md text-sm">{hint}</div>}{action}
  </div>
)
export const PageHeader = ({ title, subtitle, actions }: { title: string; subtitle?: string; actions?: ReactNode }) => (
  <div className="mb-5 flex flex-wrap items-start justify-between gap-3">
    <div><h1 className="text-xl font-semibold text-slate-900 dark:text-white">{title}</h1>
      {subtitle && <p className="mt-0.5 text-sm text-slate-500">{subtitle}</p>}</div>
    <div className="flex gap-2">{actions}</div>
  </div>
)
export function Modal({ title, onClose, children }: { title: string; onClose: () => void; children: ReactNode }) {
  return (
    <div className="fixed inset-0 z-50 grid place-items-center bg-black/60 p-4" role="dialog" aria-modal="true" aria-label={title}>
      <div className="card w-full max-w-lg">
        <div className="mb-3 flex items-center justify-between"><h2 className="font-semibold">{title}</h2>
          <button aria-label="Close" onClick={onClose}><X className="h-4 w-4" /></button></div>{children}
      </div>
    </div>
  )
}
export const Stat = ({ label, value, tone }: { label: string; value: number | string; tone?: 'red' | 'green' | 'orange' }) => (
  <div className="card">
    <div className="text-xs uppercase tracking-wide text-slate-500">{label}</div>
    <div className={`mt-1 text-2xl font-semibold ${tone === 'red' ? 'text-red-500' : tone === 'green' ? 'text-emerald-500' : tone === 'orange' ? 'text-orange-500' : ''}`}>{value}</div>
  </div>
)
export const TableWrap = ({ children }: { children: ReactNode }) => (
  <div className="card overflow-x-auto p-0"><table className="w-full divide-y divide-slate-200 dark:divide-slate-800">{children}</table></div>
)
