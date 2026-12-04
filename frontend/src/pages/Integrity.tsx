import { useState } from 'react'
import { useSearchParams } from 'react-router-dom'
import { AlertOctagon, CheckCircle2, ShieldCheck } from 'lucide-react'
import { api, errMsg } from '../api/client'
import type { Evidence, VerifyResult } from '../api/types'
import { useFetch } from '../hooks'
import { Empty, ErrorBox, PageHeader, Spinner, StatusBadge, TableWrap, fmtDate } from '../components/ui'

export default function Integrity() {
  const [params] = useSearchParams()
  const { data, loading, error, reload } = useFetch(() => api.get<Evidence[]>('/evidence').then((r) => r.data))
  const [results, setResults] = useState<Record<string, VerifyResult>>({})
  const [busy, setBusy] = useState<string | null>(null); const [err, setErr] = useState<string | null>(null)
  const verify = async (id: string) => {
    setBusy(id); setErr(null)
    try { const r = await api.post<VerifyResult>(`/evidence/${id}/verify`); setResults((x) => ({ ...x, [id]: r.data })); reload() }
    catch (e) { setErr(errMsg(e)) } finally { setBusy(null) }
  }
  const verifyAll = async () => { for (const e of data ?? []) await verify(e.id) }
  const focus = params.get('evidence')
  return (
    <>
      <PageHeader title="Evidence Integrity Verification" subtitle="Recalculates each file's SHA-256 and compares it with the original fingerprint recorded at upload. The original hash is never overwritten."
        actions={<button className="btn-primary" disabled={!data?.length || !!busy} onClick={verifyAll}><ShieldCheck className="h-4 w-4" />Verify all</button>} />
      {err && <ErrorBox message={err} />}
      {loading ? <Spinner /> : error ? <ErrorBox message={error} onRetry={reload} /> : !data?.length ? <div className="card"><Empty title="No evidence to verify" /></div> : (
        <div className="space-y-3">{data.map((e) => {
          const r = results[e.id]
          return (
            <div key={e.id} className={`card ${focus === e.id ? 'ring-2 ring-brand-500' : ''}`}>
              <div className="flex flex-wrap items-center justify-between gap-2"><div><div className="font-medium">{e.filename}</div><div className="text-xs text-slate-500">Last verified: {fmtDate(e.last_verified_at)}</div></div>
                <div className="flex items-center gap-3"><StatusBadge status={e.status} /><button className="btn-ghost" disabled={busy === e.id} onClick={() => verify(e.id)}>{busy === e.id ? 'Verifying…' : 'Verify now'}</button></div></div>
              <div className="mt-2 text-xs"><span className="text-slate-500">Original SHA-256:</span> <span className="mono">{e.sha256_original}</span></div>
              {(e.status === 'TAMPERED' || e.status === 'MISSING') && !r && <div className="mt-2 flex items-center gap-2 rounded bg-red-500/10 p-2 text-sm text-red-600 dark:text-red-300"><AlertOctagon className="h-4 w-4" />
                {e.status === 'TAMPERED' ? 'Evidence modification detected. The current file hash does not match the original recorded hash.' : 'Evidence file is missing from storage.'}</div>}
              {r && <div className={`mt-2 rounded p-2 text-sm ${r.result === 'VERIFIED' ? 'bg-emerald-500/10 text-emerald-600 dark:text-emerald-300' : 'bg-red-500/10 text-red-600 dark:text-red-300'}`} role="status">
                <div className="flex items-center gap-2 font-medium">{r.result === 'VERIFIED' ? <CheckCircle2 className="h-4 w-4" /> : <AlertOctagon className="h-4 w-4" />}{r.message}</div>
                <div className="mono mt-1">current : {r.current_hash ?? 'n/a (file missing)'}</div><div className="mono">original: {r.original_hash}</div></div>}
            </div>)
        })}</div>)}
    </>
  )
}
