import { useRef, useState } from 'react'
import { Link } from 'react-router-dom'
import { Download, ShieldCheck, Upload } from 'lucide-react'
import { api, downloadFile, errMsg } from '../api/client'
import type { Evidence } from '../api/types'
import { useFetch } from '../hooks'
import InvestigationSelect from '../components/InvestigationSelect'
import { Empty, ErrorBox, PageHeader, Spinner, StatusBadge, TableWrap, fmtDate, fmtSize } from '../components/ui'

export default function EvidencePage() {
  const [inv, setInv] = useState(''); const [target, setTarget] = useState('')
  const { data, loading, error, reload } = useFetch(() => api.get<Evidence[]>('/evidence', { params: { investigation_id: inv || undefined } }).then((r) => r.data), [inv])
  const fileRef = useRef<HTMLInputElement>(null)
  const [busy, setBusy] = useState(false); const [msg, setMsg] = useState<{ ok: boolean; t: string } | null>(null)
  const upload = async () => {
    const file = fileRef.current?.files?.[0]
    if (!target) return setMsg({ ok: false, t: 'Choose the investigation to attach the evidence to.' })
    if (!file) return setMsg({ ok: false, t: 'Choose a file.' })
    const fd = new FormData(); fd.append('investigation_id', target); fd.append('file', file)
    setBusy(true); setMsg(null)
    try { const r = await api.post<Evidence>('/evidence', fd); setMsg({ ok: true, t: `Uploaded. Original SHA-256: ${r.data.sha256_original}` }); if (fileRef.current) fileRef.current.value = ''; reload() }
    catch (e) { setMsg({ ok: false, t: errMsg(e) }) } finally { setBusy(false) }
  }
  const dl = async (e: Evidence) => { try { await downloadFile(`/evidence/${e.id}/download`, e.filename) } catch (x) { setMsg({ ok: false, t: errMsg(x) }) } }
  return (
    <>
      <PageHeader title="Evidence Management" subtitle="Files are hashed (SHA-256) on upload and stored privately. Allowed: CSV, TXT, PDF, JSON, LOG, PNG, JPG." />
      <div className="card mb-4"><div className="grid gap-3 md:grid-cols-[1fr_1fr_auto]">
        <div><label className="label">Attach to investigation</label><InvestigationSelect value={target} onChange={setTarget} /></div>
        <div><label className="label" htmlFor="f">File</label><input id="f" ref={fileRef} type="file" className="input" accept=".csv,.txt,.pdf,.json,.log,.png,.jpg,.jpeg" /></div>
        <div className="flex items-end"><button className="btn-primary" disabled={busy} onClick={upload}><Upload className="h-4 w-4" />{busy ? 'Uploading…' : 'Upload'}</button></div></div>
        {msg && <div className={`mt-3 text-sm ${msg.ok ? 'text-emerald-500' : 'text-red-500'}`} role="status">{msg.t}</div>}</div>
      <div className="mb-3 max-w-sm"><InvestigationSelect value={inv} onChange={setInv} allowAll /></div>
      {loading ? <Spinner /> : error ? <ErrorBox message={error} onRetry={reload} /> : !data?.length ? <div className="card"><Empty title="No evidence found" hint="Upload a file above." /></div> : (
        <TableWrap><thead><tr><th className="th">File</th><th className="th">Size</th><th className="th">Status</th><th className="th">Original SHA-256</th><th className="th">Uploaded</th><th className="th">Actions</th></tr></thead>
          <tbody className="divide-y divide-slate-200 dark:divide-slate-800">{data.map((e) => (
            <tr key={e.id}><td className="td">{e.filename}{e.archived && ' (archived)'}</td><td className="td">{fmtSize(e.size_bytes)}</td><td className="td"><StatusBadge status={e.status} /></td>
              <td className="td mono">{e.sha256_original}</td><td className="td text-xs">{fmtDate(e.uploaded_at)}</td>
              <td className="td"><div className="flex gap-3"><button title="Download" aria-label={`Download ${e.filename}`} onClick={() => dl(e)}><Download className="h-4 w-4" /></button>
                <Link title="Verify integrity" aria-label="Verify integrity" to={`/integrity?evidence=${e.id}`}><ShieldCheck className="h-4 w-4" /></Link>
                <Link className="text-brand-500" to={`/evidence/${e.id}/custody`}>Custody</Link></div></td></tr>))}</tbody></TableWrap>)}
    </>
  )
}
