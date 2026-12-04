import { useState } from 'react'
import { useSearchParams } from 'react-router-dom'
import { Download, FilePlus2 } from 'lucide-react'
import { api, downloadFile, errMsg } from '../api/client'
import type { Report } from '../api/types'
import { useFetch } from '../hooks'
import InvestigationSelect from '../components/InvestigationSelect'
import { Empty, ErrorBox, PageHeader, Spinner, TableWrap, fmtDate } from '../components/ui'

export default function Reports() {
  const [params] = useSearchParams(); const [inv, setInv] = useState(params.get('investigation') ?? '')
  const { data, loading, error, reload } = useFetch(() => api.get<Report[]>('/reports').then((r) => r.data))
  const [busy, setBusy] = useState(false); const [msg, setMsg] = useState<string | null>(null)
  const gen = async () => { setBusy(true); setMsg(null); try { await api.post('/reports', { investigation_id: inv }); reload() } catch (e) { setMsg(errMsg(e)) } finally { setBusy(false) } }
  const dl = async (r: Report) => { try { await downloadFile(`/reports/${r.id}/download`, r.filename) } catch (e) { setMsg(errMsg(e)) } }
  return (
    <>
      <PageHeader title="Investigation Reports" subtitle="PDF reports are generated from live database records (evidence, integrity status, threats, timeline, recommendations)." />
      <div className="card mb-4 flex flex-wrap items-end gap-3"><div className="min-w-[16rem] flex-1"><label className="label">Investigation</label><InvestigationSelect value={inv} onChange={setInv} /></div>
        <button className="btn-primary" disabled={!inv || busy} onClick={gen}><FilePlus2 className="h-4 w-4" />{busy ? 'Generating…' : 'Generate PDF report'}</button></div>
      {msg && <ErrorBox message={msg} />}
      {loading ? <Spinner /> : error ? <ErrorBox message={error} onRetry={reload} /> : !data?.length ? <div className="card"><Empty title="No reports yet" /></div> : (
        <TableWrap><thead><tr><th className="th">Investigation</th><th className="th">File</th><th className="th">Generated</th><th className="th">PDF SHA-256</th><th className="th" /></tr></thead>
          <tbody className="divide-y divide-slate-200 dark:divide-slate-800">{data.map((r) => <tr key={r.id}><td className="td mono">{r.investigation_ref}</td><td className="td">{r.filename}</td><td className="td text-xs">{fmtDate(r.created_at)}</td><td className="td mono">{r.sha256.slice(0, 24)}…</td>
            <td className="td"><button className="btn-ghost" onClick={() => dl(r)}><Download className="h-4 w-4" />Download</button></td></tr>)}</tbody></TableWrap>)}
    </>
  )
}
