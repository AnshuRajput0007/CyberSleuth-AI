import { useState, type FormEvent } from 'react'
import { Link } from 'react-router-dom'
import { Plus, Archive } from 'lucide-react'
import { api, errMsg } from '../api/client'
import type { Investigation } from '../api/types'
import { useFetch } from '../hooks'
import { Empty, ErrorBox, Modal, PageHeader, Spinner, StatusBadge, TableWrap, fmtDate } from '../components/ui'

export const STATUSES = ['OPEN', 'UNDER INVESTIGATION', 'RESOLVED', 'CLOSED']

export default function Investigations() {
  const [status, setStatus] = useState(''); const [archived, setArchived] = useState(false)
  const { data, loading, error, reload } = useFetch(() => api.get<Investigation[]>('/investigations', { params: { status: status || undefined, include_archived: archived } }).then((r) => r.data), [status, archived])
  const [show, setShow] = useState(false); const [f, setF] = useState({ title: '', description: '' })
  const [err, setErr] = useState<string | null>(null)
  const create = async (e: FormEvent) => {
    e.preventDefault(); setErr(null)
    try { await api.post('/investigations', f); setShow(false); setF({ title: '', description: '' }); reload() } catch (x) { setErr(errMsg(x)) }
  }
  const archive = async (id: string) => { if (confirm('Archive this investigation? It will be hidden but its audit trail is kept.')) { await api.delete(`/investigations/${id}`); reload() } }
  return (
    <>
      <PageHeader title="Investigations" subtitle="Manage cases from creation to closure" actions={<button className="btn-primary" onClick={() => setShow(true)}><Plus className="h-4 w-4" />New investigation</button>} />
      <div className="mb-3 flex flex-wrap items-center gap-3">
        <select className="input !w-auto" value={status} onChange={(e) => setStatus(e.target.value)} aria-label="Status filter"><option value="">All statuses</option>{STATUSES.map((s) => <option key={s}>{s}</option>)}</select>
        <label className="flex items-center gap-2 text-sm"><input type="checkbox" checked={archived} onChange={(e) => setArchived(e.target.checked)} />Show archived</label></div>
      {loading ? <Spinner /> : error ? <ErrorBox message={error} onRetry={reload} /> : !data?.length ? <div className="card"><Empty title="No investigations" hint="Create a case to begin." /></div> : (
        <TableWrap><thead><tr><th className="th">ID</th><th className="th">Title</th><th className="th">Status</th><th className="th">Evidence</th><th className="th">Threats</th><th className="th">Created</th><th className="th" /></tr></thead>
          <tbody className="divide-y divide-slate-200 dark:divide-slate-800">{data.map((i) => (
            <tr key={i.id} className={i.archived ? 'opacity-60' : ''}><td className="td mono">{i.investigation_id}</td>
              <td className="td"><Link className="font-medium text-brand-500 hover:underline" to={`/investigations/${i.id}`}>{i.title}</Link>{i.archived && ' (archived)'}</td>
              <td className="td"><StatusBadge status={i.status} /></td><td className="td">{i.evidence_ids.length}</td><td className="td">{i.threat_ids.length}</td>
              <td className="td text-xs">{fmtDate(i.created_at)}</td>
              <td className="td">{!i.archived && <button title="Archive" aria-label="Archive" onClick={() => archive(i.id)}><Archive className="h-4 w-4 text-slate-500" /></button>}</td></tr>))}</tbody></TableWrap>)}
      {show && <Modal title="New investigation" onClose={() => setShow(false)}>
        <form onSubmit={create} className="space-y-3">{err && <ErrorBox message={err} />}
          <div><label className="label" htmlFor="t">Title</label><input id="t" className="input" required minLength={3} value={f.title} onChange={(e) => setF({ ...f, title: e.target.value })} /></div>
          <div><label className="label" htmlFor="d">Description</label><textarea id="d" className="input h-24" value={f.description} onChange={(e) => setF({ ...f, description: e.target.value })} /></div>
          <div className="flex justify-end gap-2"><button type="button" className="btn-ghost" onClick={() => setShow(false)}>Cancel</button><button className="btn-primary">Create</button></div></form></Modal>}
    </>
  )
}
