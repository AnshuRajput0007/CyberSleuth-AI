import { useState, type FormEvent } from 'react'
import { Link } from 'react-router-dom'
import { api, errMsg } from '../api/client'
import type { MlPrediction, Threat } from '../api/types'
import InvestigationSelect from '../components/InvestigationSelect'
import { ErrorBox, PageHeader, SeverityBadge, SourceBadge } from '../components/ui'

interface Res { score: number; verdict: string; severity: string; analysis_source: string; explanation: string
  indicators: { id: string; weight: number; description: string; source: string }[]; ml_prediction: MlPrediction; threat: Threat | null }

export default function Phishing() {
  const [f, setF] = useState({ investigation_id: '', url: '', sender: '', subject: '', body: '' })
  const [res, setRes] = useState<Res | null>(null); const [err, setErr] = useState<string | null>(null); const [busy, setBusy] = useState(false)
  const submit = async (e: FormEvent) => {
    e.preventDefault(); setBusy(true); setErr(null); setRes(null)
    const payload = Object.fromEntries(Object.entries(f).filter(([, v]) => v.trim() !== ''))
    try { setRes((await api.post<Res>('/analysis/phishing', payload)).data) } catch (x) { setErr(errMsg(x)) } finally { setBusy(false) }
  }
  const set = (k: keyof typeof f) => (e: { target: { value: string } }) => setF({ ...f, [k]: e.target.value })
  return (
    <>
      <PageHeader title="Phishing Detection" subtitle="Analyzes URLs and email content with transparent rule-based heuristics. A trained ML model is used only if one has been installed." />
      <div className="grid gap-4 lg:grid-cols-2">
        <form onSubmit={submit} className="card space-y-3">{err && <ErrorBox message={err} />}
          <div><label className="label">Investigation (findings are saved here)</label><InvestigationSelect value={f.investigation_id} onChange={(v) => setF({ ...f, investigation_id: v })} /></div>
          <div><label className="label" htmlFor="u">Suspicious URL</label><input id="u" className="input" value={f.url} onChange={set('url')} placeholder="http://…" /></div>
          <div><label className="label" htmlFor="s">Sender address</label><input id="s" className="input" value={f.sender} onChange={set('sender')} placeholder="support@example.com" /></div>
          <div><label className="label" htmlFor="sub">Email subject</label><input id="sub" className="input" value={f.subject} onChange={set('subject')} /></div>
          <div><label className="label" htmlFor="b">Email body (plain text or HTML)</label><textarea id="b" className="input h-32" value={f.body} onChange={set('body')} /></div>
          <button className="btn-primary" disabled={busy || !f.investigation_id || (!f.url && !f.body)}>{busy ? 'Analyzing…' : 'Analyze'}</button></form>
        <div>{!res ? <div className="card text-sm text-slate-500">Results appear here with the exact indicators that influenced the score.</div> : (
          <div className="card space-y-3">
            <div className="flex flex-wrap items-center gap-3"><SeverityBadge level={res.severity} /><span className="text-2xl font-semibold">{res.score}/100</span><span className="font-medium">{res.verdict.replace(/_/g, ' ')}</span><SourceBadge source={res.analysis_source} /></div>
            <div className="h-2 overflow-hidden rounded bg-slate-200 dark:bg-slate-800"><div className="h-full bg-gradient-to-r from-emerald-500 via-yellow-500 to-red-500" style={{ width: `${res.score}%` }} /></div>
            <p className="text-sm">{res.explanation}</p>
            <div><div className="label">Indicators</div>{res.indicators.length === 0 ? <div className="text-sm text-slate-500">None matched.</div> : <ul className="space-y-1 text-sm">{res.indicators.map((i, k) => <li key={k} className="flex justify-between gap-2"><span>{i.description}</span><span className="shrink-0 text-xs text-slate-500">+{i.weight} ({i.source})</span></li>)}</ul>}</div>
            <div className="rounded border border-slate-200 p-2 text-xs dark:border-slate-800"><b>ML model:</b> {res.ml_prediction.available ? `phishing probability ${(100 * (res.ml_prediction.probability_phishing ?? 0)).toFixed(1)}%` : res.ml_prediction.reason}
              {res.ml_prediction.shap?.available && <ul className="mt-1">{res.ml_prediction.shap.top_features?.map((t) => <li key={t.feature}>{t.feature} = {t.value.toFixed(2)} → {t.pushes_toward} ({t.shap_value > 0 ? '+' : ''}{t.shap_value.toFixed(3)})</li>)}</ul>}
              {!res.ml_prediction.shap?.available && <div>SHAP: {res.ml_prediction.shap?.reason ?? 'requires a trained model'}</div>}</div>
            {res.threat ? <Link className="btn-primary" to={`/threats/${res.threat.id}`}>View recorded threat {res.threat.threat_id}</Link> : <div className="text-xs text-slate-500">Score below 40: no threat was recorded.</div>}
          </div>)}</div>
      </div>
    </>
  )
}
