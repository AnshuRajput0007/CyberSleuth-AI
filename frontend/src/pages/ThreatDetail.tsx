import { Link, useParams } from 'react-router-dom'
import { api } from '../api/client'
import type { Threat } from '../api/types'
import { useFetch } from '../hooks'
import { ErrorBox, PageHeader, SeverityBadge, SourceBadge, Spinner, fmtDate } from '../components/ui'

export default function ThreatDetail() {
  const { id } = useParams()
  const { data: t, loading, error, reload } = useFetch(() => api.get<Threat>(`/threats/${id}`).then((r) => r.data), [id])
  if (loading) return <Spinner />
  if (error || !t) return <ErrorBox message={error ?? 'Not found'} onRetry={reload} />
  const shap = t.ml_prediction?.shap
  return (
    <>
      <PageHeader title={t.title} subtitle={`${t.threat_id} · detected ${fmtDate(t.created_at)}`} actions={<Link className="btn-ghost" to={`/investigations/${t.investigation_id}`}>Open investigation</Link>} />
      <div className="mb-4 flex flex-wrap items-center gap-3"><SeverityBadge level={t.severity} /><span className="font-medium">{t.type.replace('_', ' ')}</span><SourceBadge source={t.analysis_source} />
        <span className="text-sm text-slate-500">Confidence: {t.confidence !== null ? `${(t.confidence * 100).toFixed(1)}% (model)` : 'not available — no trained model supplied one'}</span></div>
      <div className="grid gap-4 lg:grid-cols-2">
        <div className="card"><h2 className="mb-2 font-semibold">Why this was flagged</h2><p className="text-sm">{t.explanation}</p></div>
        <div className="card"><h2 className="mb-2 font-semibold">Supporting indicators</h2><ul className="list-disc space-y-1 pl-5 text-sm">{t.indicators.map((i, k) => <li key={k}>{i}</li>)}</ul></div>
        <div className="card"><h2 className="mb-2 font-semibold">Explainable AI (SHAP)</h2>
          {shap?.available ? <table className="w-full text-sm"><tbody>{shap.top_features?.map((f) => <tr key={f.feature}><td className="py-1">{f.feature}</td><td>{f.value.toFixed(2)}</td><td className={f.shap_value > 0 ? 'text-red-500' : 'text-emerald-500'}>{f.shap_value > 0 ? '+' : ''}{f.shap_value.toFixed(3)} → {f.pushes_toward}</td></tr>)}</tbody></table>
            : <p className="text-sm text-slate-500">Not available: this finding came from rule-based detection, so there is no trained model to explain. The rule explanation on the left is the complete reasoning.</p>}</div>
        <div className="card"><h2 className="mb-2 font-semibold">Evidence references</h2>
          <pre className="max-h-64 overflow-auto rounded bg-slate-100 p-2 text-xs dark:bg-slate-950">{JSON.stringify(t.details, null, 2)}</pre>
          {t.evidence_id && <Link className="mt-2 inline-block text-sm text-brand-500" to={`/evidence/${t.evidence_id}/custody`}>View source evidence custody</Link>}</div>
      </div>
    </>
  )
}
