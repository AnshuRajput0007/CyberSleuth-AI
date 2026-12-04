import { api } from '../api/client'
import type { Investigation } from '../api/types'
import { useFetch } from '../hooks'

export default function InvestigationSelect({ value, onChange, allowAll }: { value: string; onChange: (v: string) => void; allowAll?: boolean }) {
  const { data } = useFetch(() => api.get<Investigation[]>('/investigations').then((r) => r.data))
  return (
    <select className="input" value={value} onChange={(e) => onChange(e.target.value)} aria-label="Investigation">
      <option value="">{allowAll ? 'All investigations' : 'Select an investigation…'}</option>
      {data?.map((i) => <option key={i.id} value={i.id}>{i.investigation_id} — {i.title}</option>)}
    </select>
  )
}
