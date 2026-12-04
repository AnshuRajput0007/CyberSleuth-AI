import { useAuth } from '../auth/AuthContext'
import { PageHeader, fmtDate } from '../components/ui'

export default function Profile() {
  const { user } = useAuth()
  if (!user) return null
  const rows: [string, string][] = [['Name', user.full_name], ['Email', user.email], ['Role', user.role], ['User ID', user.id], ['Member since', fmtDate(user.created_at)]]
  return (<><PageHeader title="User Profile" /><div className="card max-w-xl"><dl className="divide-y divide-slate-200 dark:divide-slate-800">{rows.map(([k, v]) => <div key={k} className="flex justify-between py-2 text-sm"><dt className="text-slate-500">{k}</dt><dd className="font-medium">{v}</dd></div>)}</dl></div></>)
}
