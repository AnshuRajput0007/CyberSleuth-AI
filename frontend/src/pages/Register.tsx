import { useState, type FormEvent } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { useAuth } from '../auth/AuthContext'
import { errMsg } from '../api/client'
import { ErrorBox } from '../components/ui'
import AuthShell from './AuthShell'

export default function Register() {
  const { register } = useAuth()
  const nav = useNavigate()
  const [f, setF] = useState({ name: '', email: '', password: '' })
  const [err, setErr] = useState<string | null>(null); const [busy, setBusy] = useState(false)
  const submit = async (e: FormEvent) => {
    e.preventDefault(); setBusy(true); setErr(null)
    try { await register(f.name, f.email, f.password); nav('/') } catch (x) { setErr(errMsg(x)) } finally { setBusy(false) }
  }
  return (
    <AuthShell title="Create investigator account">
      <form onSubmit={submit} className="space-y-3">
        {err && <ErrorBox message={err} />}
        <div><label className="label" htmlFor="name">Full name</label><input id="name" className="input" required value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} /></div>
        <div><label className="label" htmlFor="email">Email</label><input id="email" className="input" type="email" required value={f.email} onChange={(e) => setF({ ...f, email: e.target.value })} /></div>
        <div><label className="label" htmlFor="password">Password (min 10 characters)</label><input id="password" className="input" type="password" required minLength={10} value={f.password} onChange={(e) => setF({ ...f, password: e.target.value })} autoComplete="new-password" /></div>
        <button className="btn-primary w-full justify-center" disabled={busy}>{busy ? 'Creating…' : 'Register'}</button>
        <p className="text-center text-sm text-slate-500">Already registered? <Link className="text-brand-500" to="/login">Sign in</Link></p>
      </form>
    </AuthShell>
  )
}
