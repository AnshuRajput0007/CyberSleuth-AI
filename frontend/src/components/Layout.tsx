import { NavLink, Outlet, useNavigate } from 'react-router-dom'
import { useEffect, useState } from 'react'
import { Activity, Bell, Briefcase, FileText, FolderLock, Fish, LayoutDashboard, LogOut, Moon, Radar, ScrollText, Settings as Cog, ShieldCheck, Sun, Terminal, User as UserIcon } from 'lucide-react'
import { useAuth } from '../auth/AuthContext'
import { api } from '../api/client'
import { useTheme } from '../hooks'
import type { Alert } from '../api/types'

const NAV = [
  { to: '/', label: 'Dashboard', icon: LayoutDashboard, end: true }, { to: '/investigations', label: 'Investigations', icon: Briefcase },
  { to: '/evidence', label: 'Evidence', icon: FolderLock }, { to: '/integrity', label: 'Integrity Verification', icon: ShieldCheck },
  { to: '/log-analysis', label: 'Log Analysis', icon: Terminal }, { to: '/phishing', label: 'Phishing Detection', icon: Fish },
  { to: '/threats', label: 'Threat Intelligence', icon: Radar }, { to: '/timeline', label: 'Attack Timeline', icon: Activity },
  { to: '/reports', label: 'Reports', icon: FileText }, { to: '/alerts', label: 'Alerts', icon: Bell },
]

export default function Layout() {
  const { user, logout } = useAuth()
  const nav = useNavigate()
  const { dark, toggle } = useTheme()
  const [open, setOpen] = useState(0)

  useEffect(() => {
    const load = () => api.get<Alert[]>('/alerts', { params: { acknowledged: false } }).then((r) => setOpen(r.data.length)).catch(() => undefined)
    load(); const t = setInterval(load, 30000); return () => clearInterval(t)
  }, [])

  const link = ({ isActive }: { isActive: boolean }) =>
    `flex items-center gap-2 rounded-md px-3 py-2 text-sm ${isActive ? 'bg-brand-600/15 text-brand-600 dark:text-brand-400 font-medium' : 'text-slate-600 hover:bg-slate-200/60 dark:text-slate-400 dark:hover:bg-slate-800/60'}`
  return (
    <div className="flex min-h-screen">
      <aside className="sticky top-0 hidden h-screen w-60 shrink-0 flex-col border-r border-slate-200 bg-white p-3 dark:border-slate-800 dark:bg-slate-900 md:flex">
        <div className="mb-4 flex items-center gap-2 px-2 py-2"><ScrollText className="h-6 w-6 text-brand-500" />
          <div><div className="font-semibold leading-tight">CyberSleuth AI</div><div className="text-[10px] uppercase tracking-widest text-slate-500">Investigation Platform</div></div></div>
        <nav className="flex-1 space-y-0.5 overflow-y-auto">
          {NAV.map(({ to, label, icon: Icon, end }) => (
            <NavLink key={to} to={to} end={end} className={link}><Icon className="h-4 w-4" />{label}
              {to === '/alerts' && open > 0 && <span className="ml-auto rounded-full bg-red-500 px-1.5 text-xs text-white">{open}</span>}</NavLink>))}
        </nav>
        <div className="space-y-0.5 border-t border-slate-200 pt-2 dark:border-slate-800">
          <NavLink to="/profile" className={link}><UserIcon className="h-4 w-4" />Profile</NavLink>
          <NavLink to="/settings" className={link}><Cog className="h-4 w-4" />Settings</NavLink>
        </div>
      </aside>
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="flex items-center justify-between gap-3 border-b border-slate-200 bg-white px-4 py-2 dark:border-slate-800 dark:bg-slate-900">
          <div className="text-xs uppercase tracking-widest text-slate-500">DETECT → ANALYZE → INVESTIGATE → EXPLAIN → REPORT</div>
          <div className="flex items-center gap-2">
            <button className="btn-ghost" onClick={() => nav('/alerts')} aria-label="Alerts"><Bell className="h-4 w-4" />{open > 0 && <span className="text-red-500">{open}</span>}</button>
            <button className="btn-ghost" onClick={toggle} aria-label="Toggle theme">{dark ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}</button>
            <span className="hidden text-sm sm:inline">{user?.full_name}</span>
            <button className="btn-ghost" onClick={() => { logout(); nav('/login') }}><LogOut className="h-4 w-4" />Sign out</button>
          </div>
        </header>
        <nav className="flex gap-1 overflow-x-auto border-b border-slate-200 p-2 dark:border-slate-800 md:hidden">
          {NAV.map(({ to, label, end }) => <NavLink key={to} to={to} end={end} className={link}>{label}</NavLink>)}</nav>
        <main className="flex-1 p-4 md:p-6"><Outlet /></main>
      </div>
    </div>
  )
}
