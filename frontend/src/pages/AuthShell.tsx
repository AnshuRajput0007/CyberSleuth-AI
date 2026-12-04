import type { ReactNode } from 'react'
import { ScrollText } from 'lucide-react'

export default function AuthShell({ title, children }: { title: string; children: ReactNode }) {
  return (
    <div className="grid min-h-screen place-items-center bg-slate-950 p-4">
      <div className="w-full max-w-sm">
        <div className="mb-6 text-center"><ScrollText className="mx-auto h-10 w-10 text-brand-500" />
          <h1 className="mt-2 text-2xl font-semibold text-white">CyberSleuth AI</h1>
          <p className="text-sm text-slate-400">AI-assisted cybercrime investigation</p></div>
        <div className="card"><h2 className="mb-4 text-lg font-semibold">{title}</h2>{children}</div>
      </div>
    </div>
  )
}
