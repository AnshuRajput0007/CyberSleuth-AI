import axios, { AxiosError } from 'axios'

export const API_URL: string = import.meta.env.VITE_API_URL ?? 'http://localhost:8000'
const TOKEN_KEY = 'cs_token'

export const tokenStore = {
  get: () => localStorage.getItem(TOKEN_KEY),
  set: (t: string) => localStorage.setItem(TOKEN_KEY, t),
  clear: () => localStorage.removeItem(TOKEN_KEY),
}

export const api = axios.create({ baseURL: API_URL, timeout: 60000 })

api.interceptors.request.use((cfg) => {
  const t = tokenStore.get()
  if (t) cfg.headers.Authorization = `Bearer ${t}`
  return cfg
})

api.interceptors.response.use(
  (r) => r,
  (err: AxiosError) => {
    const isAuthCall = err.config?.url?.startsWith('/auth/login') || err.config?.url?.startsWith('/auth/register')
    if (err.response?.status === 401 && !isAuthCall) {
      tokenStore.clear()
      if (location.pathname !== '/login') location.assign('/login')
    }
    return Promise.reject(err)
  },
)

/** Turn any API/network error into a readable message. */
export function errMsg(e: unknown): string {
  const ae = e as AxiosError<{ detail?: unknown }>
  if (ae?.response) {
    const d = ae.response.data?.detail
    if (typeof d === 'string') return d
    if (Array.isArray(d)) return d.map((x: { msg?: string; loc?: unknown[] }) => `${(x.loc ?? []).slice(1).join('.')}: ${x.msg}`).join('; ')
    return `Request failed (${ae.response.status})`
  }
  if (ae?.code === 'ERR_NETWORK') return 'Cannot reach the API server. Is the backend running?'
  return e instanceof Error ? e.message : 'Unexpected error'
}

/** Authenticated file download (token cannot be sent via a plain link). */
export async function downloadFile(path: string, fallbackName: string) {
  const r = await api.get(path, { responseType: 'blob' })
  const cd = r.headers['content-disposition'] as string | undefined
  const name = cd?.match(/filename="?([^";]+)"?/)?.[1] ?? fallbackName
  const url = URL.createObjectURL(r.data)
  const a = document.createElement('a')
  a.href = url; a.download = name; document.body.appendChild(a); a.click(); a.remove()
  URL.revokeObjectURL(url)
}
