import { Navigate, Outlet } from 'react-router-dom'
import { useAuth } from './AuthContext'
import { Spinner } from '../components/ui'

export default function ProtectedRoute() {
  const { user, loading } = useAuth()
  if (loading) return <div className="grid h-screen place-items-center"><Spinner /></div>
  return user ? <Outlet /> : <Navigate to="/login" replace />
}
