import { Navigate, Route, Routes } from 'react-router-dom'
import ProtectedRoute from './auth/ProtectedRoute'
import Layout from './components/Layout'
import Login from './pages/Login'
import Register from './pages/Register'
import Dashboard from './pages/Dashboard'
import Investigations from './pages/Investigations'
import InvestigationDetail from './pages/InvestigationDetail'
import EvidencePage from './pages/Evidence'
import Integrity from './pages/Integrity'
import Custody from './pages/Custody'
import LogAnalysis from './pages/LogAnalysis'
import Phishing from './pages/Phishing'
import Threats from './pages/Threats'
import ThreatDetail from './pages/ThreatDetail'
import Timeline from './pages/Timeline'
import Reports from './pages/Reports'
import Alerts from './pages/Alerts'
import Profile from './pages/Profile'
import Settings from './pages/Settings'

export default function App() {
  return (
    <Routes>
      <Route path="/login" element={<Login />} />
      <Route path="/register" element={<Register />} />
      <Route element={<ProtectedRoute />}>
        <Route element={<Layout />}>
          <Route index element={<Dashboard />} />
          <Route path="investigations" element={<Investigations />} />
          <Route path="investigations/:id" element={<InvestigationDetail />} />
          <Route path="evidence" element={<EvidencePage />} />
          <Route path="evidence/:id/custody" element={<Custody />} />
          <Route path="integrity" element={<Integrity />} />
          <Route path="log-analysis" element={<LogAnalysis />} />
          <Route path="phishing" element={<Phishing />} />
          <Route path="threats" element={<Threats />} />
          <Route path="threats/:id" element={<ThreatDetail />} />
          <Route path="timeline" element={<Timeline />} />
          <Route path="reports" element={<Reports />} />
          <Route path="alerts" element={<Alerts />} />
          <Route path="profile" element={<Profile />} />
          <Route path="settings" element={<Settings />} />
        </Route>
      </Route>
      <Route path="*" element={<Navigate to="/" replace />} />
    </Routes>
  )
}
