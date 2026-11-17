import { Routes, Route, Navigate } from 'react-router-dom'
import { AuthProvider, useAuth } from './context/AuthContext'
import Sidebar from './components/Sidebar'
import LoginPage      from './pages/LoginPage'
import DashboardPage  from './pages/DashboardPage'
import EventsPage     from './pages/EventsPage'
import AlertsPage     from './pages/AlertsPage'
import FirewallPage   from './pages/FirewallPage'
import AnalyticsPage  from './pages/AnalyticsPage'
import IPBlockingPage from './pages/IPBlockingPage'
import SettingsPage   from './pages/SettingsPage'
import { Spinner }    from './components/Common'

function ProtectedLayout() {
  const { user, loading } = useAuth()
  if (loading) return <Spinner />
  if (!user)   return <Navigate to="/login" replace />
  return (
    <div className="layout">
      <Sidebar />
      <main className="main-content">
        <Routes>
          <Route path="/"           element={<DashboardPage />} />
          <Route path="/events"     element={<EventsPage />} />
          <Route path="/alerts"     element={<AlertsPage />} />
          <Route path="/firewall"   element={<FirewallPage />} />
          <Route path="/analytics"  element={<AnalyticsPage />} />
          <Route path="/ip-blocking" element={<IPBlockingPage />} />
          <Route path="/settings"   element={<SettingsPage />} />
          <Route path="*"           element={<Navigate to="/" replace />} />
        </Routes>
      </main>
    </div>
  )
}

function AppRoutes() {
  const { user, loading } = useAuth()
  if (loading) return <Spinner />
  return (
    <Routes>
      <Route path="/login" element={user ? <Navigate to="/" replace /> : <LoginPage />} />
      <Route path="/*"     element={<ProtectedLayout />} />
    </Routes>
  )
}

export default function App() {
  return (
    <AuthProvider>
      <AppRoutes />
    </AuthProvider>
  )
}
