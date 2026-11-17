import { useAuth } from '../context/AuthContext'
import { useFetch } from '../hooks/useFetch'
import { Spinner, ErrorMsg } from '../components/Common'
import { Shield, User, Database, Activity } from 'lucide-react'

function InfoRow({ label, value }) {
  return (
    <div className="config-row">
      <div className="config-label">{label}</div>
      <div style={{ color: 'var(--text-secondary)', fontSize: '0.875rem' }}>{value}</div>
    </div>
  )
}

export default function SettingsPage() {
  const { user } = useAuth()
  const { data: health, loading, error } = useFetch('/health', {}, [])
  const { data: status } = useFetch('/firewall/status', {}, [])

  return (
    <div>
      <div className="page-header">
        <div className="page-title">Settings</div>
        <div className="page-sub">Application info and current system status</div>
      </div>

      {/* User */}
      <div className="card" style={{ marginBottom: 16 }}>
        <div className="card-title"><User size={14} style={{ display: 'inline', marginRight: 6 }} />Account</div>
        <InfoRow label="Username" value={user?.username} />
        <InfoRow label="Role"     value={user?.role ?? 'admin'} />
      </div>

      {/* Backend health */}
      <div className="card" style={{ marginBottom: 16 }}>
        <div className="card-title"><Activity size={14} style={{ display: 'inline', marginRight: 6 }} />Backend Health</div>
        {loading ? <Spinner />
        : error   ? <ErrorMsg msg={error} />
        : (
          <>
            <InfoRow label="Status"  value={<span className="badge badge-green">{health?.status}</span>} />
            <InfoRow label="Service" value={health?.service} />
            <InfoRow label="Version" value={health?.version} />
            <InfoRow label="WAF Mode (env)" value={health?.waf_mode} />
          </>
        )}
      </div>

      {/* Firewall status */}
      <div className="card" style={{ marginBottom: 16 }}>
        <div className="card-title"><Shield size={14} style={{ display: 'inline', marginRight: 6 }} />Firewall Status</div>
        {status
          ? (
            <>
              <InfoRow label="Status"            value={<span className="badge badge-green">{status.status}</span>} />
              <InfoRow label="Mode"              value={status.waf_mode} />
              <InfoRow label="ML Enabled"        value={status.ml_enabled ? 'Yes' : 'No'} />
              <InfoRow label="Events (last hour)" value={status.events_last_hour} />
            </>
          )
          : <Spinner />
        }
      </div>

      {/* API info */}
      <div className="card">
        <div className="card-title"><Database size={14} style={{ display: 'inline', marginRight: 6 }} />API Links</div>
        <InfoRow label="Interactive Docs (Swagger)" value={<a href="http://localhost:8000/api/docs" target="_blank" rel="noreferrer" style={{ color: 'var(--accent)' }}>http://localhost:8000/api/docs</a>} />
        <InfoRow label="ReDoc"                      value={<a href="http://localhost:8000/api/redoc" target="_blank" rel="noreferrer" style={{ color: 'var(--accent)' }}>http://localhost:8000/api/redoc</a>} />
        <InfoRow label="Frontend"                   value={<a href="http://localhost:5173" target="_blank" rel="noreferrer" style={{ color: 'var(--accent)' }}>http://localhost:5173</a>} />
      </div>
    </div>
  )
}
