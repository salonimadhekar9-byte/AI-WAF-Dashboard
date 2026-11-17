/**
 * AlertsPage.jsx
 * Shows security alerts from the real backend /api/alerts endpoint.
 * Acknowledgement is saved to the backend database, not just localStorage.
 */
import { useCallback, useEffect, useState } from 'react'
import { Bell, RefreshCw } from 'lucide-react'
import { SeverityBadge, Spinner, ErrorMsg } from '../components/Common'
import api from '../api/client'

export default function AlertsPage() {
  const [alerts, setAlerts]                 = useState([])
  const [loading, setLoading]               = useState(true)
  const [error, setError]                   = useState(null)
  const [unacknowledgedOnly, setUnackOnly]  = useState(false)
  const [acking, setAcking]                 = useState(null)   // alert id being acked
  const [ackAllBusy, setAckAllBusy]         = useState(false)
  const [msg, setMsg]                       = useState('')

  const flash = (text) => {
    setMsg(text)
    setTimeout(() => setMsg(''), 3500)
  }

  const loadAlerts = useCallback(async () => {
    setLoading(true)
    setError(null)
    try {
      const { data } = await api.get('/alerts', {
        params: { unacknowledged_only: unacknowledgedOnly, limit: 100 },
      })
      setAlerts(Array.isArray(data) ? data : [])
    } catch (e) {
      setError(e?.response?.data?.detail ?? 'Failed to load alerts.')
    } finally {
      setLoading(false)
    }
  }, [unacknowledgedOnly])

  useEffect(() => { loadAlerts() }, [loadAlerts])

  const acknowledge = async (id) => {
    setAcking(id)
    try {
      await api.patch(`/alerts/${id}/acknowledge`)
      flash('✅ Alert acknowledged')
      await loadAlerts()
    } catch (e) {
      flash(`❌ ${e?.response?.data?.detail ?? e.message}`)
    } finally {
      setAcking(null)
    }
  }

  const acknowledgeAll = async () => {
    setAckAllBusy(true)
    try {
      await api.patch('/alerts/acknowledge-all')
      flash('✅ All alerts acknowledged')
      await loadAlerts()
    } catch (e) {
      flash(`❌ ${e?.response?.data?.detail ?? e.message}`)
    } finally {
      setAckAllBusy(false)
    }
  }

  const unacked = alerts.filter(a => !a.acknowledged).length

  return (
    <div>
      {/* ── Header ─────────────────────────────────────────────────────────── */}
      <div
        className="page-header"
        style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', flexWrap: 'wrap', gap: 12 }}
      >
        <div>
          <div className="page-title">
            <Bell size={18} style={{ display: 'inline', marginRight: 8, verticalAlign: 'middle' }} />
            Security Alerts
          </div>
          <div className="page-sub">{unacked} unacknowledged · {alerts.length} total</div>
        </div>
        <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
          {msg && <span style={{ fontSize: '0.8rem', color: msg.startsWith('✅') ? 'var(--green)' : 'var(--red)' }}>{msg}</span>}
          <label style={{ display: 'flex', alignItems: 'center', gap: 6, fontSize: '0.82rem', color: 'var(--text-secondary)', cursor: 'pointer' }}>
            <input
              type="checkbox"
              checked={unacknowledgedOnly}
              onChange={e => setUnackOnly(e.target.checked)}
            />
            Unacknowledged only
          </label>
          <button className="btn btn-secondary btn-sm" onClick={acknowledgeAll} disabled={ackAllBusy || unacked === 0}>
            ✓ Ack All
          </button>
          <button className="btn btn-secondary btn-sm" onClick={loadAlerts}>
            <RefreshCw size={13} /> Refresh
          </button>
        </div>
      </div>

      {/* ── Summary strip ──────────────────────────────────────────────────── */}
      <div style={{ display: 'flex', gap: 12, marginBottom: 20, flexWrap: 'wrap' }}>
        {['high', 'medium', 'low'].map(sev => {
          const count = alerts.filter(a => a.severity === sev).length
          return (
            <div key={sev} className="stat-card" style={{ flex: '1 1 100px', padding: '12px 16px' }}>
              <div className="stat-label">{sev.toUpperCase()}</div>
              <div className="stat-value" style={{ fontSize: '1.5rem', color: sev === 'high' ? 'var(--red)' : sev === 'medium' ? 'var(--yellow)' : 'var(--accent)' }}>{count}</div>
            </div>
          )
        })}
      </div>

      {/* ── Table ─────────────────────────────────────────────────────────── */}
      <div className="card">
        {loading ? <Spinner /> : error ? <ErrorMsg msg={error} /> : alerts.length === 0 ? (
          <div style={{ padding: '40px', textAlign: 'center', color: 'var(--text-secondary)' }}>
            <div style={{ fontSize: '2rem', marginBottom: 12 }}>✅</div>
            <strong>No alerts found.</strong>
            <p style={{ marginTop: 8, fontSize: '0.85rem' }}>
              Alerts are automatically created for high-severity WAF events.<br />
              Go to Events page → Run WAF Tests to generate demo data.
            </p>
          </div>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Time</th>
                  <th>Severity</th>
                  <th>Message</th>
                  <th>Status</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody>
                {alerts.map(al => (
                  <tr key={al.id}>
                    <td style={{ fontSize: '0.78rem', color: 'var(--text-secondary)', whiteSpace: 'nowrap' }}>
                      {String(al.created_at ?? '').slice(0, 16).replace('T', ' ')}
                    </td>
                    <td><SeverityBadge severity={al.severity} /></td>
                    <td style={{ fontSize: '0.82rem', maxWidth: 360, overflowWrap: 'anywhere' }}>
                      {al.message}
                    </td>
                    <td>
                      {al.acknowledged ? (
                        <span className="badge badge-green">Acknowledged</span>
                      ) : (
                        <span className="badge badge-yellow">Pending</span>
                      )}
                    </td>
                    <td>
                      <button
                        className="btn btn-sm btn-secondary"
                        disabled={al.acknowledged || acking === al.id}
                        onClick={() => acknowledge(al.id)}
                      >
                        {acking === al.id ? '…' : al.acknowledged ? '✓ Acked' : 'Acknowledge'}
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        <p style={{ marginTop: 16, fontSize: '0.75rem', color: 'var(--text-secondary)' }}>
          Alerts are generated automatically for high-severity WAF events and saved to the database.
        </p>
      </div>
    </div>
  )
}
