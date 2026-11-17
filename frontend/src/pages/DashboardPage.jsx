/**
 * DashboardPage.jsx
 * Main security monitoring dashboard — all statistics come from the real backend API.
 */
import { useState, useEffect, useCallback } from 'react'
import {
  BarChart, Bar, XAxis, YAxis, Tooltip, ResponsiveContainer,
  PieChart, Pie, Cell, Legend, LineChart, Line, CartesianGrid,
} from 'recharts'
import { RefreshCw, Shield, AlertTriangle, CheckCircle, XCircle, Activity, Bell } from 'lucide-react'
import api from '../api/client'
import { SeverityBadge, DecisionBadge, Spinner, ErrorMsg } from '../components/Common'

// ── Colour palette ────────────────────────────────────────────────────────────
const COLORS = {
  allow: '#22c55e',
  block: '#ef4444',
  flag:  '#eab308',
  high:  '#ef4444',
  medium:'#eab308',
  low:   '#6c63ff',
  pie: ['#ef4444', '#eab308', '#6c63ff', '#22c55e', '#38bdf8', '#fb7185'],
}

// ── Stat Card ─────────────────────────────────────────────────────────────────
function StatCard({ icon: Icon, label, value, sub, color = 'var(--accent)' }) {
  return (
    <div className="stat-card">
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start' }}>
        <div className="stat-label">{label}</div>
        <Icon size={18} color={color} />
      </div>
      <div className="stat-value" style={{ color }}>{value ?? '—'}</div>
      {sub && <div className="stat-sub">{sub}</div>}
    </div>
  )
}

// ── Custom Tooltip for recharts ───────────────────────────────────────────────
const ChartTooltip = ({ active, payload, label }) => {
  if (!active || !payload?.length) return null
  return (
    <div style={{ background: 'var(--bg-card)', border: '1px solid var(--border)', borderRadius: 8, padding: '10px 14px', fontSize: '0.8rem' }}>
      <p style={{ marginBottom: 6, color: 'var(--text-secondary)' }}>{label}</p>
      {payload.map(p => (
        <p key={p.dataKey} style={{ color: p.color, margin: '2px 0' }}>
          {p.name}: <strong>{p.value}</strong>
        </p>
      ))}
    </div>
  )
}

// ── Main Dashboard ────────────────────────────────────────────────────────────
export default function DashboardPage() {
  const [stats, setStats]           = useState(null)
  const [chartData, setChartData]   = useState(null)
  const [recentEvents, setRecent]   = useState([])
  const [recentAlerts, setAlerts]   = useState([])
  const [loading, setLoading]       = useState(true)
  const [error, setError]           = useState(null)
  const [lastRefresh, setLastRefresh] = useState(new Date())
  const [generating, setGenerating] = useState(false)
  const [genMsg, setGenMsg]         = useState('')

  const loadAll = useCallback(async () => {
    setLoading(true)
    setError(null)
    try {
      const [sRes, cRes, evRes, alRes] = await Promise.all([
        api.get('/dashboard/stats'),
        api.get('/dashboard/charts', { params: { hours: 24 } }),
        api.get('/dashboard/recent-events', { params: { limit: 8 } }),
        api.get('/dashboard/recent-alerts', { params: { limit: 5 } }),
      ])
      setStats(sRes.data)
      setChartData(cRes.data)
      setRecent(evRes.data)
      setAlerts(alRes.data)
      setLastRefresh(new Date())
    } catch (e) {
      setError(e?.response?.data?.detail ?? 'Failed to load dashboard data.')
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    loadAll()
    // Auto-refresh every 30 seconds
    const timer = setInterval(loadAll, 30000)
    return () => clearInterval(timer)
  }, [loadAll])

  const generateTestEvents = async () => {
    setGenerating(true)
    setGenMsg('')
    try {
      const { data } = await api.post('/firewall/generate-test-events')
      setGenMsg(`✅ Generated ${data.generated} test events`)
      await loadAll()
    } catch (e) {
      setGenMsg(`❌ ${e?.response?.data?.detail ?? e.message}`)
    } finally {
      setGenerating(false)
      setTimeout(() => setGenMsg(''), 4000)
    }
  }

  if (loading) return <Spinner />
  if (error) return (
    <div>
      <ErrorMsg msg={error} />
      <div style={{ textAlign: 'center', marginTop: 16 }}>
        <button className="btn btn-primary" onClick={loadAll}>Retry</button>
      </div>
    </div>
  )

  // ── Build chart series ────────────────────────────────────────────────────
  const trafficSeries = (chartData?.traffic_over_time ?? []).map(pt => ({
    time: pt.timestamp ? pt.timestamp.slice(11, 16) : '—',
    Total: pt.total,
    Blocked: pt.blocked,
    Flagged: pt.flagged,
  }))

  const catSeries = (chartData?.category_distribution ?? []).map(c => ({
    name: c.category?.replace(/_/g, ' ') ?? 'Unknown',
    value: c.count,
  }))

  const decisionData = [
    { name: 'Allowed', value: stats?.allowed ?? 0,  color: COLORS.allow },
    { name: 'Blocked', value: stats?.blocked ?? 0,  color: COLORS.block },
    { name: 'Flagged', value: stats?.flagged ?? 0,  color: COLORS.flag  },
  ].filter(d => d.value > 0)

  return (
    <div>
      {/* ── Top bar ────────────────────────────────────────────────────────── */}
      <div className="page-header" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', flexWrap: 'wrap', gap: 12 }}>
        <div>
          <div className="page-title">Security Dashboard</div>
          <div className="page-sub">
            Last refreshed: {lastRefresh.toLocaleTimeString()} · Auto-refreshes every 30s
          </div>
        </div>
        <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
          {genMsg && <span style={{ fontSize: '0.8rem', color: genMsg.startsWith('✅') ? 'var(--green)' : 'var(--red)' }}>{genMsg}</span>}
          <button className="btn btn-secondary btn-sm" onClick={generateTestEvents} disabled={generating}>
            {generating ? '…' : '⚡ Generate Test Events'}
          </button>
          <button className="btn btn-secondary btn-sm" onClick={loadAll}>
            <RefreshCw size={14} /> Refresh
          </button>
          <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6, fontSize: '0.78rem', color: 'var(--green)' }}>
            <span style={{ width: 8, height: 8, borderRadius: '50%', background: 'var(--green)', display: 'inline-block' }} />
            WAF {stats?.waf_mode ?? 'monitor'}
          </span>
        </div>
      </div>

      {/* ── Stats grid ──────────────────────────────────────────────────────── */}
      <div className="stat-grid">
        <StatCard icon={Activity}      label="Total Requests"   value={stats?.total_requests?.toLocaleString()}  sub="All inspected requests"           color="var(--accent)" />
        <StatCard icon={CheckCircle}   label="Allowed"          value={stats?.allowed?.toLocaleString()}          sub="Passed WAF inspection"            color={COLORS.allow} />
        <StatCard icon={XCircle}       label="Blocked"          value={stats?.blocked?.toLocaleString()}          sub="Stopped by WAF rules"             color={COLORS.block} />
        <StatCard icon={AlertTriangle} label="Threats Detected" value={(stats?.high_severity + stats?.medium_severity)?.toLocaleString()} sub="High + Medium severity events" color={COLORS.flag} />
        <StatCard icon={Shield}        label="High Severity"    value={stats?.high_severity?.toLocaleString()}   sub="Critical threat events"            color={COLORS.high} />
        <StatCard icon={Bell}          label="Unacked Alerts"   value={stats?.unacknowledged_alerts?.toLocaleString()} sub="Alerts waiting acknowledgement" color={stats?.unacknowledged_alerts > 0 ? COLORS.block : COLORS.allow} />
      </div>

      {/* ── Charts row ──────────────────────────────────────────────────────── */}
      <div className="chart-row">
        {/* Traffic over time */}
        <div className="card">
          <div className="card-title">Traffic Over Time (Last 24h)</div>
          {trafficSeries.length === 0 ? (
            <div style={{ padding: '32px', textAlign: 'center', color: 'var(--text-secondary)', fontSize: '0.85rem' }}>
              No traffic data yet. Click "Generate Test Events" to populate the dashboard.
            </div>
          ) : (
            <ResponsiveContainer width="100%" height={200}>
              <BarChart data={trafficSeries} margin={{ top: 4, right: 8, bottom: 0, left: 0 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="var(--border)" />
                <XAxis dataKey="time" tick={{ fill: 'var(--text-secondary)', fontSize: 11 }} />
                <YAxis tick={{ fill: 'var(--text-secondary)', fontSize: 11 }} />
                <Tooltip content={<ChartTooltip />} />
                <Legend wrapperStyle={{ fontSize: '0.75rem' }} />
                <Bar dataKey="Total"   fill={COLORS.allow} radius={[3,3,0,0]} />
                <Bar dataKey="Blocked" fill={COLORS.block} radius={[3,3,0,0]} />
                <Bar dataKey="Flagged" fill={COLORS.flag}  radius={[3,3,0,0]} />
              </BarChart>
            </ResponsiveContainer>
          )}
        </div>

        {/* Decision breakdown */}
        <div className="card">
          <div className="card-title">Decision Breakdown</div>
          {decisionData.length === 0 ? (
            <div style={{ padding: '32px', textAlign: 'center', color: 'var(--text-secondary)', fontSize: '0.85rem' }}>
              No events yet.
            </div>
          ) : (
            <ResponsiveContainer width="100%" height={200}>
              <PieChart>
                <Pie data={decisionData} cx="50%" cy="50%" outerRadius={72} dataKey="value" label={({ name, percent }) => `${name} ${(percent * 100).toFixed(0)}%`} labelLine={false} fontSize={11}>
                  {decisionData.map((entry, i) => <Cell key={i} fill={entry.color} />)}
                </Pie>
                <Tooltip />
              </PieChart>
            </ResponsiveContainer>
          )}
        </div>
      </div>

      {/* ── Threat categories chart ──────────────────────────────────────────── */}
      {catSeries.length > 0 && (
        <div className="card" style={{ marginBottom: 24 }}>
          <div className="card-title">Attack Category Distribution</div>
          <ResponsiveContainer width="100%" height={160}>
            <BarChart data={catSeries} layout="vertical" margin={{ top: 0, right: 16, left: 80, bottom: 0 }}>
              <XAxis type="number" tick={{ fill: 'var(--text-secondary)', fontSize: 11 }} />
              <YAxis type="category" dataKey="name" tick={{ fill: 'var(--text-secondary)', fontSize: 11 }} width={80} />
              <Tooltip content={<ChartTooltip />} />
              <Bar dataKey="value" name="Count" radius={[0,3,3,0]}>
                {catSeries.map((_, i) => <Cell key={i} fill={COLORS.pie[i % COLORS.pie.length]} />)}
              </Bar>
            </BarChart>
          </ResponsiveContainer>
        </div>
      )}

      {/* ── Recent activity ──────────────────────────────────────────────────── */}
      <div className="chart-row">
        {/* Recent events */}
        <div className="card">
          <div className="card-title" style={{ marginBottom: 12 }}>Recent Security Events</div>
          {recentEvents.length === 0 ? (
            <p style={{ color: 'var(--text-secondary)', fontSize: '0.85rem', textAlign: 'center', padding: '24px 0' }}>
              No events yet. Click "Generate Test Events" above to create demo data.
            </p>
          ) : (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Time</th>
                    <th>Method</th>
                    <th>Path</th>
                    <th>Category</th>
                    <th>Severity</th>
                    <th>Decision</th>
                  </tr>
                </thead>
                <tbody>
                  {recentEvents.map((ev, i) => (
                    <tr key={ev.event_id ?? i}>
                      <td style={{ fontSize: '0.78rem', color: 'var(--text-secondary)' }}>
                        {ev.timestamp ? String(ev.timestamp).replace('T', ' ').slice(0, 19) : '—'}
                      </td>
                      <td><span className="badge badge-blue">{ev.method}</span></td>
                      <td style={{ maxWidth: 180, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{ev.path}</td>
                      <td>{ev.threat_category?.replace(/_/g, ' ') ?? <span style={{ color: 'var(--text-secondary)' }}>—</span>}</td>
                      <td><SeverityBadge severity={ev.severity} /></td>
                      <td><DecisionBadge decision={ev.decision} /></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>

        {/* Recent alerts */}
        <div className="card">
          <div className="card-title" style={{ marginBottom: 12 }}>Recent Alerts</div>
          {recentAlerts.length === 0 ? (
            <p style={{ color: 'var(--text-secondary)', fontSize: '0.85rem', textAlign: 'center', padding: '24px 0' }}>
              No alerts. High-severity events create alerts automatically.
            </p>
          ) : (
            <div style={{ display: 'grid', gap: 10 }}>
              {recentAlerts.map(al => (
                <div key={al.id} style={{ padding: '12px', background: 'var(--bg-hover)', borderRadius: 8, borderLeft: `3px solid ${al.severity === 'high' ? 'var(--red)' : al.severity === 'medium' ? 'var(--yellow)' : 'var(--accent)'}` }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: 8, marginBottom: 4 }}>
                    <SeverityBadge severity={al.severity} />
                    <span style={{ fontSize: '0.72rem', color: 'var(--text-secondary)' }}>
                      {String(al.created_at ?? '').slice(0, 16).replace('T', ' ')}
                    </span>
                  </div>
                  <div style={{ fontSize: '0.82rem', color: 'var(--text-primary)', overflowWrap: 'anywhere' }}>{al.message}</div>
                  {al.acknowledged ? (
                    <span style={{ fontSize: '0.72rem', color: 'var(--green)', marginTop: 4, display: 'block' }}>✓ Acknowledged</span>
                  ) : (
                    <span style={{ fontSize: '0.72rem', color: 'var(--yellow)', marginTop: 4, display: 'block' }}>⚠ Pending</span>
                  )}
                </div>
              ))}
            </div>
          )}
        </div>
      </div>

      {/* ── WAF info footer ───────────────────────────────────────────────────── */}
      <div style={{ marginTop: 8, padding: '12px 0', borderTop: '1px solid var(--border)', display: 'flex', justifyContent: 'space-between', flexWrap: 'wrap', gap: 8, fontSize: '0.75rem', color: 'var(--text-secondary)' }}>
        <span>WAF Mode: <strong style={{ color: stats?.waf_mode === 'blocking' ? 'var(--red)' : 'var(--yellow)' }}>{stats?.waf_mode?.toUpperCase()}</strong></span>
        <span>ML Classifier: <strong style={{ color: stats?.ml_enabled ? 'var(--green)' : 'var(--text-secondary)' }}>{stats?.ml_enabled ? 'Enabled' : 'Disabled'}</strong></span>
        <span>Severity — High: <strong style={{ color: 'var(--red)' }}>{stats?.high_severity}</strong> · Medium: <strong style={{ color: 'var(--yellow)' }}>{stats?.medium_severity}</strong> · Low: <strong style={{ color: 'var(--accent)' }}>{stats?.low_severity}</strong></span>
      </div>
    </div>
  )
}
