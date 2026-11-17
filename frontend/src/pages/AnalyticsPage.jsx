/**
 * AnalyticsPage.jsx
 * Traffic Analytics — charts and statistics from real backend data.
 * Shows request trends, decision breakdowns, severity distribution,
 * attack categories, and CSV export of events.
 */
import { useState, useEffect, useCallback } from 'react'
import {
  AreaChart, Area, BarChart, Bar, PieChart, Pie, Cell,
  XAxis, YAxis, Tooltip, ResponsiveContainer, CartesianGrid, Legend,
} from 'recharts'
import { RefreshCw, Download } from 'lucide-react'
import { Spinner, ErrorMsg } from '../components/Common'
import api from '../api/client'

const PIE_COLORS = ['#ef4444', '#eab308', '#6c63ff', '#22c55e', '#38bdf8', '#fb7185', '#a78bfa']

const ChartTooltip = ({ active, payload, label }) => {
  if (!active || !payload?.length) return null
  return (
    <div style={{ background: 'var(--bg-card)', border: '1px solid var(--border)', borderRadius: 8, padding: '10px 14px', fontSize: '0.8rem' }}>
      <p style={{ marginBottom: 6, color: 'var(--text-secondary)' }}>{label}</p>
      {payload.map(p => (
        <p key={p.dataKey} style={{ color: p.color || p.fill, margin: '2px 0' }}>
          {p.name}: <strong>{p.value}</strong>
        </p>
      ))}
    </div>
  )
}

export default function AnalyticsPage() {
  const [chartData, setChartData] = useState(null)
  const [stats, setStats]         = useState(null)
  const [hours, setHours]         = useState(24)
  const [loading, setLoading]     = useState(true)
  const [error, setError]         = useState(null)
  const [exporting, setExporting] = useState(false)

  const load = useCallback(async () => {
    setLoading(true)
    setError(null)
    try {
      const [cRes, sRes] = await Promise.all([
        api.get('/dashboard/charts', { params: { hours } }),
        api.get('/dashboard/stats'),
      ])
      setChartData(cRes.data)
      setStats(sRes.data)
    } catch (e) {
      setError(e?.response?.data?.detail ?? 'Failed to load analytics data.')
    } finally {
      setLoading(false)
    }
  }, [hours])

  useEffect(() => { load() }, [load])

  // ── CSV Export ───────────────────────────────────────────────────────────
  const exportCSV = async () => {
    setExporting(true)
    try {
      // Fetch all events (up to 500)
      const { data } = await api.get('/events', { params: { page: 1, page_size: 500 } })
      const events = data.events ?? []
      if (!events.length) { alert('No events to export.'); return }

      const header = ['event_id', 'timestamp', 'method', 'path', 'threat_category', 'risk_score', 'severity', 'decision', 'detection_reason']
      const rows = events.map(ev =>
        header.map(k => `"${String(ev[k] ?? '').replace(/"/g, '""')}"`).join(',')
      )
      const csv = [header.join(','), ...rows].join('\n')
      const blob = new Blob([csv], { type: 'text/csv' })
      const url  = URL.createObjectURL(blob)
      const a    = document.createElement('a')
      a.href     = url
      a.download = `waf_events_${new Date().toISOString().slice(0, 10)}.csv`
      a.click()
      URL.revokeObjectURL(url)
    } catch (e) {
      alert('Export failed: ' + (e?.response?.data?.detail ?? e.message))
    } finally {
      setExporting(false)
    }
  }

  // ── Derived chart data ────────────────────────────────────────────────────
  const trafficSeries = (chartData?.traffic_over_time ?? []).map(pt => ({
    time:    pt.timestamp ? pt.timestamp.slice(11, 16) : '—',
    Total:   pt.total,
    Blocked: pt.blocked,
    Flagged: pt.flagged,
    Allowed: pt.total - pt.blocked - pt.flagged,
  }))

  const catSeries = (chartData?.category_distribution ?? []).map(c => ({
    name:  c.category?.replace(/_/g, ' ') ?? 'Unknown',
    value: c.count,
  }))

  const decisionData = stats ? [
    { name: 'Allowed', value: stats.allowed,  fill: '#22c55e' },
    { name: 'Blocked', value: stats.blocked,  fill: '#ef4444' },
    { name: 'Flagged', value: stats.flagged,  fill: '#eab308' },
  ].filter(d => d.value > 0) : []

  const severityData = stats ? [
    { name: 'High',   value: stats.high_severity,   fill: '#ef4444' },
    { name: 'Medium', value: stats.medium_severity,  fill: '#eab308' },
    { name: 'Low',    value: stats.low_severity,     fill: '#6c63ff' },
  ].filter(d => d.value > 0) : []

  return (
    <div>
      {/* ── Header ─────────────────────────────────────────────────────────── */}
      <div className="page-header" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', flexWrap: 'wrap', gap: 12 }}>
        <div>
          <div className="page-title">Traffic Analytics</div>
          <div className="page-sub">Request trends, threat distribution, and security summary</div>
        </div>
        <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
          <select className="select" value={hours} onChange={e => setHours(Number(e.target.value))}>
            <option value={6}>Last 6h</option>
            <option value={12}>Last 12h</option>
            <option value={24}>Last 24h</option>
            <option value={48}>Last 48h</option>
          </select>
          <button className="btn btn-secondary btn-sm" onClick={load}>
            <RefreshCw size={13} /> Refresh
          </button>
          <button className="btn btn-secondary btn-sm" onClick={exportCSV} disabled={exporting}>
            <Download size={13} /> {exporting ? 'Exporting…' : 'Export CSV'}
          </button>
        </div>
      </div>

      {loading ? <Spinner /> : error ? <ErrorMsg msg={error} /> : (
        <>
          {/* ── Summary stats ─────────────────────────────────────────────── */}
          <div className="stat-grid" style={{ marginBottom: 24 }}>
            <div className="stat-card">
              <div className="stat-label">Total Requests</div>
              <div className="stat-value c-accent">{stats?.total_requests?.toLocaleString() ?? 0}</div>
            </div>
            <div className="stat-card">
              <div className="stat-label">Block Rate</div>
              <div className="stat-value c-red">
                {stats?.total_requests > 0
                  ? ((stats.blocked / stats.total_requests) * 100).toFixed(1) + '%'
                  : '0%'}
              </div>
            </div>
            <div className="stat-card">
              <div className="stat-label">High Severity Events</div>
              <div className="stat-value c-red">{stats?.high_severity?.toLocaleString() ?? 0}</div>
            </div>
            <div className="stat-card">
              <div className="stat-label">Medium Severity Events</div>
              <div className="stat-value c-yellow">{stats?.medium_severity?.toLocaleString() ?? 0}</div>
            </div>
          </div>

          {/* ── Traffic over time ─────────────────────────────────────────── */}
          <div className="card" style={{ marginBottom: 24 }}>
            <div className="card-title">Requests Over Time (last {hours}h)</div>
            {trafficSeries.length === 0 ? (
              <p style={{ color: 'var(--text-secondary)', textAlign: 'center', padding: '32px 0', fontSize: '0.85rem' }}>
                No traffic data yet. Generate test events on the Dashboard.
              </p>
            ) : (
              <ResponsiveContainer width="100%" height={220}>
                <AreaChart data={trafficSeries} margin={{ top: 8, right: 8, bottom: 0, left: 0 }}>
                  <defs>
                    <linearGradient id="gTotal"   x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%"  stopColor="#6c63ff" stopOpacity={0.3} />
                      <stop offset="95%" stopColor="#6c63ff" stopOpacity={0.0} />
                    </linearGradient>
                    <linearGradient id="gBlocked" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%"  stopColor="#ef4444" stopOpacity={0.3} />
                      <stop offset="95%" stopColor="#ef4444" stopOpacity={0.0} />
                    </linearGradient>
                  </defs>
                  <CartesianGrid strokeDasharray="3 3" stroke="var(--border)" />
                  <XAxis dataKey="time" tick={{ fill: 'var(--text-secondary)', fontSize: 11 }} />
                  <YAxis tick={{ fill: 'var(--text-secondary)', fontSize: 11 }} />
                  <Tooltip content={<ChartTooltip />} />
                  <Legend wrapperStyle={{ fontSize: '0.75rem' }} />
                  <Area type="monotone" dataKey="Total"   stroke="#6c63ff" fill="url(#gTotal)"   name="Total" />
                  <Area type="monotone" dataKey="Blocked" stroke="#ef4444" fill="url(#gBlocked)" name="Blocked" />
                </AreaChart>
              </ResponsiveContainer>
            )}
          </div>

          {/* ── Pie charts row ────────────────────────────────────────────── */}
          <div className="chart-row" style={{ marginBottom: 24 }}>
            <div className="card">
              <div className="card-title">Decision Breakdown</div>
              {decisionData.length === 0 ? (
                <p style={{ color: 'var(--text-secondary)', textAlign: 'center', padding: '32px 0', fontSize: '0.85rem' }}>No data.</p>
              ) : (
                <ResponsiveContainer width="100%" height={200}>
                  <PieChart>
                    <Pie data={decisionData} cx="50%" cy="50%" outerRadius={72} dataKey="value"
                      label={({ name, percent }) => `${name} ${(percent * 100).toFixed(0)}%`}
                      labelLine={false} fontSize={11}>
                      {decisionData.map((entry, i) => <Cell key={i} fill={entry.fill} />)}
                    </Pie>
                    <Tooltip />
                    <Legend wrapperStyle={{ fontSize: '0.75rem' }} />
                  </PieChart>
                </ResponsiveContainer>
              )}
            </div>

            <div className="card">
              <div className="card-title">Severity Distribution</div>
              {severityData.length === 0 ? (
                <p style={{ color: 'var(--text-secondary)', textAlign: 'center', padding: '32px 0', fontSize: '0.85rem' }}>No data.</p>
              ) : (
                <ResponsiveContainer width="100%" height={200}>
                  <PieChart>
                    <Pie data={severityData} cx="50%" cy="50%" outerRadius={72} dataKey="value"
                      label={({ name, percent }) => `${name} ${(percent * 100).toFixed(0)}%`}
                      labelLine={false} fontSize={11}>
                      {severityData.map((entry, i) => <Cell key={i} fill={entry.fill} />)}
                    </Pie>
                    <Tooltip />
                    <Legend wrapperStyle={{ fontSize: '0.75rem' }} />
                  </PieChart>
                </ResponsiveContainer>
              )}
            </div>
          </div>

          {/* ── Attack category bar chart ─────────────────────────────────── */}
          <div className="card">
            <div className="card-title">Attack Category Distribution</div>
            {catSeries.length === 0 ? (
              <p style={{ color: 'var(--text-secondary)', textAlign: 'center', padding: '32px 0', fontSize: '0.85rem' }}>
                No threat categories detected yet. Generate test events first.
              </p>
            ) : (
              <ResponsiveContainer width="100%" height={Math.max(140, catSeries.length * 36)}>
                <BarChart data={catSeries} layout="vertical" margin={{ top: 0, right: 24, left: 120, bottom: 0 }}>
                  <XAxis type="number" tick={{ fill: 'var(--text-secondary)', fontSize: 11 }} />
                  <YAxis type="category" dataKey="name" tick={{ fill: 'var(--text-secondary)', fontSize: 11 }} width={120} />
                  <Tooltip content={<ChartTooltip />} />
                  <Bar dataKey="value" name="Events" radius={[0, 4, 4, 0]}>
                    {catSeries.map((_, i) => <Cell key={i} fill={PIE_COLORS[i % PIE_COLORS.length]} />)}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            )}
          </div>

          {/* ── Security report summary ───────────────────────────────────── */}
          <div className="card" style={{ marginTop: 24 }}>
            <div className="card-title">Security Summary Report</div>
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(200px, 1fr))', gap: 16 }}>
              {[
                { label: 'Total Requests Analysed',  value: stats?.total_requests },
                { label: 'Requests Allowed',          value: stats?.allowed },
                { label: 'Requests Blocked',          value: stats?.blocked },
                { label: 'Requests Flagged',          value: stats?.flagged },
                { label: 'High Severity Threats',     value: stats?.high_severity },
                { label: 'Medium Severity Threats',   value: stats?.medium_severity },
                { label: 'Low Severity Events',       value: stats?.low_severity },
                { label: 'Unacknowledged Alerts',     value: stats?.unacknowledged_alerts },
                { label: 'WAF Mode',                  value: stats?.waf_mode?.toUpperCase() },
                { label: 'ML Classifier',             value: stats?.ml_enabled ? 'Enabled' : 'Disabled' },
                { label: 'Attack Categories',         value: catSeries.length },
                { label: 'Unique Attack Types',       value: catSeries.length },
              ].map(({ label, value }) => (
                <div key={label} style={{ padding: '10px 0', borderBottom: '1px solid var(--border)' }}>
                  <div style={{ fontSize: '0.78rem', color: 'var(--text-secondary)', marginBottom: 4 }}>{label}</div>
                  <div style={{ fontSize: '1.1rem', fontWeight: 600 }}>{value?.toLocaleString?.() ?? value ?? '0'}</div>
                </div>
              ))}
            </div>
            <div style={{ marginTop: 16, display: 'flex', gap: 8 }}>
              <button className="btn btn-secondary" onClick={exportCSV} disabled={exporting}>
                <Download size={14} /> {exporting ? 'Exporting…' : 'Download Event Log (CSV)'}
              </button>
            </div>
          </div>
        </>
      )}
    </div>
  )
}
