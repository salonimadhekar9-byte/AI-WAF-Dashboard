/**
 * EventsPage.jsx
 * Shows all WAF security events from the real backend /api/events endpoint.
 * Supports filtering, search, and pagination.
 * "Run WAF Tests" button generates demo events so the table is never empty.
 */
import { useState, useEffect, useCallback } from 'react'
import { RefreshCw, Play } from 'lucide-react'
import { SeverityBadge, DecisionBadge, Pagination, Spinner, ErrorMsg } from '../components/Common'
import api from '../api/client'

const PAGE_SIZE = 20

export default function EventsPage() {
  const [events, setEvents]         = useState([])
  const [total, setTotal]           = useState(0)
  const [totalPages, setTotalPages] = useState(1)
  const [page, setPage]             = useState(1)
  const [loading, setLoading]       = useState(true)
  const [error, setError]           = useState(null)

  // Filters
  const [search, setSearch]     = useState('')
  const [severity, setSeverity] = useState('')
  const [decision, setDecision] = useState('')

  // Test-event generation
  const [generating, setGenerating] = useState(false)
  const [genMsg, setGenMsg]         = useState('')

  const loadEvents = useCallback(async (pg = page) => {
    setLoading(true)
    setError(null)
    try {
      const params = { page: pg, page_size: PAGE_SIZE }
      if (search)   params.search   = search
      if (severity) params.severity = severity
      if (decision) params.decision = decision

      const { data } = await api.get('/events', { params })
      setEvents(data.events ?? [])
      setTotal(data.total ?? 0)
      setTotalPages(data.total_pages ?? 1)
      setPage(pg)
    } catch (e) {
      setError(e?.response?.data?.detail ?? 'Failed to load security events.')
    } finally {
      setLoading(false)
    }
  }, [page, search, severity, decision])

  // Reload when filters change (reset to page 1)
  useEffect(() => {
    loadEvents(1)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [search, severity, decision])

  const runTests = async () => {
    setGenerating(true)
    setGenMsg('')
    try {
      const { data } = await api.post('/firewall/generate-test-events')
      setGenMsg(`✅ Generated ${data.generated} test events`)
      await loadEvents(1)
    } catch (e) {
      setGenMsg(`❌ ${e?.response?.data?.detail ?? e.message}`)
    } finally {
      setGenerating(false)
      setTimeout(() => setGenMsg(''), 4000)
    }
  }

  return (
    <div>
      {/* ── Header ─────────────────────────────────────────────────────────── */}
      <div className="page-header" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', flexWrap: 'wrap', gap: 12 }}>
        <div>
          <div className="page-title">Security Events</div>
          <div className="page-sub">{total} total events · real-time WAF inspection log</div>
        </div>
        <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
          {genMsg && <span style={{ fontSize: '0.8rem', color: genMsg.startsWith('✅') ? 'var(--green)' : 'var(--red)' }}>{genMsg}</span>}
          <button className="btn btn-secondary btn-sm" onClick={runTests} disabled={generating}>
            <Play size={13} /> {generating ? 'Running…' : 'Run WAF Tests'}
          </button>
          <button className="btn btn-secondary btn-sm" onClick={() => loadEvents(1)}>
            <RefreshCw size={13} /> Refresh
          </button>
        </div>
      </div>

      {/* ── Filters ────────────────────────────────────────────────────────── */}
      <div className="filter-bar">
        <input
          className="input"
          placeholder="Search path, reason, category…"
          value={search}
          onChange={e => setSearch(e.target.value)}
          style={{ minWidth: 220 }}
        />
        <select className="select" value={severity} onChange={e => setSeverity(e.target.value)}>
          <option value="">All Severities</option>
          <option value="high">High</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
        </select>
        <select className="select" value={decision} onChange={e => setDecision(e.target.value)}>
          <option value="">All Decisions</option>
          <option value="ALLOW">Allow</option>
          <option value="BLOCK">Block</option>
          <option value="FLAG">Flag</option>
        </select>
        {(search || severity || decision) && (
          <button className="btn btn-secondary btn-sm" onClick={() => { setSearch(''); setSeverity(''); setDecision('') }}>
            Clear filters
          </button>
        )}
      </div>

      {/* ── Table ─────────────────────────────────────────────────────────── */}
      <div className="card">
        {loading ? (
          <Spinner />
        ) : error ? (
          <ErrorMsg msg={error} />
        ) : events.length === 0 ? (
          <div style={{ padding: '40px', textAlign: 'center', color: 'var(--text-secondary)' }}>
            <div style={{ fontSize: '2rem', marginBottom: 12 }}>🔍</div>
            <strong>No events found.</strong>
            <p style={{ marginTop: 8, fontSize: '0.85rem' }}>
              Run WAF Tests to generate demo events, or change your filter.
            </p>
          </div>
        ) : (
          <>
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Timestamp</th>
                    <th>Method</th>
                    <th>Path</th>
                    <th>Category</th>
                    <th>Risk Score</th>
                    <th>Severity</th>
                    <th>Decision</th>
                    <th>Detection Reason</th>
                  </tr>
                </thead>
                <tbody>
                  {events.map((ev, i) => (
                    <tr key={ev.event_id ?? i}>
                      <td style={{ fontSize: '0.78rem', color: 'var(--text-secondary)', whiteSpace: 'nowrap' }}>
                        {ev.timestamp ? String(ev.timestamp).replace('T', ' ').slice(0, 19) : '—'}
                      </td>
                      <td><span className="badge badge-blue">{ev.method}</span></td>
                      <td style={{ maxWidth: 200, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap', fontSize: '0.82rem' }}>
                        {ev.path}
                      </td>
                      <td style={{ fontSize: '0.82rem' }}>
                        {ev.threat_category?.replace(/_/g, ' ') ?? <span style={{ color: 'var(--text-secondary)' }}>—</span>}
                      </td>
                      <td>
                        <span style={{ color: ev.risk_score >= 70 ? 'var(--red)' : ev.risk_score >= 40 ? 'var(--yellow)' : 'var(--green)', fontWeight: 600 }}>
                          {ev.risk_score}
                        </span>
                      </td>
                      <td><SeverityBadge severity={ev.severity} /></td>
                      <td><DecisionBadge decision={ev.decision} /></td>
                      <td style={{ fontSize: '0.78rem', color: 'var(--text-secondary)', maxWidth: 240, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                        {ev.detection_reason ?? '—'}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <Pagination page={page} totalPages={totalPages} onChange={pg => loadEvents(pg)} />
          </>
        )}
      </div>
    </div>
  )
}
