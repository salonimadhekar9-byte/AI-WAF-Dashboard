/**
 * IPBlockingPage.jsx
 * Administrator UI to manage blocked IP addresses.
 * Uses the /api/firewall/blocked-ips backend endpoint.
 */
import { useState, useEffect, useCallback } from 'react'
import { RefreshCw, ShieldOff, Shield } from 'lucide-react'
import { Spinner, ErrorMsg } from '../components/Common'
import api from '../api/client'

function isValidIP(ip) {
  // IPv4
  const v4 = /^(\d{1,3}\.){3}\d{1,3}$/
  if (v4.test(ip)) {
    return ip.split('.').every(octet => parseInt(octet) <= 255)
  }
  // IPv6 (basic check)
  const v6 = /^[0-9a-fA-F:]+$/
  return v6.test(ip) && ip.includes(':')
}

export default function IPBlockingPage() {
  const [blockedIPs, setBlockedIPs] = useState([])
  const [loading, setLoading]       = useState(true)
  const [error, setError]           = useState(null)
  const [msg, setMsg]               = useState('')
  const [newIP, setNewIP]           = useState('')
  const [reason, setReason]         = useState('')
  const [blocking, setBlocking]     = useState(false)
  const [unblocking, setUnblocking] = useState(null)

  const flash = (text) => {
    setMsg(text)
    setTimeout(() => setMsg(''), 4000)
  }

  const load = useCallback(async () => {
    setLoading(true)
    setError(null)
    try {
      const { data } = await api.get('/firewall/blocked-ips')
      setBlockedIPs(Array.isArray(data) ? data : [])
    } catch (e) {
      setError(e?.response?.data?.detail ?? 'Failed to load blocked IPs.')
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => { load() }, [load])

  const blockIP = async () => {
    if (!newIP.trim()) { flash('❌ Enter an IP address.'); return }
    if (!isValidIP(newIP.trim())) { flash('❌ Invalid IP address format.'); return }
    setBlocking(true)
    try {
      await api.post('/firewall/blocked-ips', { ip: newIP.trim(), reason: reason.trim() || 'Manual block by admin' })
      flash(`✅ ${newIP.trim()} has been blocked`)
      setNewIP('')
      setReason('')
      await load()
    } catch (e) {
      flash(`❌ ${e?.response?.data?.detail ?? e.message}`)
    } finally {
      setBlocking(false)
    }
  }

  const unblockIP = async (ip) => {
    setUnblocking(ip)
    try {
      await api.delete(`/firewall/blocked-ips/${encodeURIComponent(ip)}`)
      flash(`✅ ${ip} has been unblocked`)
      await load()
    } catch (e) {
      flash(`❌ ${e?.response?.data?.detail ?? e.message}`)
    } finally {
      setUnblocking(null)
    }
  }

  return (
    <div>
      <div className="page-header" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', flexWrap: 'wrap', gap: 12 }}>
        <div>
          <div className="page-title">
            <ShieldOff size={18} style={{ display: 'inline', marginRight: 8, verticalAlign: 'middle' }} />
            IP Blocking
          </div>
          <div className="page-sub">{blockedIPs.length} blocked IP address{blockedIPs.length !== 1 ? 'es' : ''}</div>
        </div>
        <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
          {msg && <span style={{ fontSize: '0.8rem', color: msg.startsWith('✅') ? 'var(--green)' : 'var(--red)' }}>{msg}</span>}
          <button className="btn btn-secondary btn-sm" onClick={load}>
            <RefreshCw size={13} /> Refresh
          </button>
        </div>
      </div>

      {/* ── Block a new IP ──────────────────────────────────────────────────── */}
      <div className="card" style={{ marginBottom: 20 }}>
        <div className="card-title">Block an IP Address</div>
        <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap', alignItems: 'flex-end' }}>
          <div>
            <div className="form-label">IP Address</div>
            <input
              className="input"
              placeholder="e.g. 192.168.1.100"
              value={newIP}
              onChange={e => setNewIP(e.target.value)}
              style={{ width: 200 }}
              onKeyDown={e => e.key === 'Enter' && blockIP()}
            />
          </div>
          <div style={{ flex: 1, minWidth: 200 }}>
            <div className="form-label">Reason (optional)</div>
            <input
              className="input"
              placeholder="e.g. Repeated SQL injection attempts"
              value={reason}
              onChange={e => setReason(e.target.value)}
              style={{ width: '100%' }}
              onKeyDown={e => e.key === 'Enter' && blockIP()}
            />
          </div>
          <button className="btn btn-danger" onClick={blockIP} disabled={blocking}>
            <ShieldOff size={14} /> {blocking ? 'Blocking…' : 'Block IP'}
          </button>
        </div>
        <p style={{ marginTop: 12, fontSize: '0.75rem', color: 'var(--text-secondary)' }}>
          Blocked IPs are stored in the database. The WAF middleware will reject requests from these IPs with HTTP 403.
        </p>
      </div>

      {/* ── Blocked IP table ────────────────────────────────────────────────── */}
      <div className="card">
        <div className="card-title">Currently Blocked IPs</div>
        {loading ? <Spinner /> : error ? <ErrorMsg msg={error} /> : blockedIPs.length === 0 ? (
          <div style={{ padding: '32px', textAlign: 'center', color: 'var(--text-secondary)' }}>
            <Shield size={32} style={{ marginBottom: 12, opacity: 0.5 }} />
            <div>No IPs are currently blocked.</div>
            <p style={{ marginTop: 8, fontSize: '0.82rem' }}>Use the form above to block suspicious IP addresses.</p>
          </div>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>IP Address</th>
                  <th>Reason</th>
                  <th>Blocked At</th>
                  <th>Blocked By</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody>
                {blockedIPs.map((entry) => (
                  <tr key={entry.ip}>
                    <td><code style={{ color: 'var(--red)', fontSize: '0.85rem' }}>{entry.ip}</code></td>
                    <td style={{ fontSize: '0.82rem', color: 'var(--text-secondary)', maxWidth: 300, overflowWrap: 'anywhere' }}>
                      {entry.reason ?? '—'}
                    </td>
                    <td style={{ fontSize: '0.78rem', color: 'var(--text-secondary)', whiteSpace: 'nowrap' }}>
                      {String(entry.blocked_at ?? '').slice(0, 16).replace('T', ' ')}
                    </td>
                    <td style={{ fontSize: '0.82rem' }}>{entry.blocked_by ?? 'admin'}</td>
                    <td>
                      <button
                        className="btn btn-secondary btn-sm"
                        onClick={() => unblockIP(entry.ip)}
                        disabled={unblocking === entry.ip}
                      >
                        <Shield size={13} /> {unblocking === entry.ip ? '…' : 'Unblock'}
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  )
}
