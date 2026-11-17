import { useState } from 'react'
import { useFetch } from '../hooks/useFetch'
import { Spinner, ErrorMsg } from '../components/Common'
import api from '../api/client'

function Toggle({ checked, onChange }) {
  return (
    <label className="toggle">
      <input type="checkbox" checked={checked} onChange={e => onChange(e.target.checked)} />
      <span className="toggle-slider" />
    </label>
  )
}

export default function FirewallPage() {
  const { data: config, loading, error, refetch } = useFetch('/firewall/config', {}, [])
  const [saving, setSaving]   = useState(false)
  const [saveMsg, setSaveMsg] = useState('')

  if (loading) return <Spinner />
  if (error)   return <ErrorMsg msg={error} />

  const update = async (patch) => {
    setSaving(true)
    setSaveMsg('')
    try {
      await api.patch('/firewall/config', patch)
      setSaveMsg('✅ Config saved!')
      refetch()
    } catch (e) {
      setSaveMsg(`❌ ${e?.response?.data?.detail ?? e.message}`)
    } finally {
      setSaving(false)
      setTimeout(() => setSaveMsg(''), 3000)
    }
  }

  const toggle = (key, val) => update({ [key]: val })

  return (
    <div>
      <div className="page-header" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start' }}>
        <div>
          <div className="page-title">Firewall Configuration</div>
          <div className="page-sub">Adjust WAF rules, mode, and ML settings</div>
        </div>
        {saveMsg && <span style={{ fontSize: '0.85rem', color: saveMsg.startsWith('✅') ? 'var(--green)' : 'var(--red)' }}>{saveMsg}</span>}
      </div>

      {/* Mode */}
      <div className="card" style={{ marginBottom: 16 }}>
        <div className="card-title">WAF Mode</div>
        <div className="config-row">
          <div>
            <div className="config-label">Current Mode</div>
            <div className="config-desc">Monitor = log only. Blocking = block/flag threats.</div>
          </div>
          <div style={{ display: 'flex', gap: 8 }}>
            <button
              className="btn btn-sm"
              style={{ background: config.waf_mode === 'monitor' ? 'var(--yellow)' : 'var(--bg-hover)', color: config.waf_mode === 'monitor' ? '#000' : 'var(--text-primary)', border: '1px solid var(--border)' }}
              onClick={() => update({ waf_mode: 'monitor' })}
              disabled={saving}
            >Monitor</button>
            <button
              className="btn btn-sm"
              style={{ background: config.waf_mode === 'blocking' ? 'var(--red)' : 'var(--bg-hover)', color: config.waf_mode === 'blocking' ? '#fff' : 'var(--text-primary)', border: '1px solid var(--border)' }}
              onClick={() => update({ waf_mode: 'blocking' })}
              disabled={saving}
            >Blocking</button>
          </div>
        </div>
      </div>

      {/* Detection Rules */}
      <div className="card" style={{ marginBottom: 16 }}>
        <div className="card-title">Detection Rules</div>
        {[
          { key: 'sqli_enabled',            label: 'SQL Injection',    desc: 'Detect UNION, DROP, SELECT patterns in requests' },
          { key: 'xss_enabled',             label: 'XSS',              desc: 'Detect <script> and JavaScript injection patterns' },
          { key: 'path_traversal_enabled',  label: 'Path Traversal',   desc: 'Detect ../ sequences targeting server files' },
          { key: 'cmdi_enabled',            label: 'Command Injection', desc: 'Detect shell command injection patterns' },
        ].map(({ key, label, desc }) => (
          <div className="config-row" key={key}>
            <div>
              <div className="config-label">{label}</div>
              <div className="config-desc">{desc}</div>
            </div>
            <Toggle checked={config[key]} onChange={v => toggle(key, v)} />
          </div>
        ))}
      </div>

      {/* ML */}
      <div className="card" style={{ marginBottom: 16 }}>
        <div className="card-title">Machine Learning</div>
        <div className="config-row">
          <div>
            <div className="config-label">Enable ML Classifier</div>
            <div className="config-desc">Uses a trained model to score requests beyond rule matching</div>
          </div>
          <Toggle checked={config.ml_enabled} onChange={v => toggle('ml_enabled', v)} />
        </div>
        <div className="config-row">
          <div>
            <div className="config-label">ML Threshold ({config.ml_threshold})</div>
            <div className="config-desc">Requests scoring above this value are flagged by ML</div>
          </div>
          <input
            type="range" min="0" max="1" step="0.05"
            value={config.ml_threshold}
            style={{ width: 140, accentColor: 'var(--accent)' }}
            onChange={e => update({ ml_threshold: parseFloat(e.target.value) })}
          />
        </div>
      </div>

      {/* Rate Limiting */}
      <div className="card">
        <div className="card-title">Rate Limiting</div>
        <div className="config-row">
          <div>
            <div className="config-label">Max Requests / Window</div>
            <div className="config-desc">
              Currently: <strong>{config.rate_limit}</strong> requests per <strong>{config.rate_window}s</strong>
            </div>
          </div>
          <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
            <input
              type="number" className="input" style={{ width: 80 }}
              defaultValue={config.rate_limit} min={1} max={1000}
              id="rl-limit"
            />
            <span style={{ color: 'var(--text-secondary)' }}>req /</span>
            <input
              type="number" className="input" style={{ width: 80 }}
              defaultValue={config.rate_window} min={10} max={300}
              id="rl-window"
            />
            <span style={{ color: 'var(--text-secondary)' }}>sec</span>
            <button className="btn btn-primary btn-sm" disabled={saving} onClick={() => {
              const limit  = parseInt(document.getElementById('rl-limit').value)
              const window = parseInt(document.getElementById('rl-window').value)
              update({ rate_limit: limit, rate_window: window })
            }}>Save</button>
          </div>
        </div>
      </div>
    </div>
  )
}
