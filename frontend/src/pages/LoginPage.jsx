import { useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { useAuth } from '../context/AuthContext'
import { Shield } from 'lucide-react'

export default function LoginPage() {
  const { login } = useAuth()
  const navigate   = useNavigate()
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [error, setError]       = useState('')
  const [loading, setLoading]   = useState(false)

  const loginErrorMessage = (err) => {
    if (!err?.response) {
      return 'Cannot reach the backend. Start it on http://localhost:8000 and try again.'
    }
    const status = err.response.status
    if (status === 401) {
      return 'Incorrect username or password.'
    }
    if (status === 422) {
      return 'Username and password are required.'
    }
    if (status >= 500) {
      return 'The server could not complete login. Try again in a moment.'
    }
    return 'Login failed. Try again.'
  }

  const handleSubmit = async (e) => {
    e.preventDefault()
    setError('')
    setLoading(true)
    try {
      await login(username, password)
      navigate('/')
    } catch (err) {
      setError(loginErrorMessage(err))
    } finally {
      setLoading(false)
    }
  }

  return (
    <div className="login-wrap">
      <div className="login-card">
        <div style={{ textAlign: 'center', marginBottom: 16 }}>
          <Shield size={36} color="var(--accent)" />
        </div>
        <div className="login-title">AI-WAF Dashboard</div>
        <div className="login-sub">Sign in to access the security dashboard</div>

        <form onSubmit={handleSubmit}>
          <div className="form-group">
            <label className="form-label">Username</label>
            <input
              className="input"
              style={{ width: '100%' }}
              value={username}
              onChange={e => setUsername(e.target.value)}
              autoFocus
              required
            />
          </div>
          <div className="form-group">
            <label className="form-label">Password</label>
            <input
              type="password"
              className="input"
              style={{ width: '100%' }}
              value={password}
              onChange={e => setPassword(e.target.value)}
              required
            />
          </div>
          {error && <div className="form-error">{error}</div>}
          <button
            className="btn btn-primary"
            style={{ width: '100%', marginTop: 20, justifyContent: 'center' }}
            disabled={loading}
          >
            {loading ? 'Signing in…' : 'Sign In'}
          </button>
        </form>

        <div style={{ marginTop: 20, padding: '12px', background: 'var(--bg-base)', borderRadius: 6, fontSize: '0.78rem', color: 'var(--text-secondary)' }}>
          Default credentials: <strong style={{ color: 'var(--text-primary)' }}>admin / changeme</strong>
        </div>
      </div>
    </div>
  )
}
