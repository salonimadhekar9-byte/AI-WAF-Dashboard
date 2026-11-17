import { NavLink, useNavigate } from 'react-router-dom'
import { useAuth } from '../context/AuthContext'
import {
  LayoutDashboard, ShieldAlert, ListOrdered, Bell,
  Settings, LogOut, Shield, BarChart2, ShieldOff,
} from 'lucide-react'

const NAV = [
  { to: '/',            label: 'Dashboard',      Icon: LayoutDashboard },
  { to: '/events',      label: 'Security Events', Icon: ListOrdered },
  { to: '/alerts',      label: 'Alerts',          Icon: Bell },
  { to: '/firewall',    label: 'Firewall',         Icon: ShieldAlert },
  { to: '/analytics',   label: 'Analytics',        Icon: BarChart2 },
  { to: '/ip-blocking', label: 'IP Blocking',      Icon: ShieldOff },
  { to: '/settings',    label: 'Settings',         Icon: Settings },
]

export default function Sidebar() {
  const { user, logout } = useAuth()
  const navigate = useNavigate()

  const handleLogout = async () => {
    await logout()
    navigate('/login')
  }

  return (
    <aside className="sidebar">
      <div className="sidebar-logo">
        <Shield size={20} />
        AI-WAF
      </div>

      <nav>
        {NAV.map(({ to, label, Icon }) => (
          <NavLink
            key={to}
            to={to}
            end={to === '/'}
            className={({ isActive }) => `nav-item${isActive ? ' active' : ''}`}
          >
            <Icon size={16} />
            {label}
          </NavLink>
        ))}
      </nav>

      <div className="sidebar-bottom">
        <div style={{ fontSize: '0.78rem', color: 'var(--text-secondary)', marginBottom: 10 }}>
          Signed in as <strong style={{ color: 'var(--text-primary)' }}>{user?.username}</strong>
        </div>
        <button className="btn btn-secondary btn-sm" style={{ width: '100%' }} onClick={handleLogout}>
          <LogOut size={14} /> Logout
        </button>
      </div>
    </aside>
  )
}
