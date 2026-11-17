import { Loader2 } from 'lucide-react'

export function Spinner() {
  return (
    <div className="spinner">
      <Loader2 size={32} className="spin" color="var(--accent)" />
    </div>
  )
}

export function ErrorMsg({ msg }) {
  return (
    <div style={{ padding: 32, textAlign: 'center', color: 'var(--red)' }}>
      ⚠️ {msg ?? 'Failed to load data.'}
    </div>
  )
}

export function DecisionBadge({ decision }) {
  const map = {
    ALLOW: 'badge-green',
    FLAG:  'badge-yellow',
    BLOCK: 'badge-red',
  }
  return <span className={`badge ${map[decision] ?? 'badge-gray'}`}>{decision}</span>
}

export function SeverityBadge({ severity }) {
  const map = {
    high:   'badge-red',
    medium: 'badge-yellow',
    low:    'badge-blue',
  }
  return <span className={`badge ${map[severity] ?? 'badge-gray'}`}>{severity}</span>
}

export function Pagination({ page, totalPages, onChange }) {
  if (totalPages <= 1) return null
  return (
    <div className="pagination">
      <button className="btn btn-secondary btn-sm" disabled={page <= 1} onClick={() => onChange(page - 1)}>
        ← Prev
      </button>
      <span className="page-info">Page {page} / {totalPages}</span>
      <button className="btn btn-secondary btn-sm" disabled={page >= totalPages} onClick={() => onChange(page + 1)}>
        Next →
      </button>
    </div>
  )
}
