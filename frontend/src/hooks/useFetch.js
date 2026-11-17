import { useState, useEffect } from 'react'
import api from '../api/client'

/**
 * Generic hook that fetches data from `url` whenever `deps` change.
 * Returns { data, loading, error, refetch }.
 */
export function useFetch(url, params = {}, deps = []) {
  const [data, setData]       = useState(null)
  const [loading, setLoading] = useState(true)
  const [error, setError]     = useState(null)

  const fetch = async () => {
    setLoading(true)
    setError(null)
    try {
      const { data: d } = await api.get(url, { params })
      setData(d)
    } catch (e) {
      setError(e?.response?.data?.detail ?? e.message)
    } finally {
      setLoading(false)
    }
  }

  // eslint-disable-next-line react-hooks/exhaustive-deps
  useEffect(() => { fetch() }, deps)

  return { data, loading, error, refetch: fetch }
}
