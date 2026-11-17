
import {
  createContext,
  useContext,
  useState,
  useEffect,
  useCallback,
} from 'react'

import api from '../api/client'

const AuthContext = createContext(null)

export function AuthProvider({ children }) {
  const [user, setUser] = useState(null)
  const [loading, setLoading] = useState(true)

  // Check whether the current token is valid
  const fetchMe = useCallback(async () => {
    try {
      const { data } = await api.get('/auth/me')
      setUser(data)
    } catch (error) {
      setUser(null)
      localStorage.removeItem('token')

      console.error(
        'Authentication check failed:',
        error.response?.status || error.message
      )
    } finally {
      setLoading(false)
    }
  }, [])

  // Restore the login session when the application starts
  useEffect(() => {
    const token = localStorage.getItem('token')

    if (token) {
      fetchMe()
    } else {
      setLoading(false)
    }
  }, [fetchMe])

  // Login
  const login = async (username, password) => {
    try {
      const { data } = await api.post('/auth/login', {
        username: username.trim(),
        password,
      })

      if (!data?.access_token) {
        throw new Error(
          'Login API did not return an access token.'
        )
      }

      localStorage.setItem('token', data.access_token)

      setUser(
        data.user || {
          username: data.username || username.trim(),
        }
      )

      return data
    } catch (error) {
      console.error(
        'Login request failed:',
        error.response?.status || error.message
      )

      throw error
    }
  }

  // Logout
  const logout = async () => {
    try {
      await api.post('/auth/logout')
    } catch (error) {
      console.error(
        'Logout API request failed:',
        error.response?.status || error.message
      )
    } finally {
      localStorage.removeItem('token')
      setUser(null)
    }
  }

  return (
    <AuthContext.Provider
      value={{
        user,
        loading,
        login,
        logout,
      }}
    >
      {children}
    </AuthContext.Provider>
  )
}

export const useAuth = () => {
  const context = useContext(AuthContext)

  if (!context) {
    throw new Error(
      'useAuth must be used inside an AuthProvider.'
    )
  }

  return context
}
