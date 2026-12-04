import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { AuthProvider } from '../auth/AuthContext'
import ProtectedRoute from '../auth/ProtectedRoute'
import Login from '../pages/Login'
import { SeverityBadge, StatusBadge, Empty, fmtDate } from '../components/ui'
import { api, errMsg, tokenStore } from '../api/client'

beforeEach(() => { localStorage.clear(); vi.restoreAllMocks() })

describe('route protection', () => {
  it('redirects unauthenticated users to login', () => {
    render(<MemoryRouter initialEntries={['/secret']}><AuthProvider><Routes>
      <Route path="/login" element={<div>login page</div>} />
      <Route element={<ProtectedRoute />}><Route path="/secret" element={<div>secret</div>} /></Route>
    </Routes></AuthProvider></MemoryRouter>)
    expect(screen.getByText('login page')).toBeInTheDocument()
    expect(screen.queryByText('secret')).not.toBeInTheDocument()
  })
})

describe('login', () => {
  it('stores the token and shows API errors', async () => {
    const post = vi.spyOn(api, 'post').mockRejectedValueOnce({ response: { status: 401, data: { detail: 'Invalid email or password' } } })
    render(<MemoryRouter><AuthProvider><Login /></AuthProvider></MemoryRouter>)
    await userEvent.type(screen.getByLabelText('Email'), 'a@b.co')
    await userEvent.type(screen.getByLabelText('Password'), 'wrongpassword')
    await userEvent.click(screen.getByRole('button', { name: 'Sign in' }))
    expect(await screen.findByRole('alert')).toHaveTextContent('Invalid email or password')
    post.mockResolvedValueOnce({ data: { access_token: 'tok', user: { id: '1', email: 'a@b.co', full_name: 'A', role: 'investigator', created_at: '' } } })
    await userEvent.click(screen.getByRole('button', { name: 'Sign in' }))
    await waitFor(() => expect(tokenStore.get()).toBe('tok'))
  })
})

describe('helpers', () => {
  it('formats errors, dates and badges', () => {
    expect(errMsg({ response: { status: 422, data: { detail: [{ loc: ['body', 'title'], msg: 'too short' }] } } })).toBe('title: too short')
    expect(errMsg({ code: 'ERR_NETWORK' })).toMatch(/Cannot reach the API/)
    expect(fmtDate('2024-03-10T10:00:00+00:00')).toBe('2024-03-10 10:00:00 UTC')
    expect(fmtDate(null)).toBe('—')
  })
  it('renders severity, status and empty states', () => {
    render(<><SeverityBadge level="CRITICAL" /><StatusBadge status="TAMPERED" /><Empty title="Nothing here" /></>)
    expect(screen.getByText('CRITICAL')).toBeInTheDocument(); expect(screen.getByText('TAMPERED')).toBeInTheDocument(); expect(screen.getByText('Nothing here')).toBeInTheDocument()
  })
})
