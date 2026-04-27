import axios from 'axios'

const api = axios.create({ baseURL: '/api' })

export const getScans           = ()       => api.get('/scans')
export const getScan            = (id)     => api.get(`/scans/${id}`)
export const createScan         = (data)   => api.post('/scans', data)
export const deleteScan         = (id)     => api.delete(`/scans/${id}`)
export const stopScan           = (id)     => api.post(`/scans/stop/${id}`)
export const getFindings        = (sev)    => api.get('/reports/findings', { params: sev ? { severity: sev } : {} })
export const generateSummary    = ()       => api.post('/reports/ai-summary')
export const getLatestSummary   = ()       => api.get('/reports/ai-summary/latest')
export const getChatHistory     = ()       => api.get('/chat/history')
export const getHealth          = ()       => api.get('/health')

// ── Targets ───────────────────────────────────────────────────────────────────
export const uploadTargetFile   = (formData) => api.post('/targets/upload', formData,
  { headers: { 'Content-Type': 'multipart/form-data' } })
export const parseTargetText    = (text)     => api.post('/targets/parse', { text })

// ── Bulk scans ────────────────────────────────────────────────────────────────
export const createBulkScan     = (data)     => api.post('/scans/bulk', data)
export const listBulkJobs       = ()         => api.get('/scans/bulk')
export const getBulkJob         = (id)       => api.get(`/scans/bulk/${id}`)

// ── CSV export ────────────────────────────────────────────────────────────────
export const exportAllCsv       = ()         => `/api/reports/export-all`
export const exportTargetCsv    = (target)   => `/api/reports/export/${encodeURIComponent(target)}`
export const exportBulkCsv      = (id)       => `/api/reports/export-bulk/${id}`

export const createWebSocket = () => {
  const proto = window.location.protocol === 'https:' ? 'wss' : 'ws'
  const host  = import.meta.env.DEV ? 'localhost:8080' : window.location.host
  return new WebSocket(`${proto}://${host}/api/chat/ws`)
}
