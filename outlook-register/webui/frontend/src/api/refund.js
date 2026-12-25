import http from '@/api/request'

export const listRefundAccounts = () => http.get('/api/refund/accounts')
export const listRefundReasons = () => http.get('/api/refund/reasons')
export const listRefundJobs = (limit = 100) => http.get('/api/refund/jobs', { params: { limit } })
export const getRefundJob = (id) => http.get(`/api/refund/jobs/${encodeURIComponent(id)}`)
export const getRefundLog = (id, offset = 0) => http.get(`/api/refund/jobs/${encodeURIComponent(id)}/log`, { params: { offset } })
export const startRefund = (payload) => http.post('/api/refund/start', payload)
export const cancelRefundJob = (id) => http.post(`/api/refund/jobs/${encodeURIComponent(id)}/cancel`)
