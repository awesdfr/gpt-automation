import http from './request'

export const getPaycoreConfig = () => http.get('/api/paycore/settings')
export const savePaycoreConfig = (payload) => http.post('/api/paycore/settings', payload)
export const testPaycore = () => http.post('/api/paycore/test')
export const getPaycoreCards = () => http.get('/api/paycore/catalog')
export const getPaycorePlans = () => http.get('/api/paycore/plans')
export const getPaycoreBalance = () => http.get('/api/paycore/balance')
export const getPaycoreAccounts = (params) => http.get('/api/paycore/accounts', { params })
export const getPaycoreProxies = (country = '') =>
  http.get('/api/paycore/proxies', { params: country ? { country } : {} })
export const getPaycorePrice = (params) => http.get('/api/paycore/price', { params })
export const createPaycoreOrder = (payload) => http.post('/api/paycore/orders', payload)
export const createPaycoreFromRegistered = (payload) => http.post('/api/paycore/orders/from-registered', payload)
export const listPaycoreOrders = (params) => http.get('/api/paycore/orders', { params })
export const syncPaycoreOrder = (id) => http.post(`/api/paycore/orders/${id}/sync`)
export const cancelPaycoreOrder = (id) => http.post(`/api/paycore/orders/${id}/cancel`)
export const syncPaycoreActive = () => http.post('/api/paycore/orders/sync-active')
export const createPaycoreOpenAICredit = (payload) =>
  http.post('/api/paycore/openai-credit', payload)
