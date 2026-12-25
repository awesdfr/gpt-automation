import http from './request'

// ──────────────── 配置 ────────────────
export const getPartnerConfig = () => http.get('/api/partner/settings')
export const savePartnerConfig = (payload) => http.post('/api/partner/settings', payload)
export const testPartner = () => http.post('/api/partner/test')
export const getPartnerProducts = () => http.get('/api/partner/products')
export const getPartnerStats = () => http.get('/api/partner/stats')
export const getBusinessReference = () => http.get('/api/partner/business')
export const getPartnerCountries = () => http.get('/api/partner/countries')
export const getPartnerQuote = (payload) => http.post('/api/partner/quote', payload)

// ──────────────── 卡池 ────────────────
export const listRechargeCards = (params) => http.get('/api/partner/cards', { params })
export const importRechargeCards = (payload) => http.post('/api/partner/cards/import', payload)
export const deleteRechargeCards = (payload) => http.post('/api/partner/cards/bulk_delete', payload)

// ──────────────── 订单 ────────────────
export const createRechargeOrder = (payload) => http.post('/api/partner/orders', payload)
export const createRechargeBatch = (payload) => http.post('/api/partner/orders/batch', payload)
export const listRechargeOrders = (params) => http.get('/api/partner/orders', { params })
export const syncRechargeOrder = (id) => http.post(`/api/partner/orders/${id}/sync`)
export const syncActiveRechargeOrders = () => http.post('/api/partner/orders/sync-active')
export const getRechargeVerification = (id) => http.post(`/api/partner/orders/${id}/verification`)
export const checkRechargeSession = (email) =>
  http.get('/api/partner/session-check', { params: { email } })
