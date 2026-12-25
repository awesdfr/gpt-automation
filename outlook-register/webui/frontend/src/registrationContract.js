export const DEFAULT_REGISTRATION_DRIVER = 'protocol'

export function normalizeRegistrationDriver(value) {
  return String(value || '').trim().toLowerCase() === 'roxy'
    ? 'roxy'
    : DEFAULT_REGISTRATION_DRIVER
}

export function selectSingleRegistrationProxyPool({
  driver = DEFAULT_REGISTRATION_DRIVER,
  selectedProxy = '',
  savedPool = '',
} = {}) {
  if (normalizeRegistrationDriver(driver) === 'roxy') return ''
  return String(selectedProxy || '').trim() || String(savedPool || '').trim()
}

export function enforceRegistrationContract(payload = {}) {
  const driver = normalizeRegistrationDriver(payload.driver)
  return {
    ...payload,
    driver,
    proxy: driver === 'roxy' ? '' : String(payload.proxy || '').trim(),
    ...(Object.hasOwn(payload, 'proxy_pool')
      ? { proxy_pool: driver === 'roxy' ? '' : String(payload.proxy_pool || '') }
      : {}),
    want_access_token: true,
    want_session_token: true,
    want_refresh_token: false,
    want_2fa: true,
  }
}
