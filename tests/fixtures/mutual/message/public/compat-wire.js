// Older hosts and Demo callers may also echo an exact pin. It cannot replace Version.
export function agreesWithVersion(headers) {
  const pin = headers.get('Pishoo-Package-Version')
  return pin === null || pin === headers.get('Version')
}

// Only the loopback test host observes requests from signed older Demo builds.
export function capturedRequest(headers, target) {
  const raw = headers.get('demo-peer-request')
  if (!raw) return
  let request
  try { request = JSON.parse(raw) } catch { return }
  if (request?.method !== 'GET' || request.url !== target + '/info' ||
      !request.headers || typeof request.headers !== 'object') return
  return request
}

export function versionField(headers) {
  return Object.hasOwn(headers, 'Accept-Version') ? 'Accept-Version' : 'Accept-Versions'
}
