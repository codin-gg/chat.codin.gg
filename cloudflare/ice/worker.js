const DEFAULT_STUN_URLS = Object.freeze([
  'stun:stun.cloudflare.com:3478'
])

const DEFAULT_TURN_API_BASE = 'https://rtc.live.cloudflare.com'
const DEFAULT_TTL_SECONDS = 3600
const MIN_TTL_SECONDS = 60
const MAX_TTL_SECONDS = 7200
const DEFAULT_RATE_LIMIT_PER_MIN = 6
const DEFAULT_RATE_LIMIT_BURST = 6
const MAX_TRACKED_IPS = 4096
const BLOCKED_PORT_53_RE = /:53(?:\?|$)/

const textEncoder = new TextEncoder()

/** @type {Map<string, IceTokenBucket>} */
const globalBucketsByIp = new Map()

export class IceTokenBucket {
  constructor (ratePerMin = DEFAULT_RATE_LIMIT_PER_MIN, capacity = DEFAULT_RATE_LIMIT_BURST, nowMs = Date.now()) {
    this.ratePerSec = Math.max(0.01, Number(ratePerMin) / 60)
    this.capacity = Math.max(1, Number(capacity) || DEFAULT_RATE_LIMIT_BURST)
    this.tokens = this.capacity
    this.lastRefill = nowMs
  }

  consume (cost = 1, nowMs = Date.now()) {
    const elapsedSec = Math.max(0, (nowMs - this.lastRefill) / 1000)
    if (elapsedSec > 0) {
      this.tokens = Math.min(this.capacity, this.tokens + (elapsedSec * this.ratePerSec))
      this.lastRefill = nowMs
    }
    if (this.tokens < cost) return false
    this.tokens -= cost
    return true
  }

  retryAfterSeconds () {
    const deficit = Math.max(0, 1 - this.tokens)
    return Math.max(1, Math.ceil(deficit / this.ratePerSec))
  }
}

export function clampTtlSeconds (rawValue, fallback = DEFAULT_TTL_SECONDS) {
  const num = Number(rawValue)
  if (!Number.isFinite(num)) return fallback
  return Math.max(MIN_TTL_SECONDS, Math.min(MAX_TTL_SECONDS, Math.floor(num)))
}

function timingSafeEqualString (candidate, expected) {
  const a = textEncoder.encode(candidate)
  const b = textEncoder.encode(expected)
  const maxLen = Math.max(a.byteLength, b.byteLength)
  let diff = a.byteLength ^ b.byteLength
  for (let i = 0; i < maxLen; i++) {
    diff |= (a[i] || 0) ^ (b[i] || 0)
  }
  return diff === 0 && b.byteLength > 0
}

export function hasValidIceBearerToken (authHeader, env = {}) {
  const configuredToken = typeof env.ICE_AUTH_TOKEN === 'string'
    ? env.ICE_AUTH_TOKEN.trim()
    : ''
  if (!configuredToken || typeof authHeader !== 'string') return false
  const match = authHeader.match(/^Bearer\s+(\S+)$/i)
  if (!match) return false
  return timingSafeEqualString(match[1], configuredToken)
}

export function isAllowedIceOrigin (originHeader, env = {}) {
  const requireOrigin = String(env.REQUIRE_ORIGIN ?? 'true').trim().toLowerCase() !== 'false'
  if (!originHeader) {
    return !requireOrigin
  }

  const rawAllowed = String(env.ALLOWED_ORIGINS || '').trim()
  if (rawAllowed === '*') return true

  let parsed
  try {
    parsed = new URL(originHeader)
  } catch {
    return false
  }

  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    return false
  }

  const hostname = parsed.hostname.toLowerCase().replace(/\.$/, '')
  const allowLocalhost = String(env.ALLOW_LOCALHOST_ORIGIN || '').trim().toLowerCase() === 'true'
  if (
    allowLocalhost &&
    (hostname === 'localhost' || hostname === '127.0.0.1' || hostname === '[::1]')
  ) {
    return true
  }

  const rootDomain = String(env.ALLOWED_ROOT_DOMAIN || 'codin.gg')
    .trim()
    .toLowerCase()
    .replace(/^\.+|\.+$/g, '')

  if (
    rootDomain &&
    parsed.protocol === 'https:' &&
    (hostname === rootDomain || hostname.endsWith(`.${rootDomain}`))
  ) {
    return true
  }

  if (rawAllowed) {
    const patterns = rawAllowed
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean)

    for (const pattern of patterns) {
      if (pattern === '*') return true
      if (pattern.toLowerCase() === parsed.origin.toLowerCase()) return true
      if (pattern.startsWith('https://*.')) {
        const suffix = pattern.slice('https://*'.length).toLowerCase()
        if (parsed.protocol === 'https:' && hostname.endsWith(suffix) && hostname.length > suffix.length) {
          return true
        }
      }
    }
  }

  return false
}

export function isAllowedIceRequest (request, env = {}) {
  const originHeader = request.headers.get('origin') || ''
  const authHeader = request.headers.get('authorization') || ''

  if (hasValidIceBearerToken(authHeader, env)) {
    return !originHeader || isAllowedIceOrigin(originHeader, env)
  }

  const secFetchSite = (request.headers.get('sec-fetch-site') || '').trim().toLowerCase()
  const rawAllowed = String(env.ALLOWED_ORIGINS || '').trim()
  if (secFetchSite === 'cross-site' && !rawAllowed) {
    return false
  }

  return isAllowedIceOrigin(originHeader, env)
}

function buildCorsHeaders (originHeader, env = {}) {
  const rawAllowed = String(env.ALLOWED_ORIGINS || '').trim()
  let allowOrigin = 'null'
  if (rawAllowed === '*') {
    allowOrigin = '*'
  } else if (originHeader && isAllowedIceOrigin(originHeader, env)) {
    allowOrigin = originHeader
  }

  return {
    'Access-Control-Allow-Origin': allowOrigin,
    'Access-Control-Allow-Methods': 'GET, HEAD, POST, OPTIONS',
    'Access-Control-Allow-Headers': 'Accept, Authorization, Content-Type',
    'Access-Control-Max-Age': '86400',
    Link: '<https://status.codin.gg>; rel="status"',
    Vary: 'Origin'
  }
}

function isValidIceUrl (rawUrl) {
  if (typeof rawUrl !== 'string') return false
  const trimmed = rawUrl.trim()
  if (!trimmed || BLOCKED_PORT_53_RE.test(trimmed)) return false
  return /^(?:stuns?|turns?):[^\s]+$/i.test(trimmed)
}

function isTurnScheme (url) {
  return /^turns?:/i.test(url)
}

export function sanitizeIceServers (rawServers) {
  const normalized = []
  const seenStunUrls = new Set()
  let hasAnyStun = false

  if (Array.isArray(rawServers)) {
    for (const entry of rawServers) {
      if (!entry || typeof entry !== 'object') continue
      const rawUrls = Array.isArray(entry.urls)
        ? entry.urls
        : (typeof entry.urls === 'string' ? [entry.urls] : [])

      const validUrls = rawUrls
        .filter((u) => typeof u === 'string')
        .map((u) => u.trim())
        .filter(isValidIceUrl)

      if (validUrls.length === 0) continue

      const username = typeof entry.username === 'string' ? entry.username.trim() : ''
      const credential = typeof entry.credential === 'string' ? entry.credential.trim() : ''
      const hasCreds = Boolean(username && credential)

      const stunUrls = []
      const turnUrls = []

      for (const u of validUrls) {
        if (isTurnScheme(u)) {
          if (hasCreds) turnUrls.push(u)
        } else if (!seenStunUrls.has(u)) {
          seenStunUrls.add(u)
          stunUrls.push(u)
          hasAnyStun = true
        }
      }

      if (hasCreds && turnUrls.length > 0) {
        const combined = [...stunUrls, ...turnUrls]
        normalized.push({
          urls: combined.length === 1 ? combined[0] : combined,
          username,
          credential
        })
      } else if (stunUrls.length > 0) {
        normalized.push({
          urls: stunUrls.length === 1 ? stunUrls[0] : stunUrls
        })
      }
    }
  }

  if (!hasAnyStun) {
    normalized.unshift({
      urls: [...DEFAULT_STUN_URLS]
    })
  }

  return normalized
}

function hasTurnRelayUrls (iceServers) {
  for (const entry of iceServers) {
    const urls = Array.isArray(entry.urls) ? entry.urls : [entry.urls]
    if (urls.some((u) => typeof u === 'string' && isTurnScheme(u))) {
      return true
    }
  }
  return false
}

function resolveTurnCredentials (env = {}) {
  const rawId = env.CLOUDFLARE_TURN_TOKEN_ID || env.TURN_KEY_ID || ''
  const rawToken = env.CLOUDFLARE_TURN_API_TOKEN || env.CLOUDFLARE_TURN_API_KEY || env.TURN_KEY_API_TOKEN || ''
  const keyId = typeof rawId === 'string' ? rawId.trim() : ''
  const apiToken = typeof rawToken === 'string' ? rawToken.trim() : ''
  return keyId && apiToken ? { keyId, apiToken } : null
}

function hasTurnSecrets (env = {}) {
  return Boolean(resolveTurnCredentials(env))
}

function consumeIpQuota (request, env, nowMs) {
  const buckets = env.__rateMap instanceof Map ? env.__rateMap : globalBucketsByIp
  const ratePerMin = Number(env.RATE_LIMIT_PER_MIN) || DEFAULT_RATE_LIMIT_PER_MIN
  const burst = Number(env.RATE_LIMIT_BURST) || DEFAULT_RATE_LIMIT_BURST
  const ip = (request.headers.get('cf-connecting-ip') || 'anonymous').trim()

  let bucket = buckets.get(ip)
  if (!bucket) {
    while (buckets.size >= MAX_TRACKED_IPS) {
      const oldestKey = buckets.keys().next().value
      if (!oldestKey) break
      buckets.delete(oldestKey)
    }
    bucket = new IceTokenBucket(ratePerMin, burst, nowMs)
    buckets.set(ip, bucket)
  } else {
    buckets.delete(ip)
    buckets.set(ip, bucket)
  }

  if (!bucket.consume(1, nowMs)) {
    return {
      allowed: false,
      retryAfter: bucket.retryAfterSeconds()
    }
  }
  return { allowed: true, retryAfter: 0 }
}

function buildFallbackResponsePayload (ttl) {
  return {
    iceServers: [{ urls: [...DEFAULT_STUN_URLS] }],
    ttl,
    relayAvailable: false
  }
}

export default {
  async fetch (request, env = {}) {
    const originHeader = request.headers.get('origin') || ''
    const corsHeaders = buildCorsHeaders(originHeader, env)

    if (request.method === 'OPTIONS') {
      if (!originHeader || !isAllowedIceOrigin(originHeader, env)) {
        return new Response(JSON.stringify({ error: 'Origin not allowed' }), {
          status: 403,
          headers: {
            'Content-Type': 'application/json; charset=utf-8',
            ...corsHeaders
          }
        })
      }
      return new Response(null, { status: 204, headers: corsHeaders })
    }

    const url = new URL(request.url)

    const isHealthRoute = (
      url.pathname === '/api/health' ||
      url.pathname === '/api/health.json' ||
      url.pathname === '/health'
    )

    if ((request.method === 'GET' || request.method === 'HEAD') && isHealthRoute) {
      const accept = (request.headers.get('accept') || '').toLowerCase()
      const wantsJson = url.pathname === '/api/health.json' || accept.includes('application/json')
      if (wantsJson) {
        const body = request.method === 'HEAD'
          ? null
          : JSON.stringify({
            status: 'ok',
            service: 'ice.codin.gg',
            turnConfigured: hasTurnSecrets(env)
          })
        return new Response(body, {
          status: 200,
          headers: {
            'Content-Type': 'application/json; charset=utf-8',
            'Cache-Control': 'no-store',
            ...corsHeaders
          }
        })
      }
      return new Response(request.method === 'HEAD' ? null : 'ok', {
        status: 200,
        headers: {
          'Content-Type': 'text/plain; charset=utf-8',
          'Cache-Control': 'no-store',
          ...corsHeaders
        }
      })
    }

    const isIceRoute = (
      url.pathname === '/' ||
      url.pathname === '/v1/ice' ||
      url.pathname === '/turn-credentials'
    )

    if (!isIceRoute) {
      return new Response(JSON.stringify({ error: 'Not Found' }), {
        status: 404,
        headers: {
          'Content-Type': 'application/json; charset=utf-8',
          ...corsHeaders
        }
      })
    }

    if (request.method !== 'GET' && request.method !== 'POST') {
      return new Response(JSON.stringify({ error: 'Method Not Allowed' }), {
        status: 405,
        headers: {
          'Content-Type': 'application/json; charset=utf-8',
          Allow: 'GET, POST, OPTIONS',
          ...corsHeaders
        }
      })
    }

    if (!isAllowedIceRequest(request, env)) {
      return new Response(JSON.stringify({ error: 'Origin not allowed' }), {
        status: 403,
        headers: {
          'Content-Type': 'application/json; charset=utf-8',
          ...corsHeaders
        }
      })
    }

    const nowFn = typeof env.__nowFn === 'function' ? env.__nowFn : () => Date.now()
    const quota = consumeIpQuota(request, env, nowFn())
    if (!quota.allowed) {
      return new Response(JSON.stringify({ error: 'Rate limit exceeded' }), {
        status: 429,
        headers: {
          'Content-Type': 'application/json; charset=utf-8',
          'Cache-Control': 'no-store',
          'Retry-After': String(quota.retryAfter),
          ...corsHeaders
        }
      })
    }

    const defaultTtl = clampTtlSeconds(env.TURN_TTL_SECONDS, DEFAULT_TTL_SECONDS)
    let requestedTtl = url.searchParams.get('ttl')
    if (request.method === 'POST') {
      const contentType = (request.headers.get('content-type') || '').toLowerCase()
      if (contentType.includes('application/json')) {
        try {
          const body = await request.json()
          if (body && body.ttl !== undefined) {
            requestedTtl = body.ttl
          }
        } catch {
          // Ignore optional empty or malformed JSON body
        }
      }
    }
    const ttl = requestedTtl !== null && requestedTtl !== undefined
      ? clampTtlSeconds(requestedTtl, defaultTtl)
      : defaultTtl

    const turnCreds = resolveTurnCredentials(env)
    if (!turnCreds) {
      return new Response(JSON.stringify(buildFallbackResponsePayload(ttl)), {
        status: 200,
        headers: {
          'Content-Type': 'application/json; charset=utf-8',
          'Cache-Control': 'no-store',
          ...corsHeaders
        }
      })
    }

    const fetchImpl = typeof env.__fetchImpl === 'function' ? env.__fetchImpl : globalThis.fetch
    const apiBase = String(env.TURN_API_BASE || DEFAULT_TURN_API_BASE).replace(/\/+$/, '')
    const endpoint = `${apiBase}/v1/turn/keys/${encodeURIComponent(turnCreds.keyId)}/credentials/generate-ice-servers`

    try {
      const upstream = await fetchImpl(endpoint, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${turnCreds.apiToken}`,
          'Content-Type': 'application/json'
        },
        body: JSON.stringify({ ttl })
      })

      if (!upstream || !upstream.ok) {
        return new Response(JSON.stringify(buildFallbackResponsePayload(ttl)), {
          status: 200,
          headers: {
            'Content-Type': 'application/json; charset=utf-8',
            'Cache-Control': 'no-store',
            ...corsHeaders
          }
        })
      }

      const data = await upstream.json()
      const rawList = Array.isArray(data?.iceServers)
        ? data.iceServers
        : (data?.iceServers && typeof data.iceServers === 'object' ? [data.iceServers] : [])

      const iceServers = sanitizeIceServers(rawList)
      const relayAvailable = hasTurnRelayUrls(iceServers)

      return new Response(JSON.stringify({
        iceServers,
        ttl,
        relayAvailable
      }), {
        status: 200,
        headers: {
          'Content-Type': 'application/json; charset=utf-8',
          'Cache-Control': 'no-store',
          ...corsHeaders
        }
      })
    } catch {
      return new Response(JSON.stringify(buildFallbackResponsePayload(ttl)), {
        status: 200,
        headers: {
          'Content-Type': 'application/json; charset=utf-8',
          'Cache-Control': 'no-store',
          ...corsHeaders
        }
      })
    }
  }
}
