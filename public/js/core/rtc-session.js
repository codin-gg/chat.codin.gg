// SPDX-License-Identifier: 0BSD

import { base64ToBytes, bytesToBase64, bytesToHex } from './sshsig.js'

export const DEFAULT_ICE_ENDPOINT = 'https://ice.codin.gg/v1/ice'
export const DEFAULT_ICE_SERVERS = Object.freeze([
  Object.freeze({
    urls: Object.freeze([
      'stun:stun.cloudflare.com:3478'
    ])
  })
])

export const DEFAULT_ICE_FETCH_TIMEOUT_MS = 3500
export const MIN_ICE_REFRESH_MS = 60 * 1000
export const DEFAULT_SHORT_TURN_TTL_SECONDS = 300
export const DTLS_PROOF_MAX_AGE_MS = 5 * 60 * 1000
export const DEFAULT_ANON_TURN_CAP_BYTES = 64 * 1024 * 1024
export const DEFAULT_VERIFIED_TURN_CAP_BYTES = 256 * 1024 * 1024

const BLOCKED_PORT_53_RE = /:53(?:\?|$)/
const textEncoder = new TextEncoder()

function unrefTimer (timer) {
  if (timer && typeof timer.unref === 'function') {
    timer.unref()
  }
}

function randomHex (byteLength = 8) {
  const buf = new Uint8Array(byteLength)
  globalThis.crypto.getRandomValues(buf)
  return bytesToHex(buf)
}

function isValidIceServerUrl (url) {
  if (typeof url !== 'string') return false
  const trimmed = url.trim()
  if (!trimmed || BLOCKED_PORT_53_RE.test(trimmed)) return false
  return /^(?:stuns?|turns?):[^\s]+$/i.test(trimmed)
}

function isTurnServerUrl (url) {
  return typeof url === 'string' && /^turns?:/i.test(url.trim())
}

export function cloneIceServerList (list) {
  return list.map((entry) => {
    const copy = {
      urls: Array.isArray(entry.urls) ? [...entry.urls] : entry.urls
    }
    if (typeof entry.username === 'string') copy.username = entry.username
    if (typeof entry.credential === 'string') copy.credential = entry.credential
    return copy
  })
}

export function resolveIceServers (customOverride = null) {
  if (customOverride === null || customOverride === undefined) {
    return cloneIceServerList(DEFAULT_ICE_SERVERS)
  }

  const candidateList = Array.isArray(customOverride)
    ? customOverride
    : (customOverride && Array.isArray(customOverride.iceServers) ? customOverride.iceServers : null)

  if (!candidateList) {
    return cloneIceServerList(DEFAULT_ICE_SERVERS)
  }

  const servers = []
  const seenKeyedUrls = new Set()

  for (const entry of candidateList) {
    if (!entry || typeof entry !== 'object') continue
    const rawUrls = Array.isArray(entry.urls)
      ? entry.urls
      : (typeof entry.urls === 'string' ? [entry.urls] : [])

    const validUrls = rawUrls
      .filter(isValidIceServerUrl)
      .map((u) => u.trim())

    if (validUrls.length === 0) continue

    const username = typeof entry.username === 'string' ? entry.username.trim() : ''
    const credential = typeof entry.credential === 'string' ? entry.credential.trim() : ''
    const hasTurnCreds = Boolean(username && credential)

    const stunUrls = []
    const turnUrls = []

    for (const u of validUrls) {
      if (isTurnServerUrl(u)) {
        if (!hasTurnCreds) continue
        const dedupeKey = `${username}@${u}`
        if (seenKeyedUrls.has(dedupeKey)) continue
        seenKeyedUrls.add(dedupeKey)
        turnUrls.push(u)
      } else {
        if (seenKeyedUrls.has(u)) continue
        seenKeyedUrls.add(u)
        stunUrls.push(u)
      }
    }

    if (hasTurnCreds && turnUrls.length > 0) {
      const combined = [...stunUrls, ...turnUrls]
      servers.push({
        urls: combined.length === 1 ? combined[0] : combined,
        username,
        credential
      })
    } else if (stunUrls.length > 0) {
      servers.push({
        urls: stunUrls.length === 1 ? stunUrls[0] : stunUrls
      })
    }
  }

  return servers
}

export function hasTurnIceServer (iceServers) {
  if (!Array.isArray(iceServers)) return false
  for (const entry of iceServers) {
    if (!entry || typeof entry !== 'object') continue
    const urls = Array.isArray(entry.urls) ? entry.urls : [entry.urls]
    if (urls.some(isTurnServerUrl)) return true
  }
  return false
}

export function buildIceEndpointUrl (endpointUrl, options = {}) {
  if (!endpointUrl || typeof endpointUrl !== 'string') return null
  const trimmed = endpointUrl.trim()
  if (!trimmed) return null
  if (options.ttlSeconds === undefined || options.ttlSeconds === null) {
    return trimmed
  }
  const rawTtl = Number(options.ttlSeconds)
  if (!Number.isFinite(rawTtl) || rawTtl <= 0) {
    return trimmed
  }
  const clampedTtl = Math.min(7200, Math.max(60, Math.floor(rawTtl)))
  try {
    const url = new URL(trimmed)
    url.searchParams.set('ttl', String(clampedTtl))
    return url.toString()
  } catch {
    const sep = trimmed.includes('?') ? '&' : '?'
    return `${trimmed}${sep}ttl=${clampedTtl}`
  }
}

export async function fetchRemoteIceServers (endpointUrl, options = {}) {
  const requestUrl = buildIceEndpointUrl(endpointUrl, options)
  if (!requestUrl) return null
  const fetchFn = options.fetchImpl || (typeof globalThis.fetch === 'function' ? globalThis.fetch.bind(globalThis) : null)
  if (!fetchFn) return null

  const timeoutMs = options.timeoutMs ?? DEFAULT_ICE_FETCH_TIMEOUT_MS
  const controller = new AbortController()
  let timer = null
  if (timeoutMs > 0) {
    timer = setTimeout(() => controller.abort(), timeoutMs)
    unrefTimer(timer)
  }

  const headers = { Accept: 'application/json' }
  if (typeof options.authToken === 'string' && options.authToken.trim()) {
    headers.Authorization = `Bearer ${options.authToken.trim()}`
  }

  try {
    const response = await fetchFn(requestUrl, {
      method: 'GET',
      headers,
      cache: 'no-store',
      credentials: 'omit',
      signal: controller.signal
    })
    if (!response || !response.ok) return null
    const payload = await response.json()
    const rawList = payload && payload.iceServers !== undefined ? payload.iceServers : payload
    const resolved = resolveIceServers(rawList)
    if (resolved.length === 0) return null
    const rawTtl = Number(payload && payload.ttl)
    const ttlSeconds = Number.isFinite(rawTtl) && rawTtl >= 60 ? Math.floor(rawTtl) : 3600
    return {
      iceServers: resolved,
      ttlSeconds,
      relayAvailable: hasTurnIceServer(resolved)
    }
  } catch {
    return null
  } finally {
    if (timer) clearTimeout(timer)
  }
}

export class IceServerManager extends EventTarget {
  constructor (options = {}) {
    super()
    this.endpointUrl = options.iceEndpoint !== undefined ? options.iceEndpoint : DEFAULT_ICE_ENDPOINT
    this.fetchImpl = options.fetchImpl || (typeof globalThis.fetch === 'function' ? globalThis.fetch.bind(globalThis) : null)
    this.authToken = options.authToken || ''
    this.ttlSeconds = options.ttlSeconds ?? null
    this.timeoutMs = options.timeoutMs ?? DEFAULT_ICE_FETCH_TIMEOUT_MS
    this.minRefreshIntervalMs = options.minRefreshIntervalMs ?? 15000
    this.refreshDelayMs = options.refreshDelayMs ?? null
    this.iceTransportPolicy = options.iceTransportPolicy === 'relay' ? 'relay' : 'all'
    this.activeIceServers = resolveIceServers(options.iceServers)
    this.destroyed = false
    this._inFlight = null
    this._timer = null
    this._lastRefreshAt = 0
  }

  getIceServers () {
    return cloneIceServerList(this.activeIceServers)
  }

  hasTurnRelay () {
    return hasTurnIceServer(this.activeIceServers)
  }

  getRtcConfiguration () {
    return {
      iceServers: this.getIceServers(),
      iceTransportPolicy: this.iceTransportPolicy
    }
  }

  setIceTransportPolicy (policy) {
    const next = policy === 'relay' ? 'relay' : 'all'
    const changed = this.iceTransportPolicy !== next
    this.iceTransportPolicy = next
    if (changed) {
      this.dispatchEvent(new CustomEvent('policy-changed', {
        detail: {
          iceTransportPolicy: next,
          relayAvailable: this.hasTurnRelay()
        }
      }))
    }
    return next
  }

  async refresh ({ force = false, reason = 'refresh' } = {}) {
    if (this.destroyed || !this.endpointUrl || !this.fetchImpl) {
      return this.getIceServers()
    }
    if (!force && this._inFlight) {
      return this._inFlight
    }
    const now = Date.now()
    if (!force && this._lastRefreshAt > 0 && now - this._lastRefreshAt < this.minRefreshIntervalMs) {
      return this.getIceServers()
    }

    const task = (async () => {
      const result = await fetchRemoteIceServers(this.endpointUrl, {
        fetchImpl: this.fetchImpl,
        timeoutMs: this.timeoutMs,
        authToken: this.authToken,
        ttlSeconds: this.ttlSeconds
      })
      if (this.destroyed || !result) {
        return this.getIceServers()
      }

      const prevJson = JSON.stringify(this.activeIceServers)
      const nextJson = JSON.stringify(result.iceServers)
      const changed = prevJson !== nextJson
      this.activeIceServers = result.iceServers
      this._lastRefreshAt = Date.now()

      if (this._timer) {
        clearTimeout(this._timer)
      }
      const refreshMs = this.refreshDelayMs ?? Math.max(MIN_ICE_REFRESH_MS, Math.floor(result.ttlSeconds * 800))
      this._timer = setTimeout(() => {
        this._timer = null
        this.refresh({ force: true, reason: 'ttl-renewal' })
      }, refreshMs)
      unrefTimer(this._timer)

      if (changed) {
        this.dispatchEvent(new CustomEvent('updated', {
          detail: {
            iceServers: this.getIceServers(),
            ttlSeconds: result.ttlSeconds,
            relayAvailable: result.relayAvailable,
            reason
          }
        }))
      }
      return this.getIceServers()
    })()

    this._inFlight = task
    try {
      return await task
    } finally {
      if (this._inFlight === task) {
        this._inFlight = null
      }
    }
  }

  destroy () {
    this.destroyed = true
    if (this._timer) {
      clearTimeout(this._timer)
      this._timer = null
    }
  }
}

function normalizeFingerprintValue (raw) {
  return String(raw || '').trim().replace(/\s+/g, ' ').toLowerCase()
}

export function extractAllNormalizedSdpFingerprints (sdp) {
  if (typeof sdp !== 'string') return []
  const matches = []
  const lines = sdp.split(/\r?\n/)
  for (const line of lines) {
    const match = line.match(/^\s*a=fingerprint:(.*)$/i)
    if (match) {
      matches.push(normalizeFingerprintValue(match[1]))
    }
  }
  return matches
}

export function extractSdpFingerprints (sdp) {
  return [...new Set(extractAllNormalizedSdpFingerprints(sdp))]
}

export function extractSha256Fingerprint (sdp) {
  const all = extractAllNormalizedSdpFingerprints(sdp)
  if (all.length === 0) return null
  const first = all[0]
  if (!first.startsWith('sha-256 ')) return null
  for (let i = 1; i < all.length; i++) {
    if (all[i] !== first) {
      return null
    }
  }
  return first
}

function canonicalDtlsProofBytes ({ from, to, room, dtlsFingerprint, ts }) {
  return textEncoder.encode(JSON.stringify({
    from,
    to,
    room,
    dtlsFingerprint: normalizeFingerprintValue(dtlsFingerprint),
    ts
  }))
}

export async function signDtlsProof (identity, { from, to, room, dtlsFingerprint, ts = Date.now() }) {
  const normalizedFp = normalizeFingerprintValue(dtlsFingerprint)
  const payload = { from, to, room, dtlsFingerprint: normalizedFp, ts }
  const data = canonicalDtlsProofBytes(payload)
  const signParams = identity.alg === 'Ed25519'
    ? { name: 'Ed25519' }
    : { name: 'ECDSA', hash: 'SHA-256' }
  const sigBuf = await globalThis.crypto.subtle.sign(signParams, identity.privateKey, data)
  return {
    ...payload,
    alg: identity.alg,
    pubkey: identity.pubkey,
    sig: bytesToBase64(new Uint8Array(sigBuf))
  }
}

export async function verifyDtlsProof (proof, {
  expectedFrom,
  expectedTo,
  expectedRoom,
  remoteSdp,
  expectedPubkey = null,
  nowMs = Date.now(),
  maxAgeMs = DTLS_PROOF_MAX_AGE_MS
}) {
  const allRemoteFingerprints = extractAllNormalizedSdpFingerprints(remoteSdp)
  if (allRemoteFingerprints.length === 0 || !allRemoteFingerprints.some((fp) => fp.startsWith('sha-256 '))) {
    return { valid: false, error: 'Remote SDP missing a=fingerprint:sha-256' }
  }
  if (!proof || typeof proof !== 'object') {
    return { valid: false, error: 'Missing signed DTLS fingerprint proof (possible MITM)' }
  }
  if (proof.from !== expectedFrom || proof.to !== expectedTo || proof.room !== expectedRoom) {
    return { valid: false, error: 'DTLS proof routing tuple (from/to/room) mismatch' }
  }
  if (typeof proof.ts !== 'number' || Math.abs(nowMs - proof.ts) > maxAgeMs) {
    return { valid: false, error: 'DTLS proof timestamp expired or out of window' }
  }

  const normalizedProofFp = normalizeFingerprintValue(proof.dtlsFingerprint)
  if (!normalizedProofFp.startsWith('sha-256 ')) {
    return { valid: false, error: 'DTLS proof must bind a sha-256 fingerprint' }
  }
  if (allRemoteFingerprints.some((fp) => fp !== normalizedProofFp)) {
    return {
      valid: false,
      error: 'DTLS fingerprint mismatch (SDP != signed proof)'
    }
  }
  if (expectedPubkey && proof.pubkey !== expectedPubkey) {
    return { valid: false, error: 'DTLS proof signing key does not match peer identity key' }
  }
  if (!proof.pubkey || !proof.sig || !proof.alg) {
    return { valid: false, error: 'Incomplete DTLS proof signature fields' }
  }

  try {
    const spkiBytes = base64ToBytes(proof.pubkey)
    const importAlg = proof.alg === 'Ed25519'
      ? { name: 'Ed25519' }
      : { name: 'ECDSA', namedCurve: 'P-256' }
    const verifyAlg = proof.alg === 'Ed25519'
      ? { name: 'Ed25519' }
      : { name: 'ECDSA', hash: 'SHA-256' }
    const publicKey = await globalThis.crypto.subtle.importKey('spki', spkiBytes, importAlg, false, ['verify'])
    const sigBytes = base64ToBytes(proof.sig)
    const data = canonicalDtlsProofBytes(proof)
    const ok = await globalThis.crypto.subtle.verify(verifyAlg, publicKey, sigBytes, data)
    if (!ok) {
      return { valid: false, error: 'Invalid Ed25519 signature on DTLS fingerprint proof' }
    }
    return {
      valid: true,
      dtlsFingerprint: normalizedProofFp,
      pubkey: proof.pubkey
    }
  } catch (err) {
    return { valid: false, error: `DTLS proof verification failed: ${err.message}` }
  }
}

export function parseIceCandidate (candidateStr) {
  if (typeof candidateStr !== 'string' || !candidateStr) return null
  const parts = candidateStr.replace(/^candidate:/, '').trim().split(/\s+/)
  if (parts.length < 8) return null
  const typIdx = parts.indexOf('typ')
  const candidateType = typIdx !== -1 && parts[typIdx + 1] ? parts[typIdx + 1] : 'unknown'
  return {
    foundation: parts[0],
    component: parts[1] === '1' ? 'rtp' : parts[1],
    protocol: (parts[2] || '').toLowerCase(),
    priority: Number(parts[3]) || 0,
    address: parts[4] || '',
    port: Number(parts[5]) || 0,
    type: candidateType
  }
}

export function normalizeCandidateType (rawType) {
  if (typeof rawType !== 'string' || !rawType) return 'unknown'
  const lower = rawType.trim().toLowerCase()
  if (lower === 'host') return 'host'
  if (lower === 'srflx' || lower === 'serverreflexive') return 'srflx'
  if (lower === 'prflx' || lower === 'peerreflexive') return 'prflx'
  if (lower === 'relay' || lower === 'relayed') return 'relay'
  return 'unknown'
}

function iterateStatsReports (stats) {
  if (!stats || typeof stats !== 'object') return []
  if (typeof stats.values === 'function') {
    return [...stats.values()]
  }
  return Object.values(stats)
}

export async function inspectActiveCandidatePair (pc) {
  const fallback = {
    candidateType: 'unknown',
    localCandidateType: 'unknown',
    remoteCandidateType: 'unknown',
    pairLabel: '',
    isRelay: false,
    protocol: '',
    currentRoundTripTimeMs: null,
    availableOutgoingBitrate: null,
    bytesSent: 0,
    bytesReceived: 0
  }

  if (!pc || pc.connectionState === 'closed' || typeof pc.getStats !== 'function') {
    return fallback
  }

  let stats
  try {
    stats = await pc.getStats()
  } catch {
    return fallback
  }

  const reports = iterateStatsReports(stats)
  const byId = new Map()
  const localCandidates = new Map()
  const remoteCandidates = new Map()
  let transportPairId = null
  let fallbackPair = null

  for (const report of reports) {
    if (!report || typeof report !== 'object') continue
    if (report.id) byId.set(report.id, report)
    if (report.type === 'local-candidate') {
      localCandidates.set(report.id, report)
    } else if (report.type === 'remote-candidate') {
      remoteCandidates.set(report.id, report)
    } else if (report.type === 'transport' && report.selectedCandidatePairId) {
      transportPairId = report.selectedCandidatePairId
    } else if (report.type === 'candidate-pair') {
      const isSelected = report.selected === true || (report.nominated === true && report.state === 'succeeded')
      if (isSelected) {
        fallbackPair = report
      } else if (!fallbackPair && (report.nominated || report.state === 'succeeded')) {
        fallbackPair = report
      }
    }
  }

  const selectedPair = (transportPairId && byId.get(transportPairId)) || fallbackPair
  if (!selectedPair) {
    return fallback
  }

  const local = localCandidates.get(selectedPair.localCandidateId)
  const remote = remoteCandidates.get(selectedPair.remoteCandidateId)
  const localRawType = local ? local.candidateType : ''
  const remoteRawType = remote ? remote.candidateType : ''
  const localType = normalizeCandidateType(localRawType)
  const remoteType = normalizeCandidateType(remoteRawType)
  const isRelay = localType === 'relay' || remoteType === 'relay'
  const candidateType = isRelay
    ? 'relay'
    : (localType !== 'unknown' ? localType : remoteType)
  const pairLabel = [localRawType, remoteRawType].filter(Boolean).join(' -> ')
  const rttSec = typeof selectedPair.currentRoundTripTime === 'number' && Number.isFinite(selectedPair.currentRoundTripTime)
    ? selectedPair.currentRoundTripTime
    : null
  const proto = (local && local.protocol) || (remote && remote.protocol) || ''

  return {
    candidateType,
    localCandidateType: localType,
    remoteCandidateType: remoteType,
    pairLabel,
    isRelay,
    protocol: String(proto).toLowerCase(),
    currentRoundTripTimeMs: rttSec !== null ? Math.round(rttSec * 1000) : null,
    availableOutgoingBitrate: typeof selectedPair.availableOutgoingBitrate === 'number'
      ? selectedPair.availableOutgoingBitrate
      : null,
    bytesSent: Number(selectedPair.bytesSent) || 0,
    bytesReceived: Number(selectedPair.bytesReceived) || 0
  }
}

export class TurnBudgetTracker {
  constructor (options = {}) {
    this.anonCapBytes = Number.isInteger(options.anonCapBytes) && options.anonCapBytes > 0
      ? options.anonCapBytes
      : DEFAULT_ANON_TURN_CAP_BYTES
    this.verifiedCapBytes = Number.isInteger(options.verifiedCapBytes) && options.verifiedCapBytes > 0
      ? options.verifiedCapBytes
      : DEFAULT_VERIFIED_TURN_CAP_BYTES
    this.relayBytesUsed = 0
    this.directBytesUsed = 0
  }

  getCapBytes ({ isRelay = false, isVerified = false } = {}) {
    if (!isRelay) return Number.POSITIVE_INFINITY
    return isVerified ? this.verifiedCapBytes : this.anonCapBytes
  }

  canTransfer (byteLength, { isRelay = false, isVerified = false } = {}) {
    const requested = Math.max(0, Number(byteLength) || 0)
    const capBytes = this.getCapBytes({ isRelay, isVerified })
    if (!Number.isFinite(capBytes)) {
      return {
        allowed: true,
        capBytes,
        remainingBytes: Number.POSITIVE_INFINITY,
        relayBytesUsed: this.relayBytesUsed
      }
    }
    const remainingBytes = Math.max(0, capBytes - this.relayBytesUsed)
    return {
      allowed: requested <= remainingBytes,
      capBytes,
      remainingBytes,
      relayBytesUsed: this.relayBytesUsed
    }
  }

  recordBytes (byteLength, { isRelay = false, isVerified = false } = {}) {
    const delta = Math.max(0, Number(byteLength) || 0)
    if (!isRelay) {
      this.directBytesUsed += delta
      return {
        allowed: true,
        exceeded: false,
        capBytes: Number.POSITIVE_INFINITY,
        remainingBytes: Number.POSITIVE_INFINITY,
        relayBytesUsed: this.relayBytesUsed,
        directBytesUsed: this.directBytesUsed
      }
    }

    const capBytes = this.getCapBytes({ isRelay: true, isVerified })
    const nextUsed = this.relayBytesUsed + delta
    const exceeded = nextUsed > capBytes
    this.relayBytesUsed = nextUsed
    return {
      allowed: !exceeded,
      exceeded,
      capBytes,
      remainingBytes: Math.max(0, capBytes - this.relayBytesUsed),
      relayBytesUsed: this.relayBytesUsed,
      directBytesUsed: this.directBytesUsed
    }
  }

  reset () {
    this.relayBytesUsed = 0
    this.directBytesUsed = 0
  }
}

function bindRtcTargetEvent (target, eventName, handler) {
  if (typeof target.addEventListener === 'function') {
    target.addEventListener(eventName, handler)
    return
  }
  target[`on${eventName}`] = handler
}

function instantiateRtcConnection (rtcFactory, rtcConfig, meta) {
  if (typeof rtcFactory === 'function') {
    return rtcFactory(rtcConfig, meta)
  }
  if (typeof globalThis.RTCPeerConnection === 'function') {
    return new globalThis.RTCPeerConnection(rtcConfig)
  }
  throw new Error('No WebRTC RTCPeerConnection implementation available')
}

export class RtcPeerSession extends EventTarget {
  constructor (options) {
    super()
    this.localPeerId = options.localPeerId
    this.remotePeerId = options.remotePeerId
    this.room = options.room
    this.identity = options.identity
    this.expectedRemotePubkey = options.expectedRemotePubkey || null
    this.sendSignal = options.sendSignal
    this.rtcFactory = options.rtcFactory || null
    this.getRtcConfig = typeof options.getRtcConfig === 'function'
      ? options.getRtcConfig
      : () => ({
          iceServers: resolveIceServers(options.iceServers),
          iceTransportPolicy: options.iceTransportPolicy === 'relay' ? 'relay' : 'all'
        })
    this.channelsSpec = Array.isArray(options.channels) && options.channels.length > 0
      ? options.channels
      : [{ label: 'data', options: { negotiated: true, id: 0, ordered: true } }]
    this.polite = options.polite !== undefined
      ? Boolean(options.polite)
      : this.localPeerId < this.remotePeerId

    this.pc = null
    this.channels = new Map()
    this.destroyed = false
    this.makingOffer = false
    this.ignoreOffer = false
    this.isSettingRemoteAnswerPending = false
    this.incomingOfferPending = Boolean(options.incomingOfferPending)
    this.hasCompletedInitialNegotiation = false
    this.pendingIceRestart = false
    this.dtlsStatus = 'pending'
    this.dtlsError = null
    this.establishedRemoteDtlsFp = null
    this.remotePubkey = this.expectedRemotePubkey
    this.localFingerprints = []
    this.remoteFingerprints = []
    this._politeTimer = null
    this._taskQueue = Promise.resolve()

    this.#initPeerConnection({ incomingOfferPending: this.incomingOfferPending })
  }

  emit (name, detail) {
    this.dispatchEvent(new CustomEvent(name, { detail }))
  }

  getChannel (label = this.channelsSpec[0].label) {
    return this.channels.get(label) || null
  }

  async inspectPath () {
    return inspectActiveCandidatePair(this.pc)
  }

  #clearPoliteTimer () {
    if (this._politeTimer) {
      clearTimeout(this._politeTimer)
      this._politeTimer = null
    }
  }

  #enqueue (fn) {
    this._taskQueue = this._taskQueue
      .then(() => {
        if (this.destroyed) return false
        return fn()
      })
      .catch((err) => {
        this.emit('error', { error: err })
        return false
      })
    return this._taskQueue
  }

  #initPeerConnection ({ incomingOfferPending = false } = {}) {
    this.#clearPoliteTimer()

    const pc = instantiateRtcConnection(this.rtcFactory, this.getRtcConfig(), {
      localPeerId: this.localPeerId,
      remotePeerId: this.remotePeerId,
      polite: this.polite
    })
    this.pc = pc
    this.channels.clear()
    this.incomingOfferPending = incomingOfferPending
    this.hasCompletedInitialNegotiation = false
    this.makingOffer = false
    this.ignoreOffer = false
    this.isSettingRemoteAnswerPending = false

    for (const spec of this.channelsSpec) {
      const ch = pc.createDataChannel(spec.label, spec.options || { negotiated: true, id: 0, ordered: true })
      ch.binaryType = spec.binaryType || 'arraybuffer'
      this.channels.set(spec.label, ch)
      bindRtcTargetEvent(ch, 'open', () => {
        if (this.destroyed || this.pc !== pc) return
        this.emit('channel-open', { label: spec.label, channel: ch })
      })
      bindRtcTargetEvent(ch, 'close', () => {
        if (this.destroyed || this.pc !== pc) return
        this.emit('channel-close', { label: spec.label, channel: ch })
      })
      bindRtcTargetEvent(ch, 'message', (ev) => {
        if (this.destroyed || this.pc !== pc || this.dtlsStatus !== 'verified') return
        const payload = ev && ev.data !== undefined ? ev.data : ev
        this.emit('message', { label: spec.label, data: payload, channel: ch })
      })
    }

    const supportsNegotiationEvent = typeof pc.addEventListener === 'function' || 'onnegotiationneeded' in pc
    if (supportsNegotiationEvent) {
      bindRtcTargetEvent(pc, 'negotiationneeded', () => {
        if (this.destroyed || this.pc !== pc || this.incomingOfferPending) return
        if (pc.signalingState !== 'stable' || this.makingOffer || this.isSettingRemoteAnswerPending) return
        this.#enqueue(async () => {
          if (this.pc !== pc || this.incomingOfferPending) return
          if (this.hasCompletedInitialNegotiation && !this.pendingIceRestart) return
          await this.#sendOffer({ iceRestart: Boolean(this.pendingIceRestart) })
        })
      })
    } else if (!this.incomingOfferPending) {
      if (!this.polite) {
        queueMicrotask(() => {
          if (this.destroyed || this.pc !== pc || this.incomingOfferPending) return
          this.#enqueue(() => this.#sendOffer({ iceRestart: false }))
        })
      } else {
        this._politeTimer = setTimeout(() => {
          this._politeTimer = null
          if (this.destroyed || this.pc !== pc || this.incomingOfferPending || this.hasCompletedInitialNegotiation) return
          this.#enqueue(() => this.#sendOffer({ iceRestart: false }))
        }, 180)
        unrefTimer(this._politeTimer)
      }
    }

    bindRtcTargetEvent(pc, 'icecandidate', (ev) => {
      const candidate = ev && ev.candidate !== undefined ? ev.candidate : ev
      if (!candidate || this.destroyed || this.pc !== pc) return
      Promise.resolve(this.sendSignal({
        msgId: randomHex(8),
        ts: Date.now(),
        type: 'ice',
        room: this.room,
        from: this.localPeerId,
        to: this.remotePeerId,
        data: candidate
      })).catch(() => {})
    })

    bindRtcTargetEvent(pc, 'iceconnectionstatechange', () => {
      if (this.destroyed || this.pc !== pc) return
      this.emit('ice-state', { iceConnectionState: pc.iceConnectionState })
      if (pc.iceConnectionState === 'failed') {
        this.restartIce('ice-failed')
      }
    })

    bindRtcTargetEvent(pc, 'connectionstatechange', () => {
      if (this.destroyed || this.pc !== pc) return
      this.emit('connection-state', { connectionState: pc.connectionState })
    })
  }

  #closeCurrentPc () {
    this.#clearPoliteTimer()
    for (const ch of this.channels.values()) {
      try { ch.close() } catch {}
    }
    this.channels.clear()
    if (this.pc) {
      const old = this.pc
      this.pc = null
      try { old.close() } catch {}
    }
  }

  async #sendOffer ({ iceRestart = false } = {}) {
    const pc = this.pc
    if (this.destroyed || !pc || pc.signalingState !== 'stable' || this.makingOffer || this.isSettingRemoteAnswerPending) {
      return false
    }

    try {
      this.makingOffer = true
      if (iceRestart && typeof pc.createOffer === 'function') {
        const offer = await pc.createOffer({ iceRestart: true })
        await pc.setLocalDescription(offer)
      } else if (pc.setLocalDescription.length > 0 && typeof pc.createOffer === 'function') {
        const offer = await pc.createOffer()
        await pc.setLocalDescription(offer)
      } else {
        await pc.setLocalDescription()
      }

      const localDesc = pc.localDescription
      this.localFingerprints = extractSdpFingerprints(localDesc.sdp)
      const localSha256 = extractSha256Fingerprint(localDesc.sdp)
      const dtlsProof = localSha256
        ? await signDtlsProof(this.identity, {
          from: this.localPeerId,
          to: this.remotePeerId,
          room: this.room,
          dtlsFingerprint: localSha256,
          ts: Date.now()
        })
        : null

      if (this.destroyed || this.pc !== pc) return false

      const sent = await this.sendSignal({
        msgId: randomHex(8),
        ts: Date.now(),
        type: 'offer',
        room: this.room,
        from: this.localPeerId,
        to: this.remotePeerId,
        pubkey: this.identity.pubkey,
        fingerprint: this.identity.fingerprint,
        data: { type: localDesc.type, sdp: localDesc.sdp },
        dtlsProof
      })

      if (sent === false) {
        this.pendingIceRestart = true
        if (pc.signalingState === 'have-local-offer') {
          await pc.setLocalDescription({ type: 'rollback' }).catch(() => {})
        }
        return false
      }

      this.pendingIceRestart = false
      this.hasCompletedInitialNegotiation = true
      return true
    } finally {
      this.makingOffer = false
    }
  }

  restartIce (reason = 'manual') {
    if (this.destroyed) return Promise.resolve(false)
    return this.#enqueue(async () => {
      if (!this.pc) return false
      if (this.pc.signalingState === 'have-local-offer') {
        try {
          await this.pc.setLocalDescription({ type: 'rollback' })
        } catch {}
      }
      if (this.pc.signalingState !== 'stable') {
        this.#closeCurrentPc()
        this.#initPeerConnection({ incomingOfferPending: false })
        return this.#sendOffer({ iceRestart: false })
      }
      if (typeof this.pc.restartIce === 'function') {
        this.pc.restartIce()
      }
      this.emit('ice-restart', { reason })
      return this.#sendOffer({ iceRestart: true })
    })
  }

  handleSignal (msg) {
    if (this.destroyed || !msg || typeof msg !== 'object') return Promise.resolve(false)
    return this.#enqueue(async () => {
      if (msg.type === 'offer' || msg.type === 'answer') {
        const description = msg.data
        if (!description || description.type !== msg.type || typeof description.sdp !== 'string') {
          return false
        }
        if (description.type === 'answer' && (!this.pc || this.pc.signalingState !== 'have-local-offer')) {
          return false
        }

        const dtlsCheck = await verifyDtlsProof(msg.dtlsProof, {
          expectedFrom: this.remotePeerId,
          expectedTo: this.localPeerId,
          expectedRoom: this.room,
          remoteSdp: description.sdp,
          expectedPubkey: this.remotePubkey
        })

        if (this.destroyed) return false

        if (!dtlsCheck.valid) {
          this.dtlsStatus = 'mismatch'
          this.dtlsError = dtlsCheck.error
          this.emit('dtls-mitm-alert', {
            peerId: this.remotePeerId,
            room: this.room,
            error: dtlsCheck.error
          })
          this.destroy()
          return false
        }

        this.remotePubkey = dtlsCheck.pubkey

        if (
          description.type === 'offer' &&
          this.establishedRemoteDtlsFp &&
          this.establishedRemoteDtlsFp !== dtlsCheck.dtlsFingerprint
        ) {
          this.#closeCurrentPc()
          this.#initPeerConnection({ incomingOfferPending: true })
        }

        this.#clearPoliteTimer()
        const pc = this.pc
        if (!pc) return false

        const readyForOffer = !this.makingOffer &&
          (pc.signalingState === 'stable' || this.isSettingRemoteAnswerPending)
        const offerCollision = description.type === 'offer' && !readyForOffer

        this.ignoreOffer = !this.polite && offerCollision
        if (this.ignoreOffer) {
          this.incomingOfferPending = false
          return false
        }

        if (offerCollision && this.polite && pc.signalingState !== 'stable') {
          let rolledBack = false
          try {
            await pc.setLocalDescription({ type: 'rollback' })
            rolledBack = pc.signalingState === 'stable'
          } catch {
            rolledBack = false
          }
          if (!rolledBack) {
            this.#closeCurrentPc()
            this.#initPeerConnection({ incomingOfferPending: true })
          }
        }

        const activePc = this.pc
        this.remoteFingerprints = extractSdpFingerprints(description.sdp)
        this.establishedRemoteDtlsFp = dtlsCheck.dtlsFingerprint
        this.dtlsStatus = 'verified'
        this.dtlsError = null

        this.isSettingRemoteAnswerPending = description.type === 'answer'
        await activePc.setRemoteDescription(description)
        this.isSettingRemoteAnswerPending = false

        this.emit('dtls-verified', {
          peerId: this.remotePeerId,
          dtlsFingerprint: dtlsCheck.dtlsFingerprint,
          pubkey: dtlsCheck.pubkey
        })

        if (description.type === 'offer') {
          if (activePc.setLocalDescription.length > 0 && typeof activePc.createAnswer === 'function') {
            const answer = await activePc.createAnswer()
            await activePc.setLocalDescription(answer)
          } else {
            await activePc.setLocalDescription()
          }
          const localDesc = activePc.localDescription
          this.hasCompletedInitialNegotiation = true
          this.incomingOfferPending = false
          if (!localDesc || localDesc.type !== 'answer') return false

          this.localFingerprints = extractSdpFingerprints(localDesc.sdp)
          const localSha256 = extractSha256Fingerprint(localDesc.sdp)
          const dtlsProof = localSha256
            ? await signDtlsProof(this.identity, {
              from: this.localPeerId,
              to: this.remotePeerId,
              room: this.room,
              dtlsFingerprint: localSha256,
              ts: Date.now()
            })
            : null

          if (this.destroyed || this.pc !== activePc) return false

          await this.sendSignal({
            msgId: randomHex(8),
            ts: Date.now(),
            type: 'answer',
            room: this.room,
            from: this.localPeerId,
            to: this.remotePeerId,
            pubkey: this.identity.pubkey,
            fingerprint: this.identity.fingerprint,
            data: { type: localDesc.type, sdp: localDesc.sdp },
            dtlsProof
          })
        } else {
          this.hasCompletedInitialNegotiation = true
          this.incomingOfferPending = false
        }
        return true
      }

      if (msg.type === 'ice') {
        if (!this.pc || !msg.data) return false
        try {
          await this.pc.addIceCandidate(msg.data)
          return true
        } catch {
          return false
        }
      }

      return false
    })
  }

  destroy () {
    if (this.destroyed) return
    this.destroyed = true
    this.#closeCurrentPc()
  }
}
