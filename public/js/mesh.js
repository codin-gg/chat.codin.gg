import {
  clearRoomEnvelopes,
  loadRoomEnvelopes,
  saveRoomEnvelope
} from './history.js'
import { NostrSignalingPool } from './signaling-nostr.js'
import {
  base64ToBytes,
  bytesToBase64,
  bytesToHex,
  extractEd25519RawFromSpki,
  extractEd25519RawHexFromSpkiBase64,
  hexToBytes,
  parseDelegationChallenge,
  verifyGitHubDelegation
} from './sshsig.js'
import { hashArrayBufferSha256Async } from './worker-client.js'

const IDENTITY_STORAGE_KEY = 'chat.codin.gg:identity:v1'
const DELEGATION_STORAGE_KEY = 'chat.codin.gg:delegation:v1'
const SESSION_PEER_ID_KEY = 'chat.codin.gg:peerId:v2'
const ICE_ENDPOINT_STORAGE_KEY = 'chat.codin.gg:ice-endpoint:v1'
export const DEFAULT_ICE_ENDPOINT = 'https://ice.codin.gg/v1/ice'
export const DEFAULT_ICE_SERVERS = Object.freeze([
  Object.freeze({
    urls: Object.freeze([
      'stun:stun.cloudflare.com:3478'
    ])
  })
])

export const SAFE_INLINE_MIMES = Object.freeze([
  'image/png',
  'image/jpeg',
  'image/webp',
  'image/gif'
])
const SAFE_INLINE_MIME_SET = new Set(SAFE_INLINE_MIMES)

export const CHUNK_SIZE = 16384
const BUFFER_LOW_THRESHOLD = 65536
const BUFFER_HIGH_WATER = 262144
export const MAX_FILE_BYTES = 50 * 1024 * 1024
export const MAX_ACTIVE_TRANSFERS_PER_PEER = 1
export const MAX_ACTIVE_TRANSFERS_GLOBAL = 4
export const FILE_TRANSFER_INACTIVITY_MS = 60 * 1000
export const MAX_ENVELOPE_BODY_CHARS = 32768
const MAX_GOSSIP_IDS = 500
const MAX_GOSSIP_BACKFILL_BATCH = 50
const MAX_KNOWN_ENVELOPE_IDS_PER_ROOM = 1000
const MAX_VERIFIED_CLAIMS_CACHE = 512
const MAX_SEEN_SIGNAL_MSG_IDS = 4096
const MAX_PRESENCE_TS_TRACKED = 1024
const RELAY_OPEN_DEBOUNCE_MS = 800
const ICE_DISCONNECTED_RECOVERY_MS = 3500
const DEFAULT_OFFER_TIMEOUT_MS = 6000
const DEFAULT_ICE_FETCH_TIMEOUT_MS = 3500
const MIN_ICE_REFRESH_MS = 60 * 1000
const BLOCKED_PORT_53_RE = /:53(?:\?|$)/
const PING_INTERVAL_MS = 3000
const STATS_INTERVAL_MS = 2500
const PRESENCE_HEARTBEAT_MS = 25000
const PEER_STALE_TTL_MS = 80000
const DTLS_PROOF_MAX_AGE_MS = 5 * 60 * 1000
const GOSSIP_BATCH_SIZE = 25

const textEncoder = new TextEncoder()

function randomHex (byteLength = 8) {
  const buf = new Uint8Array(byteLength)
  globalThis.crypto.getRandomValues(buf)
  return bytesToHex(buf)
}

function randomDefaultNick () {
  const prefixes = ['node', 'peer', 'mesh', 'wire', 'sctp', 'dtls', 'echo', 'flux']
  const idx = globalThis.crypto.getRandomValues(new Uint8Array(1))[0] % prefixes.length
  return prefixes[idx]
}

export function sanitizeFileMime (rawMime) {
  if (typeof rawMime !== 'string') return 'application/octet-stream'
  const essence = rawMime.split(';')[0].trim().toLowerCase()
  return SAFE_INLINE_MIME_SET.has(essence) ? essence : 'application/octet-stream'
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

function cloneIceServerList (list) {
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
    : (Array.isArray(customOverride?.iceServers) ? customOverride.iceServers : null)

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

export async function fetchRemoteIceServers (endpointUrl, options = {}) {
  if (!endpointUrl || typeof endpointUrl !== 'string') return null
  const fetchFn = options.fetchImpl || (typeof globalThis.fetch === 'function' ? globalThis.fetch.bind(globalThis) : null)
  if (!fetchFn) return null

  const timeoutMs = options.timeoutMs ?? DEFAULT_ICE_FETCH_TIMEOUT_MS
  const controller = typeof AbortController === 'function' ? new AbortController() : null
  let timer = null
  if (controller && timeoutMs > 0) {
    timer = setTimeout(() => controller.abort(), timeoutMs)
    timer?.unref?.()
  }

  const headers = { Accept: 'application/json' }
  if (typeof options.authToken === 'string' && options.authToken.trim()) {
    headers.Authorization = `Bearer ${options.authToken.trim()}`
  }

  try {
    const response = await fetchFn(endpointUrl, {
      method: 'GET',
      headers,
      cache: 'no-store',
      credentials: 'omit',
      signal: controller ? controller.signal : undefined
    })
    if (!response || !response.ok) return null
    const payload = await response.json()
    const resolved = resolveIceServers(payload?.iceServers ?? payload)
    if (resolved.length === 0) return null
    const rawTtl = Number(payload?.ttl)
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

async function computeKeyFingerprints (spkiBytes) {
  const digest = await globalThis.crypto.subtle.digest('SHA-256', spkiBytes)
  const hex = bytesToHex(new Uint8Array(digest))
  return {
    short: hex.slice(0, 4),
    full: hex.slice(0, 32).match(/.{2}/g).join(':')
  }
}

async function generateKeyMaterial () {
  try {
    const keyPair = await globalThis.crypto.subtle.generateKey(
      { name: 'Ed25519' },
      true,
      ['sign', 'verify']
    )
    const [spki, pkcs8] = await Promise.all([
      globalThis.crypto.subtle.exportKey('spki', keyPair.publicKey),
      globalThis.crypto.subtle.exportKey('pkcs8', keyPair.privateKey)
    ])
    return {
      alg: 'Ed25519',
      keyPair,
      spkiBytes: new Uint8Array(spki),
      pkcs8Bytes: new Uint8Array(pkcs8)
    }
  } catch {
    const keyPair = await globalThis.crypto.subtle.generateKey(
      { name: 'ECDSA', namedCurve: 'P-256' },
      true,
      ['sign', 'verify']
    )
    const [spki, pkcs8] = await Promise.all([
      globalThis.crypto.subtle.exportKey('spki', keyPair.publicKey),
      globalThis.crypto.subtle.exportKey('pkcs8', keyPair.privateKey)
    ])
    return {
      alg: 'ECDSA-P256',
      keyPair,
      spkiBytes: new Uint8Array(spki),
      pkcs8Bytes: new Uint8Array(pkcs8)
    }
  }
}

async function importStoredKeys (alg, spkiB64, pkcs8B64) {
  const spkiBytes = base64ToBytes(spkiB64)
  const pkcs8Bytes = base64ToBytes(pkcs8B64)
  const algorithm = alg === 'Ed25519'
    ? { name: 'Ed25519' }
    : { name: 'ECDSA', namedCurve: 'P-256' }

  const [publicKey, privateKey] = await Promise.all([
    globalThis.crypto.subtle.importKey('spki', spkiBytes, algorithm, true, ['verify']),
    globalThis.crypto.subtle.importKey('pkcs8', pkcs8Bytes, algorithm, true, ['sign'])
  ])

  return { publicKey, privateKey, spkiBytes }
}

export async function loadOrCreateIdentity () {
  try {
    if (typeof localStorage !== 'undefined') {
      const raw = localStorage.getItem(IDENTITY_STORAGE_KEY)
      if (raw) {
        const parsed = JSON.parse(raw)
        if (parsed && parsed.spki && parsed.pkcs8 && parsed.alg) {
          const { publicKey, privateKey, spkiBytes } = await importStoredKeys(
            parsed.alg,
            parsed.spki,
            parsed.pkcs8
          )
          const fp = await computeKeyFingerprints(spkiBytes)
          const rawEd = extractEd25519RawFromSpki(spkiBytes)
          return {
            nick: (parsed.nick || randomDefaultNick()).replace(/^[@~]+/, '') || 'anon',
            alg: parsed.alg,
            pubkey: parsed.spki,
            sessionPubkeyHex: rawEd ? bytesToHex(rawEd) : null,
            fingerprint: fp.short,
            fullFingerprint: fp.full,
            publicKey,
            privateKey
          }
        }
      }
    }
  } catch {
    // Regenerate corrupted or incompatible stored keypair
  }

  return rotateIdentity()
}

export async function rotateIdentity (preserveNick) {
  const material = await generateKeyMaterial()
  const fp = await computeKeyFingerprints(material.spkiBytes)
  const rawEd = extractEd25519RawFromSpki(material.spkiBytes)
  const nick = (preserveNick || randomDefaultNick()).replace(/^[@~]+/, '') || 'anon'
  const spkiB64 = bytesToBase64(material.spkiBytes)
  const pkcs8B64 = bytesToBase64(material.pkcs8Bytes)

  const record = {
    nick,
    alg: material.alg,
    spki: spkiB64,
    pkcs8: pkcs8B64,
    createdAt: Date.now()
  }

  try {
    if (typeof localStorage !== 'undefined') {
      localStorage.setItem(IDENTITY_STORAGE_KEY, JSON.stringify(record))
      localStorage.removeItem(DELEGATION_STORAGE_KEY)
    }
  } catch {
    // Ignore storage quota or private mode
  }

  return {
    nick,
    alg: material.alg,
    pubkey: spkiB64,
    sessionPubkeyHex: rawEd ? bytesToHex(rawEd) : null,
    fingerprint: fp.short,
    fullFingerprint: fp.full,
    publicKey: material.keyPair.publicKey,
    privateKey: material.keyPair.privateKey
  }
}

export function persistIdentityNick (nick) {
  try {
    if (typeof localStorage === 'undefined') return
    const raw = localStorage.getItem(IDENTITY_STORAGE_KEY)
    if (!raw) return
    const parsed = JSON.parse(raw)
    parsed.nick = nick
    localStorage.setItem(IDENTITY_STORAGE_KEY, JSON.stringify(parsed))
  } catch {
    // Ignore storage error
  }
}

export function loadStoredDelegation (identity) {
  if (!identity || !identity.sessionPubkeyHex) return null
  try {
    if (typeof localStorage === 'undefined') return null
    const raw = localStorage.getItem(DELEGATION_STORAGE_KEY)
    if (!raw) return null
    const parsed = JSON.parse(raw)
    if (!parsed || !parsed.ghUser || !parsed.challenge || !parsed.sshsig) return null

    const challengeInfo = parseDelegationChallenge(parsed.challenge)
    if (!challengeInfo) {
      localStorage.removeItem(DELEGATION_STORAGE_KEY)
      return null
    }
    const nowSec = Math.floor(Date.now() / 1000)
    if (
      challengeInfo.sessionPubkeyHex !== identity.sessionPubkeyHex ||
      challengeInfo.ghUser !== parsed.ghUser.toLowerCase() ||
      nowSec > challengeInfo.exp
    ) {
      localStorage.removeItem(DELEGATION_STORAGE_KEY)
      return null
    }
    return {
      ghUser: challengeInfo.ghUser,
      challenge: parsed.challenge,
      sshsig: parsed.sshsig,
      sshKeyFingerprint: parsed.sshKeyFingerprint || '',
      keyType: parsed.keyType || '',
      exp: challengeInfo.exp
    }
  } catch {
    return null
  }
}

export function saveStoredDelegation (delegation) {
  try {
    if (typeof localStorage !== 'undefined') {
      localStorage.setItem(DELEGATION_STORAGE_KEY, JSON.stringify(delegation))
    }
  } catch {
    // Ignore storage error
  }
}

export function clearStoredDelegation () {
  try {
    if (typeof localStorage !== 'undefined') {
      localStorage.removeItem(DELEGATION_STORAGE_KEY)
    }
  } catch {
    // Ignore storage error
  }
}

function getOrCreateSessionPeerId (fingerprint, forceRotate = false) {
  try {
    if (!forceRotate && typeof sessionStorage !== 'undefined') {
      const existing = sessionStorage.getItem(SESSION_PEER_ID_KEY)
      if (existing && /^[a-zA-Z0-9_-]{8,48}$/.test(existing)) {
        return existing
      }
    }
    const created = `p_${fingerprint}_${randomHex(6)}`
    if (typeof sessionStorage !== 'undefined') {
      sessionStorage.setItem(SESSION_PEER_ID_KEY, created)
    }
    return created
  } catch {
    return `p_${fingerprint}_${randomHex(6)}`
  }
}

function canonicalEnvelopeBytes (envelope) {
  const payload = JSON.stringify([
    envelope.id || '',
    envelope.kind || '',
    envelope.room || '',
    envelope.from || '',
    envelope.nick || '',
    envelope.fingerprint || '',
    envelope.ts || 0,
    envelope.body || '',
    envelope.meta || null
  ])
  return textEncoder.encode(payload)
}

export async function signEnvelope (identity, envelope) {
  const normalizedBody = typeof envelope.body === 'string'
    ? envelope.body.slice(0, MAX_ENVELOPE_BODY_CHARS)
    : ''
  const cleanEnvelope = {
    ...envelope,
    body: normalizedBody
  }
  const data = canonicalEnvelopeBytes(cleanEnvelope)
  const signParams = identity.alg === 'Ed25519'
    ? { name: 'Ed25519' }
    : { name: 'ECDSA', hash: 'SHA-256' }
  const sigBuf = await globalThis.crypto.subtle.sign(signParams, identity.privateKey, data)
  return {
    ...cleanEnvelope,
    alg: identity.alg,
    pubkey: identity.pubkey,
    sig: bytesToBase64(new Uint8Array(sigBuf))
  }
}

export async function verifyEnvelope (envelope) {
  if (!envelope || !envelope.pubkey || !envelope.sig || !envelope.alg) {
    return false
  }
  if (typeof envelope.body === 'string' && envelope.body.length > MAX_ENVELOPE_BODY_CHARS) {
    return false
  }
  try {
    const spkiBytes = base64ToBytes(envelope.pubkey)
    const fp = await computeKeyFingerprints(spkiBytes)
    if (fp.short !== envelope.fingerprint) {
      return false
    }
    const importAlg = envelope.alg === 'Ed25519'
      ? { name: 'Ed25519' }
      : { name: 'ECDSA', namedCurve: 'P-256' }
    const verifyAlg = envelope.alg === 'Ed25519'
      ? { name: 'Ed25519' }
      : { name: 'ECDSA', hash: 'SHA-256' }
    const publicKey = await globalThis.crypto.subtle.importKey('spki', spkiBytes, importAlg, false, ['verify'])
    const sigBytes = base64ToBytes(envelope.sig)
    const data = canonicalEnvelopeBytes(envelope)
    return await globalThis.crypto.subtle.verify(verifyAlg, publicKey, sigBytes, data)
  } catch {
    return false
  }
}

function canonicalPresenceBytes (payload) {
  return textEncoder.encode(JSON.stringify([
    payload.type || '',
    payload.room || '',
    payload.peerId || '',
    payload.nostrPubkey || '',
    payload.nick || '',
    payload.fingerprint || '',
    payload.ts || 0,
    payload.claim || null
  ]))
}

export async function signPresencePayload (identity, payload) {
  const data = canonicalPresenceBytes(payload)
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

export async function verifyPresencePayload (payload) {
  if (!payload || !payload.pubkey || !payload.sig || !payload.alg) {
    return false
  }
  try {
    const spkiBytes = base64ToBytes(payload.pubkey)
    const fp = await computeKeyFingerprints(spkiBytes)
    if (payload.fingerprint && fp.short !== payload.fingerprint) {
      return false
    }
    const importAlg = payload.alg === 'Ed25519'
      ? { name: 'Ed25519' }
      : { name: 'ECDSA', namedCurve: 'P-256' }
    const verifyAlg = payload.alg === 'Ed25519'
      ? { name: 'Ed25519' }
      : { name: 'ECDSA', hash: 'SHA-256' }
    const publicKey = await globalThis.crypto.subtle.importKey('spki', spkiBytes, importAlg, false, ['verify'])
    const sigBytes = base64ToBytes(payload.sig)
    const data = canonicalPresenceBytes(payload)
    return await globalThis.crypto.subtle.verify(verifyAlg, publicKey, sigBytes, data)
  } catch {
    return false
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
  nowMs = Date.now()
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
  if (typeof proof.ts !== 'number' || Math.abs(nowMs - proof.ts) > DTLS_PROOF_MAX_AGE_MS) {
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

export function packFileChunk (transferIdHex, chunkIndex, totalChunks, sliceBytes) {
  const idBytes = hexToBytes(transferIdHex.padEnd(32, '0').slice(0, 32))
  const packet = new Uint8Array(24 + sliceBytes.byteLength)
  packet.set(idBytes, 0)
  const view = new DataView(packet.buffer)
  view.setUint32(16, chunkIndex, false)
  view.setUint32(20, totalChunks, false)
  packet.set(sliceBytes, 24)
  return packet.buffer
}

export function unpackFileChunk (arrayBuffer) {
  if (!(arrayBuffer instanceof ArrayBuffer) || arrayBuffer.byteLength < 24) return null
  const bytes = new Uint8Array(arrayBuffer)
  const view = new DataView(arrayBuffer)
  const transferId = bytesToHex(bytes.subarray(0, 16))
  const chunkIndex = view.getUint32(16, false)
  const totalChunks = view.getUint32(20, false)
  const payload = bytes.subarray(24)
  return { transferId, chunkIndex, totalChunks, payload }
}

function waitForBufferLow (channel) {
  return new Promise((resolve, reject) => {
    if (channel.readyState !== 'open') {
      reject(new Error('DataChannel closed during transfer'))
      return
    }
    if (channel.bufferedAmount <= BUFFER_LOW_THRESHOLD) {
      resolve()
      return
    }
    const onLow = () => {
      cleanup()
      resolve()
    }
    const onClose = () => {
      cleanup()
      reject(new Error('DataChannel closed while draining buffer'))
    }
    const cleanup = () => {
      channel.removeEventListener('bufferedamountlow', onLow)
      channel.removeEventListener('close', onClose)
      channel.removeEventListener('error', onClose)
    }
    channel.addEventListener('bufferedamountlow', onLow)
    channel.addEventListener('close', onClose)
    channel.addEventListener('error', onClose)
  })
}

export class PeerMesh extends EventTarget {
  constructor (identity, options = {}) {
    super()
    this.identity = identity
    this.delegation = loadStoredDelegation(identity)
    this.localPeerId = options.peerId || getOrCreateSessionPeerId(identity.fingerprint)
    this.signaling = options.signaling || new NostrSignalingPool()
    this.rtcFactory = options.rtcFactory || ((cfg) => new RTCPeerConnection(cfg))
    this.fetchImpl = options.fetchImpl || (typeof globalThis.fetch === 'function' ? globalThis.fetch.bind(globalThis) : null)
    this.iceServersOverride = options.iceServers !== undefined ? options.iceServers : null
    this.iceEndpoint = this.#resolveInitialIceEndpoint(options)
    this.iceFetchTimeoutMs = options.iceFetchTimeoutMs ?? DEFAULT_ICE_FETCH_TIMEOUT_MS
    this.activeIceServers = resolveIceServers(this.iceServersOverride)
    this._iceRefreshInFlight = null
    this._iceRefreshTimer = null
    this._lastIceRefreshAt = 0
    this.fileInactivityTimeoutMs = options.fileInactivityTimeoutMs ?? FILE_TRANSFER_INACTIVITY_MS
    this.iceDisconnectedTimeoutMs = options.iceDisconnectedTimeoutMs ?? ICE_DISCONNECTED_RECOVERY_MS
    this.offerTimeoutMs = options.offerTimeoutMs ?? DEFAULT_OFFER_TIMEOUT_MS
    this.relayOpenDebounceMs = options.relayOpenDebounceMs ?? RELAY_OPEN_DEBOUNCE_MS
    this.wsState = 'disconnected'
    this.destroyed = false
    this.tabInstanceId = randomHex(6)

    /** @type {Set<string>} */
    this.joinedRooms = new Set()
    /** @type {Map<string, Map<string, object>>} */
    this.roomPeers = new Map()
    /** @type {Array<{ room: string, count: number, isDefault: boolean }>} */
    this.availableRooms = [
      { room: '#lobby', count: 0, isDefault: true },
      { room: '#general', count: 0, isDefault: true },
      { room: '#webrtc', count: 0, isDefault: true }
    ]

    /** @type {Map<string, object>} */
    this.peers = new Map()
    /** @type {Map<string, Promise<void>>} */
    this.signalQueues = new Map()
    /** @type {Set<string>} */
    this.seenSignalMsgIds = new Set()
    /** @type {Map<string, number>} */
    this.lastPresenceTsByPeerId = new Map()
    /** @type {Map<string, object>} */
    this.verifiedClaimsByPeerId = new Map()
    /** @type {Map<string, object>} */
    this.verifiedClaimsByPubkey = new Map()
    /** @type {Map<string, string>} */
    this.claimCheckInFlight = new Map()
    /** @type {Map<string, Set<string>>} */
    this.knownEnvelopeIdsByRoom = new Map()
    /** @type {Map<string, object>} */
    this.incomingFiles = new Map()
    /** @type {Array<object>} */
    this.wireLog = []

    /** @type {Set<string>} */
    this._pendingOpenRelayUrls = new Set()
    this._relayOpenAnnounceTimer = null

    this.totals = {
      chatTxBytes: 0,
      chatRxBytes: 0,
      telemetryTxBytes: 0,
      telemetryRxBytes: 0
    }

    this.#setupTabCollisionGuard()
    this.#bindSignalingEvents()
    this.#bindNetworkEvents()

    this.pingTimer = options.pingIntervalMs === 0
      ? null
      : setInterval(() => this.#sendLatencyPings(), options.pingIntervalMs ?? PING_INTERVAL_MS)
    this.statsTimer = options.statsIntervalMs === 0
      ? null
      : setInterval(() => this.#pollRtcStats(), options.statsIntervalMs ?? STATS_INTERVAL_MS)
    this.presenceTimer = options.presenceIntervalMs === 0
      ? null
      : setInterval(() => this.#heartbeatPresenceAndPrune(), options.presenceIntervalMs ?? PRESENCE_HEARTBEAT_MS)
    this.pingTimer?.unref?.()
    this.statsTimer?.unref?.()
    this.presenceTimer?.unref?.()
  }

  emit (name, detail) {
    this.dispatchEvent(new CustomEvent(name, { detail }))
  }

  logWire (category, summary, details = {}) {
    const entry = {
      id: `${Date.now()}-${Math.random().toString(16).slice(2, 6)}`,
      ts: Date.now(),
      category,
      summary,
      ...details
    }
    this.wireLog.push(entry)
    if (this.wireLog.length > 250) {
      this.wireLog.shift()
    }
    this.emit('wire-event', entry)
  }

  #resolveInitialIceEndpoint (options = {}) {
    if (options.iceEndpoint !== undefined) {
      return options.iceEndpoint || null
    }
    if (options.iceServers !== undefined) {
      return null
    }
    if (typeof window !== 'undefined' && !options.rtcFactory) {
      try {
        const saved = typeof localStorage !== 'undefined'
          ? localStorage.getItem(ICE_ENDPOINT_STORAGE_KEY)
          : null
        if (saved && /^https?:\/\/[^\s]+$/i.test(saved.trim())) {
          return saved.trim()
        }
      } catch {}
      return DEFAULT_ICE_ENDPOINT
    }
    return null
  }

  #getCurrentIceServers () {
    return cloneIceServerList(this.activeIceServers)
  }

  async refreshIceServers ({ force = false, reason = 'refresh' } = {}) {
    if (this.destroyed || !this.iceEndpoint || !this.fetchImpl) {
      return this.#getCurrentIceServers()
    }
    if (!force && this._iceRefreshInFlight) {
      return this._iceRefreshInFlight
    }
    const now = Date.now()
    if (!force && this._lastIceRefreshAt > 0 && now - this._lastIceRefreshAt < 15000) {
      return this.#getCurrentIceServers()
    }

    const task = (async () => {
      const result = await fetchRemoteIceServers(this.iceEndpoint, {
        fetchImpl: this.fetchImpl,
        timeoutMs: this.iceFetchTimeoutMs
      })
      if (this.destroyed || !result) {
        return this.#getCurrentIceServers()
      }

      const prevJson = JSON.stringify(this.activeIceServers)
      const nextJson = JSON.stringify(result.iceServers)
      const configChanged = prevJson !== nextJson
      const hadTurnBefore = hasTurnIceServer(this.activeIceServers)

      this.activeIceServers = result.iceServers
      this._lastIceRefreshAt = Date.now()

      if (this._iceRefreshTimer) {
        clearTimeout(this._iceRefreshTimer)
        this._iceRefreshTimer = null
      }
      const refreshMs = Math.max(MIN_ICE_REFRESH_MS, Math.floor(result.ttlSeconds * 800))
      this._iceRefreshTimer = setTimeout(() => {
        this._iceRefreshTimer = null
        this.refreshIceServers({ force: true, reason: 'ttl-renewal' }).catch(() => {})
      }, refreshMs)
      this._iceRefreshTimer?.unref?.()

      this.logWire(
        'ICE',
        `ICE servers loaded (${result.relayAvailable ? 'STUN + TURN relay' : 'STUN-only'}) via ${this.iceEndpoint} (${reason})`,
        { relayAvailable: result.relayAvailable, reason }
      )

      if (configChanged) {
        for (const peer of this.peers.values()) {
          let applied = false
          if (typeof peer.pc?.setConfiguration === 'function') {
            try {
              peer.pc.setConfiguration({ iceServers: this.#getCurrentIceServers() })
              applied = true
              peer.needsPcRecreateForIceConfig = false
            } catch {
              peer.needsPcRecreateForIceConfig = true
            }
          } else {
            peer.needsPcRecreateForIceConfig = true
          }

          const iceState = peer.pc?.iceConnectionState
          const channelOpen = peer.chatChannel?.readyState === 'open'
          const upgradedToTurnWhileConnecting = !hadTurnBefore && result.relayAvailable && !channelOpen
          if (upgradedToTurnWhileConnecting) {
            peer.needsPcRecreateForIceConfig = true
          }
          if (
            upgradedToTurnWhileConnecting ||
            iceState === 'disconnected' ||
            iceState === 'failed' ||
            (!applied && peer.pendingIceRestart)
          ) {
            this.#triggerOrQueueIceRestart(peer, 'ice-config-updated')
          }
        }
      }

      return this.#getCurrentIceServers()
    })()

    this._iceRefreshInFlight = task
    try {
      return await task
    } finally {
      if (this._iceRefreshInFlight === task) {
        this._iceRefreshInFlight = null
      }
    }
  }

  #hasOpenSignalingRelay () {
    if (typeof this.signaling.hasVerifiedOpenRelay === 'function') {
      return this.signaling.hasVerifiedOpenRelay()
    }
    if (typeof this.signaling.hasOpenRelay === 'function') {
      return this.signaling.hasOpenRelay()
    }
    return this.signaling.getAggregateState?.() === 'connected'
  }

  #rememberSignalMsgId (peerId, msgId) {
    if (typeof peerId !== 'string' || !peerId || typeof msgId !== 'string' || !msgId) {
      return true
    }
    const key = `${peerId}:${msgId}`
    if (this.seenSignalMsgIds.has(key)) {
      return false
    }
    this.seenSignalMsgIds.add(key)
    if (this.seenSignalMsgIds.size > MAX_SEEN_SIGNAL_MSG_IDS) {
      const oldest = this.seenSignalMsgIds.values().next().value
      if (oldest) this.seenSignalMsgIds.delete(oldest)
    }
    return true
  }

  #checkAndRecordPresenceTs (peerId, ts) {
    if (typeof ts !== 'number' || !Number.isFinite(ts)) {
      return true
    }
    const prev = this.lastPresenceTsByPeerId.get(peerId)
    if (prev !== undefined && ts < prev) {
      return false
    }
    this.lastPresenceTsByPeerId.delete(peerId)
    this.lastPresenceTsByPeerId.set(peerId, ts)
    if (this.lastPresenceTsByPeerId.size > MAX_PRESENCE_TS_TRACKED) {
      const oldestKey = this.lastPresenceTsByPeerId.keys().next().value
      if (oldestKey) this.lastPresenceTsByPeerId.delete(oldestKey)
    }
    return true
  }

  #rememberKnownEnvelopeId (room, envId) {
    if (!this.knownEnvelopeIdsByRoom.has(room)) {
      this.knownEnvelopeIdsByRoom.set(room, new Set())
    }
    const set = this.knownEnvelopeIdsByRoom.get(room)
    if (set.has(envId)) return false
    set.add(envId)
    while (set.size > MAX_KNOWN_ENVELOPE_IDS_PER_ROOM) {
      const oldest = set.values().next().value
      if (!oldest) break
      set.delete(oldest)
    }
    return true
  }

  #getCachedPubkeyClaim (pubkeyB64) {
    const val = this.verifiedClaimsByPubkey.get(pubkeyB64)
    if (!val) return null
    this.verifiedClaimsByPubkey.delete(pubkeyB64)
    this.verifiedClaimsByPubkey.set(pubkeyB64, val)
    return val
  }

  #setCachedPubkeyClaim (pubkeyB64, claim) {
    if (!pubkeyB64) return
    if (this.verifiedClaimsByPubkey.has(pubkeyB64)) {
      this.verifiedClaimsByPubkey.delete(pubkeyB64)
    }
    this.verifiedClaimsByPubkey.set(pubkeyB64, claim)
    while (this.verifiedClaimsByPubkey.size > MAX_VERIFIED_CLAIMS_CACHE) {
      const oldestKey = this.verifiedClaimsByPubkey.keys().next().value
      if (!oldestKey) break
      this.verifiedClaimsByPubkey.delete(oldestKey)
    }
  }

  #enqueuePeerTask (remotePeerId, taskFn) {
    const prev = this.signalQueues.get(remotePeerId) || Promise.resolve()
    const next = prev
      .then(() => {
        if (this.destroyed) return
        return taskFn()
      })
      .catch(() => {})
      .finally(() => {
        if (this.signalQueues.get(remotePeerId) === next) {
          this.signalQueues.delete(remotePeerId)
        }
      })
    this.signalQueues.set(remotePeerId, next)
    return next
  }

  #setupTabCollisionGuard () {
    if (typeof BroadcastChannel === 'undefined') return
    try {
      const bc = new BroadcastChannel('chat.codin.gg:tab-isolation:v1')
      this.tabChannel = bc
      bc.addEventListener('message', (ev) => {
        const data = ev.data
        if (!data || data.instanceId === this.tabInstanceId) return
        if (data.type === 'probe' && data.peerId === this.localPeerId) {
          bc.postMessage({
            type: 'collision',
            peerId: this.localPeerId,
            instanceId: this.tabInstanceId,
            targetInstanceId: data.instanceId
          })
        } else if (data.type === 'collision' && data.targetInstanceId === this.tabInstanceId) {
          this.localPeerId = getOrCreateSessionPeerId(this.identity.fingerprint, true)
          this.signaling.rotateSessionKeys()
          this.logWire('SYS', `Isolated duplicated tab -> rotated session peerId ${this.localPeerId}`, {})
          for (const room of this.joinedRooms) {
            this.#announcePresence(room).catch(() => {})
          }
          this.emit('identity-changed', { delegation: this.delegation })
        }
      })
      bc.postMessage({
        type: 'probe',
        peerId: this.localPeerId,
        instanceId: this.tabInstanceId
      })
    } catch {
      // Ignore BroadcastChannel unavailability
    }
  }

  #bindNetworkEvents () {
    if (typeof window !== 'undefined' && typeof window.addEventListener === 'function') {
      this._onPageHide = () => {
        for (const room of this.joinedRooms) {
          this.#sendLeaveSignal(room).catch(() => {})
        }
      }
      this._onWindowOnline = () => {
        if (this.destroyed) return
        this.#handleNetworkInterfaceChange('online')
      }
      this._onWindowOffline = () => {
        if (this.destroyed) return
        this.logWire('SYS', 'Browser network offline; pausing ICE restarts until relay reconnects', {})
      }
      window.addEventListener('pagehide', this._onPageHide)
      window.addEventListener('online', this._onWindowOnline)
      window.addEventListener('offline', this._onWindowOffline)
    }

    const netConn = typeof navigator !== 'undefined' ? navigator.connection : null
    if (netConn && typeof netConn.addEventListener === 'function') {
      this._netConn = netConn
      this._onNetConnChange = () => {
        if (this.destroyed) return
        if (typeof navigator !== 'undefined' && navigator.onLine === false) return
        this.#handleNetworkInterfaceChange('connection-change')
      }
      netConn.addEventListener('change', this._onNetConnChange)
    }
  }

  #handleNetworkInterfaceChange (reason) {
    this.logWire('ICE', `Network interface switch (${reason}) -> refreshing TURN/ICE & checking relays`, { reason })
    this.signaling.forceHealthCheckAndReconnect?.(reason)
    this.refreshIceServers({ force: true, reason }).catch(() => {})

    for (const peer of this.peers.values()) {
      peer.pendingIceRestart = true
      this.#triggerOrQueueIceRestart(peer, reason)
    }
  }

  #bindSignalingEvents () {
    this.signaling.addEventListener('state', ({ detail }) => {
      this.wsState = detail.state
      this.emit('ws-state', { state: detail.state, relays: detail.relays })
    })

    this.signaling.addEventListener('relays-changed', ({ detail }) => {
      this.emit('relays-changed', { relays: detail.relays })
    })

    this.signaling.addEventListener('relay-open', ({ detail }) => {
      if (this.destroyed) return
      if (detail?.url) {
        this._pendingOpenRelayUrls.add(detail.url)
      }
      this.#flushPendingIceRestarts()
      this.#scheduleDebouncedRelayOpenPresence()
    })

    this.signaling.addEventListener('relay-healthy', () => {
      if (this.destroyed) return
      this.#flushPendingIceRestarts()
    })

    this.signaling.addEventListener('wire', ({ detail }) => {
      this.logWire(detail.category || 'NOSTR', detail.summary || '', detail)
    })

    this.signaling.addEventListener('signal', ({ detail }) => {
      this.#handleNostrSignal(detail).catch(() => {})
    })
  }

  #scheduleDebouncedRelayOpenPresence () {
    if (this._relayOpenAnnounceTimer) return
    this._relayOpenAnnounceTimer = setTimeout(() => {
      this._relayOpenAnnounceTimer = null
      if (this.destroyed) return
      const targetUrls = [...this._pendingOpenRelayUrls]
      this._pendingOpenRelayUrls.clear()
      for (const room of this.joinedRooms) {
        this.#announcePresence(room, {
          targetRelayUrls: targetUrls.length > 0 ? targetUrls : null,
          onlyReplaceable: true
        }).catch(() => {})
      }
    }, this.relayOpenDebounceMs)
    this._relayOpenAnnounceTimer?.unref?.()
  }

  #flushPendingIceRestarts () {
    if (!this.#hasOpenSignalingRelay()) return
    for (const peer of this.peers.values()) {
      if (peer.pendingIceRestart) {
        this.#triggerOrQueueIceRestart(peer, 'relay-reconnected')
      }
    }
  }

  getRelaySnapshots () {
    return this.signaling.getRelaySnapshots()
  }

  setRelayEnabled (url, enabled) {
    this.signaling.setRelayEnabled(url, enabled)
  }

  addCustomRelay (url) {
    return this.signaling.addCustomRelay(url)
  }

  getLocalDisplayHandle () {
    if (this.delegation && this.delegation.ghUser) {
      return `@${this.delegation.ghUser}`
    }
    return `~${this.identity.nick}#${this.identity.fingerprint}`
  }

  getPeerDisplayHandle (peerId, fallbackNick = 'anon', fallbackFp = '0000') {
    const conn = this.peers.get(peerId)
    const claim = this.verifiedClaimsByPeerId.get(peerId)
    if (claim && claim.ghUser && (!conn || conn.dtlsStatus !== 'mismatch')) {
      return `@${claim.ghUser}`
    }
    const nick = conn?.nick || fallbackNick
    const fp = conn?.fingerprint || fallbackFp
    return `~${nick}#${fp}`
  }

  connect () {
    if (this.destroyed) return
    this.refreshIceServers({ reason: 'connect' }).catch(() => {})
    this.signaling.connect()
  }

  #buildClaimBundle () {
    if (!this.delegation) return null
    return {
      ghUser: this.delegation.ghUser,
      challenge: this.delegation.challenge,
      sshsig: this.delegation.sshsig
    }
  }

  async #sendLeaveSignal (room) {
    const signedLeave = await signPresencePayload(this.identity, {
      msgId: randomHex(8),
      type: 'leave',
      room,
      peerId: this.localPeerId,
      nostrPubkey: this.signaling.pubkey,
      nick: this.identity.nick,
      fingerprint: this.identity.fingerprint,
      claim: null,
      ts: Date.now()
    })
    await this.signaling.publishRoomEphemeral(room, signedLeave)
  }

  async #announcePresence (room, options = {}) {
    if (this.destroyed || !this.joinedRooms.has(room)) return
    const replyUnicastPubkey = typeof options === 'string'
      ? options
      : (options?.replyUnicastPubkey || null)

    const signedPayload = await signPresencePayload(this.identity, {
      msgId: randomHex(8),
      type: 'announce',
      room,
      peerId: this.localPeerId,
      nostrPubkey: this.signaling.pubkey,
      nick: this.identity.nick,
      fingerprint: this.identity.fingerprint,
      claim: this.#buildClaimBundle(),
      ts: Date.now()
    })

    if (replyUnicastPubkey) {
      await this.signaling.publishRoomEphemeral(room, signedPayload, replyUnicastPubkey)
    } else {
      await this.signaling.publishRoomPresence(room, this.localPeerId, signedPayload, {
        targetRelayUrls: options?.targetRelayUrls || null,
        onlyReplaceable: Boolean(options?.onlyReplaceable)
      })
    }
  }

  async #heartbeatPresenceAndPrune () {
    if (this.destroyed) return
    const now = Date.now()
    let prunedAny = false

    this.#pruneExpiredIncomingTransfers(now)

    for (const [room, members] of this.roomPeers.entries()) {
      for (const [peerId, meta] of [...members.entries()]) {
        if (peerId === this.localPeerId) continue
        const conn = this.peers.get(peerId)
        const channelOpen = conn?.chatChannel?.readyState === 'open'
        if (!channelOpen && now - (meta.lastSeen || 0) > PEER_STALE_TTL_MS) {
          members.delete(peerId)
          prunedAny = true
          this.emit('room-presence', { room, action: 'leave', peer: meta })
        }
      }
    }

    if (prunedAny) {
      this.#reconcilePeers()
      this.#refreshRoomCounts()
      this.emit('peers-changed', {})
    }

    for (const room of this.joinedRooms) {
      this.#announcePresence(room).catch(() => {})
    }
  }

  #evictStalePeersForPubkey (pubkeyB64, activePeerId) {
    if (!pubkeyB64 || !activePeerId) return false
    const staleIds = new Set()

    for (const members of this.roomPeers.values()) {
      for (const [candidateId, meta] of members.entries()) {
        if (candidateId === activePeerId || candidateId === this.localPeerId) continue
        if (meta.pubkey === pubkeyB64) {
          staleIds.add(candidateId)
        }
      }
    }
    for (const [candidateId, conn] of this.peers.entries()) {
      if (candidateId === activePeerId || candidateId === this.localPeerId) continue
      if (conn.pubkey === pubkeyB64) {
        staleIds.add(candidateId)
      }
    }

    let evictedAny = false
    for (const staleId of staleIds) {
      const oldConn = this.peers.get(staleId)
      const iceState = oldConn?.pc?.iceConnectionState
      const connState = oldConn?.pc?.connectionState
      const isActivelyHealthy = Boolean(
        oldConn &&
        oldConn.chatChannel?.readyState === 'open' &&
        iceState !== 'disconnected' &&
        iceState !== 'failed' &&
        iceState !== 'closed' &&
        connState !== 'disconnected' &&
        connState !== 'failed' &&
        connState !== 'closed'
      )
      if (isActivelyHealthy) continue

      for (const [room, members] of this.roomPeers.entries()) {
        if (members.has(staleId)) {
          const oldMeta = members.get(staleId)
          members.delete(staleId)
          this.emit('room-presence', { room, action: 'leave', peer: oldMeta })
          evictedAny = true
        }
      }
      if (this.peers.has(staleId)) {
        this.#destroyPeer(staleId)
        evictedAny = true
      }
      this.lastPresenceTsByPeerId.delete(staleId)
    }

    if (evictedAny) {
      this.#refreshRoomCounts()
      this.emit('peers-changed', { peerId: activePeerId })
    }
    return evictedAny
  }

  #refreshRoomCounts () {
    const defaults = ['#lobby', '#general', '#webrtc']
    const summaryMap = new Map()
    for (const r of defaults) {
      const remoteCount = this.roomPeers.get(r)?.size || 0
      const selfIn = this.joinedRooms.has(r) ? 1 : 0
      summaryMap.set(r, { room: r, count: remoteCount + selfIn, isDefault: true })
    }
    for (const r of this.joinedRooms) {
      if (!summaryMap.has(r)) {
        const remoteCount = this.roomPeers.get(r)?.size || 0
        summaryMap.set(r, { room: r, count: remoteCount + 1, isDefault: false })
      }
    }
    this.availableRooms = [...summaryMap.values()]
    this.emit('rooms-changed', { rooms: this.availableRooms })
  }

  async loadCachedRoomHistory (room) {
    const cached = await loadRoomEnvelopes(room)
    const verifiedItems = []

    for (const env of cached) {
      const valid = await verifyEnvelope(env)
      if (!valid) continue
      this.#rememberKnownEnvelopeId(room, env.id)
      let ghUser = null
      if (env.meta?.claim) {
        const claimCheck = await this.#verifyPubkeyClaim(env.pubkey, env.meta.claim)
        if (claimCheck) ghUser = claimCheck.ghUser
      }
      verifiedItems.push({
        id: env.id,
        kind: env.kind,
        room: env.room || room,
        from: env.from,
        nick: env.nick,
        fingerprint: env.fingerprint,
        ghUser,
        ts: env.ts,
        body: env.body,
        verified: true,
        isSelf: env.pubkey === this.identity.pubkey
      })
    }
    return verifiedItems
  }

  async clearCachedRoomHistory (room) {
    this.knownEnvelopeIdsByRoom.get(room)?.clear()
    await clearRoomEnvelopes(room)
  }

  joinRoom (rawRoom) {
    const room = rawRoom.startsWith('#') ? rawRoom.toLowerCase() : `#${rawRoom.toLowerCase()}`
    const alreadyJoined = this.joinedRooms.has(room)
    this.joinedRooms.add(room)
    if (!this.roomPeers.has(room)) {
      this.roomPeers.set(room, new Map())
    }
    if (!this.knownEnvelopeIdsByRoom.has(room)) {
      this.knownEnvelopeIdsByRoom.set(room, new Set())
    }

    this.signaling.subscribeRoom(room)
    this.#refreshRoomCounts()

    if (!alreadyJoined) {
      this.#announcePresence(room).catch(() => {})
      for (const peer of this.peers.values()) {
        if (peer.chatChannel?.readyState === 'open' && this.roomPeers.get(room)?.has(peer.peerId)) {
          this.#initiateGossipForRoom(peer, room).catch(() => {})
        }
      }
    }
    return room
  }

  leaveRoom (room) {
    if (!this.joinedRooms.has(room)) return
    this.joinedRooms.delete(room)
    this.roomPeers.delete(room)
    this.#sendLeaveSignal(room).catch(() => {})
    this.signaling.unsubscribeRoom(room)
    this.#reconcilePeers()
    this.#refreshRoomCounts()
    this.emit('peers-changed', { room })
  }

  async updateNick (nextNick) {
    const cleaned = nextNick.replace(/^[@~]+/, '').trim().slice(0, 24) || 'anon'
    this.identity.nick = cleaned
    persistIdentityNick(cleaned)

    for (const room of this.joinedRooms) {
      this.#announcePresence(room).catch(() => {})
    }

    const envelope = await signEnvelope(this.identity, {
      id: randomHex(8),
      kind: 'nick',
      room: '',
      from: this.localPeerId,
      nick: this.identity.nick,
      fingerprint: this.identity.fingerprint,
      ts: Date.now(),
      body: cleaned
    })

    for (const peer of this.peers.values()) {
      this.#sendChatEnvelope(peer, envelope)
    }
  }

  async claimGitHubHandle ({ ghUser, challenge, sshsig }) {
    if (!this.identity.sessionPubkeyHex) {
      throw new Error('Current browser session does not have an Ed25519 keypair')
    }

    const localVerify = await verifyGitHubDelegation({
      ghUser,
      challenge,
      sshsig,
      expectedSessionPubkeyHex: this.identity.sessionPubkeyHex
    })
    if (!localVerify.valid) {
      throw new Error(localVerify.error)
    }

    const delegation = {
      ghUser: localVerify.ghUser,
      challenge,
      sshsig,
      sshKeyFingerprint: localVerify.sshKeyFingerprint,
      keyType: localVerify.keyType || '',
      exp: localVerify.exp
    }

    this.delegation = delegation
    saveStoredDelegation(delegation)
    this.#setCachedPubkeyClaim(this.identity.pubkey, delegation)

    for (const room of this.joinedRooms) {
      this.#announcePresence(room).catch(() => {})
    }

    const envelope = await signEnvelope(this.identity, {
      id: randomHex(8),
      kind: 'claim',
      room: '',
      from: this.localPeerId,
      nick: this.identity.nick,
      fingerprint: this.identity.fingerprint,
      ts: Date.now(),
      body: delegation.ghUser,
      meta: {
        ghUser: delegation.ghUser,
        challenge: delegation.challenge,
        sshsig: delegation.sshsig
      }
    })

    for (const peer of this.peers.values()) {
      this.#sendChatEnvelope(peer, envelope)
    }

    this.logWire('SYS', `Claimed P2P-verified handle @${delegation.ghUser} (${delegation.sshKeyFingerprint})`, {
      ghUser: delegation.ghUser
    })
    this.emit('identity-changed', { delegation })
    return delegation
  }

  async unclaimGitHubHandle () {
    const prev = this.delegation?.ghUser
    this.delegation = null
    clearStoredDelegation()
    this.verifiedClaimsByPubkey.delete(this.identity.pubkey)
    this.verifiedClaimsByPeerId.delete(this.localPeerId)

    for (const room of this.joinedRooms) {
      this.#announcePresence(room).catch(() => {})
    }

    const envelope = await signEnvelope(this.identity, {
      id: randomHex(8),
      kind: 'unclaim',
      room: '',
      from: this.localPeerId,
      nick: this.identity.nick,
      fingerprint: this.identity.fingerprint,
      ts: Date.now(),
      body: prev || ''
    })

    for (const peer of this.peers.values()) {
      this.#sendChatEnvelope(peer, envelope)
    }

    this.emit('identity-changed', { delegation: null })
  }

  async replaceIdentity (newIdentity) {
    if (this.identity?.pubkey) {
      this.verifiedClaimsByPubkey.delete(this.identity.pubkey)
    }
    this.identity = newIdentity
    this.delegation = null
    clearStoredDelegation()
    this.localPeerId = getOrCreateSessionPeerId(newIdentity.fingerprint, true)
    this.signaling.rotateSessionKeys()

    for (const peerId of [...this.peers.keys()]) {
      this.#destroyPeer(peerId)
    }
    for (const map of this.roomPeers.values()) {
      map.clear()
    }
    for (const room of this.joinedRooms) {
      this.#announcePresence(room).catch(() => {})
    }
    this.#refreshRoomCounts()
    this.emit('identity-changed', { delegation: null })
    this.emit('peers-changed', {})
  }

  async #verifyPubkeyClaim (pubkeyB64, claimPayload) {
    if (!pubkeyB64 || !claimPayload || !claimPayload.ghUser || !claimPayload.challenge || !claimPayload.sshsig) {
      return null
    }
    const cached = this.#getCachedPubkeyClaim(pubkeyB64)
    if (
      cached &&
      cached.challenge === claimPayload.challenge &&
      cached.sshsig === claimPayload.sshsig &&
      Math.floor(Date.now() / 1000) <= cached.exp
    ) {
      return cached
    }

    const expectedSessionPubkeyHex = extractEd25519RawHexFromSpkiBase64(pubkeyB64)
    if (!expectedSessionPubkeyHex) return null

    const result = await verifyGitHubDelegation({
      ghUser: claimPayload.ghUser,
      challenge: claimPayload.challenge,
      sshsig: claimPayload.sshsig,
      expectedSessionPubkeyHex
    })
    if (!result.valid) return null

    const verified = {
      ghUser: result.ghUser,
      sshKeyFingerprint: result.sshKeyFingerprint,
      keyType: result.keyType || '',
      exp: result.exp,
      challenge: claimPayload.challenge,
      sshsig: claimPayload.sshsig
    }
    this.#setCachedPubkeyClaim(pubkeyB64, verified)
    return verified
  }

  async #verifyRemotePeerClaim (peerId, pubkeyB64, claimPayload) {
    if (!claimPayload || !claimPayload.ghUser || !claimPayload.challenge || !claimPayload.sshsig) {
      const hadPeerClaim = this.verifiedClaimsByPeerId.delete(peerId)
      if (pubkeyB64) {
        this.verifiedClaimsByPubkey.delete(pubkeyB64)
      }
      const conn = this.peers.get(peerId)
      if (conn) conn.verifiedClaim = null
      if (hadPeerClaim) {
        this.emit('peers-changed', { peerId })
      }
      return null
    }

    const existing = this.verifiedClaimsByPeerId.get(peerId)
    if (existing && existing.challenge === claimPayload.challenge && existing.sshsig === claimPayload.sshsig) {
      return existing
    }

    const dedupeKey = `${peerId}:${claimPayload.challenge}`
    if (this.claimCheckInFlight.get(peerId) === dedupeKey) {
      return null
    }
    this.claimCheckInFlight.set(peerId, dedupeKey)

    try {
      const verified = await this.#verifyPubkeyClaim(pubkeyB64, claimPayload)
      if (verified) {
        this.verifiedClaimsByPeerId.set(peerId, verified)
        const conn = this.peers.get(peerId)
        if (conn) conn.verifiedClaim = verified
        this.logWire('SYS', `P2P verified SSHSIG -> @${verified.ghUser} (${verified.sshKeyFingerprint})`, {
          peerId
        })
        this.emit('peers-changed', { peerId })
        return verified
      } else {
        this.verifiedClaimsByPeerId.delete(peerId)
        if (pubkeyB64) this.verifiedClaimsByPubkey.delete(pubkeyB64)
        const conn = this.peers.get(peerId)
        if (conn) conn.verifiedClaim = null
        this.logWire('SYS', `Rejected invalid SSHSIG claim from ${peerId}`, { peerId })
        this.emit('peers-changed', { peerId })
        return null
      }
    } finally {
      if (this.claimCheckInFlight.get(peerId) === dedupeKey) {
        this.claimCheckInFlight.delete(peerId)
      }
    }
  }

  getPeersInRoom (room) {
    const map = this.roomPeers.get(room)
    if (!map) return []
    const result = []
    for (const [peerId, meta] of map.entries()) {
      if (peerId === this.localPeerId) continue
      const conn = this.peers.get(peerId)
      const rawClaim = this.verifiedClaimsByPeerId.get(peerId) || null
      const verifiedClaim = rawClaim && (!conn || conn.dtlsStatus !== 'mismatch') ? rawClaim : null
      result.push({
        peerId,
        nostrPubkey: conn?.nostrPubkey || meta.nostrPubkey || '',
        nick: conn?.nick || meta.nick || 'anon',
        fingerprint: conn?.fingerprint || meta.fingerprint || '0000',
        pubkey: conn?.pubkey || meta.pubkey || '',
        verifiedClaim,
        displayHandle: verifiedClaim
          ? `@${verifiedClaim.ghUser}`
          : `~${conn?.nick || meta.nick || 'anon'}#${conn?.fingerprint || meta.fingerprint || '0000'}`,
        polite: conn ? conn.polite : this.localPeerId < peerId,
        iceState: conn?.pc?.iceConnectionState || 'new',
        connState: conn?.pc?.connectionState || 'new',
        sctpState: conn?.chatChannel?.readyState || 'connecting',
        telemetryState: conn?.telemetryChannel?.readyState || 'connecting',
        dtlsStatus: conn?.dtlsStatus || 'pending',
        dtlsError: conn?.dtlsError || null,
        rttMs: conn?.rttMs ?? null,
        selectedCandidateType: conn?.selectedCandidateType || null,
        localFingerprints: conn?.localFingerprints || [],
        remoteFingerprints: conn?.remoteFingerprints || [],
        chatTxBytes: conn?.chatTxBytes || 0,
        chatRxBytes: conn?.chatRxBytes || 0,
        telemetryTxBytes: conn?.telemetryTxBytes || 0,
        telemetryRxBytes: conn?.telemetryRxBytes || 0,
        rooms: this.#getSharedRooms(peerId)
      })
    }
    result.sort((a, b) => a.displayHandle.localeCompare(b.displayHandle))
    return result
  }

  getAllPeerSnapshots () {
    const list = []
    for (const peer of this.peers.values()) {
      const rawClaim = this.verifiedClaimsByPeerId.get(peer.peerId) || null
      const verifiedClaim = rawClaim && peer.dtlsStatus !== 'mismatch' ? rawClaim : null
      list.push({
        peerId: peer.peerId,
        nostrPubkey: peer.nostrPubkey,
        nick: peer.nick,
        fingerprint: peer.fingerprint,
        verifiedClaim,
        displayHandle: verifiedClaim
          ? `@${verifiedClaim.ghUser}`
          : `~${peer.nick}#${peer.fingerprint}`,
        polite: peer.polite,
        iceState: peer.pc.iceConnectionState,
        connState: peer.pc.connectionState,
        sctpState: peer.chatChannel?.readyState || 'closed',
        telemetryState: peer.telemetryChannel?.readyState || 'closed',
        dtlsStatus: peer.dtlsStatus,
        dtlsError: peer.dtlsError,
        rttMs: peer.rttMs,
        selectedCandidateType: peer.selectedCandidateType,
        localFingerprints: peer.localFingerprints,
        remoteFingerprints: peer.remoteFingerprints,
        chatTxBytes: peer.chatTxBytes,
        chatRxBytes: peer.chatRxBytes,
        telemetryTxBytes: peer.telemetryTxBytes,
        telemetryRxBytes: peer.telemetryRxBytes,
        rooms: this.#getSharedRooms(peer.peerId)
      })
    }
    return list
  }

  #getSharedRooms (remotePeerId) {
    const shared = []
    for (const [room, members] of this.roomPeers.entries()) {
      if (this.joinedRooms.has(room) && members.has(remotePeerId)) {
        shared.push(room)
      }
    }
    return shared
  }

  async #handleNostrSignal ({ room, nostrPubkey, payload }) {
    if (this.destroyed || !this.joinedRooms.has(room) || !payload || typeof payload !== 'object') return

    switch (payload.type) {
      case 'announce': {
        const peerId = typeof payload.peerId === 'string' ? payload.peerId.trim() : ''
        if (!peerId || peerId === this.localPeerId || !/^[a-zA-Z0-9_-]{6,64}$/.test(peerId)) {
          return
        }
        if (!this.#rememberSignalMsgId(peerId, payload.msgId)) {
          return
        }

        let presenceVerified = false
        if (payload.sig) {
          presenceVerified = await verifyPresencePayload(payload)
          if (!presenceVerified) return
        }

        if (!this.#checkAndRecordPresenceTs(peerId, payload.ts)) {
          return
        }

        if (!this.roomPeers.has(room)) {
          this.roomPeers.set(room, new Map())
        }
        const roomMap = this.roomPeers.get(room)
        const isNewInRoom = !roomMap.has(peerId)

        const meta = {
          peerId,
          nostrPubkey: payload.nostrPubkey || nostrPubkey,
          nick: String(payload.nick || 'anon').replace(/^[@~]+/, '').slice(0, 24) || 'anon',
          fingerprint: String(payload.fingerprint || '0000').replace(/[^a-f0-9]/gi, '').slice(0, 16) || '0000',
          pubkey: typeof payload.pubkey === 'string' ? payload.pubkey : '',
          claim: payload.claim || null,
          remoteTs: typeof payload.ts === 'number' ? payload.ts : 0,
          lastSeen: Date.now()
        }

        if (presenceVerified && meta.pubkey) {
          this.#evictStalePeersForPubkey(meta.pubkey, peerId)
        }

        roomMap.set(peerId, meta)

        const existingConn = this.peers.get(peerId)
        if (existingConn) {
          existingConn.nostrPubkey = meta.nostrPubkey
          existingConn.nick = meta.nick
          existingConn.fingerprint = meta.fingerprint
          existingConn.pubkey = meta.pubkey || existingConn.pubkey
        }

        if (meta.claim && meta.pubkey) {
          this.#verifyRemotePeerClaim(peerId, meta.pubkey, meta.claim).catch(() => {})
        } else if (!meta.claim) {
          this.verifiedClaimsByPeerId.delete(peerId)
          if (existingConn) existingConn.verifiedClaim = null
          if (presenceVerified && meta.pubkey) {
            this.verifiedClaimsByPubkey.delete(meta.pubkey)
          }
        }

        if (isNewInRoom) {
          this.emit('room-presence', { room, action: 'join', peer: meta })
          this.#announcePresence(room, { replyUnicastPubkey: meta.nostrPubkey }).catch(() => {})
        }

        this.#reconcilePeers()
        this.#refreshRoomCounts()
        this.emit('peers-changed', { room, peerId })
        break
      }

      case 'leave': {
        const peerId = typeof payload.peerId === 'string' ? payload.peerId.trim() : ''
        if (!peerId || peerId === this.localPeerId) return
        if (!this.#rememberSignalMsgId(peerId, payload.msgId)) {
          return
        }
        if (payload.sig) {
          const validLeave = await verifyPresencePayload(payload)
          if (!validLeave) return
        }
        if (!this.#checkAndRecordPresenceTs(peerId, payload.ts)) {
          return
        }
        const roomMap = this.roomPeers.get(room)
        if (roomMap && roomMap.has(peerId)) {
          const meta = roomMap.get(peerId)
          roomMap.delete(peerId)
          this.emit('room-presence', { room, action: 'leave', peer: meta })
          this.#reconcilePeers()
          this.#refreshRoomCounts()
          this.emit('peers-changed', { room, peerId })
        }
        break
      }

      case 'offer':
      case 'answer':
      case 'ice': {
        if (!payload.from || payload.from === this.localPeerId) return
        if (payload.to && payload.to !== this.localPeerId) return
        if (!this.#rememberSignalMsgId(payload.from, payload.msgId)) {
          return
        }
        await this.#enqueuePeerTask(payload.from, () => this.#handleRtcSignal({
          ...payload,
          room,
          nostrPubkey
        }))
        break
      }

      default:
        break
    }
  }

  #reconcilePeers () {
    const needed = new Map()
    for (const room of this.joinedRooms) {
      const members = this.roomPeers.get(room)
      if (!members) continue
      for (const [peerId, meta] of members.entries()) {
        if (peerId !== this.localPeerId && !needed.has(peerId)) {
          needed.set(peerId, meta)
        }
      }
    }

    for (const [peerId, meta] of needed.entries()) {
      if (!this.peers.has(peerId)) {
        this.#createPeerConnection(peerId, meta)
      }
    }

    for (const peerId of [...this.peers.keys()]) {
      if (!needed.has(peerId)) {
        this.#destroyPeer(peerId)
      }
    }
  }

  #createPeerConnection (remotePeerId, meta = {}, options = {}) {
    const polite = this.localPeerId < remotePeerId
    const pc = this.rtcFactory({
      iceServers: this.#getCurrentIceServers()
    }, {
      localPeerId: this.localPeerId,
      remotePeerId,
      polite
    })

    const peer = {
      peerId: remotePeerId,
      nostrPubkey: meta.nostrPubkey || '',
      nick: meta.nick || 'anon',
      fingerprint: meta.fingerprint || '0000',
      pubkey: meta.pubkey || '',
      verifiedClaim: this.verifiedClaimsByPeerId.get(remotePeerId) || null,
      polite,
      pc,
      chatChannel: null,
      telemetryChannel: null,
      makingOffer: false,
      ignoreOffer: false,
      isSettingRemoteAnswerPending: false,
      incomingOfferPending: Boolean(options.incomingOfferPending),
      hasCompletedInitialNegotiation: false,
      pendingIceRestart: false,
      needsPcRecreateForIceConfig: false,
      disconnectedTimer: null,
      offerWatchdogTimer: null,
      dtlsStatus: 'pending',
      dtlsError: null,
      establishedRemoteDtlsFp: null,
      rttMs: null,
      pingSeq: 0,
      selectedCandidateType: null,
      localFingerprints: [],
      remoteFingerprints: [],
      chatTxBytes: 0,
      chatRxBytes: 0,
      telemetryTxBytes: 0,
      telemetryRxBytes: 0
    }

    this.peers.set(remotePeerId, peer)

    const chatChannel = pc.createDataChannel('chat', {
      negotiated: true,
      id: 0,
      ordered: true
    })
    chatChannel.binaryType = 'arraybuffer'
    chatChannel.bufferedAmountLowThreshold = BUFFER_LOW_THRESHOLD
    peer.chatChannel = chatChannel

    const telemetryChannel = pc.createDataChannel('telemetry', {
      negotiated: true,
      id: 1,
      ordered: false,
      maxRetransmits: 0
    })
    peer.telemetryChannel = telemetryChannel

    this.#bindChatChannel(peer, chatChannel)
    this.#bindTelemetryChannel(peer, telemetryChannel)

    pc.addEventListener('negotiationneeded', () => {
      if (this.destroyed || this.peers.get(remotePeerId) !== peer) return
      if (peer.incomingOfferPending) return
      if (pc.signalingState !== 'stable' || peer.makingOffer || peer.isSettingRemoteAnswerPending) return

      this.#enqueuePeerTask(remotePeerId, async () => {
        if (this.destroyed || this.peers.get(remotePeerId) !== peer || peer.pc !== pc) return
        if (peer.incomingOfferPending) return
        if (peer.hasCompletedInitialNegotiation && !peer.pendingIceRestart) return
        if (pc.signalingState !== 'stable' || peer.makingOffer || peer.isSettingRemoteAnswerPending) return
        const sharedRoom = this.#getSharedRooms(remotePeerId)[0]
        if (!sharedRoom) return
        await this.#sendLocalOffer(peer, sharedRoom, { iceRestart: Boolean(peer.pendingIceRestart) })
      })
    })

    pc.addEventListener('icecandidate', (ev) => {
      const candidate = ev?.candidate
      if (!candidate || this.destroyed || this.peers.get(remotePeerId) !== peer) return
      const sharedRoom = this.#getSharedRooms(remotePeerId)[0]
      if (!sharedRoom) return
      const parsed = parseIceCandidate(candidate.candidate)
      if (parsed) {
        this.logWire('ICE', `LOCAL ${parsed.type} (${parsed.protocol}) ${parsed.address}:${parsed.port}`, {
          peerId: remotePeerId,
          direction: 'local',
          candidateType: parsed.type,
          protocol: parsed.protocol
        })
      }
      this.signaling.publishRoomEphemeral(sharedRoom, {
        msgId: randomHex(8),
        ts: Date.now(),
        type: 'ice',
        room: sharedRoom,
        from: this.localPeerId,
        to: remotePeerId,
        data: candidate
      }, peer.nostrPubkey || null).catch(() => {})
    })

    pc.addEventListener('iceconnectionstatechange', () => {
      if (this.destroyed || this.peers.get(remotePeerId) !== peer) return
      const iceState = pc.iceConnectionState
      this.logWire('ICE', `ICE state ${this.getPeerDisplayHandle(remotePeerId, peer.nick, peer.fingerprint)}: ${iceState}`, {
        peerId: remotePeerId,
        iceState
      })

      if (iceState === 'connected' || iceState === 'completed') {
        if (peer.disconnectedTimer) {
          clearTimeout(peer.disconnectedTimer)
          peer.disconnectedTimer = null
        }
        peer.pendingIceRestart = false
      } else if (iceState === 'disconnected') {
        if (!peer.disconnectedTimer) {
          peer.disconnectedTimer = setTimeout(() => {
            peer.disconnectedTimer = null
            if (this.destroyed || this.peers.get(remotePeerId) !== peer) return
            if (pc.iceConnectionState === 'disconnected' || pc.iceConnectionState === 'failed') {
              this.#triggerOrQueueIceRestart(peer, 'ice-disconnected-timeout')
            }
          }, this.iceDisconnectedTimeoutMs)
          peer.disconnectedTimer?.unref?.()
        }
      } else if (iceState === 'failed') {
        if (peer.disconnectedTimer) {
          clearTimeout(peer.disconnectedTimer)
          peer.disconnectedTimer = null
        }
        this.#triggerOrQueueIceRestart(peer, 'ice-failed')
      }

      this.emit('peers-changed', { peerId: remotePeerId })
    })

    pc.addEventListener('connectionstatechange', () => {
      if (this.destroyed || this.peers.get(remotePeerId) !== peer) return
      this.logWire('SCTP', `PeerConnection ${this.getPeerDisplayHandle(remotePeerId, peer.nick, peer.fingerprint)}: ${pc.connectionState}`, {
        peerId: remotePeerId,
        connState: pc.connectionState
      })
      this.emit('peers-changed', { peerId: remotePeerId })
    })

    this.logWire('SDP', `Peer session initialized (${polite ? 'polite' : 'impolite'})`, {
      peerId: remotePeerId,
      peerLabel: this.getPeerDisplayHandle(remotePeerId, peer.nick, peer.fingerprint)
    })

    return peer
  }

  async #sendLocalOffer (peer, sharedRoom, { iceRestart = false } = {}) {
    const { pc } = peer
    const remotePeerId = peer.peerId
    if (this.destroyed || this.peers.get(remotePeerId) !== peer) return false
    if (pc.signalingState !== 'stable' || peer.makingOffer || peer.isSettingRemoteAnswerPending) {
      return false
    }

    const isOnline = typeof navigator === 'undefined' || navigator.onLine !== false
    if (!isOnline || !this.#hasOpenSignalingRelay()) {
      peer.pendingIceRestart = true
      return false
    }

    try {
      peer.makingOffer = true
      if (iceRestart && typeof pc.createOffer === 'function') {
        const offer = await pc.createOffer({ iceRestart: true })
        if (pc.signalingState !== 'stable') return false
        await pc.setLocalDescription(offer)
      } else if (pc.setLocalDescription.length > 0 && typeof pc.createOffer === 'function') {
        const offer = await pc.createOffer()
        if (pc.signalingState !== 'stable') return false
        await pc.setLocalDescription(offer)
      } else {
        await pc.setLocalDescription()
      }

      const localDesc = pc.localDescription
      if (!localDesc || localDesc.type !== 'offer') {
        return false
      }

      peer.localFingerprints = extractSdpFingerprints(localDesc.sdp)
      const localSha256 = extractSha256Fingerprint(localDesc.sdp)
      const dtlsProof = localSha256
        ? await signDtlsProof(this.identity, {
          from: this.localPeerId,
          to: remotePeerId,
          room: sharedRoom,
          dtlsFingerprint: localSha256,
          ts: Date.now()
        })
        : null

      if (this.destroyed || this.peers.get(remotePeerId) !== peer || peer.pc !== pc) {
        return false
      }

      this.logWire('SDP', `TX ${localDesc.type}${iceRestart ? ' (iceRestart)' : ''} -> ${this.getPeerDisplayHandle(remotePeerId, peer.nick, peer.fingerprint)} (NIP-01 kind:24242)`, {
        peerId: remotePeerId,
        role: peer.polite ? 'polite' : 'impolite',
        fingerprints: peer.localFingerprints
      })

      const sent = await this.signaling.publishRoomEphemeral(sharedRoom, {
        msgId: randomHex(8),
        ts: Date.now(),
        type: 'offer',
        room: sharedRoom,
        from: this.localPeerId,
        to: remotePeerId,
        pubkey: this.identity.pubkey,
        nick: this.identity.nick,
        fingerprint: this.identity.fingerprint,
        claim: this.#buildClaimBundle(),
        data: { type: localDesc.type, sdp: localDesc.sdp },
        dtlsProof
      }, peer.nostrPubkey || null)

      if (!sent) {
        this.#clearOfferWatchdog(peer)
        peer.pendingIceRestart = true
        if (pc.signalingState === 'have-local-offer') {
          await pc.setLocalDescription({ type: 'rollback' }).catch(() => {})
        }
        return false
      }

      peer.pendingIceRestart = false
      peer.hasCompletedInitialNegotiation = true
      this.#armOfferWatchdog(peer)
      return true
    } catch (err) {
      this.#clearOfferWatchdog(peer)
      this.logWire('SDP', `Negotiation error with ${peer.nick}#${peer.fingerprint}: ${err.message}`, {
        peerId: remotePeerId
      })
      return false
    } finally {
      peer.makingOffer = false
    }
  }

  #clearOfferWatchdog (peer) {
    if (peer?.offerWatchdogTimer) {
      clearTimeout(peer.offerWatchdogTimer)
      peer.offerWatchdogTimer = null
    }
  }

  #armOfferWatchdog (peer) {
    this.#clearOfferWatchdog(peer)
    if (!this.offerTimeoutMs || this.offerTimeoutMs <= 0) return
    const remotePeerId = peer.peerId
    peer.offerWatchdogTimer = setTimeout(() => {
      peer.offerWatchdogTimer = null
      if (this.destroyed || this.peers.get(remotePeerId) !== peer) return
      if (peer.pc?.signalingState === 'have-local-offer') {
        this.logWire('ICE', `Offer timed out waiting for answer from ${this.getPeerDisplayHandle(remotePeerId, peer.nick, peer.fingerprint)}; restarting ICE`, {
          peerId: remotePeerId
        })
        this.#triggerOrQueueIceRestart(peer, 'offer-timeout')
      }
    }, this.offerTimeoutMs)
    peer.offerWatchdogTimer?.unref?.()
  }

  #triggerOrQueueIceRestart (peer, reason) {
    if (this.destroyed || this.peers.get(peer.peerId) !== peer) return
    const isOnline = typeof navigator === 'undefined' || navigator.onLine !== false
    if (!isOnline || !this.#hasOpenSignalingRelay()) {
      peer.pendingIceRestart = true
      this.logWire('ICE', `Queued ICE restart (${reason}) for ${this.getPeerDisplayHandle(peer.peerId, peer.nick, peer.fingerprint)} until verified relay is open`, {
        peerId: peer.peerId,
        reason
      })
      return
    }

    const remotePeerId = peer.peerId
    this.#enqueuePeerTask(remotePeerId, async () => {
      if (this._iceRefreshInFlight) {
        await Promise.race([
          this._iceRefreshInFlight.catch(() => {}),
          new Promise((resolve) => {
            const t = setTimeout(resolve, 1500)
            t?.unref?.()
          })
        ])
      }

      let current = this.peers.get(remotePeerId)
      if (this.destroyed || !current) return
      const sharedRoom = this.#getSharedRooms(remotePeerId)[0]
      if (!sharedRoom) return

      if (!this.#hasOpenSignalingRelay()) {
        current.pendingIceRestart = true
        return
      }

      this.#clearOfferWatchdog(current)

      if (current.pc.signalingState === 'have-local-offer') {
        try {
          await current.pc.setLocalDescription({ type: 'rollback' })
        } catch {
          // Rollback failed or unsupported while wedged -> recreate PeerConnection
        }
      }

      if (current.pc.signalingState !== 'stable' || current.needsPcRecreateForIceConfig) {
        const meta = {
          nostrPubkey: current.nostrPubkey,
          nick: current.nick,
          fingerprint: current.fingerprint,
          pubkey: current.pubkey
        }
        this.logWire('ICE', `Recreating PeerConnection (${current.needsPcRecreateForIceConfig ? 'updated TURN config' : current.pc.signalingState}) for ${this.getPeerDisplayHandle(remotePeerId, current.nick, current.fingerprint)}`, {
          peerId: remotePeerId,
          reason
        })
        this.#destroyPeer(remotePeerId, { preserveClaim: true })
        current = this.#createPeerConnection(remotePeerId, meta)
        if (!current.hasCompletedInitialNegotiation && current.pc.signalingState === 'stable') {
          await this.#sendLocalOffer(current, sharedRoom, { iceRestart: false })
        }
        return
      }

      if (typeof current.pc.restartIce === 'function') {
        try {
          current.pc.restartIce()
        } catch {}
      }
      await this.#sendLocalOffer(current, sharedRoom, { iceRestart: true })
    })
  }

  async #handleRtcSignal (msg) {
    if (this.destroyed) return
    const remotePeerId = msg.from
    if (!this.roomPeers.has(msg.room)) {
      this.roomPeers.set(msg.room, new Map())
    }
    const roomMap = this.roomPeers.get(msg.room)
    if (!roomMap.has(remotePeerId)) {
      roomMap.set(remotePeerId, {
        peerId: remotePeerId,
        nostrPubkey: msg.nostrPubkey || '',
        nick: String(msg.nick || 'anon').replace(/^[@~]+/, '').slice(0, 24) || 'anon',
        fingerprint: String(msg.fingerprint || '0000').replace(/[^a-f0-9]/gi, '').slice(0, 16) || '0000',
        pubkey: msg.pubkey || '',
        claim: msg.claim || null,
        lastSeen: Date.now()
      })
    } else {
      const existingMeta = roomMap.get(remotePeerId)
      existingMeta.lastSeen = Date.now()
      if (msg.nostrPubkey) existingMeta.nostrPubkey = msg.nostrPubkey
      if (msg.pubkey && !existingMeta.pubkey) existingMeta.pubkey = msg.pubkey
    }

    let peer = this.peers.get(remotePeerId)

    if (msg.type === 'offer' || msg.type === 'answer') {
      const description = msg.data
      if (!description || typeof description.type !== 'string' || typeof description.sdp !== 'string') return
      if (description.type !== msg.type) return

      if (description.type === 'answer') {
        if (!peer || peer.pc.signalingState !== 'have-local-offer') {
          return
        }
      }

      const knownPubkey = peer?.pubkey || roomMap.get(remotePeerId)?.pubkey || null
      const dtlsCheck = await verifyDtlsProof(msg.dtlsProof, {
        expectedFrom: remotePeerId,
        expectedTo: this.localPeerId,
        expectedRoom: msg.room,
        remoteSdp: description.sdp,
        expectedPubkey: knownPubkey
      })

      if (this.destroyed) return

      if (!dtlsCheck.valid) {
        const handle = this.getPeerDisplayHandle(
          remotePeerId,
          peer?.nick || msg.nick || 'anon',
          peer?.fingerprint || msg.fingerprint || '0000'
        )
        if (peer) {
          peer.dtlsStatus = 'mismatch'
          peer.dtlsError = dtlsCheck.error
        }
        this.logWire('SYS', `DTLS-BIND MITM ALERT (${handle}): ${dtlsCheck.error}`, {
          peerId: remotePeerId,
          dtlsStatus: 'mismatch'
        })
        this.emit('dtls-mitm-alert', {
          room: msg.room,
          peerId: remotePeerId,
          handle,
          error: dtlsCheck.error
        })
        this.#destroyPeer(remotePeerId)
        for (const members of this.roomPeers.values()) {
          members.delete(remotePeerId)
        }
        this.#refreshRoomCounts()
        return
      }

      if (
        peer &&
        description.type === 'offer' &&
        peer.establishedRemoteDtlsFp &&
        peer.establishedRemoteDtlsFp !== dtlsCheck.dtlsFingerprint
      ) {
        const preservedMeta = {
          nostrPubkey: msg.nostrPubkey || peer.nostrPubkey,
          nick: msg.nick ? String(msg.nick).replace(/^[@~]+/, '').slice(0, 24) : peer.nick,
          fingerprint: msg.fingerprint ? String(msg.fingerprint).slice(0, 16) : peer.fingerprint,
          pubkey: peer.pubkey || dtlsCheck.pubkey
        }
        this.logWire('SDP', `Peer ${this.getPeerDisplayHandle(remotePeerId, preservedMeta.nick, preservedMeta.fingerprint)} rotated verified DTLS cert -> recreating PeerConnection`, {
          peerId: remotePeerId
        })
        this.#destroyPeer(remotePeerId, { preserveClaim: true })
        peer = this.#createPeerConnection(remotePeerId, preservedMeta, { incomingOfferPending: true })
      } else if (!peer) {
        const meta = roomMap.get(remotePeerId) || {}
        peer = this.#createPeerConnection(remotePeerId, meta, {
          incomingOfferPending: description.type === 'offer'
        })
      }

      if (msg.nostrPubkey) peer.nostrPubkey = msg.nostrPubkey
      if (msg.pubkey && !peer.pubkey) peer.pubkey = msg.pubkey
      if (!peer.pubkey) peer.pubkey = dtlsCheck.pubkey
      const metaEntry = roomMap.get(remotePeerId)
      if (metaEntry && !metaEntry.pubkey) metaEntry.pubkey = peer.pubkey

      if (msg.claim && peer.pubkey) {
        this.#verifyRemotePeerClaim(remotePeerId, peer.pubkey, msg.claim).catch(() => {})
      }

      const { pc } = peer

      try {
        if (description.type === 'answer' && pc.signalingState !== 'have-local-offer') {
          return
        }

        const readyForOffer = !peer.makingOffer &&
          (pc.signalingState === 'stable' || peer.isSettingRemoteAnswerPending)
        const offerCollision = description.type === 'offer' && !readyForOffer

        peer.ignoreOffer = !peer.polite && offerCollision
        if (peer.ignoreOffer) {
          peer.incomingOfferPending = false
          this.logWire('SDP', `Glare ignored (impolite) from ${this.getPeerDisplayHandle(remotePeerId, peer.nick, peer.fingerprint)}`, {
            peerId: remotePeerId
          })
          return
        }

        const prevEstablishedFp = peer.establishedRemoteDtlsFp
        peer.remoteFingerprints = extractSdpFingerprints(description.sdp)
        peer.establishedRemoteDtlsFp = dtlsCheck.dtlsFingerprint
        peer.dtlsStatus = 'verified'
        peer.dtlsError = null

        peer.isSettingRemoteAnswerPending = description.type === 'answer'
        try {
          await pc.setRemoteDescription(description)
        } catch (sdpErr) {
          peer.establishedRemoteDtlsFp = prevEstablishedFp
          if (!prevEstablishedFp) {
            peer.dtlsStatus = 'pending'
          }
          throw sdpErr
        }
        peer.isSettingRemoteAnswerPending = false
        this.#clearOfferWatchdog(peer)

        this.#evictStalePeersForPubkey(peer.pubkey, remotePeerId)

        this.logWire('SDP', `DTLS-BIND VERIFIED <- ${this.getPeerDisplayHandle(remotePeerId, peer.nick, peer.fingerprint)} (${dtlsCheck.dtlsFingerprint.slice(0, 31)}...)`, {
          peerId: remotePeerId,
          dtlsStatus: 'verified'
        })

        if (description.type === 'offer') {
          if (pc.setLocalDescription.length > 0 && typeof pc.createAnswer === 'function') {
            const answer = await pc.createAnswer()
            await pc.setLocalDescription(answer)
          } else {
            await pc.setLocalDescription()
          }
          const localDesc = pc.localDescription
          peer.hasCompletedInitialNegotiation = true
          peer.incomingOfferPending = false
          if (!localDesc || localDesc.type !== 'answer') return

          peer.localFingerprints = extractSdpFingerprints(localDesc.sdp)
          const localSha256 = extractSha256Fingerprint(localDesc.sdp)
          const dtlsProof = localSha256
            ? await signDtlsProof(this.identity, {
              from: this.localPeerId,
              to: remotePeerId,
              room: msg.room,
              dtlsFingerprint: localSha256,
              ts: Date.now()
            })
            : null

          if (this.destroyed || this.peers.get(remotePeerId) !== peer || peer.pc !== pc) {
            return
          }

          this.logWire('SDP', `TX answer -> ${this.getPeerDisplayHandle(remotePeerId, peer.nick, peer.fingerprint)} (NIP-01 kind:24242)`, {
            peerId: remotePeerId,
            fingerprints: peer.localFingerprints
          })
          await this.signaling.publishRoomEphemeral(msg.room, {
            msgId: randomHex(8),
            ts: Date.now(),
            type: 'answer',
            room: msg.room,
            from: this.localPeerId,
            to: remotePeerId,
            pubkey: this.identity.pubkey,
            nick: this.identity.nick,
            fingerprint: this.identity.fingerprint,
            claim: this.#buildClaimBundle(),
            data: { type: localDesc.type, sdp: localDesc.sdp },
            dtlsProof
          }, peer.nostrPubkey || null)
        } else {
          peer.hasCompletedInitialNegotiation = true
          peer.incomingOfferPending = false
        }
        this.emit('peers-changed', { peerId: remotePeerId })
      } catch (err) {
        peer.isSettingRemoteAnswerPending = false
        peer.incomingOfferPending = false
        this.logWire('SDP', `SDP apply failed (${peer.nick}#${peer.fingerprint}): ${err.message}`, {
          peerId: remotePeerId
        })
      }
    } else if (msg.type === 'ice') {
      if (!peer) return
      const candidate = msg.data
      if (!candidate) return
      try {
        const parsed = parseIceCandidate(candidate.candidate)
        if (parsed) {
          this.logWire('ICE', `REMOTE ${parsed.type} (${parsed.protocol}) ${parsed.address}:${parsed.port}`, {
            peerId: remotePeerId,
            direction: 'remote',
            candidateType: parsed.type,
            protocol: parsed.protocol
          })
        }
        await peer.pc.addIceCandidate(candidate)
      } catch (err) {
        if (!peer.ignoreOffer) {
          this.logWire('ICE', `ICE add error (${peer.nick}#${peer.fingerprint}): ${err.message}`, {
            peerId: remotePeerId
          })
        }
      }
    }
  }

  async #initiateGossipForRoom (peer, room) {
    if (!peer.chatChannel || peer.chatChannel.readyState !== 'open') return
    if (peer.dtlsStatus !== 'verified') return
    const cached = await loadRoomEnvelopes(room)
    const ids = cached.slice(-MAX_GOSSIP_IDS).map((env) => env.id)
    this.#sendRawChatJson(peer, {
      type: 'sync:have',
      ch: room,
      ids
    })
  }

  async #handleGossipPacket (peer, packet) {
    if (peer.dtlsStatus !== 'verified') return
    const room = packet.ch
    if (typeof room !== 'string' || !this.joinedRooms.has(room)) return

    if (packet.type === 'sync:have' && Array.isArray(packet.ids)) {
      const boundedIds = packet.ids.slice(0, MAX_GOSSIP_IDS)
      const remoteSet = new Set(boundedIds.filter((id) => typeof id === 'string'))
      const localEnvelopes = await loadRoomEnvelopes(room)
      const missingForRemote = localEnvelopes.filter((env) => !remoteSet.has(env.id))

      if (missingForRemote.length > 0) {
        this.logWire('SCTP', `Gossip TX backfill ${missingForRemote.length} msg(s) -> ${this.getPeerDisplayHandle(peer.peerId, peer.nick, peer.fingerprint)} (${room})`, {
          peerId: peer.peerId
        })
        for (let i = 0; i < missingForRemote.length; i += GOSSIP_BATCH_SIZE) {
          const slice = missingForRemote.slice(i, i + GOSSIP_BATCH_SIZE)
          this.#sendRawChatJson(peer, {
            type: 'sync:backfill',
            ch: room,
            envelopes: slice
          })
        }
      }
      return
    }

    if (packet.type === 'sync:want' && Array.isArray(packet.ids)) {
      const boundedIds = packet.ids.slice(0, MAX_GOSSIP_IDS)
      const wantSet = new Set(boundedIds.filter((id) => typeof id === 'string'))
      const localEnvelopes = await loadRoomEnvelopes(room)
      const requested = localEnvelopes.filter((env) => wantSet.has(env.id))
      for (let i = 0; i < requested.length; i += GOSSIP_BATCH_SIZE) {
        this.#sendRawChatJson(peer, {
          type: 'sync:backfill',
          ch: room,
          envelopes: requested.slice(i, i + GOSSIP_BATCH_SIZE)
        })
      }
      return
    }

    if (packet.type === 'sync:backfill' && Array.isArray(packet.envelopes)) {
      const boundedEnvelopes = packet.envelopes.slice(0, MAX_GOSSIP_BACKFILL_BATCH)
      let accepted = 0

      for (const env of boundedEnvelopes) {
        if (!env || typeof env !== 'object' || typeof env.id !== 'string') continue
        if (env.kind !== 'msg' && env.kind !== 'me') continue
        if (env.room !== room) continue
        if (typeof env.body === 'string' && env.body.length > MAX_ENVELOPE_BODY_CHARS) continue
        if (this.knownEnvelopeIdsByRoom.get(room)?.has(env.id)) continue

        const validSig = await verifyEnvelope(env)
        if (!validSig) continue

        if (!this.#rememberKnownEnvelopeId(room, env.id)) continue
        await saveRoomEnvelope(room, env)

        let ghUser = null
        if (env.meta?.claim) {
          const verifiedClaim = await this.#verifyPubkeyClaim(env.pubkey, env.meta.claim)
          if (verifiedClaim) ghUser = verifiedClaim.ghUser
        }

        accepted += 1
        this.emit('gossip-message', {
          id: env.id,
          kind: env.kind,
          room,
          from: env.from,
          nick: env.nick,
          fingerprint: env.fingerprint,
          ghUser,
          ts: env.ts,
          body: typeof env.body === 'string' ? env.body : '',
          verified: true,
          isSelf: env.pubkey === this.identity.pubkey,
          backfilled: true
        })
      }

      if (accepted > 0) {
        this.logWire('SCTP', `Gossip RX backfilled ${accepted} verified msg(s) in ${room}`, {
          peerId: peer.peerId
        })
      }
    }
  }

  #bindChatChannel (peer, dc) {
    dc.addEventListener('open', () => {
      if (this.destroyed || peer.dtlsStatus !== 'verified') return
      this.logWire('SCTP', `ch0:chat OPEN (${this.getPeerDisplayHandle(peer.peerId, peer.nick, peer.fingerprint)}, id=0, ordered)`, {
        peerId: peer.peerId
      })

      if (this.delegation) {
        signEnvelope(this.identity, {
          id: randomHex(8),
          kind: 'claim',
          room: '',
          from: this.localPeerId,
          nick: this.identity.nick,
          fingerprint: this.identity.fingerprint,
          ts: Date.now(),
          body: this.delegation.ghUser,
          meta: this.#buildClaimBundle()
        }).then((env) => this.#sendChatEnvelope(peer, env)).catch(() => {})
      }

      for (const sharedRoom of this.#getSharedRooms(peer.peerId)) {
        this.#initiateGossipForRoom(peer, sharedRoom).catch(() => {})
      }

      this.emit('peers-changed', { peerId: peer.peerId })
    })

    dc.addEventListener('close', () => {
      this.logWire('SCTP', `ch0:chat CLOSED (${this.getPeerDisplayHandle(peer.peerId, peer.nick, peer.fingerprint)})`, {
        peerId: peer.peerId
      })
      this.emit('peers-changed', { peerId: peer.peerId })
    })

    dc.addEventListener('message', async (event) => {
      if (this.destroyed || peer.dtlsStatus !== 'verified') return

      if (typeof event.data === 'string') {
        const byteLen = textEncoder.encode(event.data).byteLength
        peer.chatRxBytes += byteLen
        this.totals.chatRxBytes += byteLen
        this.emit('counters-updated', { totals: this.totals })

        let parsed
        try {
          parsed = JSON.parse(event.data)
        } catch {
          return
        }
        if (parsed && typeof parsed.type === 'string' && parsed.type.startsWith('sync:')) {
          await this.#handleGossipPacket(peer, parsed)
          return
        }
        await this.#handleChatEnvelope(peer, parsed)
      } else if (event.data instanceof ArrayBuffer) {
        peer.chatRxBytes += event.data.byteLength
        this.totals.chatRxBytes += event.data.byteLength
        this.emit('counters-updated', { totals: this.totals })
        await this.#handleBinaryFileChunk(peer, event.data)
      } else if (ArrayBuffer.isView(event.data)) {
        const slice = event.data.buffer.slice(
          event.data.byteOffset,
          event.data.byteOffset + event.data.byteLength
        )
        peer.chatRxBytes += slice.byteLength
        this.totals.chatRxBytes += slice.byteLength
        this.emit('counters-updated', { totals: this.totals })
        await this.#handleBinaryFileChunk(peer, slice)
      }
    })
  }

  #bindTelemetryChannel (peer, dc) {
    dc.addEventListener('open', () => {
      if (this.destroyed || peer.dtlsStatus !== 'verified') return
      this.logWire('SCTP', `ch1:telemetry OPEN (${this.getPeerDisplayHandle(peer.peerId, peer.nick, peer.fingerprint)}, id=1, unordered)`, {
        peerId: peer.peerId
      })
      this.#sendPingToPeer(peer)
      this.emit('peers-changed', { peerId: peer.peerId })
    })

    dc.addEventListener('close', () => {
      peer.rttMs = null
      this.logWire('SCTP', `ch1:telemetry CLOSED (${this.getPeerDisplayHandle(peer.peerId, peer.nick, peer.fingerprint)})`, {
        peerId: peer.peerId
      })
      this.emit('peers-changed', { peerId: peer.peerId })
    })

    dc.addEventListener('message', (event) => {
      if (this.destroyed || peer.dtlsStatus !== 'verified') return
      if (typeof event.data !== 'string') return
      const byteLen = textEncoder.encode(event.data).byteLength
      peer.telemetryRxBytes += byteLen
      this.totals.telemetryRxBytes += byteLen
      this.emit('counters-updated', { totals: this.totals })

      let msg
      try {
        msg = JSON.parse(event.data)
      } catch {
        return
      }

      if (msg.t === 'ping') {
        this.#sendTelemetry(peer, { t: 'pong', seq: msg.seq, ts: msg.ts })
      } else if (msg.t === 'pong' && typeof msg.ts === 'number') {
        peer.rttMs = Math.max(0, Math.round(performance.now() - msg.ts))
        this.emit('peers-changed', { peerId: peer.peerId })
      } else if (msg.t === 'typing' && typeof msg.room === 'string') {
        const verifiedClaim = this.verifiedClaimsByPeerId.get(peer.peerId) || null
        this.emit('peer-typing', {
          peerId: peer.peerId,
          nick: peer.nick,
          fingerprint: peer.fingerprint,
          ghUser: verifiedClaim?.ghUser || null,
          room: msg.room,
          active: Boolean(msg.active)
        })
      }
    })
  }

  #abortIncomingTransfer (transferId, reason = '') {
    const transfer = this.incomingFiles.get(transferId)
    if (!transfer) return
    if (transfer.inactivityTimer) {
      clearTimeout(transfer.inactivityTimer)
      transfer.inactivityTimer = null
    }
    this.incomingFiles.delete(transferId)
    if (reason) {
      this.logWire('SCTP', `Aborted incoming file ${transfer.name} (${reason})`, {
        peerId: transfer.from,
        transferId
      })
    }
  }

  #refreshTransferInactivityTimer (transfer) {
    if (transfer.inactivityTimer) {
      clearTimeout(transfer.inactivityTimer)
    }
    transfer.lastActivityAt = Date.now()
    transfer.inactivityTimer = setTimeout(() => {
      transfer.inactivityTimer = null
      this.#abortIncomingTransfer(transfer.transferId, '60s inactivity timeout')
    }, this.fileInactivityTimeoutMs)
    transfer.inactivityTimer?.unref?.()
  }

  #pruneExpiredIncomingTransfers (nowMs = Date.now()) {
    for (const [transferId, transfer] of [...this.incomingFiles.entries()]) {
      if (nowMs - transfer.lastActivityAt > this.fileInactivityTimeoutMs) {
        this.#abortIncomingTransfer(transferId, 'inactivity timeout')
      }
    }
  }

  #cleanupIncomingTransfersForPeer (peerId) {
    for (const [transferId, transfer] of [...this.incomingFiles.entries()]) {
      if (transfer.from === peerId) {
        this.#abortIncomingTransfer(transferId)
      }
    }
  }

  async #handleChatEnvelope (peer, env) {
    if (peer.dtlsStatus !== 'verified') return
    if (!env || typeof env !== 'object' || typeof env.kind !== 'string') return
    if (typeof env.body === 'string' && env.body.length > MAX_ENVELOPE_BODY_CHARS) return

    const verified = await verifyEnvelope(env)
    if (!verified) return

    const verifiedClaim = this.verifiedClaimsByPeerId.get(peer.peerId) || null

    switch (env.kind) {
      case 'msg':
      case 'me': {
        const room = env.room
        if (!room || !this.joinedRooms.has(room)) return
        if (!this.#rememberKnownEnvelopeId(room, env.id)) return
        await saveRoomEnvelope(room, env)

        const isDirectAuthor = !env.pubkey || !peer.pubkey || env.pubkey === peer.pubkey
        let ghUser = isDirectAuthor ? (verifiedClaim?.ghUser || null) : null
        if (!ghUser && env.meta?.claim) {
          const verifiedEnvClaim = await this.#verifyPubkeyClaim(env.pubkey, env.meta.claim)
          if (verifiedEnvClaim) ghUser = verifiedEnvClaim.ghUser
        }

        this.emit('chat-message', {
          id: env.id,
          kind: env.kind,
          room: env.room,
          from: env.from || peer.peerId,
          nick: env.nick || peer.nick,
          fingerprint: env.fingerprint || peer.fingerprint,
          ghUser,
          ts: env.ts || Date.now(),
          body: typeof env.body === 'string' ? env.body : '',
          pubkey: env.pubkey || '',
          meta: env.meta || null,
          verified: true
        })
        break
      }

      case 'dm': {
        let ghUser = verifiedClaim?.ghUser || null
        if (!ghUser && env.meta?.claim) {
          const verifiedEnvClaim = await this.#verifyPubkeyClaim(env.pubkey, env.meta.claim)
          if (verifiedEnvClaim) ghUser = verifiedEnvClaim.ghUser
        }
        this.emit('direct-message', {
          id: env.id,
          room: env.room,
          from: peer.peerId,
          nick: env.nick || peer.nick,
          fingerprint: env.fingerprint || peer.fingerprint,
          ghUser,
          ts: env.ts || Date.now(),
          body: typeof env.body === 'string' ? env.body : '',
          verified: true
        })
        break
      }

      case 'nick': {
        if (typeof env.body === 'string' && env.body.trim()) {
          const prevNick = peer.nick
          peer.nick = env.body.replace(/^[@~]+/, '').trim().slice(0, 24) || 'anon'
          this.emit('peer-nick', {
            peerId: peer.peerId,
            prevNick,
            nextNick: peer.nick,
            fingerprint: peer.fingerprint
          })
          this.emit('peers-changed', { peerId: peer.peerId })
        }
        break
      }

      case 'claim': {
        if (env.meta && env.pubkey) {
          const verifiedResult = await this.#verifyRemotePeerClaim(peer.peerId, env.pubkey, env.meta)
          if (verifiedResult) {
            this.emit('peer-claimed', {
              peerId: peer.peerId,
              nick: peer.nick,
              fingerprint: peer.fingerprint,
              ghUser: verifiedResult.ghUser,
              sshKeyFingerprint: verifiedResult.sshKeyFingerprint
            })
          }
        }
        break
      }

      case 'unclaim': {
        this.verifiedClaimsByPeerId.delete(peer.peerId)
        if (env.pubkey) this.verifiedClaimsByPubkey.delete(env.pubkey)
        if (peer.pubkey) this.verifiedClaimsByPubkey.delete(peer.pubkey)
        peer.verifiedClaim = null
        this.emit('peers-changed', { peerId: peer.peerId })
        break
      }

      case 'whois-req': {
        const resEnv = await signEnvelope(this.identity, {
          id: randomHex(8),
          kind: 'whois-res',
          room: env.room || '',
          from: this.localPeerId,
          nick: this.identity.nick,
          fingerprint: this.identity.fingerprint,
          ts: Date.now(),
          body: '',
          meta: {
            fullFingerprint: this.identity.fullFingerprint,
            alg: this.identity.alg,
            nostrPubkey: this.signaling.pubkey,
            rooms: [...this.joinedRooms],
            ghUser: this.delegation?.ghUser || null,
            sshKeyFingerprint: this.delegation?.sshKeyFingerprint || null,
            delegationExp: this.delegation?.exp || null
          }
        })
        this.#sendChatEnvelope(peer, resEnv)
        break
      }

      case 'whois-res': {
        const claim = verifiedClaim
        this.emit('whois-result', {
          room: env.room,
          peerId: peer.peerId,
          nostrPubkey: env.meta?.nostrPubkey || peer.nostrPubkey || '',
          nick: env.nick || peer.nick,
          fingerprint: env.fingerprint || peer.fingerprint,
          ghUser: claim?.ghUser || null,
          sshKeyFingerprint: claim?.sshKeyFingerprint || null,
          delegationExp: claim?.exp || null,
          fullFingerprint: env.meta?.fullFingerprint || 'unknown',
          alg: env.meta?.alg || env.alg || 'Ed25519',
          rooms: Array.isArray(env.meta?.rooms) ? env.meta.rooms : [],
          iceState: peer.pc.iceConnectionState,
          sctpState: peer.chatChannel?.readyState || 'closed',
          dtlsStatus: peer.dtlsStatus,
          rttMs: peer.rttMs,
          selectedCandidateType: peer.selectedCandidateType,
          verified: true
        })
        break
      }

      case 'file-meta': {
        const meta = env.meta
        if (!meta || typeof meta.transferId !== 'string') return
        const transferId = meta.transferId.trim().toLowerCase()
        if (!/^[0-9a-f]{32}$/.test(transferId)) return
        if (this.incomingFiles.has(transferId)) return
        if (typeof meta.size !== 'number' || !Number.isInteger(meta.size) || meta.size <= 0 || meta.size > MAX_FILE_BYTES) {
          return
        }
        const expectedChunks = Math.ceil(meta.size / CHUNK_SIZE)
        if (meta.totalChunks !== expectedChunks) return

        this.#pruneExpiredIncomingTransfers()

        let activeForPeer = 0
        for (const existing of this.incomingFiles.values()) {
          if (existing.from === peer.peerId) {
            activeForPeer += 1
          }
        }
        if (activeForPeer >= MAX_ACTIVE_TRANSFERS_PER_PEER || this.incomingFiles.size >= MAX_ACTIVE_TRANSFERS_GLOBAL) {
          this.logWire('SCTP', `Rejected file-meta ${String(meta.name || 'file.bin').slice(0, 64)} (transfer cap reached)`, {
            peerId: peer.peerId,
            transferId
          })
          return
        }

        const safeName = String(meta.name || 'file.bin').replace(/[/\\]/g, '_').slice(0, 128) || 'file.bin'
        const safeMime = sanitizeFileMime(meta.mime)

        const transfer = {
          transferId,
          room: env.room,
          from: peer.peerId,
          nick: env.nick || peer.nick,
          fingerprint: env.fingerprint || peer.fingerprint,
          ghUser: verifiedClaim?.ghUser || null,
          name: safeName,
          size: meta.size,
          mime: safeMime,
          sha256: typeof meta.sha256 === 'string' ? meta.sha256 : null,
          totalChunks: meta.totalChunks,
          receivedChunks: 0,
          receivedBytes: 0,
          chunks: new Array(meta.totalChunks),
          verified: true,
          ts: env.ts || Date.now(),
          lastActivityAt: Date.now(),
          inactivityTimer: null
        }

        this.#refreshTransferInactivityTimer(transfer)
        this.incomingFiles.set(transferId, transfer)

        this.logWire('SCTP', `RX file-meta ${safeName} (${meta.size} B, ${meta.totalChunks} chunks)`, {
          peerId: peer.peerId
        })

        this.emit('file-progress', {
          transferId,
          room: env.room,
          direction: 'rx',
          nick: env.nick || peer.nick,
          fingerprint: env.fingerprint || peer.fingerprint,
          ghUser: verifiedClaim?.ghUser || null,
          name: safeName,
          size: meta.size,
          transferred: 0,
          verified: true
        })
        break
      }

      default:
        break
    }
  }

  async #handleBinaryFileChunk (peer, arrayBuffer) {
    if (peer.dtlsStatus !== 'verified') return
    const chunk = unpackFileChunk(arrayBuffer)
    if (!chunk) return
    const transfer = this.incomingFiles.get(chunk.transferId)
    if (!transfer || transfer.from !== peer.peerId) return

    if (Date.now() - transfer.lastActivityAt > this.fileInactivityTimeoutMs) {
      this.#abortIncomingTransfer(transfer.transferId, 'inactivity timeout')
      return
    }

    if (
      chunk.totalChunks !== transfer.totalChunks ||
      chunk.chunkIndex >= transfer.totalChunks ||
      transfer.chunks[chunk.chunkIndex]
    ) {
      return
    }

    const payloadLen = chunk.payload.byteLength
    if (payloadLen === 0 || payloadLen > CHUNK_SIZE) {
      this.#abortIncomingTransfer(transfer.transferId, 'chunk exceeds CHUNK_SIZE')
      return
    }

    if (transfer.receivedBytes + payloadLen > transfer.size) {
      this.#abortIncomingTransfer(transfer.transferId, 'received bytes exceed declared size')
      return
    }

    const isLastRemainingChunk = transfer.receivedChunks + 1 === transfer.totalChunks
    if (isLastRemainingChunk && transfer.receivedBytes + payloadLen !== transfer.size) {
      this.#abortIncomingTransfer(transfer.transferId, 'final byte count mismatch')
      return
    }

    transfer.chunks[chunk.chunkIndex] = new Uint8Array(chunk.payload)
    transfer.receivedChunks += 1
    transfer.receivedBytes += payloadLen
    this.#refreshTransferInactivityTimer(transfer)

    this.emit('file-progress', {
      transferId: transfer.transferId,
      room: transfer.room,
      direction: 'rx',
      nick: transfer.nick,
      fingerprint: transfer.fingerprint,
      ghUser: transfer.ghUser,
      name: transfer.name,
      size: transfer.size,
      transferred: transfer.receivedBytes,
      verified: transfer.verified
    })

    if (transfer.receivedChunks === transfer.totalChunks) {
      if (transfer.inactivityTimer) {
        clearTimeout(transfer.inactivityTimer)
        transfer.inactivityTimer = null
      }
      this.incomingFiles.delete(transfer.transferId)

      const safeMime = sanitizeFileMime(transfer.mime)
      const blob = new Blob(transfer.chunks, { type: safeMime })

      let hashVerified = transfer.verified
      let computedSha256 = null
      try {
        const fullBuf = await blob.arrayBuffer()
        const hashed = await hashArrayBufferSha256Async(fullBuf)
        computedSha256 = hashed.sha256
        if (transfer.sha256 && transfer.sha256 !== computedSha256) {
          hashVerified = false
        }
      } catch {
        // Ignore hash check error
      }

      this.logWire('SCTP', `RX file complete ${transfer.name} (${transfer.size} B, sha256:${(computedSha256 || '').slice(0, 12)})`, {
        peerId: peer.peerId
      })
      this.emit('file-complete', {
        transferId: transfer.transferId,
        room: transfer.room,
        direction: 'rx',
        from: transfer.from,
        nick: transfer.nick,
        fingerprint: transfer.fingerprint,
        ghUser: transfer.ghUser,
        name: transfer.name,
        size: transfer.size,
        mime: safeMime,
        sha256: computedSha256,
        blob,
        verified: hashVerified,
        ts: transfer.ts
      })
    }
  }

  #sendRawChatJson (peer, obj) {
    if (peer.dtlsStatus !== 'verified') return false
    const dc = peer.chatChannel
    if (!dc || dc.readyState !== 'open') return false
    const encoded = JSON.stringify(obj)
    const byteLen = textEncoder.encode(encoded).byteLength
    dc.send(encoded)
    peer.chatTxBytes += byteLen
    this.totals.chatTxBytes += byteLen
    this.emit('counters-updated', { totals: this.totals })
    return true
  }

  #sendChatEnvelope (peer, envelope) {
    return this.#sendRawChatJson(peer, envelope)
  }

  #sendTelemetry (peer, payload) {
    if (peer.dtlsStatus !== 'verified') return false
    const dc = peer.telemetryChannel
    if (!dc || dc.readyState !== 'open') return false
    const encoded = JSON.stringify(payload)
    const byteLen = textEncoder.encode(encoded).byteLength
    dc.send(encoded)
    peer.telemetryTxBytes += byteLen
    this.totals.telemetryTxBytes += byteLen
    this.emit('counters-updated', { totals: this.totals })
    return true
  }

  #sendPingToPeer (peer) {
    if (peer.dtlsStatus !== 'verified') return
    if (!peer.telemetryChannel || peer.telemetryChannel.readyState !== 'open') return
    peer.pingSeq += 1
    this.#sendTelemetry(peer, {
      t: 'ping',
      seq: peer.pingSeq,
      ts: performance.now()
    })
  }

  #sendLatencyPings () {
    for (const peer of this.peers.values()) {
      this.#sendPingToPeer(peer)
    }
  }

  async #pollRtcStats () {
    for (const peer of this.peers.values()) {
      if (peer.pc.connectionState === 'closed' || typeof peer.pc.getStats !== 'function') continue
      try {
        const stats = await peer.pc.getStats()
        const localCandidates = new Map()
        const remoteCandidates = new Map()
        let selectedPair = null

        for (const report of stats.values()) {
          if (report.type === 'local-candidate') {
            localCandidates.set(report.id, report)
          } else if (report.type === 'remote-candidate') {
            remoteCandidates.set(report.id, report)
          } else if (report.type === 'candidate-pair' && (report.nominated || report.state === 'succeeded')) {
            if (!selectedPair || report.nominated) {
              selectedPair = report
            }
          }
        }

        if (selectedPair) {
          const local = localCandidates.get(selectedPair.localCandidateId)
          const remote = remoteCandidates.get(selectedPair.remoteCandidateId)
          const label = [local?.candidateType, remote?.candidateType].filter(Boolean).join(' -> ')
          if (label && label !== peer.selectedCandidateType) {
            peer.selectedCandidateType = label
            this.logWire('ICE', `Selected pair (${this.getPeerDisplayHandle(peer.peerId, peer.nick, peer.fingerprint)}): ${label}`, {
              peerId: peer.peerId
            })
            this.emit('peers-changed', { peerId: peer.peerId })
          }
        }
      } catch {
        // Ignore transient getStats errors
      }
    }
  }

  async sendRoomMessage (room, body, kind = 'msg') {
    const safeBody = String(body ?? '').slice(0, MAX_ENVELOPE_BODY_CHARS)
    const claimBundle = this.#buildClaimBundle()
    const envelope = await signEnvelope(this.identity, {
      id: randomHex(8),
      kind,
      room,
      from: this.localPeerId,
      nick: this.identity.nick,
      fingerprint: this.identity.fingerprint,
      ts: Date.now(),
      body: safeBody,
      meta: claimBundle ? { claim: claimBundle } : null
    })

    this.#rememberKnownEnvelopeId(room, envelope.id)
    await saveRoomEnvelope(room, envelope)

    let delivered = 0
    const roomMembers = this.roomPeers.get(room)
    if (roomMembers) {
      for (const peerId of roomMembers.keys()) {
        if (peerId === this.localPeerId) continue
        const peer = this.peers.get(peerId)
        if (peer && this.#sendChatEnvelope(peer, envelope)) {
          delivered += 1
        }
      }
    }

    return {
      envelope,
      ghUser: this.delegation?.ghUser || null,
      delivered
    }
  }

  async sendDirectMessage (room, targetQuery, body) {
    const matches = this.#findMatchingPeers(targetQuery)
    if (matches.length === 0) {
      return { delivered: 0, targetHandle: null }
    }
    const target = matches[0]
    const safeBody = String(body ?? '').slice(0, MAX_ENVELOPE_BODY_CHARS)
    const claimBundle = this.#buildClaimBundle()
    const envelope = await signEnvelope(this.identity, {
      id: randomHex(8),
      kind: 'dm',
      room,
      from: this.localPeerId,
      nick: this.identity.nick,
      fingerprint: this.identity.fingerprint,
      ts: Date.now(),
      body: safeBody,
      meta: claimBundle ? { claim: claimBundle } : null
    })
    const ok = this.#sendChatEnvelope(target, envelope)
    return {
      envelope,
      ghUser: this.delegation?.ghUser || null,
      delivered: ok ? 1 : 0,
      targetHandle: this.getPeerDisplayHandle(target.peerId, target.nick, target.fingerprint)
    }
  }

  sendTyping (room, active) {
    const roomMembers = this.roomPeers.get(room)
    if (!roomMembers) return
    for (const peerId of roomMembers.keys()) {
      if (peerId === this.localPeerId) continue
      const peer = this.peers.get(peerId)
      if (peer) {
        this.#sendTelemetry(peer, { t: 'typing', room, active })
      }
    }
  }

  #findMatchingPeers (targetQuery) {
    const q = targetQuery.trim().toLowerCase()
    const qClean = q.replace(/^[@~]/, '')
    const matches = []
    for (const peer of this.peers.values()) {
      const claim = this.verifiedClaimsByPeerId.get(peer.peerId)
      const tag = `${peer.nick}#${peer.fingerprint}`.toLowerCase()
      const tildeTag = `~${tag}`
      const atTag = claim ? `@${claim.ghUser}` : ''
      if (
        peer.peerId.toLowerCase() === q ||
        peer.nick.toLowerCase() === qClean ||
        tag === qClean ||
        tildeTag === q ||
        (atTag && (atTag === q || claim.ghUser === qClean)) ||
        peer.fingerprint.toLowerCase() === qClean
      ) {
        matches.push(peer)
      }
    }
    return matches
  }

  async sendWhois (room, targetQuery) {
    const matches = this.#findMatchingPeers(targetQuery)

    const reqEnv = await signEnvelope(this.identity, {
      id: randomHex(8),
      kind: 'whois-req',
      room,
      from: this.localPeerId,
      nick: this.identity.nick,
      fingerprint: this.identity.fingerprint,
      ts: Date.now(),
      body: String(targetQuery || '').slice(0, 128)
    })

    for (const peer of matches) {
      this.#sendChatEnvelope(peer, reqEnv)
    }

    return matches.map((p) => {
      const rawClaim = this.verifiedClaimsByPeerId.get(p.peerId) || null
      const claim = rawClaim && p.dtlsStatus !== 'mismatch' ? rawClaim : null
      return {
        peerId: p.peerId,
        nostrPubkey: p.nostrPubkey,
        nick: p.nick,
        fingerprint: p.fingerprint,
        ghUser: claim?.ghUser || null,
        sshKeyFingerprint: claim?.sshKeyFingerprint || null,
        delegationExp: claim?.exp || null,
        iceState: p.pc.iceConnectionState,
        sctpState: p.chatChannel?.readyState || 'closed',
        dtlsStatus: p.dtlsStatus,
        rttMs: p.rttMs,
        selectedCandidateType: p.selectedCandidateType,
        rooms: this.#getSharedRooms(p.peerId)
      }
    })
  }

  async sendFileToRoom (room, file) {
    if (!file || file.size === 0) {
      throw new Error('Cannot send an empty file')
    }
    if (file.size > MAX_FILE_BYTES) {
      throw new Error(`File exceeds ${Math.round(MAX_FILE_BYTES / (1024 * 1024))} MiB P2P limit`)
    }

    const targets = []
    const roomMembers = this.roomPeers.get(room)
    if (roomMembers) {
      for (const peerId of roomMembers.keys()) {
        if (peerId === this.localPeerId) continue
        const peer = this.peers.get(peerId)
        if (peer && peer.dtlsStatus === 'verified' && peer.chatChannel && peer.chatChannel.readyState === 'open') {
          targets.push(peer)
        }
      }
    }

    const buffer = await file.arrayBuffer()
    const hashed = await hashArrayBufferSha256Async(buffer)

    const transferId = randomHex(16)
    const totalChunks = Math.ceil(file.size / CHUNK_SIZE)
    const safeName = String(file.name || 'file.bin').replace(/[/\\]/g, '_').slice(0, 128) || 'file.bin'
    const safeMime = sanitizeFileMime(file.type)

    const metaEnv = await signEnvelope(this.identity, {
      id: randomHex(8),
      kind: 'file-meta',
      room,
      from: this.localPeerId,
      nick: this.identity.nick,
      fingerprint: this.identity.fingerprint,
      ts: Date.now(),
      body: safeName,
      meta: {
        transferId,
        name: safeName,
        size: file.size,
        mime: safeMime,
        sha256: hashed.sha256,
        totalChunks
      }
    })

    for (const peer of targets) {
      this.#sendChatEnvelope(peer, metaEnv)
    }

    this.logWire('SCTP', `TX file ${safeName} (${file.size} B, ${totalChunks} chunks, sha256:${hashed.sha256.slice(0, 12)}) -> ${targets.length} peer(s)`, {
      room,
      transferId
    })

    this.emit('file-progress', {
      transferId,
      room,
      direction: 'tx',
      nick: this.identity.nick,
      fingerprint: this.identity.fingerprint,
      ghUser: this.delegation?.ghUser || null,
      name: safeName,
      size: file.size,
      transferred: 0,
      peerCount: targets.length,
      verified: true
    })

    const bytes = new Uint8Array(buffer)

    for (let idx = 0; idx < totalChunks; idx++) {
      const start = idx * CHUNK_SIZE
      const end = Math.min(start + CHUNK_SIZE, bytes.byteLength)
      const slice = bytes.subarray(start, end)
      const packet = packFileChunk(transferId, idx, totalChunks, slice)

      for (const peer of targets) {
        const dc = peer.chatChannel
        if (!dc || dc.readyState !== 'open' || peer.dtlsStatus !== 'verified') continue
        if (dc.bufferedAmount > BUFFER_HIGH_WATER) {
          await waitForBufferLow(dc)
        }
        if (dc.readyState === 'open' && peer.dtlsStatus === 'verified') {
          dc.send(packet)
          peer.chatTxBytes += packet.byteLength
          this.totals.chatTxBytes += packet.byteLength
        }
      }

      this.emit('counters-updated', { totals: this.totals })
      this.emit('file-progress', {
        transferId,
        room,
        direction: 'tx',
        nick: this.identity.nick,
        fingerprint: this.identity.fingerprint,
        ghUser: this.delegation?.ghUser || null,
        name: safeName,
        size: file.size,
        transferred: end,
        peerCount: targets.length,
        verified: true
      })
    }

    this.emit('file-complete', {
      transferId,
      room,
      direction: 'tx',
      from: this.localPeerId,
      nick: this.identity.nick,
      fingerprint: this.identity.fingerprint,
      ghUser: this.delegation?.ghUser || null,
      name: safeName,
      size: file.size,
      mime: safeMime,
      sha256: hashed.sha256,
      blob: new Blob([bytes], { type: safeMime }),
      peerCount: targets.length,
      verified: true,
      ts: Date.now()
    })

    return { transferId, deliveredPeers: targets.length, sha256: hashed.sha256 }
  }

  #destroyPeer (peerId, options = {}) {
    const peer = this.peers.get(peerId)
    this.#cleanupIncomingTransfersForPeer(peerId)
    if (!peer) return
    if (peer.disconnectedTimer) {
      clearTimeout(peer.disconnectedTimer)
      peer.disconnectedTimer = null
    }
    this.#clearOfferWatchdog(peer)
    this.peers.delete(peerId)
    if (!options.preserveClaim) {
      this.verifiedClaimsByPeerId.delete(peerId)
      this.claimCheckInFlight.delete(peerId)
    }
    try { peer.chatChannel?.close() } catch {}
    try { peer.telemetryChannel?.close() } catch {}
    try { peer.pc?.close() } catch {}
    this.logWire('SCTP', `Closed peer session ${peer.nick}#${peer.fingerprint}`, { peerId })
    this.emit('peers-changed', { peerId })
  }

  destroy () {
    this.destroyed = true
    if (this.pingTimer) clearInterval(this.pingTimer)
    if (this.statsTimer) clearInterval(this.statsTimer)
    if (this.presenceTimer) clearInterval(this.presenceTimer)
    if (this._iceRefreshTimer) {
      clearTimeout(this._iceRefreshTimer)
      this._iceRefreshTimer = null
    }
    if (this._relayOpenAnnounceTimer) {
      clearTimeout(this._relayOpenAnnounceTimer)
      this._relayOpenAnnounceTimer = null
    }
    if (typeof window !== 'undefined' && typeof window.removeEventListener === 'function') {
      if (this._onPageHide) window.removeEventListener('pagehide', this._onPageHide)
      if (this._onWindowOnline) window.removeEventListener('online', this._onWindowOnline)
      if (this._onWindowOffline) window.removeEventListener('offline', this._onWindowOffline)
    }
    if (this._netConn && typeof this._netConn.removeEventListener === 'function' && this._onNetConnChange) {
      this._netConn.removeEventListener('change', this._onNetConnChange)
    }
    try { this.tabChannel?.close() } catch {}
    for (const transferId of [...this.incomingFiles.keys()]) {
      this.#abortIncomingTransfer(transferId)
    }
    for (const peerId of [...this.peers.keys()]) {
      this.#destroyPeer(peerId)
    }
    this.signaling.destroy()
  }
}
