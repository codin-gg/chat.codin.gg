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
const STUN_SERVER = 'stun:stun.cloudflare.com:3478'
const CHUNK_SIZE = 16384
const BUFFER_LOW_THRESHOLD = 65536
const BUFFER_HIGH_WATER = 262144
const MAX_FILE_BYTES = 50 * 1024 * 1024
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
    localStorage.setItem(IDENTITY_STORAGE_KEY, JSON.stringify(record))
    localStorage.removeItem(DELEGATION_STORAGE_KEY)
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
    localStorage.setItem(DELEGATION_STORAGE_KEY, JSON.stringify(delegation))
  } catch {
    // Ignore storage error
  }
}

export function clearStoredDelegation () {
  try {
    localStorage.removeItem(DELEGATION_STORAGE_KEY)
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
  const data = canonicalEnvelopeBytes(envelope)
  const signParams = identity.alg === 'Ed25519'
    ? { name: 'Ed25519' }
    : { name: 'ECDSA', hash: 'SHA-256' }
  const sigBuf = await globalThis.crypto.subtle.sign(signParams, identity.privateKey, data)
  return {
    ...envelope,
    alg: identity.alg,
    pubkey: identity.pubkey,
    sig: bytesToBase64(new Uint8Array(sigBuf))
  }
}

export async function verifyEnvelope (envelope) {
  if (!envelope || !envelope.pubkey || !envelope.sig || !envelope.alg) {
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

export function extractSdpFingerprints (sdp) {
  if (typeof sdp !== 'string') return []
  const matches = []
  const lines = sdp.split(/\r?\n/)
  for (const line of lines) {
    if (line.startsWith('a=fingerprint:')) {
      matches.push(line.slice('a=fingerprint:'.length).trim())
    }
  }
  return [...new Set(matches)]
}

export function extractSha256Fingerprint (sdp) {
  const fps = extractSdpFingerprints(sdp)
  const sha256 = fps.find((f) => f.toLowerCase().startsWith('sha-256 '))
  return sha256 ? sha256.toLowerCase() : null
}

function canonicalDtlsProofBytes ({ from, to, room, dtlsFingerprint, ts }) {
  return textEncoder.encode(JSON.stringify({
    from,
    to,
    room,
    dtlsFingerprint: String(dtlsFingerprint || '').toLowerCase(),
    ts
  }))
}

export async function signDtlsProof (identity, { from, to, room, dtlsFingerprint, ts = Date.now() }) {
  const normalizedFp = String(dtlsFingerprint || '').toLowerCase()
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
  const remoteSha256 = extractSha256Fingerprint(remoteSdp)
  if (!remoteSha256) {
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
  if (String(proof.dtlsFingerprint || '').toLowerCase() !== remoteSha256) {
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
      dtlsFingerprint: remoteSha256,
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

function packFileChunk (transferIdHex, chunkIndex, totalChunks, sliceBytes) {
  const idBytes = hexToBytes(transferIdHex.padEnd(32, '0').slice(0, 32))
  const packet = new Uint8Array(24 + sliceBytes.byteLength)
  packet.set(idBytes, 0)
  const view = new DataView(packet.buffer)
  view.setUint32(16, chunkIndex, false)
  view.setUint32(20, totalChunks, false)
  packet.set(sliceBytes, 24)
  return packet.buffer
}

function unpackFileChunk (arrayBuffer) {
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
    this.localPeerId = getOrCreateSessionPeerId(identity.fingerprint)
    this.signaling = options.signaling || new NostrSignalingPool()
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

    this.totals = {
      chatTxBytes: 0,
      chatRxBytes: 0,
      telemetryTxBytes: 0,
      telemetryRxBytes: 0
    }

    this.#setupTabCollisionGuard()
    this.#bindSignalingEvents()

    this.pingTimer = setInterval(() => this.#sendLatencyPings(), PING_INTERVAL_MS)
    this.statsTimer = setInterval(() => this.#pollRtcStats(), STATS_INTERVAL_MS)
    this.presenceTimer = setInterval(() => this.#heartbeatPresenceAndPrune(), PRESENCE_HEARTBEAT_MS)

    if (typeof window !== 'undefined') {
      this._onPageHide = () => {
        for (const room of this.joinedRooms) {
          this.signaling.publishRoomEphemeral(room, {
            type: 'leave',
            room,
            peerId: this.localPeerId
          }).catch(() => {})
        }
      }
      window.addEventListener('pagehide', this._onPageHide)
    }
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
          // Duplicated browser tab cloned sessionStorage -> rotate per-tab peerId & Nostr transport keypair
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

  #bindSignalingEvents () {
    this.signaling.addEventListener('state', ({ detail }) => {
      this.wsState = detail.state
      this.emit('ws-state', { state: detail.state, relays: detail.relays })
    })

    this.signaling.addEventListener('relays-changed', ({ detail }) => {
      this.emit('relays-changed', { relays: detail.relays })
    })

    this.signaling.addEventListener('relay-open', () => {
      for (const room of this.joinedRooms) {
        this.#announcePresence(room).catch(() => {})
      }
    })

    this.signaling.addEventListener('wire', ({ detail }) => {
      this.logWire(detail.category || 'NOSTR', detail.summary || '', detail)
    })

    this.signaling.addEventListener('signal', ({ detail }) => {
      this.#handleNostrSignal(detail).catch(() => {})
    })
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

  async #announcePresence (room, replyUnicastPubkey = null) {
    if (!this.joinedRooms.has(room)) return
    const payload = {
      type: 'announce',
      room,
      peerId: this.localPeerId,
      nostrPubkey: this.signaling.pubkey,
      nick: this.identity.nick,
      fingerprint: this.identity.fingerprint,
      pubkey: this.identity.pubkey,
      claim: this.#buildClaimBundle(),
      ts: Date.now()
    }
    if (replyUnicastPubkey) {
      await this.signaling.publishRoomEphemeral(room, payload, replyUnicastPubkey)
    } else {
      await this.signaling.publishRoomPresence(room, this.localPeerId, payload)
    }
  }

  async #heartbeatPresenceAndPrune () {
    const now = Date.now()
    let prunedAny = false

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
    if (!this.knownEnvelopeIdsByRoom.has(room)) {
      this.knownEnvelopeIdsByRoom.set(room, new Set())
    }
    const idSet = this.knownEnvelopeIdsByRoom.get(room)
    const verifiedItems = []

    for (const env of cached) {
      const valid = await verifyEnvelope(env)
      if (!valid) continue
      idSet.add(env.id)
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
      // Trigger gossip catch-up on already-open peers sharing this newly joined room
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
    this.signaling.publishRoomEphemeral(room, {
      type: 'leave',
      room,
      peerId: this.localPeerId
    }).catch(() => {})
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

    // Pure P2P verification against GitHub's /keys + /ssh_signing_keys (zero trusted server handle reservation)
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
    this.verifiedClaimsByPubkey.set(this.identity.pubkey, delegation)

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
    const cached = this.verifiedClaimsByPubkey.get(pubkeyB64)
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
    this.verifiedClaimsByPubkey.set(pubkeyB64, verified)
    return verified
  }

  async #verifyRemotePeerClaim (peerId, pubkeyB64, claimPayload) {
    if (!claimPayload || !claimPayload.ghUser || !claimPayload.challenge || !claimPayload.sshsig) {
      if (this.verifiedClaimsByPeerId.has(peerId)) {
        this.verifiedClaimsByPeerId.delete(peerId)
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
    if (!this.joinedRooms.has(room) || !payload || typeof payload !== 'object') return

    switch (payload.type) {
      case 'announce': {
        const peerId = typeof payload.peerId === 'string' ? payload.peerId.trim() : ''
        if (!peerId || peerId === this.localPeerId || !/^[a-zA-Z0-9_-]{6,64}$/.test(peerId)) {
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
          lastSeen: Date.now()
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
        } else if (!meta.claim && this.verifiedClaimsByPeerId.has(peerId)) {
          this.verifiedClaimsByPeerId.delete(peerId)
        }

        if (isNewInRoom) {
          this.emit('room-presence', { room, action: 'join', peer: meta })
          // Immediately unicast our presence back so the newcomer discovers us in < 1 RTT
          this.#announcePresence(room, meta.nostrPubkey).catch(() => {})
        }

        this.#reconcilePeers()
        this.#refreshRoomCounts()
        this.emit('peers-changed', { room, peerId })
        break
      }

      case 'leave': {
        const peerId = payload.peerId
        const roomMap = this.roomPeers.get(room)
        if (roomMap && peerId && roomMap.has(peerId)) {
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
        await this.#handleRtcSignal({
          ...payload,
          room,
          nostrPubkey
        })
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

  #createPeerConnection (remotePeerId, meta = {}) {
    const polite = this.localPeerId < remotePeerId
    const pc = new RTCPeerConnection({
      iceServers: [{ urls: STUN_SERVER }]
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
      dtlsStatus: 'pending',
      dtlsError: null,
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

    pc.addEventListener('negotiationneeded', async () => {
      if (!this.peers.has(remotePeerId)) return
      const sharedRoom = this.#getSharedRooms(remotePeerId)[0]
      if (!sharedRoom) return
      try {
        peer.makingOffer = true
        await pc.setLocalDescription()
        peer.localFingerprints = extractSdpFingerprints(pc.localDescription?.sdp)
        const localSha256 = extractSha256Fingerprint(pc.localDescription?.sdp)
        const dtlsProof = localSha256
          ? await signDtlsProof(this.identity, {
              from: this.localPeerId,
              to: remotePeerId,
              room: sharedRoom,
              dtlsFingerprint: localSha256,
              ts: Date.now()
            })
          : null

        this.logWire('SDP', `TX ${pc.localDescription.type} -> ${this.getPeerDisplayHandle(remotePeerId, peer.nick, peer.fingerprint)} (NIP-01 kind:24242)`, {
          peerId: remotePeerId,
          role: polite ? 'polite' : 'impolite',
          fingerprints: peer.localFingerprints
        })

        await this.signaling.publishRoomEphemeral(sharedRoom, {
          type: pc.localDescription.type,
          room: sharedRoom,
          from: this.localPeerId,
          to: remotePeerId,
          pubkey: this.identity.pubkey,
          nick: this.identity.nick,
          fingerprint: this.identity.fingerprint,
          claim: this.#buildClaimBundle(),
          data: pc.localDescription,
          dtlsProof
        }, peer.nostrPubkey || null)
      } catch (err) {
        this.logWire('SDP', `Negotiation error with ${peer.nick}#${peer.fingerprint}: ${err.message}`, {
          peerId: remotePeerId
        })
      } finally {
        peer.makingOffer = false
      }
    })

    pc.addEventListener('icecandidate', ({ candidate }) => {
      if (!candidate) return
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
        type: 'ice',
        room: sharedRoom,
        from: this.localPeerId,
        to: remotePeerId,
        data: candidate
      }, peer.nostrPubkey || null).catch(() => {})
    })

    pc.addEventListener('iceconnectionstatechange', () => {
      this.logWire('ICE', `ICE state ${this.getPeerDisplayHandle(remotePeerId, peer.nick, peer.fingerprint)}: ${pc.iceConnectionState}`, {
        peerId: remotePeerId,
        iceState: pc.iceConnectionState
      })
      if (pc.iceConnectionState === 'failed') {
        pc.restartIce()
      }
      this.emit('peers-changed', { peerId: remotePeerId })
    })

    pc.addEventListener('connectionstatechange', () => {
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

  async #handleRtcSignal (msg) {
    const remotePeerId = msg.from
    if (!this.roomPeers.has(msg.room)) {
      this.roomPeers.set(msg.room, new Map())
    }
    const roomMap = this.roomPeers.get(msg.room)
    if (!roomMap.has(remotePeerId)) {
      roomMap.set(remotePeerId, {
        peerId: remotePeerId,
        nostrPubkey: msg.nostrPubkey || '',
        nick: msg.nick || 'anon',
        fingerprint: msg.fingerprint || '0000',
        pubkey: msg.pubkey || '',
        claim: msg.claim || null,
        lastSeen: Date.now()
      })
    } else {
      const existingMeta = roomMap.get(remotePeerId)
      existingMeta.lastSeen = Date.now()
      if (msg.nostrPubkey) existingMeta.nostrPubkey = msg.nostrPubkey
      if (msg.pubkey) existingMeta.pubkey = msg.pubkey
    }

    let peer = this.peers.get(remotePeerId)
    if (!peer) {
      const meta = roomMap.get(remotePeerId) || {}
      peer = this.#createPeerConnection(remotePeerId, meta)
    }

    if (msg.nostrPubkey) peer.nostrPubkey = msg.nostrPubkey
    if (msg.pubkey && !peer.pubkey) peer.pubkey = msg.pubkey
    if (msg.claim && peer.pubkey) {
      this.#verifyRemotePeerClaim(remotePeerId, peer.pubkey, msg.claim).catch(() => {})
    }

    const { pc } = peer

    if (msg.type === 'offer' || msg.type === 'answer') {
      const description = msg.data
      if (!description || !description.type) return

      try {
        const readyForOffer = !peer.makingOffer &&
          (pc.signalingState === 'stable' || peer.isSettingRemoteAnswerPending)
        const offerCollision = description.type === 'offer' && !readyForOffer

        peer.ignoreOffer = !peer.polite && offerCollision
        if (peer.ignoreOffer) {
          this.logWire('SDP', `Glare ignored (impolite) from ${this.getPeerDisplayHandle(remotePeerId, peer.nick, peer.fingerprint)}`, {
            peerId: remotePeerId
          })
          return
        }

        peer.isSettingRemoteAnswerPending = description.type === 'answer'
        await pc.setRemoteDescription(description)
        peer.isSettingRemoteAnswerPending = false

        const appliedRemoteSdp = pc.currentRemoteDescription?.sdp || pc.remoteDescription?.sdp || description.sdp
        peer.remoteFingerprints = extractSdpFingerprints(appliedRemoteSdp)

        const dtlsCheck = await verifyDtlsProof(msg.dtlsProof, {
          expectedFrom: remotePeerId,
          expectedTo: this.localPeerId,
          expectedRoom: msg.room,
          remoteSdp: appliedRemoteSdp,
          expectedPubkey: peer.pubkey || null
        })

        if (dtlsCheck.valid) {
          peer.dtlsStatus = 'verified'
          peer.dtlsError = null
          if (!peer.pubkey) peer.pubkey = dtlsCheck.pubkey
          this.logWire('SDP', `DTLS-BIND VERIFIED <- ${this.getPeerDisplayHandle(remotePeerId, peer.nick, peer.fingerprint)} (${dtlsCheck.dtlsFingerprint.slice(0, 31)}...)`, {
            peerId: remotePeerId,
            dtlsStatus: 'verified'
          })
        } else {
          peer.dtlsStatus = 'mismatch'
          peer.dtlsError = dtlsCheck.error
          this.logWire('SYS', `DTLS-BIND MITM ALERT (${this.getPeerDisplayHandle(remotePeerId, peer.nick, peer.fingerprint)}): ${dtlsCheck.error}`, {
            peerId: remotePeerId,
            dtlsStatus: 'mismatch'
          })
          this.emit('dtls-mitm-alert', {
            room: msg.room,
            peerId: remotePeerId,
            handle: this.getPeerDisplayHandle(remotePeerId, peer.nick, peer.fingerprint),
            error: dtlsCheck.error
          })
        }

        if (description.type === 'offer') {
          await pc.setLocalDescription()
          peer.localFingerprints = extractSdpFingerprints(pc.localDescription?.sdp)
          const localSha256 = extractSha256Fingerprint(pc.localDescription?.sdp)
          const dtlsProof = localSha256
            ? await signDtlsProof(this.identity, {
                from: this.localPeerId,
                to: remotePeerId,
                room: msg.room,
                dtlsFingerprint: localSha256,
                ts: Date.now()
              })
            : null

          this.logWire('SDP', `TX answer -> ${this.getPeerDisplayHandle(remotePeerId, peer.nick, peer.fingerprint)} (NIP-01 kind:24242)`, {
            peerId: remotePeerId,
            fingerprints: peer.localFingerprints
          })
          await this.signaling.publishRoomEphemeral(msg.room, {
            type: 'answer',
            room: msg.room,
            from: this.localPeerId,
            to: remotePeerId,
            pubkey: this.identity.pubkey,
            nick: this.identity.nick,
            fingerprint: this.identity.fingerprint,
            claim: this.#buildClaimBundle(),
            data: pc.localDescription,
            dtlsProof
          }, peer.nostrPubkey || null)
        }
        this.emit('peers-changed', { peerId: remotePeerId })
      } catch (err) {
        peer.isSettingRemoteAnswerPending = false
        this.logWire('SDP', `SDP apply failed (${peer.nick}#${peer.fingerprint}): ${err.message}`, {
          peerId: remotePeerId
        })
      }
    } else if (msg.type === 'ice') {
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
        await pc.addIceCandidate(candidate)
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
    const cached = await loadRoomEnvelopes(room)
    const ids = cached.map((env) => env.id)
    this.#sendRawChatJson(peer, {
      type: 'sync:have',
      ch: room,
      ids
    })
  }

  async #handleGossipPacket (peer, packet) {
    const room = packet.ch
    if (typeof room !== 'string' || !this.joinedRooms.has(room)) return

    if (packet.type === 'sync:have' && Array.isArray(packet.ids)) {
      const remoteSet = new Set(packet.ids.filter((id) => typeof id === 'string'))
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
      const wantSet = new Set(packet.ids.filter((id) => typeof id === 'string'))
      const localEnvelopes = await loadRoomEnvelopes(room)
      const requested = localEnvelopes.filter((env) => wantSet.has(env.id))
      if (requested.length > 0) {
        this.#sendRawChatJson(peer, {
          type: 'sync:backfill',
          ch: room,
          envelopes: requested
        })
      }
      return
    }

    if (packet.type === 'sync:backfill' && Array.isArray(packet.envelopes)) {
      if (!this.knownEnvelopeIdsByRoom.has(room)) {
        this.knownEnvelopeIdsByRoom.set(room, new Set())
      }
      const knownIds = this.knownEnvelopeIdsByRoom.get(room)
      let accepted = 0

      for (const env of packet.envelopes) {
        if (!env || typeof env !== 'object' || typeof env.id !== 'string') continue
        if (env.kind !== 'msg' && env.kind !== 'me') continue
        if (env.room !== room || knownIds.has(env.id)) continue

        const validSig = await verifyEnvelope(env)
        if (!validSig) continue

        knownIds.add(env.id)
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
        this.#handleBinaryFileChunk(peer, event.data)
      }
    })
  }

  #bindTelemetryChannel (peer, dc) {
    dc.addEventListener('open', () => {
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
        const rawClaim = this.verifiedClaimsByPeerId.get(peer.peerId) || null
        const verifiedClaim = rawClaim && peer.dtlsStatus !== 'mismatch' ? rawClaim : null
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

  async #handleChatEnvelope (peer, env) {
    if (!env || typeof env !== 'object' || typeof env.kind !== 'string') return
    const verified = await verifyEnvelope(env)
    const rawClaim = this.verifiedClaimsByPeerId.get(peer.peerId) || null
    const verifiedClaim = rawClaim && peer.dtlsStatus !== 'mismatch' ? rawClaim : null

    switch (env.kind) {
      case 'msg':
      case 'me': {
        const room = env.room
        if (verified && room && this.joinedRooms.has(room)) {
          if (!this.knownEnvelopeIdsByRoom.has(room)) {
            this.knownEnvelopeIdsByRoom.set(room, new Set())
          }
          const known = this.knownEnvelopeIdsByRoom.get(room)
          if (known.has(env.id)) return
          known.add(env.id)
          await saveRoomEnvelope(room, env)
        }

        const isDirectAuthor = !env.pubkey || !peer.pubkey || env.pubkey === peer.pubkey
        let ghUser = isDirectAuthor ? (verifiedClaim?.ghUser || null) : null
        if (!ghUser && verified && env.meta?.claim && peer.dtlsStatus !== 'mismatch') {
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
          verified
        })
        break
      }

      case 'dm': {
        let ghUser = verifiedClaim?.ghUser || null
        if (!ghUser && verified && env.meta?.claim && peer.dtlsStatus !== 'mismatch') {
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
          verified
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
        if (verified && env.meta && env.pubkey) {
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
        if (verified) {
          this.verifiedClaimsByPeerId.delete(peer.peerId)
          peer.verifiedClaim = null
          this.emit('peers-changed', { peerId: peer.peerId })
        }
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
          verified
        })
        break
      }

      case 'file-meta': {
        const meta = env.meta
        if (!meta || typeof meta.transferId !== 'string') return
        if (typeof meta.size !== 'number' || meta.size <= 0 || meta.size > MAX_FILE_BYTES) return
        const expectedChunks = Math.ceil(meta.size / CHUNK_SIZE)
        if (meta.totalChunks !== expectedChunks) return

        this.incomingFiles.set(meta.transferId, {
          transferId: meta.transferId,
          room: env.room,
          from: peer.peerId,
          nick: env.nick || peer.nick,
          fingerprint: env.fingerprint || peer.fingerprint,
          ghUser: verifiedClaim?.ghUser || null,
          name: String(meta.name || 'file.bin').replace(/[/\\]/g, '_').slice(0, 128),
          size: meta.size,
          mime: typeof meta.mime === 'string' ? meta.mime : 'application/octet-stream',
          sha256: typeof meta.sha256 === 'string' ? meta.sha256 : null,
          totalChunks: meta.totalChunks,
          receivedChunks: 0,
          receivedBytes: 0,
          chunks: new Array(meta.totalChunks),
          verified,
          ts: env.ts || Date.now()
        })

        this.logWire('SCTP', `RX file-meta ${meta.name} (${meta.size} B, ${meta.totalChunks} chunks)`, {
          peerId: peer.peerId
        })

        this.emit('file-progress', {
          transferId: meta.transferId,
          room: env.room,
          direction: 'rx',
          nick: env.nick || peer.nick,
          fingerprint: env.fingerprint || peer.fingerprint,
          ghUser: verifiedClaim?.ghUser || null,
          name: String(meta.name || 'file.bin'),
          size: meta.size,
          transferred: 0,
          verified
        })
        break
      }

      default:
        break
    }
  }

  async #handleBinaryFileChunk (peer, arrayBuffer) {
    const chunk = unpackFileChunk(arrayBuffer)
    if (!chunk) return
    const transfer = this.incomingFiles.get(chunk.transferId)
    if (!transfer || transfer.from !== peer.peerId) return
    if (chunk.chunkIndex >= transfer.totalChunks || transfer.chunks[chunk.chunkIndex]) return

    transfer.chunks[chunk.chunkIndex] = new Uint8Array(chunk.payload)
    transfer.receivedChunks += 1
    transfer.receivedBytes += chunk.payload.byteLength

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
      this.incomingFiles.delete(transfer.transferId)
      const blob = new Blob(transfer.chunks, { type: transfer.mime })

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
        mime: transfer.mime,
        sha256: computedSha256,
        blob,
        verified: hashVerified,
        ts: transfer.ts
      })
    }
  }

  #sendRawChatJson (peer, obj) {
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
      if (peer.pc.connectionState === 'closed') continue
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
    const claimBundle = this.#buildClaimBundle()
    const envelope = await signEnvelope(this.identity, {
      id: randomHex(8),
      kind,
      room,
      from: this.localPeerId,
      nick: this.identity.nick,
      fingerprint: this.identity.fingerprint,
      ts: Date.now(),
      body,
      meta: claimBundle ? { claim: claimBundle } : null
    })

    if (!this.knownEnvelopeIdsByRoom.has(room)) {
      this.knownEnvelopeIdsByRoom.set(room, new Set())
    }
    this.knownEnvelopeIdsByRoom.get(room).add(envelope.id)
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
    const claimBundle = this.#buildClaimBundle()
    const envelope = await signEnvelope(this.identity, {
      id: randomHex(8),
      kind: 'dm',
      room,
      from: this.localPeerId,
      nick: this.identity.nick,
      fingerprint: this.identity.fingerprint,
      ts: Date.now(),
      body,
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
      body: targetQuery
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
        if (peer && peer.chatChannel && peer.chatChannel.readyState === 'open') {
          targets.push(peer)
        }
      }
    }

    const buffer = await file.arrayBuffer()
    const hashed = await hashArrayBufferSha256Async(buffer)

    const transferId = randomHex(16)
    const totalChunks = Math.ceil(file.size / CHUNK_SIZE)
    const safeName = String(file.name || 'file.bin').replace(/[/\\]/g, '_').slice(0, 128)
    const mime = file.type || 'application/octet-stream'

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
        mime,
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
        if (!dc || dc.readyState !== 'open') continue
        if (dc.bufferedAmount > BUFFER_HIGH_WATER) {
          await waitForBufferLow(dc)
        }
        if (dc.readyState === 'open') {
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
      mime,
      sha256: hashed.sha256,
      blob: new Blob([bytes], { type: mime }),
      peerCount: targets.length,
      verified: true,
      ts: Date.now()
    })

    return { transferId, deliveredPeers: targets.length, sha256: hashed.sha256 }
  }

  #destroyPeer (peerId) {
    const peer = this.peers.get(peerId)
    if (!peer) return
    this.peers.delete(peerId)
    this.verifiedClaimsByPeerId.delete(peerId)
    try { peer.chatChannel?.close() } catch {}
    try { peer.telemetryChannel?.close() } catch {}
    try { peer.pc?.close() } catch {}
    this.logWire('SCTP', `Closed peer session ${peer.nick}#${peer.fingerprint}`, { peerId })
    this.emit('peers-changed', { peerId })
  }

  destroy () {
    this.destroyed = true
    clearInterval(this.pingTimer)
    clearInterval(this.statsTimer)
    clearInterval(this.presenceTimer)
    if (typeof window !== 'undefined' && this._onPageHide) {
      window.removeEventListener('pagehide', this._onPageHide)
    }
    try { this.tabChannel?.close() } catch {}
    for (const peerId of [...this.peers.keys()]) {
      this.#destroyPeer(peerId)
    }
    this.signaling.destroy()
  }
}
