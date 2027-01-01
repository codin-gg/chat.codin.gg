import crypto from 'node:crypto'
import fs from 'node:fs/promises'
import path from 'node:path'

import {
  DEFAULT_ICE_ENDPOINT,
  MAX_ENVELOPE_BODY_CHARS,
  extractSdpFingerprints,
  extractSha256Fingerprint,
  fetchRemoteIceServers,
  isValidEnvelopeTimestamp,
  parseIceCandidate,
  resolveIceServers,
  signDtlsProof,
  signEnvelope,
  signPresencePayload,
  verifyDtlsProof,
  verifyEnvelope,
  verifyPresencePayload
} from '../public/js/mesh.js'
import {
  finalizeNostrEvent,
  generateSecretKey,
  getPublicKey,
  verifyNostrEvent
} from '../public/js/schnorr.js'
import {
  NOSTR_PRESENCE_KIND,
  NOSTR_SIGNAL_KIND,
  computeReconnectBackoffMs,
  decryptRoomSignal,
  encryptRoomSignal,
  getRoomTopicTag
} from '../public/js/signaling-nostr.js'
import {
  base64ToBytes,
  bytesToBase64,
  bytesToHex,
  extractEd25519RawFromSpki,
  extractEd25519RawHexFromSpkiBase64,
  parseDelegationChallenge,
  verifyGitHubDelegation,
  verifySshSig
} from '../public/js/sshsig.js'
import { NodeWebSocketClient, connectWebSocketClient } from './ws.js'

export const DEFAULT_NODE_ROOMS = Object.freeze(['#lobby', '#general', '#webrtc'])
export const DEFAULT_RING_BUFFER_MAX = 250

const ROOM_TAG_PREFIX = 'chat.codin.gg:'
const GOSSIP_BATCH_SIZE = 25
const MAX_GOSSIP_IDS = 500
const MAX_GOSSIP_BACKFILL_BATCH = 50
const MAX_KNOWN_ENVELOPE_IDS_PER_ROOM = 1000
const MAX_VERIFIED_CLAIMS_CACHE = 512
const MAX_SEEN_NOSTR_EVENTS = 4096
const MAX_SEEN_SIGNAL_MSG_IDS = 4096
const MAX_PRESENCE_TS_TRACKED = 1024
const MAX_ACTIVE_BINARY_TRANSFERS = 64
const BINARY_TRANSFER_TTL_MS = 60 * 1000
const DEFAULT_PING_INTERVAL_MS = 5000
const DEFAULT_PRESENCE_INTERVAL_MS = 25000
const PEER_STALE_TTL_MS = 80000
const ED25519_PKCS8_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex')

const textEncoder = new TextEncoder()
const fatalUtf8Decoder = new TextDecoder('utf-8', { fatal: true })

function randomHex (byteLength = 8) {
  return crypto.randomBytes(byteLength).toString('hex')
}

function isAsciiWhitespace (byte) {
  return byte === 0x20 || byte === 0x09 || byte === 0x0a || byte === 0x0d
}

function looksLikeJsonObjectBytes (bytes) {
  let start = 0
  while (start < bytes.byteLength && isAsciiWhitespace(bytes[start])) {
    start += 1
  }
  let end = bytes.byteLength - 1
  while (end > start && isAsciiWhitespace(bytes[end])) {
    end -= 1
  }
  if (start >= end || bytes[start] !== 0x7b || bytes[end] !== 0x7d) {
    return false
  }
  let next = start + 1
  while (next <= end && isAsciiWhitespace(bytes[next])) {
    next += 1
  }
  return bytes[next] === 0x22 || bytes[next] === 0x7d
}

export function decodeDataChannelFrame (rawData, activeBinaryTransfers = null) {
  if (typeof rawData === 'string') {
    return {
      kind: 'text',
      text: rawData,
      byteLength: textEncoder.encode(rawData).byteLength
    }
  }

  let bytes = null
  if (rawData instanceof ArrayBuffer) {
    bytes = new Uint8Array(rawData)
  } else if (ArrayBuffer.isView(rawData)) {
    bytes = new Uint8Array(rawData.buffer, rawData.byteOffset, rawData.byteLength)
  } else {
    return null
  }

  if (bytes.byteLength >= 24 && activeBinaryTransfers && activeBinaryTransfers.size > 0) {
    const transferId = bytesToHex(bytes.subarray(0, 16))
    const expiresAt = activeBinaryTransfers.get(transferId)
    if (expiresAt !== undefined && Date.now() <= expiresAt) {
      return {
        kind: 'binary',
        bytes,
        transferId,
        byteLength: bytes.byteLength
      }
    }
  }

  if (!looksLikeJsonObjectBytes(bytes)) {
    return {
      kind: 'binary',
      bytes,
      transferId: bytes.byteLength >= 24 ? bytesToHex(bytes.subarray(0, 16)) : null,
      byteLength: bytes.byteLength
    }
  }

  try {
    const text = fatalUtf8Decoder.decode(bytes)
    return {
      kind: 'text',
      text,
      byteLength: bytes.byteLength
    }
  } catch {
    return {
      kind: 'binary',
      bytes,
      transferId: bytes.byteLength >= 24 ? bytesToHex(bytes.subarray(0, 16)) : null,
      byteLength: bytes.byteLength
    }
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

async function importEd25519DerPair (spkiBytes, pkcs8Bytes, nick = 'gg-done') {
  const [publicKey, privateKey] = await Promise.all([
    globalThis.crypto.subtle.importKey('spki', spkiBytes, { name: 'Ed25519' }, true, ['verify']),
    globalThis.crypto.subtle.importKey('pkcs8', pkcs8Bytes, { name: 'Ed25519' }, true, ['sign'])
  ])
  const fp = await computeKeyFingerprints(spkiBytes)
  const rawEd = extractEd25519RawFromSpki(spkiBytes)
  const cleanedNick = String(nick || 'gg-done').replace(/^[@~]+/, '').trim().slice(0, 24) || 'gg-done'

  return {
    nick: cleanedNick,
    alg: 'Ed25519',
    pubkey: bytesToBase64(spkiBytes),
    pkcs8: bytesToBase64(pkcs8Bytes),
    sessionPubkeyHex: rawEd ? bytesToHex(rawEd) : null,
    fingerprint: fp.short,
    fullFingerprint: fp.full,
    publicKey,
    privateKey
  }
}

export async function createEd25519Identity (nick = 'gg-done') {
  const keyPair = await globalThis.crypto.subtle.generateKey(
    { name: 'Ed25519' },
    true,
    ['sign', 'verify']
  )
  const [spkiBuf, pkcs8Buf] = await Promise.all([
    globalThis.crypto.subtle.exportKey('spki', keyPair.publicKey),
    globalThis.crypto.subtle.exportKey('pkcs8', keyPair.privateKey)
  ])
  return importEd25519DerPair(new Uint8Array(spkiBuf), new Uint8Array(pkcs8Buf), nick)
}

async function parseIdentityFileContent (rawText, fallbackNick = 'gg-done') {
  const trimmed = rawText.trim()

  // 1. JSON identity bundle ({ spki, pkcs8, nick? })
  if (trimmed.startsWith('{')) {
    const parsed = JSON.parse(trimmed)
    if (!parsed.spki || !parsed.pkcs8) {
      throw new Error('JSON key file must contain "spki" and "pkcs8" base64 fields')
    }
    return importEd25519DerPair(
      base64ToBytes(parsed.spki),
      base64ToBytes(parsed.pkcs8),
      parsed.nick || fallbackNick
    )
  }

  // 2. PKCS#8 PEM private key
  if (trimmed.includes('-----BEGIN PRIVATE KEY-----')) {
    const privObj = crypto.createPrivateKey({ key: trimmed, format: 'pem' })
    const pubObj = crypto.createPublicKey(privObj)
    const spkiDer = new Uint8Array(pubObj.export({ format: 'der', type: 'spki' }))
    const pkcs8Der = new Uint8Array(privObj.export({ format: 'der', type: 'pkcs8' }))
    return importEd25519DerPair(spkiDer, pkcs8Der, fallbackNick)
  }

  // 3. Raw 32-byte hex Ed25519 private seed
  if (/^[0-9a-fA-F]{64}$/.test(trimmed)) {
    const seed = Buffer.from(trimmed, 'hex')
    const pkcs8Buf = Buffer.concat([ED25519_PKCS8_PREFIX, seed])
    const privObj = crypto.createPrivateKey({ key: pkcs8Buf, format: 'der', type: 'pkcs8' })
    const pubObj = crypto.createPublicKey(privObj)
    const spkiDer = new Uint8Array(pubObj.export({ format: 'der', type: 'spki' }))
    return importEd25519DerPair(spkiDer, new Uint8Array(pkcs8Buf), fallbackNick)
  }

  throw new Error('Unsupported Ed25519 key file format (expected JSON {spki,pkcs8}, PKCS#8 PEM, or 64-char hex seed)')
}

async function parseSshsigDelegationBundle (rawContent, identity, options = {}) {
  const env = process.env
  const trimmed = rawContent.trim()
  let ghUser = options.ghUser || env['GG_DONE_GH_USER'] || ''
  let challenge = options.challenge || env['GG_DONE_CHALLENGE'] || ''
  let sshsig = ''

  if (trimmed.startsWith('{')) {
    const parsed = JSON.parse(trimmed)
    ghUser = parsed.ghUser || ghUser
    challenge = parsed.challenge || challenge
    sshsig = parsed.sshsig || ''
  } else if (trimmed.includes('-----BEGIN SSH SIGNATURE-----')) {
    sshsig = trimmed
  } else {
    throw new Error('Invalid SSHSIG file: expected JSON {ghUser, challenge, sshsig} or armored SSH SIGNATURE')
  }

  const parsedChallenge = parseDelegationChallenge(challenge)
  if (!parsedChallenge) {
    throw new Error('Invalid delegation challenge in SSHSIG bundle')
  }
  if (!ghUser) {
    ghUser = parsedChallenge.ghUser
  }
  if (parsedChallenge.ghUser !== ghUser.toLowerCase()) {
    throw new Error(`Challenge handle @${parsedChallenge.ghUser} does not match @${ghUser}`)
  }
  if (!identity.sessionPubkeyHex || parsedChallenge.sessionPubkeyHex !== identity.sessionPubkeyHex.toLowerCase()) {
    throw new Error('SSHSIG challenge session Ed25519 pubkey does not match loaded identity key')
  }

  const nowSec = options.nowSec ?? Math.floor(Date.now() / 1000)
  if (nowSec > parsedChallenge.exp) {
    throw new Error('SSHSIG delegation challenge has expired')
  }

  if (typeof options.fetchKeys === 'function' || options.verifyOnline === true) {
    const fullCheck = await verifyGitHubDelegation({
      ghUser: parsedChallenge.ghUser,
      challenge,
      sshsig,
      expectedSessionPubkeyHex: identity.sessionPubkeyHex,
      nowSec,
      fetchKeys: options.fetchKeys,
      fetchImpl: options.fetchImpl
    })
    if (!fullCheck.valid) {
      throw new Error(`GitHub SSHSIG verification failed: ${fullCheck.error}`)
    }
    return {
      ghUser: fullCheck.ghUser,
      challenge,
      sshsig,
      sshKeyFingerprint: fullCheck.sshKeyFingerprint,
      keyType: fullCheck.keyType || '',
      exp: fullCheck.exp
    }
  }

  const localCheck = await verifySshSig(sshsig, challenge)
  if (!localCheck.valid) {
    throw new Error(`Local SSHSIG signature check failed: ${localCheck.error}`)
  }

  return {
    ghUser: parsedChallenge.ghUser,
    challenge,
    sshsig,
    sshKeyFingerprint: localCheck.sshKeyFingerprint,
    keyType: localCheck.keyType || '',
    exp: parsedChallenge.exp
  }
}

export async function loadNodeIdentity (options = {}) {
  const env = process.env
  const defaultNick = options.nick || 'gg-done'
  const keyFile = options.keyFile !== undefined ? options.keyFile : (env['GG_DONE_KEY_FILE'] || null)
  const sshsigFile = options.sshsigFile !== undefined ? options.sshsigFile : (env['GG_DONE_SSHSIG_FILE'] || null)

  let identity = options.identity || null
  if (!identity && keyFile) {
    try {
      const rawKey = await fs.readFile(keyFile, 'utf8')
      identity = await parseIdentityFileContent(rawKey, defaultNick)
    } catch (err) {
      if (options.strictFiles) throw err
    }
  }
  if (!identity) {
    identity = await createEd25519Identity(defaultNick)
  }

  let delegation = options.delegation || null
  if (!delegation && sshsigFile) {
    try {
      const rawSig = await fs.readFile(sshsigFile, 'utf8')
      delegation = await parseSshsigDelegationBundle(rawSig, identity, options)
    } catch (err) {
      if (options.strictFiles) throw err
    }
  }

  return { identity, delegation }
}

async function resolveDefaultRtcFactory () {
  const env = process.env
  const specifier = env['DGRAM_RTC_MODULE'] || '@dgram/rtc'
  const mod = await import(specifier)
  if (typeof mod.createPeerConnection === 'function') {
    return mod.createPeerConnection
  }
  if (typeof mod.RTCPeerConnection === 'function') {
    return mod.RTCPeerConnection
  }
  if (mod.default) {
    if (typeof mod.default.createPeerConnection === 'function') {
      return mod.default.createPeerConnection
    }
    if (typeof mod.default.RTCPeerConnection === 'function') {
      return mod.default.RTCPeerConnection
    }
    if (typeof mod.default === 'function') {
      return mod.default
    }
  }
  throw new Error(`Module "${specifier}" does not export RTCPeerConnection or createPeerConnection`)
}

function instantiatePeerConnection (rtcFactory, pcConfig, context) {
  if (typeof rtcFactory === 'function') {
    if (rtcFactory.prototype && typeof rtcFactory.prototype.createDataChannel === 'function') {
      const Ctor = rtcFactory
      return new Ctor(pcConfig, context)
    }
    return rtcFactory(pcConfig, context)
  }
  if (rtcFactory && typeof rtcFactory === 'object') {
    if (typeof rtcFactory.createPeerConnection === 'function') {
      return rtcFactory.createPeerConnection(pcConfig, context)
    }
    if (typeof rtcFactory.RTCPeerConnection === 'function') {
      const Ctor = rtcFactory.RTCPeerConnection
      return new Ctor(pcConfig, context)
    }
  }
  throw new Error('Invalid rtcFactory supplied to PeerNode')
}

function bindRtcEvent (target, eventName, handler) {
  if (!target) return
  if (typeof target.addEventListener === 'function') {
    target.addEventListener(eventName, handler)
    return
  }
  if (typeof target.on === 'function') {
    target.on(eventName, handler)
    return
  }
  target[`on${eventName}`] = handler
}

function normalizeRoomName (raw) {
  const trimmed = String(raw || '').trim().toLowerCase()
  if (!trimmed) return '#lobby'
  return trimmed.startsWith('#') ? trimmed : `#${trimmed}`
}

export class PeerNode extends EventTarget {
  constructor (options = {}) {
    super()
    this.options = options
    this.nick = options.nick || 'gg-done'
    this.identity = options.identity || null
    this.delegation = options.delegation || null
    this.localPeerId = options.peerId || null
    this.rtcFactory = options.rtcFactory || null
    this.rtcConfig = (options.rtcConfig && typeof options.rtcConfig === 'object')
      ? { ...options.rtcConfig }
      : null
    this.iceServersOverride = options.iceServers !== undefined ? options.iceServers : null
    this.iceEndpoint = options.iceEndpoint !== undefined
      ? (options.iceEndpoint || null)
      : (process.env.ICE_ENDPOINT || null)
    this.iceAuthToken = options.iceAuthToken !== undefined
      ? (options.iceAuthToken || null)
      : (process.env.ICE_AUTH_TOKEN || null)
    this.activeIceServers = resolveIceServers(this.iceServersOverride)
    this.iceRefreshTimer = null
    this.wsFactory = options.wsFactory || connectWebSocketClient
    this.fetchKeys = options.fetchKeys || null
    this.fetchImpl = options.fetchImpl || globalThis.fetch

    const env = process.env
    const rawEnvRelays = env['NOSTR_RELAYS']
    const envRelays = rawEnvRelays
      ? rawEnvRelays.split(',').map((s) => s.trim()).filter(Boolean)
      : null
    this.relayUrls = Array.isArray(options.relays) && options.relays.length > 0
      ? [...options.relays]
      : (envRelays && envRelays.length > 0 ? envRelays : ['ws://localhost:3000/nostr'])

    this.initialRooms = Array.isArray(options.rooms) && options.rooms.length > 0
      ? options.rooms.map(normalizeRoomName)
      : [...DEFAULT_NODE_ROOMS]

    this.maxHistoryPerRoom = options.maxHistoryPerRoom ?? DEFAULT_RING_BUFFER_MAX
    this.snapshotFile = options.snapshotFile !== undefined
      ? options.snapshotFile
      : (env['GG_DONE_SNAPSHOT_FILE'] || null)
    this.relayEnvelopes = options.relayEnvelopes ?? true
    this.reconnectRelays = options.reconnectRelays ?? true
    this.reconnectDelayMs = options.reconnectDelayMs ?? 1500
    this.pingIntervalMs = options.pingIntervalMs ?? DEFAULT_PING_INTERVAL_MS
    this.presenceIntervalMs = options.presenceIntervalMs ?? DEFAULT_PRESENCE_INTERVAL_MS

    const nostrSeckey = options.nostrSeckey || generateSecretKey()
    this.nostrSeckey = nostrSeckey
    this.nostrPubkey = getPublicKey(nostrSeckey)

    this.started = false
    this.destroyed = false
    this.startedAt = 0

    /** @type {Map<string, object>} */
    this.relays = new Map()
    /** @type {Set<string>} */
    this.seenNostrEventIds = new Set()
    /** @type {Set<string>} */
    this.seenSignalMsgIds = new Set()
    /** @type {Map<string, number>} */
    this.lastPresenceTsByPeerId = new Map()
    /** @type {Map<string, number>} */
    this.activeBinaryTransfers = new Map()
    /** @type {Set<string>} */
    this.joinedRooms = new Set()
    /** @type {Map<string, Map<string, object>>} */
    this.roomPeers = new Map()
    /** @type {Map<string, object>} */
    this.peers = new Map()
    /** @type {Map<string, Promise<void>>} */
    this.signalQueues = new Map()
    /** @type {Map<string, object>} */
    this.verifiedClaimsByPeerId = new Map()
    /** @type {Map<string, object>} */
    this.verifiedClaimsByPubkey = new Map()
    /** @type {Map<string, string>} */
    this.peerPubkeyByPeerId = new Map()

    /** @type {Map<string, Array<object>>} */
    this.ringBuffers = new Map()
    /** @type {Map<string, Set<string>>} */
    this.knownEnvelopeIdsByRoom = new Map()

    this._snapshotWriteChain = Promise.resolve()
    this._listeners = new Map()
    this.pingTimer = null
    this.presenceTimer = null
    this._initialRelayAnnounced = false
    this._pendingRelayOpenUrls = new Set()
    this._relayOpenTimer = null

    this.totals = {
      chatTxBytes: 0,
      chatRxBytes: 0,
      telemetryTxBytes: 0,
      telemetryRxBytes: 0,
      relayedEnvelopes: 0,
      binaryChunksRx: 0
    }
  }

  emit (name, detail) {
    this.dispatchEvent(new CustomEvent(name, { detail }))
  }

  on (eventName, handler) {
    const wrapped = (ev) => handler(ev.detail)
    if (!this._listeners.has(handler)) {
      this._listeners.set(handler, new Map())
    }
    this._listeners.get(handler).set(eventName, wrapped)
    this.addEventListener(eventName, wrapped)
    return () => this.off(eventName, handler)
  }

  off (eventName, handler) {
    const byEvent = this._listeners.get(handler)
    const wrapped = byEvent?.get(eventName)
    if (wrapped) {
      this.removeEventListener(eventName, wrapped)
      byEvent.delete(eventName)
    }
  }

  getDisplayHandle () {
    if (this.delegation && this.delegation.ghUser) {
      return `@${this.delegation.ghUser}`
    }
    if (!this.identity) return `~${this.nick}#0000`
    return `~${this.identity.nick}#${this.identity.fingerprint}`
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

  #rememberSignalMsgId (peerId, msgId) {
    if (typeof peerId !== 'string' || !peerId || typeof msgId !== 'string' || !msgId) {
      return true
    }
    const key = `${peerId}:${msgId}`
    if (this.seenSignalMsgIds.has(key)) return false
    this.seenSignalMsgIds.add(key)
    if (this.seenSignalMsgIds.size > MAX_SEEN_SIGNAL_MSG_IDS) {
      const oldest = this.seenSignalMsgIds.values().next().value
      if (oldest) this.seenSignalMsgIds.delete(oldest)
    }
    return true
  }

  #checkAndRecordPresenceTs (peerId, ts) {
    if (!isValidEnvelopeTimestamp(ts)) {
      return false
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

  #bindAndCheckPeerPubkey (peerId, pubkey) {
    if (!peerId || !pubkey) return false
    const existing = this.peers.get(peerId)?.pubkey || this.peerPubkeyByPeerId.get(peerId) || null
    if (existing && existing !== pubkey) {
      return false
    }
    this.peerPubkeyByPeerId.delete(peerId)
    this.peerPubkeyByPeerId.set(peerId, pubkey)
    while (this.peerPubkeyByPeerId.size > 2048) {
      const oldest = this.peerPubkeyByPeerId.keys().next().value
      if (!oldest) break
      this.peerPubkeyByPeerId.delete(oldest)
    }
    return true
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

  #trackBinaryTransferId (transferId) {
    const now = Date.now()
    for (const [id, exp] of this.activeBinaryTransfers.entries()) {
      if (now > exp) this.activeBinaryTransfers.delete(id)
    }
    this.activeBinaryTransfers.delete(transferId)
    this.activeBinaryTransfers.set(transferId, now + BINARY_TRANSFER_TTL_MS)
    while (this.activeBinaryTransfers.size > MAX_ACTIVE_BINARY_TRANSFERS) {
      const oldest = this.activeBinaryTransfers.keys().next().value
      if (!oldest) break
      this.activeBinaryTransfers.delete(oldest)
    }
  }

  async start () {
    if (this.started || this.destroyed) return this

    if (!this.identity) {
      const loaded = await loadNodeIdentity({
        ...this.options,
        nick: this.nick,
        fetchKeys: this.fetchKeys,
        fetchImpl: this.fetchImpl
      })
      this.identity = loaded.identity
      if (!this.delegation && loaded.delegation) {
        this.delegation = loaded.delegation
      }
    }

    if (this.delegation && this.identity?.pubkey) {
      this.#setCachedPubkeyClaim(this.identity.pubkey, this.delegation)
    }

    if (!this.localPeerId) {
      this.localPeerId = `p_${this.identity.fingerprint}_${randomHex(6)}`
    }

    if (!this.rtcFactory) {
      this.rtcFactory = await resolveDefaultRtcFactory()
    }

    if (this.iceEndpoint && this.iceServersOverride === null) {
      await this.refreshIceServers()
    }

    for (const room of this.initialRooms) {
      this.#ensureRoomStructures(room)
      this.joinedRooms.add(room)
    }

    if (this.snapshotFile) {
      await this.#loadSnapshotFromDisk()
    }

    this.started = true
    this.startedAt = Date.now()

    for (const url of this.relayUrls) {
      const relayEntry = {
        url,
        state: 'disconnected',
        ws: null,
        reconnectTimer: null,
        reconnectAttempt: 0,
        reconnectDelay: this.reconnectDelayMs,
        rxEvents: 0,
        txEvents: 0
      }
      this.relays.set(url, relayEntry)
      this.#connectRelay(relayEntry)
    }

    if (this.pingIntervalMs > 0) {
      this.pingTimer = setInterval(() => this.#sendLatencyPings(), this.pingIntervalMs)
      this.pingTimer.unref?.()
    }

    if (this.presenceIntervalMs > 0) {
      this.presenceTimer = setInterval(() => this.#heartbeatAndPrune(), this.presenceIntervalMs)
      this.presenceTimer.unref?.()
    }

    this.emit('started', {
      peerId: this.localPeerId,
      handle: this.getDisplayHandle(),
      nostrPubkey: this.nostrPubkey,
      rooms: [...this.joinedRooms]
    })

    return this
  }

  async stop () {
    if (this.destroyed) return
    this.destroyed = true
    this.started = false

    if (this.pingTimer) {
      clearInterval(this.pingTimer)
      this.pingTimer = null
    }
    if (this.presenceTimer) {
      clearInterval(this.presenceTimer)
      this.presenceTimer = null
    }
    if (this._relayOpenTimer) {
      clearTimeout(this._relayOpenTimer)
      this._relayOpenTimer = null
    }
    if (this.iceRefreshTimer) {
      clearTimeout(this.iceRefreshTimer)
      this.iceRefreshTimer = null
    }

    if (this.identity) {
      for (const room of this.joinedRooms) {
        const leavePayload = await signPresencePayload(this.identity, {
          msgId: randomHex(8),
          type: 'leave',
          room,
          peerId: this.localPeerId,
          nostrPubkey: this.nostrPubkey,
          nick: this.identity.nick || this.nick,
          fingerprint: this.identity.fingerprint || '0000',
          claim: null,
          ts: Date.now()
        }).catch(() => null)
        if (leavePayload) {
          await this.#publishEphemeral(room, leavePayload).catch(() => {})
        }
      }
    }

    for (const peerId of [...this.peers.keys()]) {
      this.#destroyPeer(peerId)
    }

    for (const relay of this.relays.values()) {
      if (relay.reconnectTimer) {
        clearTimeout(relay.reconnectTimer)
        relay.reconnectTimer = null
      }
      if (relay.ws) {
        const ws = relay.ws
        relay.ws = null
        try { ws.close() } catch {}
      }
      relay.state = 'closed'
    }

    await this._snapshotWriteChain.catch(() => {})
    this.emit('stopped', { peerId: this.localPeerId })
  }

  async destroy () {
    await this.stop()
  }

  joinRoom (rawRoom) {
    const room = normalizeRoomName(rawRoom)
    const isNew = !this.joinedRooms.has(room)
    this.#ensureRoomStructures(room)
    this.joinedRooms.add(room)

    if (this.started && !this.destroyed) {
      for (const relay of this.relays.values()) {
        this.#sendRoomSubToRelay(relay, room)
      }
      if (isNew) {
        this.#announcePresence(room).catch(() => {})
        for (const peer of this.peers.values()) {
          if (peer.chatChannel?.readyState === 'open' && this.roomPeers.get(room)?.has(peer.peerId)) {
            this.#initiateGossipForRoom(peer, room)
          }
        }
      }
    }
    return room
  }

  getRoomHistory (room) {
    const normalized = normalizeRoomName(room)
    return [...(this.ringBuffers.get(normalized) || [])]
  }

  getPeerSession (peerId) {
    const peer = this.peers.get(peerId)
    if (!peer) return null
    const rawClaim = this.verifiedClaimsByPeerId.get(peerId) || null
    const verifiedClaim = rawClaim && peer.dtlsStatus !== 'mismatch' ? rawClaim : null
    const displayHandle = verifiedClaim
      ? `@${verifiedClaim.ghUser}`
      : `~${peer.nick}#${peer.fingerprint}`

    return {
      peerId: peer.peerId,
      displayHandle,
      ghUser: verifiedClaim?.ghUser || null,
      sshKeyFingerprint: verifiedClaim?.sshKeyFingerprint || null,
      nick: peer.nick,
      fingerprint: peer.fingerprint,
      nostrPubkey: peer.nostrPubkey,
      polite: peer.polite,
      callerPolite: !peer.polite,
      dtlsStatus: peer.dtlsStatus,
      dtlsError: peer.dtlsError,
      localFingerprints: [...peer.localFingerprints],
      remoteFingerprints: [...peer.remoteFingerprints],
      iceState: peer.pc?.iceConnectionState || 'unknown',
      connState: peer.pc?.connectionState || 'unknown',
      candidateType: peer.selectedCandidateType || 'host',
      chatState: peer.chatChannel?.readyState || 'closed',
      telemetryState: peer.telemetryChannel?.readyState || 'closed',
      chatTxBytes: peer.chatTxBytes,
      chatRxBytes: peer.chatRxBytes,
      telemetryTxBytes: peer.telemetryTxBytes,
      telemetryRxBytes: peer.telemetryRxBytes,
      rttMs: peer.rttMs,
      rooms: this.#getSharedRooms(peerId)
    }
  }

  getBacklogStats () {
    const stats = []
    for (const room of this.joinedRooms) {
      const messages = this.ringBuffers.get(room) || []
      const members = this.roomPeers.get(room) || new Map()
      let openPeers = 0
      for (const peerId of members.keys()) {
        if (peerId === this.localPeerId) continue
        const conn = this.peers.get(peerId)
        if (conn?.chatChannel?.readyState === 'open') {
          openPeers += 1
        }
      }
      stats.push({
        room,
        messageCount: messages.length,
        maxMessages: this.maxHistoryPerRoom,
        discoveredPeers: members.size,
        openPeers
      })
    }
    return stats
  }

  findLastSeen (rawQuery) {
    if (typeof rawQuery !== 'string' || !rawQuery.trim()) return null
    const q = rawQuery.trim().toLowerCase()
    const qClean = q.replace(/^[@~]+/, '')

    let latest = null

    for (const [room, list] of this.ringBuffers.entries()) {
      for (let i = list.length - 1; i >= 0; i--) {
        const env = list[i]
        const claimUser = (
          this.verifiedClaimsByPubkey.get(env.pubkey)?.ghUser ||
          env.meta?.claim?.ghUser ||
          ''
        ).toLowerCase()
        const nick = String(env.nick || '').toLowerCase()
        const fp = String(env.fingerprint || '').toLowerCase()
        const nickFp = `${nick}#${fp}`
        const tildeTag = `~${nickFp}`
        const atTag = claimUser ? `@${claimUser}` : ''

        const matched = (
          (atTag && (q === atTag || qClean === claimUser)) ||
          q === tildeTag ||
          qClean === nickFp ||
          qClean === nick ||
          qClean === fp
        )

        if (!matched) continue
        if (!latest || (env.ts || 0) > (latest.ts || 0)) {
          const verifiedGh = this.verifiedClaimsByPubkey.get(env.pubkey)?.ghUser || null
          latest = {
            id: env.id,
            room,
            ts: env.ts || 0,
            kind: env.kind,
            nick: env.nick,
            fingerprint: env.fingerprint,
            ghUser: verifiedGh,
            displayHandle: verifiedGh ? `@${verifiedGh}` : `~${env.nick}#${env.fingerprint}`,
            bodyPreview: String(env.body || '').replace(/\s+/g, ' ').slice(0, 80)
          }
        }
      }
    }

    return latest
  }

  getUptimeStats (nowMs = Date.now()) {
    const mem = process.memoryUsage()
    return {
      nodeVersion: process.version,
      rssBytes: mem.rss,
      heapUsedBytes: mem.heapUsed,
      startedAt: this.startedAt,
      uptimeMs: this.startedAt > 0 ? Math.max(0, nowMs - this.startedAt) : 0,
      handle: this.getDisplayHandle(),
      peerId: this.localPeerId
    }
  }

  async sendRoomMessage (rawRoom, body, options = {}) {
    const room = normalizeRoomName(rawRoom)
    if (!this.joinedRooms.has(room)) {
      this.joinRoom(room)
    }

    const kind = options.kind || 'msg'
    const claimBundle = this.#buildClaimBundle()
    const mergedMeta = {}
    if (claimBundle) mergedMeta.claim = claimBundle
    if (options.meta && typeof options.meta === 'object') {
      Object.assign(mergedMeta, options.meta)
    }
    const meta = Object.keys(mergedMeta).length > 0 ? mergedMeta : null

    const envelope = await signEnvelope(this.identity, {
      id: options.id || randomHex(8),
      kind,
      room,
      from: this.localPeerId,
      nick: this.identity.nick,
      fingerprint: this.identity.fingerprint,
      ts: options.ts ?? Date.now(),
      body: String(body ?? '').slice(0, MAX_ENVELOPE_BODY_CHARS),
      meta
    })

    this.#storeVerifiedRoomEnvelope(room, envelope)

    let delivered = 0
    const members = this.roomPeers.get(room)
    if (members) {
      for (const peerId of members.keys()) {
        if (peerId === this.localPeerId) continue
        const peer = this.peers.get(peerId)
        if (peer && this.#sendRawChatJson(peer, envelope)) {
          delivered += 1
        }
      }
    }

    return {
      envelope,
      delivered,
      ghUser: this.delegation?.ghUser || null
    }
  }

  #ensureRoomStructures (room) {
    if (!this.roomPeers.has(room)) {
      this.roomPeers.set(room, new Map())
    }
    if (!this.ringBuffers.has(room)) {
      this.ringBuffers.set(room, [])
    }
    if (!this.knownEnvelopeIdsByRoom.has(room)) {
      this.knownEnvelopeIdsByRoom.set(room, new Set())
    }
  }

  #buildClaimBundle () {
    if (!this.delegation) return null
    return {
      ghUser: this.delegation.ghUser,
      challenge: this.delegation.challenge,
      sshsig: this.delegation.sshsig
    }
  }

  async #loadSnapshotFromDisk () {
    if (!this.snapshotFile) return
    let content
    try {
      content = await fs.readFile(this.snapshotFile, 'utf8')
    } catch (err) {
      if (err.code === 'ENOENT') return
      throw err
    }

    const maxKnown = Math.max(this.maxHistoryPerRoom, MAX_KNOWN_ENVELOPE_IDS_PER_ROOM)
    const lines = content.split(/\r?\n/)
    for (const line of lines) {
      const trimmed = line.trim()
      if (!trimmed) continue
      let env
      try {
        env = JSON.parse(trimmed)
      } catch {
        continue
      }
      if (!env || typeof env.id !== 'string' || typeof env.room !== 'string') continue
      if (env.kind !== 'msg' && env.kind !== 'me' && env.kind !== 'react') continue
      if (!isValidEnvelopeTimestamp(env.ts)) continue
      if (typeof env.body === 'string' && env.body.length > MAX_ENVELOPE_BODY_CHARS) continue
      const valid = await verifyEnvelope(env)
      if (!valid) continue

      const room = normalizeRoomName(env.room)
      this.#ensureRoomStructures(room)
      const known = this.knownEnvelopeIdsByRoom.get(room)
      if (known.has(env.id)) continue
      known.add(env.id)
      while (known.size > maxKnown) {
        const oldestId = known.values().next().value
        if (!oldestId) break
        known.delete(oldestId)
      }

      if (env.meta?.claim && env.pubkey) {
        await this.#verifyPubkeyClaim(env.pubkey, env.meta.claim).catch(() => {})
      }

      const list = this.ringBuffers.get(room)
      list.push(env)
    }

    for (const [room, list] of this.ringBuffers.entries()) {
      list.sort((a, b) => (a.ts || 0) - (b.ts || 0))
      if (list.length > this.maxHistoryPerRoom) {
        const overflow = list.splice(0, list.length - this.maxHistoryPerRoom)
        const known = this.knownEnvelopeIdsByRoom.get(room)
        for (const old of overflow) {
          known?.delete(old.id)
        }
      }
    }
  }

  #storeVerifiedRoomEnvelope (room, envelope) {
    this.#ensureRoomStructures(room)
    const known = this.knownEnvelopeIdsByRoom.get(room)
    if (known.has(envelope.id)) return false

    known.add(envelope.id)
    const maxKnown = Math.max(this.maxHistoryPerRoom, MAX_KNOWN_ENVELOPE_IDS_PER_ROOM)
    while (known.size > maxKnown) {
      const oldestId = known.values().next().value
      if (!oldestId) break
      known.delete(oldestId)
    }

    const list = this.ringBuffers.get(room)
    list.push(envelope)
    list.sort((a, b) => (a.ts || 0) - (b.ts || 0))

    let evicted = false
    while (list.length > this.maxHistoryPerRoom) {
      const oldest = list.shift()
      if (oldest?.id) known.delete(oldest.id)
      evicted = true
    }

    if (this.snapshotFile) {
      this.#queueSnapshotPersist(envelope, evicted)
    }
    return true
  }

  #queueSnapshotPersist (envelope, needsCompaction) {
    const filePath = this.snapshotFile
    if (!filePath) return

    this._snapshotWriteChain = this._snapshotWriteChain.then(async () => {
      await fs.mkdir(path.dirname(filePath), { recursive: true })
      if (needsCompaction) {
        const allLines = []
        for (const list of this.ringBuffers.values()) {
          for (const item of list) {
            allLines.push(JSON.stringify(item))
          }
        }
        const payload = allLines.length > 0 ? `${allLines.join('\n')}\n` : ''
        await fs.writeFile(filePath, payload, 'utf8')
      } else {
        await fs.appendFile(filePath, `${JSON.stringify(envelope)}\n`, 'utf8')
      }
    }).catch(() => {})
  }

  #rememberNostrEventId (eventId) {
    this.seenNostrEventIds.add(eventId)
    if (this.seenNostrEventIds.size > MAX_SEEN_NOSTR_EVENTS) {
      const oldest = this.seenNostrEventIds.values().next().value
      if (oldest) this.seenNostrEventIds.delete(oldest)
    }
  }

  #connectRelay (relay) {
    if (this.destroyed) return
    if (relay.ws && (relay.ws.readyState === NodeWebSocketClient.OPEN || relay.ws.readyState === NodeWebSocketClient.CONNECTING)) {
      return
    }

    relay.state = 'connecting'
    let ws
    try {
      ws = this.wsFactory(relay.url)
    } catch {
      relay.state = 'disconnected'
      this.#scheduleRelayReconnect(relay)
      return
    }

    relay.ws = ws

    ws.addEventListener('open', () => {
      if (relay.ws !== ws || this.destroyed) return
      relay.state = 'connected'
      relay.reconnectAttempt = 0
      relay.reconnectDelay = this.reconnectDelayMs
      for (const room of this.joinedRooms) {
        this.#sendRoomSubToRelay(relay, room)
      }

      if (!this._initialRelayAnnounced) {
        this._initialRelayAnnounced = true
        for (const room of this.joinedRooms) {
          this.#announcePresence(room).catch(() => {})
        }
      } else {
        this._pendingRelayOpenUrls.add(relay.url)
        if (!this._relayOpenTimer) {
          this._relayOpenTimer = setTimeout(() => {
            this._relayOpenTimer = null
            if (this.destroyed) return
            const urls = [...this._pendingRelayOpenUrls]
            this._pendingRelayOpenUrls.clear()
            for (const room of this.joinedRooms) {
              this.#announcePresence(room, {
                targetRelayUrls: urls,
                onlyReplaceable: true
              }).catch(() => {})
            }
          }, 800)
          this._relayOpenTimer.unref?.()
        }
      }

      this.emit('relay-open', { url: relay.url })
    })

    ws.addEventListener('message', (ev) => {
      if (relay.ws !== ws || this.destroyed) return
      const data = ev.data
      this._signalChain = (this._signalChain || Promise.resolve())
        .then(() => this.#handleRelayFrame(relay, data))
        .catch(() => {})
    })

    ws.addEventListener('close', () => {
      if (relay.ws !== ws) return
      relay.ws = null
      relay.state = 'disconnected'
      this.emit('relay-close', { url: relay.url })
      if (!this.destroyed && this.reconnectRelays) {
        this.#scheduleRelayReconnect(relay)
      }
    })

    ws.addEventListener('error', () => {
      // Handled on close
    })
  }

  #scheduleRelayReconnect (relay) {
    if (this.destroyed || !this.reconnectRelays || relay.reconnectTimer) return
    const delay = computeReconnectBackoffMs(relay.reconnectAttempt)
    relay.reconnectAttempt += 1
    relay.reconnectDelay = delay
    relay.reconnectTimer = setTimeout(() => {
      relay.reconnectTimer = null
      this.#connectRelay(relay)
    }, delay)
    relay.reconnectTimer.unref?.()
  }

  #sendRoomSubToRelay (relay, room) {
    if (!relay.ws || relay.ws.readyState !== NodeWebSocketClient.OPEN) return
    const since = Math.floor(Date.now() / 1000) - 180
    relay.ws.send(JSON.stringify([
      'REQ',
      `sig:${room}`,
      {
        kinds: [NOSTR_SIGNAL_KIND, NOSTR_PRESENCE_KIND],
        '#t': [getRoomTopicTag(room)],
        since,
        limit: 100
      }
    ]))
  }

  #broadcastNostrEvent (event, targetUrls = null) {
    this.#rememberNostrEventId(event.id)
    const frame = JSON.stringify(['EVENT', event])
    const filterSet = targetUrls ? new Set(targetUrls) : null
    let sent = 0
    for (const relay of this.relays.values()) {
      if (filterSet && !filterSet.has(relay.url)) continue
      if (relay.ws && relay.ws.readyState === NodeWebSocketClient.OPEN) {
        relay.ws.send(frame)
        relay.txEvents += 1
        sent += 1
      }
    }
    return sent
  }

  async #publishPresenceEvents (room, payload, options = {}) {
    const encrypted = await encryptRoomSignal(room, payload)
    const topicTag = getRoomTopicTag(room)
    const replaceableEv = finalizeNostrEvent({
      kind: NOSTR_PRESENCE_KIND,
      tags: [
        ['d', `${this.localPeerId}:${room}`],
        ['t', topicTag]
      ],
      content: encrypted
    }, this.nostrSeckey)

    const a = this.#broadcastNostrEvent(replaceableEv, options.targetRelayUrls || null)
    if (options.onlyReplaceable) {
      return a > 0
    }

    const ephemeralEv = finalizeNostrEvent({
      kind: NOSTR_SIGNAL_KIND,
      tags: [['t', topicTag]],
      content: encrypted
    }, this.nostrSeckey)

    const b = this.#broadcastNostrEvent(ephemeralEv, options.targetRelayUrls || null)
    return a > 0 || b > 0
  }

  async #publishEphemeral (room, payload, targetNostrPubkey = null) {
    const encrypted = await encryptRoomSignal(room, payload)
    const tags = [['t', getRoomTopicTag(room)]]
    if (targetNostrPubkey) {
      tags.push(['p', targetNostrPubkey])
    }
    const ev = finalizeNostrEvent({
      kind: NOSTR_SIGNAL_KIND,
      tags,
      content: encrypted
    }, this.nostrSeckey)
    return this.#broadcastNostrEvent(ev) > 0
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
      nostrPubkey: this.nostrPubkey,
      nick: this.identity.nick,
      fingerprint: this.identity.fingerprint,
      claim: this.#buildClaimBundle(),
      ts: Date.now()
    })

    if (replyUnicastPubkey) {
      await this.#publishEphemeral(room, signedPayload, replyUnicastPubkey)
    } else {
      await this.#publishPresenceEvents(room, signedPayload, {
        targetRelayUrls: options?.targetRelayUrls || null,
        onlyReplaceable: Boolean(options?.onlyReplaceable)
      })
    }
  }

  #evictStalePeersForPubkey (pubkeyB64, activePeerId) {
    if (!pubkeyB64 || !activePeerId) return
    const staleIds = new Set()

    for (const members of this.roomPeers.values()) {
      for (const [candidateId, meta] of members.entries()) {
        if (candidateId !== activePeerId && candidateId !== this.localPeerId && meta.pubkey === pubkeyB64) {
          staleIds.add(candidateId)
        }
      }
    }
    for (const [candidateId, conn] of this.peers.entries()) {
      if (candidateId !== activePeerId && candidateId !== this.localPeerId && conn.pubkey === pubkeyB64) {
        staleIds.add(candidateId)
      }
    }

    for (const staleId of staleIds) {
      const oldConn = this.peers.get(staleId)
      const iceState = oldConn?.pc?.iceConnectionState
      const isHealthy = Boolean(
        oldConn &&
        oldConn.chatChannel?.readyState === 'open' &&
        iceState !== 'disconnected' &&
        iceState !== 'failed' &&
        iceState !== 'closed'
      )
      if (isHealthy) continue

      for (const members of this.roomPeers.values()) {
        members.delete(staleId)
      }
      this.#destroyPeer(staleId)
      this.lastPresenceTsByPeerId.delete(staleId)
    }
  }

  async #heartbeatAndPrune () {
    if (this.destroyed) return
    const now = Date.now()
    let pruned = false

    for (const [room, members] of this.roomPeers.entries()) {
      for (const [peerId, meta] of [...members.entries()]) {
        if (peerId === this.localPeerId) continue
        const conn = this.peers.get(peerId)
        const isOpen = conn?.chatChannel?.readyState === 'open'
        if (!isOpen && now - (meta.lastSeen || 0) > PEER_STALE_TTL_MS) {
          members.delete(peerId)
          pruned = true
        }
      }
      if (pruned) {
        this.emit('room-pruned', { room })
      }
    }

    if (pruned) {
      this.#reconcilePeers()
    }

    for (const room of this.joinedRooms) {
      this.#announcePresence(room).catch(() => {})
    }
  }

  async #handleRelayFrame (relay, raw) {
    if (typeof raw !== 'string') return
    let tuple
    try {
      tuple = JSON.parse(raw)
    } catch {
      return
    }
    if (!Array.isArray(tuple) || tuple[0] !== 'EVENT' || !tuple[2] || typeof tuple[2] !== 'object') {
      return
    }

    const event = tuple[2]
    if (typeof event.id !== 'string' || this.seenNostrEventIds.has(event.id)) {
      return
    }
    this.#rememberNostrEventId(event.id)
    relay.rxEvents += 1

    if (event.pubkey === this.nostrPubkey) return

    const pTag = event.tags?.find((t) => t[0] === 'p')?.[1]
    if (pTag && pTag !== this.nostrPubkey) return

    const topicTag = event.tags?.find((t) => t[0] === 't')?.[1]
    if (!topicTag || !topicTag.startsWith(ROOM_TAG_PREFIX)) return

    const room = topicTag.slice(ROOM_TAG_PREFIX.length)
    if (!this.joinedRooms.has(room)) return

    if (!verifyNostrEvent(event)) return

    const decrypted = await decryptRoomSignal(room, event.content)
    if (!decrypted || typeof decrypted !== 'object') return

    await this.#handleNostrSignal({
      room,
      nostrPubkey: event.pubkey,
      payload: decrypted
    })
  }

  async #handleNostrSignal ({ room, nostrPubkey, payload }) {
    if (this.destroyed || !this.joinedRooms.has(room)) return

    switch (payload.type) {
      case 'announce': {
        const peerId = typeof payload.peerId === 'string' ? payload.peerId.trim() : ''
        if (!peerId || peerId === this.localPeerId || !/^[a-zA-Z0-9_-]{6,64}$/.test(peerId)) {
          return
        }
        if (payload.room && payload.room !== room) return
        if (!payload.sig || !payload.pubkey) return
        if (!this.#rememberSignalMsgId(peerId, payload.msgId)) return

        const presenceVerified = await verifyPresencePayload(payload)
        if (!presenceVerified) return

        this.#ensureRoomStructures(room)
        const roomMap = this.roomPeers.get(room)
        const knownRoomPubkey = roomMap.get(peerId)?.pubkey || null
        if (knownRoomPubkey && knownRoomPubkey !== payload.pubkey) return
        if (!this.#bindAndCheckPeerPubkey(peerId, payload.pubkey)) return
        if (!this.#checkAndRecordPresenceTs(peerId, payload.ts)) return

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

        if (meta.pubkey) {
          this.#evictStalePeersForPubkey(meta.pubkey, peerId)
        }

        roomMap.set(peerId, meta)

        const existing = this.peers.get(peerId)
        if (existing) {
          existing.nostrPubkey = meta.nostrPubkey
          existing.nick = meta.nick
          existing.fingerprint = meta.fingerprint
          if (meta.pubkey) existing.pubkey = meta.pubkey
        }

        if (meta.claim && meta.pubkey) {
          this.#verifyRemotePeerClaim(peerId, meta.pubkey, meta.claim).catch(() => {})
        } else if (!meta.claim) {
          this.verifiedClaimsByPeerId.delete(peerId)
          if (meta.pubkey) {
            this.verifiedClaimsByPubkey.delete(meta.pubkey)
          }
        }

        if (isNewInRoom) {
          this.#announcePresence(room, { replyUnicastPubkey: meta.nostrPubkey }).catch(() => {})
        }

        this.#reconcilePeers()
        break
      }

      case 'leave': {
        const peerId = typeof payload.peerId === 'string' ? payload.peerId.trim() : ''
        if (!peerId || peerId === this.localPeerId) return
        if (payload.room && payload.room !== room) return
        if (!payload.sig || !payload.pubkey) return
        if (!this.#rememberSignalMsgId(peerId, payload.msgId)) return

        const validLeave = await verifyPresencePayload(payload)
        if (!validLeave) return

        const roomMap = this.roomPeers.get(room)
        const knownPubkey = roomMap?.get(peerId)?.pubkey ||
          this.peers.get(peerId)?.pubkey ||
          this.peerPubkeyByPeerId.get(peerId) ||
          null
        if (knownPubkey && knownPubkey !== payload.pubkey) return
        if (!this.#checkAndRecordPresenceTs(peerId, payload.ts)) return

        if (roomMap && roomMap.has(peerId)) {
          roomMap.delete(peerId)
          this.#reconcilePeers()
        }
        break
      }

      case 'offer':
      case 'answer':
      case 'ice': {
        if (!payload.from || payload.from === this.localPeerId) return
        if (payload.to && payload.to !== this.localPeerId) return
        if (!this.#rememberSignalMsgId(payload.from, payload.msgId)) return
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

  #getSharedRooms (remotePeerId) {
    const shared = []
    for (const [room, members] of this.roomPeers.entries()) {
      if (this.joinedRooms.has(room) && members.has(remotePeerId)) {
        shared.push(room)
      }
    }
    return shared
  }

  #reconcilePeers () {
    if (this.destroyed) return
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

  async refreshIceServers () {
    if (this.destroyed || !this.iceEndpoint || !this.fetchImpl) {
      return this.activeIceServers
    }
    const result = await fetchRemoteIceServers(this.iceEndpoint, {
      fetchImpl: this.fetchImpl,
      authToken: this.iceAuthToken
    })
    if (this.destroyed || !result) {
      return this.activeIceServers
    }
    this.activeIceServers = result.iceServers
    if (this.iceRefreshTimer) {
      clearTimeout(this.iceRefreshTimer)
      this.iceRefreshTimer = null
    }
    const refreshMs = Math.max(60 * 1000, Math.floor(result.ttlSeconds * 800))
    this.iceRefreshTimer = setTimeout(() => {
      this.iceRefreshTimer = null
      this.refreshIceServers().catch(() => {})
    }, refreshMs)
    this.iceRefreshTimer.unref?.()
    return this.activeIceServers
  }

  #createPeerConnection (remotePeerId, meta = {}, options = {}) {
    const polite = this.localPeerId < remotePeerId
    const pcConfig = {
      ...(this.rtcConfig || {}),
      iceServers: resolveIceServers(
        this.iceServersOverride !== null ? this.iceServersOverride : this.activeIceServers
      )
    }
    const pc = instantiatePeerConnection(this.rtcFactory, pcConfig, {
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
      polite,
      pc,
      chatChannel: null,
      telemetryChannel: null,
      makingOffer: false,
      ignoreOffer: false,
      isSettingRemoteAnswerPending: false,
      incomingOfferPending: Boolean(options.incomingOfferPending),
      hasCompletedInitialNegotiation: false,
      politeFallbackTimer: null,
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

    const triggerNegotiation = async () => {
      if (this.destroyed || this.peers.get(remotePeerId) !== peer || peer.pc !== pc) return
      if (peer.politeFallbackTimer) {
        clearTimeout(peer.politeFallbackTimer)
        peer.politeFallbackTimer = null
      }
      if (peer.incomingOfferPending || peer.hasCompletedInitialNegotiation) return
      if (pc.signalingState !== 'stable' || peer.makingOffer || peer.isSettingRemoteAnswerPending) return
      const sharedRoom = this.#getSharedRooms(remotePeerId)[0]
      if (!sharedRoom) return
      try {
        peer.makingOffer = true
        if (pc.setLocalDescription.length > 0 && typeof pc.createOffer === 'function') {
          const offer = await pc.createOffer()
          if (pc.signalingState !== 'stable') return
          await pc.setLocalDescription(offer)
        } else {
          await pc.setLocalDescription()
        }
        const localDesc = pc.localDescription
        if (!localDesc || localDesc.type !== 'offer') return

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

        if (this.destroyed || this.peers.get(remotePeerId) !== peer || peer.pc !== pc) return

        const sent = await this.#publishEphemeral(sharedRoom, {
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

        if (sent) {
          peer.hasCompletedInitialNegotiation = true
        }
      } catch {
        // Ignore transient negotiation race
      } finally {
        peer.makingOffer = false
      }
    }

    bindRtcEvent(pc, 'negotiationneeded', () => {
      if (this.destroyed || this.peers.get(remotePeerId) !== peer) return
      if (peer.incomingOfferPending) return
      if (pc.signalingState !== 'stable' || peer.makingOffer || peer.isSettingRemoteAnswerPending) return
      this.#enqueuePeerTask(remotePeerId, triggerNegotiation)
    })

    // @dgram/rtc does not emit browser negotiationneeded events on createDataChannel;
    // impolite peer initiates immediately while polite peer arms a short fallback timer.
    if (!('onnegotiationneeded' in pc) && !peer.incomingOfferPending) {
      if (!peer.polite) {
        queueMicrotask(() => {
          if (this.destroyed || this.peers.get(remotePeerId) !== peer || peer.incomingOfferPending) return
          this.#enqueuePeerTask(remotePeerId, triggerNegotiation)
        })
      } else {
        peer.politeFallbackTimer = setTimeout(() => {
          peer.politeFallbackTimer = null
          if (this.destroyed || this.peers.get(remotePeerId) !== peer) return
          if (peer.incomingOfferPending || peer.hasCompletedInitialNegotiation) return
          this.#enqueuePeerTask(remotePeerId, triggerNegotiation)
        }, 200)
        peer.politeFallbackTimer.unref?.()
      }
    }

    bindRtcEvent(pc, 'icecandidate', (ev) => {
      const candidate = ev?.candidate !== undefined ? ev.candidate : ev
      if (!candidate || this.destroyed || this.peers.get(remotePeerId) !== peer) return
      const sharedRoom = this.#getSharedRooms(remotePeerId)[0]
      if (!sharedRoom) return
      const parsed = parseIceCandidate(candidate.candidate)
      if (parsed && !peer.selectedCandidateType) {
        peer.selectedCandidateType = parsed.type
      }
      this.#publishEphemeral(sharedRoom, {
        msgId: randomHex(8),
        ts: Date.now(),
        type: 'ice',
        room: sharedRoom,
        from: this.localPeerId,
        to: remotePeerId,
        data: candidate
      }, peer.nostrPubkey || null).catch(() => {})
    })

    bindRtcEvent(pc, 'iceconnectionstatechange', () => {
      if (pc.iceConnectionState === 'failed' && typeof pc.restartIce === 'function') {
        pc.restartIce()
      }
    })

    return peer
  }

  async #handleRtcSignal (msg) {
    if (this.destroyed) return
    const remotePeerId = msg.from
    this.#ensureRoomStructures(msg.room)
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

      const knownPubkey = peer?.pubkey ||
        roomMap.get(remotePeerId)?.pubkey ||
        this.peerPubkeyByPeerId.get(remotePeerId) ||
        null
      const dtlsCheck = await verifyDtlsProof(msg.dtlsProof, {
        expectedFrom: remotePeerId,
        expectedTo: this.localPeerId,
        expectedRoom: msg.room,
        remoteSdp: description.sdp,
        expectedPubkey: knownPubkey
      })

      if (this.destroyed) return

      if (!dtlsCheck.valid) {
        if (peer) {
          peer.dtlsStatus = 'mismatch'
          peer.dtlsError = dtlsCheck.error
        }
        this.emit('dtls-mitm-alert', {
          room: msg.room,
          peerId: remotePeerId,
          error: dtlsCheck.error
        })
        this.#destroyPeer(remotePeerId)
        for (const members of this.roomPeers.values()) {
          members.delete(remotePeerId)
        }
        return
      }

      if (!this.#bindAndCheckPeerPubkey(remotePeerId, dtlsCheck.pubkey)) {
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
        this.#destroyPeer(remotePeerId, { preserveClaim: true })
        peer = this.#createPeerConnection(remotePeerId, preservedMeta, { incomingOfferPending: true })
      } else if (!peer) {
        peer = this.#createPeerConnection(remotePeerId, roomMap.get(remotePeerId) || {}, {
          incomingOfferPending: description.type === 'offer'
        })
      }

      if (msg.nostrPubkey) peer.nostrPubkey = msg.nostrPubkey
      if (msg.nick && peer.nick === 'anon') peer.nick = String(msg.nick).replace(/^[@~]+/, '').slice(0, 24)
      if (msg.fingerprint && peer.fingerprint === '0000') peer.fingerprint = String(msg.fingerprint).slice(0, 16)
      if (msg.pubkey && !peer.pubkey) peer.pubkey = msg.pubkey
      if (!peer.pubkey) peer.pubkey = dtlsCheck.pubkey

      if (msg.claim && peer.pubkey) {
        this.#verifyRemotePeerClaim(remotePeerId, peer.pubkey, msg.claim).catch(() => {})
      }

      if (peer.politeFallbackTimer) {
        clearTimeout(peer.politeFallbackTimer)
        peer.politeFallbackTimer = null
      }

      try {
        if (description.type === 'answer' && peer.pc.signalingState !== 'have-local-offer') {
          return
        }

        const readyForOffer = !peer.makingOffer &&
          (peer.pc.signalingState === 'stable' || peer.isSettingRemoteAnswerPending)
        const offerCollision = description.type === 'offer' && !readyForOffer

        peer.ignoreOffer = !peer.polite && offerCollision
        if (peer.ignoreOffer) {
          peer.incomingOfferPending = false
          return
        }

        if (offerCollision && peer.polite && peer.pc.signalingState !== 'stable') {
          let rolledBack = false
          try {
            await peer.pc.setLocalDescription({ type: 'rollback' })
            rolledBack = peer.pc.signalingState === 'stable'
          } catch {
            rolledBack = false
          }
          if (!rolledBack) {
            const preservedMeta = {
              nostrPubkey: msg.nostrPubkey || peer.nostrPubkey,
              nick: peer.nick,
              fingerprint: peer.fingerprint,
              pubkey: peer.pubkey || dtlsCheck.pubkey
            }
            this.#destroyPeer(remotePeerId, { preserveClaim: true })
            peer = this.#createPeerConnection(remotePeerId, preservedMeta, { incomingOfferPending: true })
          }
        }

        const activePc = peer.pc
        const prevEstablishedFp = peer.establishedRemoteDtlsFp
        peer.remoteFingerprints = extractSdpFingerprints(description.sdp)
        peer.establishedRemoteDtlsFp = dtlsCheck.dtlsFingerprint
        peer.dtlsStatus = 'verified'
        peer.dtlsError = null

        if (!peer.selectedCandidateType) {
          const candLine = description.sdp.split(/\r?\n/).find((line) => line.startsWith('a=candidate:'))
          if (candLine) {
            const parsedCand = parseIceCandidate(candLine.slice(2))
            if (parsedCand) peer.selectedCandidateType = parsedCand.type
          }
        }

        peer.isSettingRemoteAnswerPending = description.type === 'answer'
        try {
          await activePc.setRemoteDescription(description)
        } catch (sdpErr) {
          peer.establishedRemoteDtlsFp = prevEstablishedFp
          if (!prevEstablishedFp) {
            peer.dtlsStatus = 'pending'
          }
          throw sdpErr
        }
        peer.isSettingRemoteAnswerPending = false

        this.#evictStalePeersForPubkey(peer.pubkey, remotePeerId)

        if (description.type === 'offer') {
          if (activePc.setLocalDescription.length > 0 && typeof activePc.createAnswer === 'function') {
            const answer = await activePc.createAnswer()
            await activePc.setLocalDescription(answer)
          } else {
            await activePc.setLocalDescription()
          }
          const localDesc = activePc.localDescription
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

          if (this.destroyed || this.peers.get(remotePeerId) !== peer || peer.pc !== activePc) return

          await this.#publishEphemeral(msg.room, {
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
      } catch {
        peer.isSettingRemoteAnswerPending = false
        peer.incomingOfferPending = false
      }
    } else if (msg.type === 'ice') {
      if (!peer) return
      const candidate = msg.data
      if (!candidate) return
      try {
        const parsed = parseIceCandidate(candidate.candidate)
        if (parsed) {
          peer.selectedCandidateType = parsed.type
        }
        await peer.pc.addIceCandidate(candidate)
      } catch {
        // Ignore stale candidate
      }
    }
  }

  #bindChatChannel (peer, dc) {
    bindRtcEvent(dc, 'open', () => {
      queueMicrotask(() => {
        if (this.destroyed || this.peers.get(peer.peerId) !== peer || peer.dtlsStatus !== 'verified') return
        if (dc.readyState !== 'open') return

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
          }).then((env) => this.#sendRawChatJson(peer, env)).catch(() => {})
        }

        for (const sharedRoom of this.#getSharedRooms(peer.peerId)) {
          this.#initiateGossipForRoom(peer, sharedRoom)
        }

        this.emit('peer-open', {
          peerId: peer.peerId,
          session: this.getPeerSession(peer.peerId)
        })
      })
    })

    bindRtcEvent(dc, 'close', () => {
      this.emit('peer-close', { peerId: peer.peerId })
    })

    bindRtcEvent(dc, 'message', (ev) => {
      if (this.destroyed || peer.dtlsStatus !== 'verified') return
      const rawData = ev?.data !== undefined ? ev.data : ev
      const frame = decodeDataChannelFrame(rawData, this.activeBinaryTransfers)
      if (!frame) return

      peer.chatRxBytes += frame.byteLength
      this.totals.chatRxBytes += frame.byteLength

      if (frame.kind === 'binary') {
        this.totals.binaryChunksRx += 1
        this.emit('binary-chunk', {
          peerId: peer.peerId,
          transferId: frame.transferId,
          byteLength: frame.byteLength
        })
        return
      }

      let parsed
      try {
        parsed = JSON.parse(frame.text)
      } catch {
        return
      }

      peer.rxChain = (peer.rxChain || Promise.resolve())
        .then(async () => {
          if (this.destroyed || peer.dtlsStatus !== 'verified') return
          if (parsed && typeof parsed.type === 'string' && parsed.type.startsWith('sync:')) {
            await this.#handleGossipPacket(peer, parsed)
            return
          }
          await this.#handleChatEnvelope(peer, parsed)
        })
        .catch(() => {})
    })
  }

  #bindTelemetryChannel (peer, dc) {
    bindRtcEvent(dc, 'open', () => {
      queueMicrotask(() => {
        if (this.destroyed || this.peers.get(peer.peerId) !== peer || peer.dtlsStatus !== 'verified') return
        if (dc.readyState !== 'open') return
        this.#sendPingToPeer(peer)
      })
    })

    bindRtcEvent(dc, 'close', () => {
      peer.rttMs = null
    })

    bindRtcEvent(dc, 'message', (ev) => {
      if (this.destroyed || peer.dtlsStatus !== 'verified') return
      const rawData = ev?.data !== undefined ? ev.data : ev
      const frame = decodeDataChannelFrame(rawData)
      if (!frame || frame.kind !== 'text') return

      peer.telemetryRxBytes += frame.byteLength
      this.totals.telemetryRxBytes += frame.byteLength

      let msg
      try {
        msg = JSON.parse(frame.text)
      } catch {
        return
      }

      if (msg.t === 'ping') {
        this.#sendTelemetry(peer, { t: 'pong', seq: msg.seq, ts: msg.ts })
      } else if (msg.t === 'pong' && typeof msg.ts === 'number') {
        peer.rttMs = Math.max(0, Math.round(performance.now() - msg.ts))
      }
    })
  }

  #initiateGossipForRoom (peer, room) {
    if (peer.dtlsStatus !== 'verified') return
    if (!peer.chatChannel || peer.chatChannel.readyState !== 'open') return
    const list = this.ringBuffers.get(room) || []
    this.#sendRawChatJson(peer, {
      type: 'sync:have',
      ch: room,
      ids: list.slice(-MAX_GOSSIP_IDS).map((env) => env.id)
    })
  }

  async #handleGossipPacket (peer, packet) {
    if (peer.dtlsStatus !== 'verified') return
    const room = packet.ch
    if (typeof room !== 'string' || !this.joinedRooms.has(room)) return

    if (packet.type === 'sync:have' && Array.isArray(packet.ids)) {
      const boundedIds = packet.ids.slice(0, MAX_GOSSIP_IDS)
      const remoteIds = new Set(boundedIds.filter((id) => typeof id === 'string'))
      const localList = this.ringBuffers.get(room) || []
      const missingForRemote = localList.filter((env) => !remoteIds.has(env.id))

      for (let i = 0; i < missingForRemote.length; i += GOSSIP_BATCH_SIZE) {
        this.#sendRawChatJson(peer, {
          type: 'sync:backfill',
          ch: room,
          envelopes: missingForRemote.slice(i, i + GOSSIP_BATCH_SIZE)
        })
      }
      return
    }

    if (packet.type === 'sync:want' && Array.isArray(packet.ids)) {
      const boundedIds = packet.ids.slice(0, MAX_GOSSIP_IDS)
      const wantSet = new Set(boundedIds.filter((id) => typeof id === 'string'))
      const localList = this.ringBuffers.get(room) || []
      const requested = localList.filter((env) => wantSet.has(env.id))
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
      for (const env of boundedEnvelopes) {
        if (!env || typeof env !== 'object' || typeof env.id !== 'string') continue
        if (env.kind !== 'msg' && env.kind !== 'me' && env.kind !== 'react') continue
        if (env.room !== room) continue
        if (!isValidEnvelopeTimestamp(env.ts)) continue
        if (typeof env.body === 'string' && env.body.length > MAX_ENVELOPE_BODY_CHARS) continue
        if (this.knownEnvelopeIdsByRoom.get(room)?.has(env.id)) continue

        const valid = await verifyEnvelope(env)
        if (!valid) continue

        let ghUser = null
        if (env.meta?.claim && env.pubkey) {
          const verifiedClaim = await this.#verifyPubkeyClaim(env.pubkey, env.meta.claim)
          if (verifiedClaim) ghUser = verifiedClaim.ghUser
        }

        const stored = this.#storeVerifiedRoomEnvelope(room, env)
        if (!stored) continue

        this.emit('gossip-message', {
          id: env.id,
          kind: env.kind,
          room,
          from: env.from,
          viaPeerId: peer.peerId,
          nick: env.nick,
          fingerprint: env.fingerprint,
          ghUser,
          ts: env.ts,
          body: typeof env.body === 'string' ? env.body : '',
          pubkey: env.pubkey,
          meta: env.meta || null,
          verified: true,
          isSelf: env.pubkey === this.identity.pubkey,
          backfilled: true
        })
      }
    }
  }

  async #handleChatEnvelope (peer, env) {
    if (peer.dtlsStatus !== 'verified') return
    if (!env || typeof env !== 'object' || typeof env.kind !== 'string') return
    if (typeof env.body === 'string' && env.body.length > MAX_ENVELOPE_BODY_CHARS) return
    if (!isValidEnvelopeTimestamp(env.ts)) return

    const verified = await verifyEnvelope(env)
    if (!verified) return

    const rawPeerClaim = this.verifiedClaimsByPeerId.get(peer.peerId) || null

    switch (env.kind) {
      case 'msg':
      case 'me':
      case 'react': {
        const room = env.room
        if (!room || !this.joinedRooms.has(room)) return

        const stored = this.#storeVerifiedRoomEnvelope(room, env)
        if (!stored) return

        const isDirectAuthor = !peer.pubkey || env.pubkey === peer.pubkey
        let ghUser = isDirectAuthor ? (rawPeerClaim?.ghUser || null) : null
        if (!ghUser && env.meta?.claim && env.pubkey) {
          const verifiedEnvClaim = await this.#verifyPubkeyClaim(env.pubkey, env.meta.claim)
          if (verifiedEnvClaim) ghUser = verifiedEnvClaim.ghUser
        }

        // Optional 1-hop signed envelope relay (ttl: 1 -> ttl: 0, deduplicated by msg.id)
        const incomingTtl = typeof env.ttl === 'number' ? env.ttl : 1
        if (this.relayEnvelopes && incomingTtl > 0) {
          const relayedPacket = {
            ...env,
            ttl: 0,
            relayedBy: this.localPeerId
          }
          const members = this.roomPeers.get(room)
          if (members) {
            for (const otherId of members.keys()) {
              if (otherId === this.localPeerId || otherId === peer.peerId || otherId === env.from) {
                continue
              }
              const otherPeer = this.peers.get(otherId)
              if (otherPeer && this.#sendRawChatJson(otherPeer, relayedPacket)) {
                this.totals.relayedEnvelopes += 1
              }
            }
          }
        }

        this.emit('chat-message', {
          id: env.id,
          kind: env.kind,
          room,
          from: env.from || peer.peerId,
          viaPeerId: peer.peerId,
          nick: env.nick || peer.nick,
          fingerprint: env.fingerprint || peer.fingerprint,
          ghUser,
          ts: env.ts || Date.now(),
          body: typeof env.body === 'string' ? env.body : '',
          pubkey: env.pubkey,
          meta: env.meta || null,
          verified: true,
          isSelf: env.pubkey === this.identity.pubkey,
          backfilled: false
        })
        break
      }

      case 'dm': {
        let ghUser = rawPeerClaim?.ghUser || null
        if (!ghUser && env.meta?.claim && env.pubkey) {
          const verifiedEnvClaim = await this.#verifyPubkeyClaim(env.pubkey, env.meta.claim)
          if (verifiedEnvClaim) ghUser = verifiedEnvClaim.ghUser
        }
        this.emit('direct-message', {
          id: env.id,
          room: env.room,
          from: env.from || peer.peerId,
          viaPeerId: peer.peerId,
          nick: env.nick || peer.nick,
          fingerprint: env.fingerprint || peer.fingerprint,
          ghUser,
          ts: env.ts || Date.now(),
          body: typeof env.body === 'string' ? env.body : '',
          pubkey: env.pubkey,
          meta: env.meta || null,
          verified: true
        })
        break
      }

      case 'nick': {
        if (typeof env.body === 'string' && env.body.trim()) {
          peer.nick = env.body.replace(/^[@~]+/, '').trim().slice(0, 24) || 'anon'
        }
        break
      }

      case 'claim': {
        if (env.meta && env.pubkey) {
          await this.#verifyRemotePeerClaim(peer.peerId, env.pubkey, env.meta)
        }
        break
      }

      case 'unclaim': {
        this.verifiedClaimsByPeerId.delete(peer.peerId)
        if (env.pubkey) this.verifiedClaimsByPubkey.delete(env.pubkey)
        if (peer.pubkey) this.verifiedClaimsByPubkey.delete(peer.pubkey)
        break
      }

      case 'file-meta': {
        const transferId = typeof env.meta?.transferId === 'string'
          ? env.meta.transferId.trim().toLowerCase()
          : ''
        if (/^[0-9a-f]{32}$/.test(transferId)) {
          this.#trackBinaryTransferId(transferId)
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
            nostrPubkey: this.nostrPubkey,
            rooms: [...this.joinedRooms],
            ghUser: this.delegation?.ghUser || null,
            sshKeyFingerprint: this.delegation?.sshKeyFingerprint || null,
            delegationExp: this.delegation?.exp || null
          }
        })
        this.#sendRawChatJson(peer, resEnv)
        break
      }

      default:
        break
    }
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
      expectedSessionPubkeyHex,
      fetchKeys: this.fetchKeys,
      fetchImpl: this.fetchImpl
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
      this.verifiedClaimsByPeerId.delete(peerId)
      if (pubkeyB64) this.verifiedClaimsByPubkey.delete(pubkeyB64)
      return null
    }
    const verified = await this.#verifyPubkeyClaim(pubkeyB64, claimPayload)
    if (verified) {
      this.verifiedClaimsByPeerId.set(peerId, verified)
      return verified
    }
    this.verifiedClaimsByPeerId.delete(peerId)
    if (pubkeyB64) this.verifiedClaimsByPubkey.delete(pubkeyB64)
    return null
  }

  #sendRawChatJson (peer, obj) {
    if (peer.dtlsStatus !== 'verified') return false
    const dc = peer.chatChannel
    if (!dc || dc.readyState !== 'open') return false
    const encoded = JSON.stringify(obj)
    const byteLen = textEncoder.encode(encoded).byteLength
    try {
      dc.send(encoded)
    } catch {
      return false
    }
    peer.chatTxBytes += byteLen
    this.totals.chatTxBytes += byteLen
    return true
  }

  #sendTelemetry (peer, payload) {
    if (peer.dtlsStatus !== 'verified') return false
    const dc = peer.telemetryChannel
    if (!dc || dc.readyState !== 'open') return false
    const encoded = JSON.stringify(payload)
    const byteLen = textEncoder.encode(encoded).byteLength
    try {
      dc.send(encoded)
    } catch {
      return false
    }
    peer.telemetryTxBytes += byteLen
    this.totals.telemetryTxBytes += byteLen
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

  #destroyPeer (peerId, options = {}) {
    const peer = this.peers.get(peerId)
    if (!peer) return
    this.peers.delete(peerId)
    if (peer.politeFallbackTimer) {
      clearTimeout(peer.politeFallbackTimer)
      peer.politeFallbackTimer = null
    }
    if (!options.preserveClaim) {
      this.verifiedClaimsByPeerId.delete(peerId)
    }
    try { peer.chatChannel?.close() } catch {}
    try { peer.telemetryChannel?.close() } catch {}
    try { peer.pc?.close() } catch {}
  }
}

export { DEFAULT_ICE_ENDPOINT }

export function createPeerNode (options = {}) {
  return new PeerNode(options)
}
