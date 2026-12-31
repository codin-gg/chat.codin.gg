import crypto from 'node:crypto'
import fs from 'node:fs/promises'
import path from 'node:path'

import {
  extractSdpFingerprints,
  extractSha256Fingerprint,
  parseIceCandidate,
  signDtlsProof,
  signEnvelope,
  verifyDtlsProof,
  verifyEnvelope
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
const STUN_SERVER = 'stun:stun.cloudflare.com:3478'
const GOSSIP_BATCH_SIZE = 25
const MAX_SEEN_NOSTR_EVENTS = 4096
const DEFAULT_PING_INTERVAL_MS = 5000
const DEFAULT_PRESENCE_INTERVAL_MS = 25000
const PEER_STALE_TTL_MS = 80000
const ED25519_PKCS8_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex')

const textEncoder = new TextEncoder()

function randomHex (byteLength = 8) {
  return crypto.randomBytes(byteLength).toString('hex')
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
    this.joinedRooms = new Set()
    /** @type {Map<string, Map<string, object>>} */
    this.roomPeers = new Map()
    /** @type {Map<string, object>} */
    this.peers = new Map()
    /** @type {Map<string, object>} */
    this.verifiedClaimsByPeerId = new Map()
    /** @type {Map<string, object>} */
    this.verifiedClaimsByPubkey = new Map()

    /** @type {Map<string, Array<object>>} */
    this.ringBuffers = new Map()
    /** @type {Map<string, Set<string>>} */
    this.knownEnvelopeIdsByRoom = new Map()

    this._snapshotWriteChain = Promise.resolve()
    this._listeners = new Map()
    this.pingTimer = null
    this.presenceTimer = null

    this.totals = {
      chatTxBytes: 0,
      chatRxBytes: 0,
      telemetryTxBytes: 0,
      telemetryRxBytes: 0,
      relayedEnvelopes: 0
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
      this.verifiedClaimsByPubkey.set(this.identity.pubkey, this.delegation)
    }

    if (!this.localPeerId) {
      this.localPeerId = `p_${this.identity.fingerprint}_${randomHex(6)}`
    }

    if (!this.rtcFactory) {
      this.rtcFactory = await resolveDefaultRtcFactory()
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

    for (const room of this.joinedRooms) {
      await this.#publishEphemeral(room, {
        type: 'leave',
        room,
        peerId: this.localPeerId
      }).catch(() => {})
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
      body: String(body ?? ''),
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
      if (env.kind !== 'msg' && env.kind !== 'me') continue
      const valid = await verifyEnvelope(env)
      if (!valid) continue

      const room = normalizeRoomName(env.room)
      this.#ensureRoomStructures(room)
      const known = this.knownEnvelopeIdsByRoom.get(room)
      if (known.has(env.id)) continue
      known.add(env.id)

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
      relay.reconnectDelay = this.reconnectDelayMs
      for (const room of this.joinedRooms) {
        this.#sendRoomSubToRelay(relay, room)
      }
      for (const room of this.joinedRooms) {
        this.#announcePresence(room).catch(() => {})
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
    const delay = relay.reconnectDelay
    relay.reconnectDelay = Math.min(Math.round(relay.reconnectDelay * 1.8), 15000)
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

  #broadcastNostrEvent (event) {
    this.#rememberNostrEventId(event.id)
    const frame = JSON.stringify(['EVENT', event])
    let sent = 0
    for (const relay of this.relays.values()) {
      if (relay.ws && relay.ws.readyState === NodeWebSocketClient.OPEN) {
        relay.ws.send(frame)
        relay.txEvents += 1
        sent += 1
      }
    }
    return sent
  }

  async #publishPresenceEvents (room, payload) {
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
    const ephemeralEv = finalizeNostrEvent({
      kind: NOSTR_SIGNAL_KIND,
      tags: [['t', topicTag]],
      content: encrypted
    }, this.nostrSeckey)

    const a = this.#broadcastNostrEvent(replaceableEv)
    const b = this.#broadcastNostrEvent(ephemeralEv)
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

  async #announcePresence (room, replyUnicastPubkey = null) {
    if (this.destroyed || !this.joinedRooms.has(room)) return
    const payload = {
      type: 'announce',
      room,
      peerId: this.localPeerId,
      nostrPubkey: this.nostrPubkey,
      nick: this.identity.nick,
      fingerprint: this.identity.fingerprint,
      pubkey: this.identity.pubkey,
      claim: this.#buildClaimBundle(),
      ts: Date.now()
    }
    if (replyUnicastPubkey) {
      await this.#publishEphemeral(room, payload, replyUnicastPubkey)
    } else {
      await this.#publishPresenceEvents(room, payload)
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

        this.#ensureRoomStructures(room)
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

        const existing = this.peers.get(peerId)
        if (existing) {
          existing.nostrPubkey = meta.nostrPubkey
          existing.nick = meta.nick
          existing.fingerprint = meta.fingerprint
          if (meta.pubkey) existing.pubkey = meta.pubkey
        }

        if (meta.claim && meta.pubkey) {
          this.#verifyRemotePeerClaim(peerId, meta.pubkey, meta.claim).catch(() => {})
        }

        if (isNewInRoom) {
          this.#announcePresence(room, meta.nostrPubkey).catch(() => {})
        }

        this.#reconcilePeers()
        break
      }

      case 'leave': {
        const peerId = payload.peerId
        const roomMap = this.roomPeers.get(room)
        if (roomMap && peerId && roomMap.has(peerId)) {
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

  #createPeerConnection (remotePeerId, meta = {}) {
    const polite = this.localPeerId < remotePeerId
    const pcConfig = {
      iceServers: [{ urls: STUN_SERVER }]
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
      if (this.destroyed || !this.peers.has(remotePeerId)) return
      const sharedRoom = this.#getSharedRooms(remotePeerId)[0]
      if (!sharedRoom) return
      try {
        peer.makingOffer = true
        if (pc.setLocalDescription.length > 0 && typeof pc.createOffer === 'function') {
          const offer = await pc.createOffer()
          await pc.setLocalDescription(offer)
        } else {
          await pc.setLocalDescription()
        }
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

        await this.#publishEphemeral(sharedRoom, {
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
      } catch {
        // Ignore transient negotiation race
      } finally {
        peer.makingOffer = false
      }
    }

    bindRtcEvent(pc, 'negotiationneeded', () => {
      triggerNegotiation()
    })

    bindRtcEvent(pc, 'icecandidate', (ev) => {
      const candidate = ev?.candidate !== undefined ? ev.candidate : ev
      if (!candidate) return
      const sharedRoom = this.#getSharedRooms(remotePeerId)[0]
      if (!sharedRoom) return
      const parsed = parseIceCandidate(candidate.candidate)
      if (parsed && !peer.selectedCandidateType) {
        peer.selectedCandidateType = parsed.type
      }
      this.#publishEphemeral(sharedRoom, {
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
      peer = this.#createPeerConnection(remotePeerId, roomMap.get(remotePeerId) || {})
    }

    if (msg.nostrPubkey) peer.nostrPubkey = msg.nostrPubkey
    if (msg.nick && peer.nick === 'anon') peer.nick = String(msg.nick).replace(/^[@~]+/, '').slice(0, 24)
    if (msg.fingerprint && peer.fingerprint === '0000') peer.fingerprint = String(msg.fingerprint).slice(0, 16)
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
        if (peer.ignoreOffer) return

        const dtlsCheck = await verifyDtlsProof(msg.dtlsProof, {
          expectedFrom: remotePeerId,
          expectedTo: this.localPeerId,
          expectedRoom: msg.room,
          remoteSdp: description.sdp,
          expectedPubkey: peer.pubkey || null
        })

        if (dtlsCheck.valid) {
          peer.dtlsStatus = 'verified'
          peer.dtlsError = null
          if (!peer.pubkey) peer.pubkey = dtlsCheck.pubkey
        } else {
          peer.dtlsStatus = 'mismatch'
          peer.dtlsError = dtlsCheck.error
          this.emit('dtls-mitm-alert', {
            room: msg.room,
            peerId: remotePeerId,
            error: dtlsCheck.error
          })
        }

        peer.isSettingRemoteAnswerPending = description.type === 'answer'
        await pc.setRemoteDescription(description)
        peer.isSettingRemoteAnswerPending = false

        const appliedSdp = pc.currentRemoteDescription?.sdp || pc.remoteDescription?.sdp || description.sdp
        peer.remoteFingerprints = extractSdpFingerprints(appliedSdp)

        if (description.type === 'offer') {
          if (pc.setLocalDescription.length > 0 && typeof pc.createAnswer === 'function') {
            const answer = await pc.createAnswer()
            await pc.setLocalDescription(answer)
          } else {
            await pc.setLocalDescription()
          }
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

          await this.#publishEphemeral(msg.room, {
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
      } catch {
        peer.isSettingRemoteAnswerPending = false
      }
    } else if (msg.type === 'ice') {
      const candidate = msg.data
      if (!candidate) return
      try {
        const parsed = parseIceCandidate(candidate.candidate)
        if (parsed) {
          peer.selectedCandidateType = parsed.type
        }
        await pc.addIceCandidate(candidate)
      } catch {
        // Ignore stale candidate
      }
    }
  }

  #bindChatChannel (peer, dc) {
    bindRtcEvent(dc, 'open', () => {
      if (this.destroyed) return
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

    bindRtcEvent(dc, 'close', () => {
      this.emit('peer-close', { peerId: peer.peerId })
    })

    bindRtcEvent(dc, 'message', (ev) => {
      const rawData = ev?.data !== undefined ? ev.data : ev
      const text = typeof rawData === 'string'
        ? rawData
        : (Buffer.isBuffer(rawData) ? rawData.toString('utf8') : null)
      if (typeof text !== 'string') return

      const byteLen = textEncoder.encode(text).byteLength
      peer.chatRxBytes += byteLen
      this.totals.chatRxBytes += byteLen

      let parsed
      try {
        parsed = JSON.parse(text)
      } catch {
        return
      }

      peer.rxChain = (peer.rxChain || Promise.resolve())
        .then(async () => {
          if (this.destroyed) return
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
      this.#sendPingToPeer(peer)
    })

    bindRtcEvent(dc, 'close', () => {
      peer.rttMs = null
    })

    bindRtcEvent(dc, 'message', (ev) => {
      const rawData = ev?.data !== undefined ? ev.data : ev
      const text = typeof rawData === 'string'
        ? rawData
        : (Buffer.isBuffer(rawData) ? rawData.toString('utf8') : null)
      if (typeof text !== 'string') return

      const byteLen = textEncoder.encode(text).byteLength
      peer.telemetryRxBytes += byteLen
      this.totals.telemetryRxBytes += byteLen

      let msg
      try {
        msg = JSON.parse(text)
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
    if (!peer.chatChannel || peer.chatChannel.readyState !== 'open') return
    const list = this.ringBuffers.get(room) || []
    this.#sendRawChatJson(peer, {
      type: 'sync:have',
      ch: room,
      ids: list.map((env) => env.id)
    })
  }

  async #handleGossipPacket (peer, packet) {
    const room = packet.ch
    if (typeof room !== 'string' || !this.joinedRooms.has(room)) return
    if (peer.dtlsStatus === 'mismatch') return

    if (packet.type === 'sync:have' && Array.isArray(packet.ids)) {
      const remoteIds = new Set(packet.ids.filter((id) => typeof id === 'string'))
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
      const wantSet = new Set(packet.ids.filter((id) => typeof id === 'string'))
      const localList = this.ringBuffers.get(room) || []
      const requested = localList.filter((env) => wantSet.has(env.id))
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
      for (const env of packet.envelopes) {
        if (!env || typeof env !== 'object' || typeof env.id !== 'string') continue
        if (env.kind !== 'msg' && env.kind !== 'me') continue
        if (env.room !== room) continue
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
    if (!env || typeof env !== 'object' || typeof env.kind !== 'string') return
    if (peer.dtlsStatus === 'mismatch') return

    const verified = await verifyEnvelope(env)
    const rawPeerClaim = this.verifiedClaimsByPeerId.get(peer.peerId) || null

    switch (env.kind) {
      case 'msg':
      case 'me': {
        if (!verified) return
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
        if (!verified) return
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
        if (verified && typeof env.body === 'string' && env.body.trim()) {
          peer.nick = env.body.replace(/^[@~]+/, '').trim().slice(0, 24) || 'anon'
        }
        break
      }

      case 'claim': {
        if (verified && env.meta && env.pubkey) {
          await this.#verifyRemotePeerClaim(peer.peerId, env.pubkey, env.meta)
        }
        break
      }

      case 'unclaim': {
        if (verified) {
          this.verifiedClaimsByPeerId.delete(peer.peerId)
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
    this.verifiedClaimsByPubkey.set(pubkeyB64, verified)
    return verified
  }

  async #verifyRemotePeerClaim (peerId, pubkeyB64, claimPayload) {
    const verified = await this.#verifyPubkeyClaim(pubkeyB64, claimPayload)
    if (verified) {
      this.verifiedClaimsByPeerId.set(peerId, verified)
      return verified
    }
    this.verifiedClaimsByPeerId.delete(peerId)
    return null
  }

  #sendRawChatJson (peer, obj) {
    const dc = peer.chatChannel
    if (!dc || dc.readyState !== 'open') return false
    const encoded = JSON.stringify(obj)
    const byteLen = textEncoder.encode(encoded).byteLength
    dc.send(encoded)
    peer.chatTxBytes += byteLen
    this.totals.chatTxBytes += byteLen
    return true
  }

  #sendTelemetry (peer, payload) {
    const dc = peer.telemetryChannel
    if (!dc || dc.readyState !== 'open') return false
    const encoded = JSON.stringify(payload)
    const byteLen = textEncoder.encode(encoded).byteLength
    dc.send(encoded)
    peer.telemetryTxBytes += byteLen
    this.totals.telemetryTxBytes += byteLen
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

  #destroyPeer (peerId) {
    const peer = this.peers.get(peerId)
    if (!peer) return
    this.peers.delete(peerId)
    this.verifiedClaimsByPeerId.delete(peerId)
    try { peer.chatChannel?.close() } catch {}
    try { peer.telemetryChannel?.close() } catch {}
    try { peer.pc?.close() } catch {}
  }
}

export function createPeerNode (options = {}) {
  return new PeerNode(options)
}
