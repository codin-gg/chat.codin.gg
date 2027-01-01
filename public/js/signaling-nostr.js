import { generateSecretKey, getPublicKey } from './schnorr.js'
import { base64ToBytes, bytesToBase64 } from './sshsig.js'
import { signNostrEventAsync, verifyNostrEventAsync } from './worker-client.js'

export const NOSTR_SIGNAL_KIND = 24242
export const NOSTR_PRESENCE_KIND = 30242
const ROOM_TAG_PREFIX = 'chat.codin.gg:'
const ROOM_KEY_PREFIX = 'chat.codin.gg:room-key:'
const HKDF_SALT = 'chat.codin.gg:nostr-signal:v1'
const HKDF_INFO = 'aes-256-gcm'
const RELAY_CONFIG_STORAGE_KEY = 'chat.codin.gg:relays:v3'
const SESSION_NOSTR_SECKEY = 'chat.codin.gg:nostr-seckey:v1'
const MAX_SEEN_EVENT_IDS = 4096
const BASE_RECONNECT_MS = 1500
const MAX_RECONNECT_MS = 60000
const HEALTH_CHECK_TIMEOUT_MS = 1800
const HEALTH_CHECK_SUB_ID = '__hc_probe'

export const FALLBACK_RELAYS = [
  'wss://nostr.codin.gg',
  'wss://nos.lol',
  'wss://relay.primal.net'
]

const textEncoder = new TextEncoder()
const textDecoder = new TextDecoder()

/** @type {Map<string, Promise<CryptoKey>>} */
const roomAesKeyCache = new Map()

export function getRoomTopicTag (room) {
  return `${ROOM_TAG_PREFIX}${room}`
}

export function deriveRoomAesKey (room) {
  let cached = roomAesKeyCache.get(room)
  if (cached) return cached

  cached = (async () => {
    const ikm = textEncoder.encode(`${ROOM_KEY_PREFIX}${room}`)
    const baseKey = await globalThis.crypto.subtle.importKey(
      'raw',
      ikm,
      'HKDF',
      false,
      ['deriveKey']
    )
    return globalThis.crypto.subtle.deriveKey(
      {
        name: 'HKDF',
        hash: 'SHA-256',
        salt: textEncoder.encode(HKDF_SALT),
        info: textEncoder.encode(HKDF_INFO)
      },
      baseKey,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt']
    )
  })()

  roomAesKeyCache.set(room, cached)
  return cached
}

export async function encryptRoomSignal (room, payload) {
  const key = await deriveRoomAesKey(room)
  const iv = new Uint8Array(12)
  globalThis.crypto.getRandomValues(iv)
  const plaintext = textEncoder.encode(JSON.stringify(payload))
  const ciphertextBuf = await globalThis.crypto.subtle.encrypt(
    { name: 'AES-GCM', iv },
    key,
    plaintext
  )
  return `v1:${bytesToBase64(iv)}:${bytesToBase64(new Uint8Array(ciphertextBuf))}`
}

export async function decryptRoomSignal (room, content) {
  if (typeof content !== 'string' || !content.startsWith('v1:')) return null
  const parts = content.split(':')
  if (parts.length !== 3) return null
  try {
    const iv = base64ToBytes(parts[1])
    const ct = base64ToBytes(parts[2])
    if (iv.byteLength !== 12 || ct.byteLength < 17) return null
    const key = await deriveRoomAesKey(room)
    const plainBuf = await globalThis.crypto.subtle.decrypt(
      { name: 'AES-GCM', iv },
      key,
      ct
    )
    return JSON.parse(textDecoder.decode(new Uint8Array(plainBuf)))
  } catch {
    return null
  }
}

export function getOrCreateSessionNostrKeys (forceRotate = false) {
  try {
    if (!forceRotate && typeof sessionStorage !== 'undefined') {
      const stored = sessionStorage.getItem(SESSION_NOSTR_SECKEY)
      if (stored && /^[0-9a-f]{64}$/.test(stored)) {
        return {
          seckey: stored,
          pubkey: getPublicKey(stored)
        }
      }
    }
  } catch {
    // Ignore sessionStorage errors
  }

  const seckey = generateSecretKey()
  try {
    if (typeof sessionStorage !== 'undefined') {
      sessionStorage.setItem(SESSION_NOSTR_SECKEY, seckey)
    }
  } catch {
    // Ignore
  }
  return {
    seckey,
    pubkey: getPublicKey(seckey)
  }
}

export const PRIMARY_PROD_RELAY = 'wss://nostr.codin.gg'

const EXPLICIT_CODIN_RELAY_HOST_RE = /^(?:[a-z0-9-]+\.)*(?:nostr|relay)(?:-[a-z0-9-]+)?\.codin\.gg$/
const PRIVATE_LAN_IPV4_RE = /^(?:127\.\d{1,3}\.\d{1,3}\.\d{1,3}|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3}|0\.0\.0\.0)$/

export function isDevEmbeddedRelayHost (hostname) {
  if (!hostname || typeof hostname !== 'string') return false
  const lower = hostname.trim().toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '')
  if (!lower) return false
  if (
    lower === 'localhost' ||
    lower.endsWith('.localhost') ||
    lower.endsWith('.local') ||
    lower === '::1' ||
    PRIVATE_LAN_IPV4_RE.test(lower)
  ) {
    return true
  }
  if (
    lower.endsWith('.usercontent.goog') ||
    lower.endsWith('.run.app') ||
    lower.endsWith('.ai.studio')
  ) {
    return true
  }
  return false
}

export function isStaticRelaylessHost (hostname) {
  if (!hostname || typeof hostname !== 'string') return false
  const lower = hostname.trim().toLowerCase().replace(/\.$/, '')
  if (!lower) return false
  if (EXPLICIT_CODIN_RELAY_HOST_RE.test(lower)) return false
  return !isDevEmbeddedRelayHost(lower)
}

export function resolveDefaultRelayList (locationLike, explicitPrimaryUrl) {
  const defaults = []

  if (explicitPrimaryUrl !== undefined) {
    const hasPrimary = Boolean(explicitPrimaryUrl)
    if (hasPrimary) {
      defaults.push({
        url: explicitPrimaryUrl,
        enabled: true,
        isPrimary: true,
        isEmbedded: /\/nostr$/i.test(explicitPrimaryUrl)
      })
    }
    for (const url of FALLBACK_RELAYS) {
      const isProdPrimary = !hasPrimary && url === PRIMARY_PROD_RELAY
      defaults.push({
        url,
        enabled: !hasPrimary,
        isPrimary: isProdPrimary,
        isEmbedded: false
      })
    }
    return defaults
  }

  const loc = locationLike !== undefined
    ? locationLike
    : (typeof window !== 'undefined' ? window.location : null)

  const hasHttpOrigin = Boolean(
    loc &&
    ((typeof loc.origin === 'string' && /^https?:\/\//i.test(loc.origin)) ||
      ((loc.protocol === 'http:' || loc.protocol === 'https:') && loc.host))
  )

  if (!hasHttpOrigin || !isDevEmbeddedRelayHost(loc.hostname)) {
    for (const url of FALLBACK_RELAYS) {
      const isProdPrimary = url === PRIMARY_PROD_RELAY
      defaults.push({
        url,
        enabled: isProdPrimary,
        isPrimary: isProdPrimary,
        isEmbedded: false
      })
    }
    return defaults
  }

  const wsOrigin = typeof loc.origin === 'string' && /^https?:\/\//i.test(loc.origin)
    ? loc.origin.replace(/^http/i, 'ws')
    : `${loc.protocol === 'https:' ? 'wss:' : 'ws:'}//${loc.host}`
  const localRelayUrl = `${wsOrigin}/nostr`

  defaults.push({
    url: localRelayUrl,
    enabled: true,
    isPrimary: true,
    isEmbedded: true
  })

  for (const url of FALLBACK_RELAYS) {
    defaults.push({
      url,
      enabled: false,
      isPrimary: false,
      isEmbedded: false
    })
  }

  return defaults
}

export function computeReconnectBackoffMs (attempt, randomVal = Math.random()) {
  const safeAttempt = Math.max(0, Math.min(10, Number(attempt) || 0))
  const exp = Math.min(MAX_RECONNECT_MS, BASE_RECONNECT_MS * (2 ** safeAttempt))
  const jitterFactor = 0.8 + (Math.max(0, Math.min(1, randomVal)) * 0.4)
  return Math.min(MAX_RECONNECT_MS, Math.max(BASE_RECONNECT_MS, Math.round(exp * jitterFactor)))
}

const LOOPBACK_HOST_RE = /^(?:localhost|127(?:\.\d{1,3}){3}|::1)$/i
const BLOCKED_NON_LOOPBACK_HOST_RE = /^(?:0\.0\.0\.0|10(?:\.\d{1,3}){3}|192\.168(?:\.\d{1,3}){2}|172\.(?:1[6-9]|2\d|3[0-1])(?:\.\d{1,3}){2}|169\.254(?:\.\d{1,3}){2}|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])(?:\.\d{1,3}){2}|::|::ffff:.*|fe[89ab][0-9a-f]:.*|fc[0-9a-f]{2}:.*|fd[0-9a-f]{2}:.*|.*\.(?:localhost|local|internal|lan|home\.arpa))$/i

function cleanRelayHostname (hostname) {
  if (!hostname || typeof hostname !== 'string') return ''
  return hostname.trim().toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '')
}

export function isLoopbackRelayHost (hostname) {
  const cleaned = cleanRelayHostname(hostname)
  if (!cleaned) return false
  return LOOPBACK_HOST_RE.test(cleaned)
}

export function isBlockedCustomRelayHost (hostname, options = {}) {
  const cleaned = cleanRelayHostname(hostname)
  if (!cleaned) return true
  if (LOOPBACK_HOST_RE.test(cleaned)) {
    return options.allowLoopback === false
  }
  if (!cleaned.includes('.') && !cleaned.includes(':')) {
    return true
  }
  return BLOCKED_NON_LOOPBACK_HOST_RE.test(cleaned)
}

export function isPrivateOrLoopbackRelayHost (hostname) {
  return isBlockedCustomRelayHost(hostname, { allowLoopback: false })
}

export function validateCustomRelayUrl (rawUrl, locationLike) {
  if (typeof rawUrl !== 'string') {
    throw new Error('Relay URL must be a string')
  }
  const trimmed = rawUrl.trim()
  if (!/^wss?:\/\/[^\s/$.?#].[^\s]*$/i.test(trimmed)) {
    throw new Error('Relay URL must start with wss:// or ws://')
  }

  let parsed
  try {
    parsed = new URL(trimmed)
  } catch {
    throw new Error('Invalid relay WebSocket URL')
  }

  if (parsed.protocol !== 'wss:' && parsed.protocol !== 'ws:') {
    throw new Error('Relay URL must use wss:// or ws://')
  }
  if (parsed.username || parsed.password) {
    throw new Error('Relay URL must not embed credentials')
  }

  const loc = locationLike !== undefined
    ? locationLike
    : (typeof window !== 'undefined' ? window.location : null)

  const isHttpsOrigin = Boolean(
    loc &&
    (loc.protocol === 'https:' || (typeof loc.origin === 'string' && loc.origin.toLowerCase().startsWith('https://')))
  )
  const isPublicHttpsOrigin = isHttpsOrigin && !isDevEmbeddedRelayHost(loc?.hostname || '')
  const isLoopback = isLoopbackRelayHost(parsed.hostname)

  if (parsed.protocol !== 'wss:' && (!isLoopback || isHttpsOrigin)) {
    throw new Error('Custom Nostr relays require encrypted wss:// (ws:// is only permitted for local loopback development)')
  }

  if (isBlockedCustomRelayHost(parsed.hostname, { allowLoopback: !isPublicHttpsOrigin })) {
    throw new Error('Private LAN, link-local, internal, and non-public relay hosts are blocked')
  }

  return trimmed
}

function isLegacyEmbeddedStaticRelayUrl (url) {
  try {
    const parsed = new URL(url)
    return parsed.pathname === '/nostr' && !isDevEmbeddedRelayHost(parsed.hostname)
  } catch {
    return false
  }
}

function isAllowedSavedCustomRelayUrl (url, locationLike) {
  try {
    validateCustomRelayUrl(url, locationLike)
    return true
  } catch {
    return false
  }
}

function loadRelayPrefs (explicitPrimaryUrl, locationLike) {
  const defaults = resolveDefaultRelayList(locationLike, explicitPrimaryUrl)

  try {
    const raw = typeof localStorage !== 'undefined' ? localStorage.getItem(RELAY_CONFIG_STORAGE_KEY) : null
    if (!raw) return defaults
    const saved = JSON.parse(raw)
    if (!saved || typeof saved !== 'object') return defaults

    for (const item of defaults) {
      if (!item.isEmbedded && typeof saved[item.url] === 'boolean') {
        item.enabled = saved[item.url]
      }
    }
    if (Array.isArray(saved.custom)) {
      for (const customEntry of saved.custom) {
        if (
          customEntry &&
          typeof customEntry.url === 'string' &&
          isAllowedSavedCustomRelayUrl(customEntry.url, locationLike) &&
          !isLegacyEmbeddedStaticRelayUrl(customEntry.url) &&
          !defaults.some((d) => d.url === customEntry.url)
        ) {
          defaults.push({
            url: customEntry.url,
            enabled: Boolean(customEntry.enabled),
            isPrimary: false,
            isEmbedded: false,
            isCustom: true
          })
        }
      }
    }
  } catch {
    // Ignore storage error
  }
  return defaults
}

function saveRelayPrefs (relays) {
  try {
    if (typeof localStorage === 'undefined') return
    const map = { custom: [] }
    for (const r of relays) {
      if (r.isCustom) {
        map.custom.push({ url: r.url, enabled: r.enabled })
      } else if (!r.isEmbedded) {
        map[r.url] = r.enabled
      }
    }
    localStorage.setItem(RELAY_CONFIG_STORAGE_KEY, JSON.stringify(map))
  } catch {
    // Ignore
  }
}

export class NostrSignalingPool extends EventTarget {
  constructor (options = {}) {
    super()
    const keys = options.nostrKeys || getOrCreateSessionNostrKeys()
    this.seckey = keys.seckey
    this.pubkey = keys.pubkey
    this.destroyed = false
    this.started = false
    this.wsFactory = options.wsFactory || null
    this.locationLike = options.location
    this.healthCheckTimeoutMs = options.healthCheckTimeoutMs ?? HEALTH_CHECK_TIMEOUT_MS

    const initialConfigs = options.relays || loadRelayPrefs(options.primaryUrl, options.location)

    /** @type {Map<string, object>} */
    this.relays = new Map()
    /** @type {Set<string>} */
    this.subscribedRooms = new Set()
    /** @type {Set<string>} */
    this.seenEventIds = new Set()
    this.primaryEverConnected = false
    this.autoFallbackTriggered = false

    for (const cfg of initialConfigs) {
      this.relays.set(cfg.url, {
        url: cfg.url,
        enabled: Boolean(cfg.enabled),
        isPrimary: Boolean(cfg.isPrimary),
        isEmbedded: Boolean(cfg.isEmbedded),
        isCustom: Boolean(cfg.isCustom),
        state: cfg.enabled ? 'disconnected' : 'disabled',
        ws: null,
        reconnectAttempt: 0,
        reconnectDelay: BASE_RECONNECT_MS,
        reconnectTimer: null,
        reconnectPaused: false,
        healthCheckTimer: null,
        rxEvents: 0,
        txEvents: 0
      })
    }

    this.#bindEnvironmentListeners()
  }

  emit (name, detail) {
    this.dispatchEvent(new CustomEvent(name, { detail }))
  }

  hasOpenRelay () {
    const openState = typeof WebSocket !== 'undefined' ? WebSocket.OPEN : 1
    for (const r of this.relays.values()) {
      if (r.enabled && r.ws && r.ws.readyState === openState) {
        return true
      }
    }
    return false
  }

  hasVerifiedOpenRelay () {
    const openState = typeof WebSocket !== 'undefined' ? WebSocket.OPEN : 1
    for (const r of this.relays.values()) {
      if (r.enabled && r.ws && r.ws.readyState === openState && !r.healthCheckTimer) {
        return true
      }
    }
    return false
  }

  #shouldPauseReconnects () {
    if (typeof navigator !== 'undefined' && navigator.onLine === false) {
      return true
    }
    if (typeof document !== 'undefined' && document.hidden === true) {
      return true
    }
    return false
  }

  #bindEnvironmentListeners () {
    if (typeof window !== 'undefined' && typeof window.addEventListener === 'function') {
      this._onOnline = () => {
        if (this.destroyed || !this.started) return
        this.forceHealthCheckAndReconnect('online')
      }
      this._onOffline = () => {
        if (this.destroyed) return
        this.#pauseAllReconnectTimers()
      }
      window.addEventListener('online', this._onOnline)
      window.addEventListener('offline', this._onOffline)
    }

    if (typeof document !== 'undefined' && typeof document.addEventListener === 'function') {
      this._onVisibilityChange = () => {
        if (this.destroyed || !this.started) return
        if (document.hidden) {
          this.#pauseAllReconnectTimers()
        } else if (!this.#shouldPauseReconnects()) {
          this.#resumePausedRelays()
        }
      }
      document.addEventListener('visibilitychange', this._onVisibilityChange)
    }

    const netConn = typeof navigator !== 'undefined' ? navigator.connection : null
    if (netConn && typeof netConn.addEventListener === 'function') {
      this._netConn = netConn
      this._onNetConnChange = () => {
        if (this.destroyed || !this.started) return
        if (this.#shouldPauseReconnects()) {
          this.#pauseAllReconnectTimers()
        } else {
          this.forceHealthCheckAndReconnect('connection-change')
        }
      }
      netConn.addEventListener('change', this._onNetConnChange)
    }
  }

  #pauseAllReconnectTimers () {
    for (const relay of this.relays.values()) {
      if (relay.reconnectTimer) {
        clearTimeout(relay.reconnectTimer)
        relay.reconnectTimer = null
        if (relay.enabled) {
          relay.reconnectPaused = true
        }
      }
    }
  }

  #resumePausedRelays () {
    if (this.destroyed || this.#shouldPauseReconnects()) return
    const openState = typeof WebSocket !== 'undefined' ? WebSocket.OPEN : 1
    const connectingState = typeof WebSocket !== 'undefined' ? WebSocket.CONNECTING : 0

    for (const relay of this.relays.values()) {
      if (!relay.enabled) continue
      const isLive = relay.ws && (relay.ws.readyState === openState || relay.ws.readyState === connectingState)
      if (!isLive && (relay.reconnectPaused || !relay.reconnectTimer)) {
        relay.reconnectPaused = false
        relay.reconnectAttempt = 0
        relay.reconnectDelay = BASE_RECONNECT_MS
        this.#connectSingleRelay(relay)
      }
    }
  }

  forceHealthCheckAndReconnect (reason = 'network-switch') {
    if (this.destroyed || !this.started) return
    if (this.#shouldPauseReconnects()) {
      this.#pauseAllReconnectTimers()
      return
    }

    const openState = typeof WebSocket !== 'undefined' ? WebSocket.OPEN : 1
    const connectingState = typeof WebSocket !== 'undefined' ? WebSocket.CONNECTING : 0

    for (const relay of this.relays.values()) {
      if (!relay.enabled) continue
      if (relay.reconnectTimer) {
        clearTimeout(relay.reconnectTimer)
        relay.reconnectTimer = null
      }
      relay.reconnectPaused = false

      if (!relay.ws || (relay.ws.readyState !== openState && relay.ws.readyState !== connectingState)) {
        relay.reconnectAttempt = 0
        relay.reconnectDelay = BASE_RECONNECT_MS
        this.#connectSingleRelay(relay)
        continue
      }

      if (relay.ws.readyState === openState) {
        this.#probeOpenRelayHealth(relay, reason)
      }
    }
  }

  #probeOpenRelayHealth (relay, reason) {
    const ws = relay.ws
    if (!ws) return
    this.#clearHealthCheckTimer(relay)

    relay.healthCheckTimer = setTimeout(() => {
      relay.healthCheckTimer = null
      if (this.destroyed || relay.ws !== ws || !relay.enabled) return
      relay.ws = null
      relay.state = 'disconnected'
      try { ws.close() } catch {}
      this.emit('wire', {
        category: 'NOSTR',
        summary: `Relay stale after ${reason}, reconnecting: ${relay.url}`
      })
      relay.reconnectAttempt = 0
      relay.reconnectDelay = BASE_RECONNECT_MS
      this.#connectSingleRelay(relay)
      this.#emitState()
    }, this.healthCheckTimeoutMs)

    try {
      ws.send(JSON.stringify([
        'REQ',
        HEALTH_CHECK_SUB_ID,
        { kinds: [NOSTR_PRESENCE_KIND], limit: 0 }
      ]))
    } catch {
      this.#clearHealthCheckTimer(relay)
      if (relay.ws === ws) {
        relay.ws = null
        relay.state = 'disconnected'
        try { ws.close() } catch {}
        relay.reconnectAttempt = 0
        relay.reconnectDelay = BASE_RECONNECT_MS
        this.#connectSingleRelay(relay)
        this.#emitState()
      }
    }
  }

  #clearHealthCheckTimer (relay) {
    if (relay.healthCheckTimer) {
      clearTimeout(relay.healthCheckTimer)
      relay.healthCheckTimer = null
    }
  }

  rotateSessionKeys () {
    const keys = getOrCreateSessionNostrKeys(true)
    this.seckey = keys.seckey
    this.pubkey = keys.pubkey
    this.#syncSubscriptionsAllRelays()
    return keys
  }

  getRelaySnapshots () {
    const list = []
    for (const r of this.relays.values()) {
      list.push({
        url: r.url,
        enabled: r.enabled,
        isPrimary: r.isPrimary,
        isEmbedded: r.isEmbedded,
        isCustom: r.isCustom,
        state: r.enabled ? r.state : 'disabled',
        rxEvents: r.rxEvents,
        txEvents: r.txEvents
      })
    }
    return list
  }

  getAggregateState () {
    let anyConnecting = false
    for (const r of this.relays.values()) {
      if (!r.enabled) continue
      if (r.state === 'connected') return 'connected'
      if (r.state === 'connecting') anyConnecting = true
    }
    return anyConnecting ? 'connecting' : 'disconnected'
  }

  connect () {
    if (this.destroyed) return
    this.started = true
    for (const relay of this.relays.values()) {
      if (relay.enabled) {
        this.#connectSingleRelay(relay)
      }
    }
    this.#emitState()
  }

  setRelayEnabled (url, enabled) {
    const relay = this.relays.get(url)
    if (!relay) return
    relay.enabled = Boolean(enabled)
    relay.reconnectPaused = false
    if (relay.reconnectTimer) {
      clearTimeout(relay.reconnectTimer)
      relay.reconnectTimer = null
    }
    this.#clearHealthCheckTimer(relay)

    if (relay.enabled) {
      relay.reconnectAttempt = 0
      relay.reconnectDelay = BASE_RECONNECT_MS
      this.#connectSingleRelay(relay)
    } else {
      if (relay.ws) {
        const ws = relay.ws
        relay.ws = null
        try { ws.close() } catch {}
      }
      relay.state = 'disabled'
    }

    saveRelayPrefs([...this.relays.values()])
    this.#emitState()
  }

  addCustomRelay (rawUrl) {
    if (typeof rawUrl !== 'string') return null
    const trimmed = validateCustomRelayUrl(rawUrl, this.locationLike)
    if (this.relays.has(trimmed)) {
      this.setRelayEnabled(trimmed, true)
      return trimmed
    }
    const relay = {
      url: trimmed,
      enabled: true,
      isPrimary: false,
      isEmbedded: false,
      isCustom: true,
      state: 'disconnected',
      ws: null,
      reconnectAttempt: 0,
      reconnectDelay: BASE_RECONNECT_MS,
      reconnectTimer: null,
      reconnectPaused: false,
      healthCheckTimer: null,
      rxEvents: 0,
      txEvents: 0
    }
    this.relays.set(trimmed, relay)
    saveRelayPrefs([...this.relays.values()])
    this.#connectSingleRelay(relay)
    this.#emitState()
    return trimmed
  }

  subscribeRoom (room) {
    if (this.subscribedRooms.has(room)) return
    this.subscribedRooms.add(room)
    this.#syncSubscriptionsAllRelays()
  }

  unsubscribeRoom (room) {
    if (!this.subscribedRooms.has(room)) return
    this.subscribedRooms.delete(room)
    const openState = typeof WebSocket !== 'undefined' ? WebSocket.OPEN : 1
    for (const relay of this.relays.values()) {
      if (relay.ws && relay.ws.readyState === openState) {
        relay.ws.send(JSON.stringify(['CLOSE', `sig:${room}`]))
      }
    }
  }

  async publishRoomPresence (room, peerId, payload, options = {}) {
    const encrypted = await encryptRoomSignal(room, payload)
    const topicTag = getRoomTopicTag(room)
    const targetUrls = options.targetRelayUrls
      ? new Set(options.targetRelayUrls)
      : null
    const onlyReplaceable = Boolean(options.onlyReplaceable)

    const replaceableEv = await signNostrEventAsync({
      kind: NOSTR_PRESENCE_KIND,
      tags: [
        ['d', `${peerId}:${room}`],
        ['t', topicTag]
      ],
      content: encrypted
    }, this.seckey)

    this.#rememberEventId(replaceableEv.id)
    const sentA = this.#broadcastEventToRelays(replaceableEv, targetUrls)

    if (onlyReplaceable) {
      return sentA > 0
    }

    const ephemeralEv = await signNostrEventAsync({
      kind: NOSTR_SIGNAL_KIND,
      tags: [['t', topicTag]],
      content: encrypted
    }, this.seckey)

    this.#rememberEventId(ephemeralEv.id)
    const sentB = this.#broadcastEventToRelays(ephemeralEv, targetUrls)
    return sentA > 0 || sentB > 0
  }

  async publishRoomEphemeral (room, payload, targetNostrPubkey = null) {
    const encrypted = await encryptRoomSignal(room, payload)
    const tags = [['t', getRoomTopicTag(room)]]
    if (targetNostrPubkey) {
      tags.push(['p', targetNostrPubkey])
    }

    const event = await signNostrEventAsync({
      kind: NOSTR_SIGNAL_KIND,
      tags,
      content: encrypted
    }, this.seckey)

    this.#rememberEventId(event.id)
    return this.#broadcastEventToRelays(event) > 0
  }

  #broadcastEventToRelays (event, targetUrls = null) {
    let sent = 0
    const openState = typeof WebSocket !== 'undefined' ? WebSocket.OPEN : 1
    const frame = JSON.stringify(['EVENT', event])
    for (const relay of this.relays.values()) {
      if (targetUrls && !targetUrls.has(relay.url)) continue
      if (relay.enabled && relay.ws && relay.ws.readyState === openState) {
        try {
          relay.ws.send(frame)
          relay.txEvents += 1
          sent += 1
        } catch {
          // Socket closing mid-send
        }
      }
    }
    if (sent > 0) {
      this.emit('relays-changed', { relays: this.getRelaySnapshots() })
    }
    return sent
  }

  #rememberEventId (id) {
    this.seenEventIds.add(id)
    if (this.seenEventIds.size > MAX_SEEN_EVENT_IDS) {
      const oldest = this.seenEventIds.values().next().value
      if (oldest) this.seenEventIds.delete(oldest)
    }
  }

  #connectSingleRelay (relay) {
    if (this.destroyed || !relay.enabled) return
    const WsCtor = this.wsFactory ? null : (typeof WebSocket !== 'undefined' ? WebSocket : null)
    if (!this.wsFactory && !WsCtor) return

    const openState = WsCtor ? WsCtor.OPEN : 1
    const connectingState = WsCtor ? WsCtor.CONNECTING : 0
    if (relay.ws && (relay.ws.readyState === openState || relay.ws.readyState === connectingState)) {
      return
    }

    if (this.#shouldPauseReconnects()) {
      relay.state = 'disconnected'
      relay.reconnectPaused = true
      return
    }

    relay.state = 'connecting'
    relay.reconnectPaused = false
    this.#emitState()

    let ws
    try {
      ws = this.wsFactory ? this.wsFactory(relay.url) : new WsCtor(relay.url)
    } catch {
      relay.state = 'disconnected'
      this.#scheduleRelayReconnect(relay)
      this.#emitState()
      return
    }

    relay.ws = ws

    ws.addEventListener('open', () => {
      if (relay.ws !== ws || this.destroyed) return
      relay.state = 'connected'
      relay.reconnectAttempt = 0
      relay.reconnectDelay = BASE_RECONNECT_MS
      relay.reconnectPaused = false
      if (relay.isPrimary) {
        this.primaryEverConnected = true
      }
      this.#sendSubscriptionsToRelay(relay)
      this.emit('wire', {
        category: 'NOSTR',
        summary: `Relay connected: ${relay.url}`
      })
      this.#emitState()
      this.emit('relay-open', { url: relay.url })
    })

    ws.addEventListener('message', (ev) => {
      if (relay.ws !== ws || this.destroyed) return
      this.#handleRelayFrame(relay, ev.data)
    })

    ws.addEventListener('close', () => {
      if (relay.ws !== ws) return
      this.#clearHealthCheckTimer(relay)
      relay.ws = null
      relay.state = relay.enabled ? 'disconnected' : 'disabled'
      this.emit('wire', {
        category: 'NOSTR',
        summary: `Relay closed: ${relay.url}`
      })

      // If primary /nostr failed on initial boot (e.g. unexpected static host), auto-enable external fallback relays
      if (relay.isPrimary && !this.primaryEverConnected && !this.autoFallbackTriggered) {
        this.autoFallbackTriggered = true
        const anyOtherEnabled = [...this.relays.values()].some((r) => !r.isPrimary && r.enabled)
        if (!anyOtherEnabled) {
          for (const fallback of this.relays.values()) {
            if (!fallback.isPrimary && !fallback.isCustom) {
              fallback.enabled = true
              this.#connectSingleRelay(fallback)
            }
          }
        }
      }

      if (relay.enabled && !this.destroyed) {
        this.#scheduleRelayReconnect(relay)
      }
      this.#emitState()
    })

    ws.addEventListener('error', () => {
      // Handled on close
    })
  }

  #scheduleRelayReconnect (relay) {
    if (this.destroyed || !relay.enabled || relay.reconnectTimer) return
    if (this.#shouldPauseReconnects()) {
      relay.reconnectPaused = true
      return
    }
    relay.reconnectPaused = false
    const delay = computeReconnectBackoffMs(relay.reconnectAttempt)
    relay.reconnectAttempt += 1
    relay.reconnectDelay = delay
    relay.reconnectTimer = setTimeout(() => {
      relay.reconnectTimer = null
      this.#connectSingleRelay(relay)
    }, delay)
  }

  #syncSubscriptionsAllRelays () {
    for (const relay of this.relays.values()) {
      this.#sendSubscriptionsToRelay(relay)
    }
  }

  #sendSubscriptionsToRelay (relay) {
    const openState = typeof WebSocket !== 'undefined' ? WebSocket.OPEN : 1
    if (!relay.enabled || !relay.ws || relay.ws.readyState !== openState) return
    const since = Math.floor(Date.now() / 1000) - 180
    for (const room of this.subscribedRooms) {
      const subId = `sig:${room}`
      const topic = getRoomTopicTag(room)
      relay.ws.send(JSON.stringify([
        'REQ',
        subId,
        {
          kinds: [NOSTR_SIGNAL_KIND, NOSTR_PRESENCE_KIND],
          '#t': [topic],
          since,
          limit: 100
        }
      ]))
    }
  }

  async #handleRelayFrame (relay, raw) {
    const wasProbingHealth = Boolean(relay.healthCheckTimer)
    this.#clearHealthCheckTimer(relay)
    if (wasProbingHealth) {
      this.emit('relay-healthy', { url: relay.url })
    }
    if (typeof raw !== 'string') return
    let tuple
    try {
      tuple = JSON.parse(raw)
    } catch {
      return
    }
    if (!Array.isArray(tuple) || typeof tuple[0] !== 'string') return

    const verb = tuple[0]
    if ((verb === 'EOSE' || verb === 'CLOSED') && tuple[1] === HEALTH_CHECK_SUB_ID) {
      if (verb === 'EOSE' && relay.ws) {
        try {
          relay.ws.send(JSON.stringify(['CLOSE', HEALTH_CHECK_SUB_ID]))
        } catch {}
      }
      return
    }

    if (verb === 'NOTICE') {
      this.emit('wire', {
        category: 'NOSTR',
        summary: `NOTICE (${relay.url}): ${tuple[1] || ''}`
      })
      return
    }

    if (verb === 'OK' && tuple[2] === false) {
      this.emit('wire', {
        category: 'NOSTR',
        summary: `Event rejected (${relay.url}): ${tuple[3] || ''}`
      })
      return
    }

    if (verb !== 'EVENT' || !tuple[2] || typeof tuple[2] !== 'object') {
      return
    }

    const event = tuple[2]
    if (typeof event.id !== 'string' || this.seenEventIds.has(event.id)) {
      return
    }
    this.#rememberEventId(event.id)
    relay.rxEvents += 1
    this.emit('relays-changed', { relays: this.getRelaySnapshots() })

    if (event.pubkey === this.pubkey) {
      return
    }

    const pTag = event.tags?.find((t) => t[0] === 'p')?.[1]
    if (pTag && pTag !== this.pubkey) {
      return
    }

    const topicTag = event.tags?.find((t) => t[0] === 't')?.[1]
    if (!topicTag || !topicTag.startsWith(ROOM_TAG_PREFIX)) {
      return
    }
    const room = topicTag.slice(ROOM_TAG_PREFIX.length)
    if (!this.subscribedRooms.has(room)) {
      return
    }

    const validSig = await verifyNostrEventAsync(event)
    if (!validSig) {
      this.emit('wire', {
        category: 'NOSTR',
        summary: `Dropped invalid BIP-340 event ${event.id.slice(0, 10)}...`
      })
      return
    }

    const decrypted = await decryptRoomSignal(room, event.content)
    if (!decrypted || typeof decrypted !== 'object') {
      return
    }

    this.emit('signal', {
      room,
      nostrPubkey: event.pubkey,
      eventId: event.id,
      kind: event.kind,
      createdAt: event.created_at,
      relayUrl: relay.url,
      payload: decrypted
    })
  }

  #emitState () {
    this.emit('state', {
      state: this.getAggregateState(),
      relays: this.getRelaySnapshots()
    })
    this.emit('relays-changed', { relays: this.getRelaySnapshots() })
  }

  destroy () {
    this.destroyed = true
    if (typeof window !== 'undefined' && typeof window.removeEventListener === 'function') {
      if (this._onOnline) window.removeEventListener('online', this._onOnline)
      if (this._onOffline) window.removeEventListener('offline', this._onOffline)
    }
    if (typeof document !== 'undefined' && typeof document.removeEventListener === 'function') {
      if (this._onVisibilityChange) document.removeEventListener('visibilitychange', this._onVisibilityChange)
    }
    if (this._netConn && typeof this._netConn.removeEventListener === 'function' && this._onNetConnChange) {
      this._netConn.removeEventListener('change', this._onNetConnChange)
    }
    for (const relay of this.relays.values()) {
      if (relay.reconnectTimer) {
        clearTimeout(relay.reconnectTimer)
        relay.reconnectTimer = null
      }
      this.#clearHealthCheckTimer(relay)
      if (relay.ws) {
        const ws = relay.ws
        relay.ws = null
        try { ws.close() } catch {}
      }
    }
  }
}
