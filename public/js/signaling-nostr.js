import { generateSecretKey, getPublicKey } from './schnorr.js'
import { base64ToBytes, bytesToBase64 } from './sshsig.js'
import { signNostrEventAsync, verifyNostrEventAsync } from './worker-client.js'

export const NOSTR_SIGNAL_KIND = 24242
export const NOSTR_PRESENCE_KIND = 30242
const ROOM_TAG_PREFIX = 'chat.codin.gg:'
const ROOM_KEY_PREFIX = 'chat.codin.gg:room-key:'
const HKDF_SALT = 'chat.codin.gg:nostr-signal:v1'
const HKDF_INFO = 'aes-256-gcm'
const RELAY_CONFIG_STORAGE_KEY = 'chat.codin.gg:relays:v2'
const SESSION_NOSTR_SECKEY = 'chat.codin.gg:nostr-seckey:v1'
const MAX_SEEN_EVENT_IDS = 4096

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

export function isStaticRelaylessHost (hostname) {
  if (!hostname || typeof hostname !== 'string') return false
  const lower = hostname.toLowerCase()
  return lower === 'chat.codin.gg' || lower.endsWith('.github.io')
}

export function resolveDefaultRelayList (locationLike, explicitPrimaryUrl) {
  const defaults = []

  if (explicitPrimaryUrl !== undefined) {
    const hasPrimary = Boolean(explicitPrimaryUrl)
    if (hasPrimary) {
      defaults.push({ url: explicitPrimaryUrl, enabled: true, isPrimary: true })
    }
    for (const url of FALLBACK_RELAYS) {
      defaults.push({ url, enabled: !hasPrimary, isPrimary: false })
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

  if (!hasHttpOrigin) {
    for (const url of FALLBACK_RELAYS) {
      defaults.push({ url, enabled: true, isPrimary: false })
    }
    return defaults
  }

  const wsOrigin = typeof loc.origin === 'string' && /^https?:\/\//i.test(loc.origin)
    ? loc.origin.replace(/^http/i, 'ws')
    : `${loc.protocol === 'https:' ? 'wss:' : 'ws:'}//${loc.host}`
  const localRelayUrl = `${wsOrigin}/nostr`
  const isStaticHost = isStaticRelaylessHost(loc.hostname)

  defaults.push({
    url: localRelayUrl,
    enabled: !isStaticHost,
    isPrimary: true
  })

  for (const url of FALLBACK_RELAYS) {
    defaults.push({
      url,
      enabled: isStaticHost,
      isPrimary: false
    })
  }

  return defaults
}

function loadRelayPrefs (explicitPrimaryUrl, locationLike) {
  const defaults = resolveDefaultRelayList(locationLike, explicitPrimaryUrl)

  try {
    const raw = typeof localStorage !== 'undefined' ? localStorage.getItem(RELAY_CONFIG_STORAGE_KEY) : null
    if (!raw) return defaults
    const saved = JSON.parse(raw)
    if (!saved || typeof saved !== 'object') return defaults

    for (const item of defaults) {
      if (!item.isPrimary && typeof saved[item.url] === 'boolean') {
        item.enabled = saved[item.url]
      }
    }
    if (Array.isArray(saved.custom)) {
      for (const customEntry of saved.custom) {
        if (
          customEntry &&
          typeof customEntry.url === 'string' &&
          /^wss?:\/\/[^\s/$.?#].[^\s]*$/i.test(customEntry.url) &&
          !defaults.some((d) => d.url === customEntry.url)
        ) {
          defaults.push({
            url: customEntry.url,
            enabled: Boolean(customEntry.enabled),
            isPrimary: false,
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
      } else if (!r.isPrimary) {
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
        isCustom: Boolean(cfg.isCustom),
        state: cfg.enabled ? 'disconnected' : 'disabled',
        ws: null,
        reconnectDelay: 1200,
        reconnectTimer: null,
        rxEvents: 0,
        txEvents: 0
      })
    }
  }

  emit (name, detail) {
    this.dispatchEvent(new CustomEvent(name, { detail }))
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
    if (relay.reconnectTimer) {
      clearTimeout(relay.reconnectTimer)
      relay.reconnectTimer = null
    }

    if (relay.enabled) {
      relay.reconnectDelay = 1200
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
    const trimmed = rawUrl.trim()
    if (!/^wss?:\/\/[^\s/$.?#].[^\s]*$/i.test(trimmed)) {
      throw new Error('Relay URL must start with wss:// or ws://')
    }
    if (this.relays.has(trimmed)) {
      this.setRelayEnabled(trimmed, true)
      return trimmed
    }
    const relay = {
      url: trimmed,
      enabled: true,
      isPrimary: false,
      isCustom: true,
      state: 'disconnected',
      ws: null,
      reconnectDelay: 1200,
      reconnectTimer: null,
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
    for (const relay of this.relays.values()) {
      if (relay.ws && relay.ws.readyState === WebSocket.OPEN) {
        relay.ws.send(JSON.stringify(['CLOSE', `sig:${room}`]))
      }
    }
  }

  async publishRoomPresence (room, peerId, payload) {
    const encrypted = await encryptRoomSignal(room, payload)
    const topicTag = getRoomTopicTag(room)

    const [replaceableEv, ephemeralEv] = await Promise.all([
      signNostrEventAsync({
        kind: NOSTR_PRESENCE_KIND,
        tags: [
          ['d', `${peerId}:${room}`],
          ['t', topicTag]
        ],
        content: encrypted
      }, this.seckey),
      signNostrEventAsync({
        kind: NOSTR_SIGNAL_KIND,
        tags: [['t', topicTag]],
        content: encrypted
      }, this.seckey)
    ])

    this.#rememberEventId(replaceableEv.id)
    this.#rememberEventId(ephemeralEv.id)
    const sentA = this.#broadcastEventToRelays(replaceableEv)
    const sentB = this.#broadcastEventToRelays(ephemeralEv)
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

  #broadcastEventToRelays (event) {
    let sent = 0
    const frame = JSON.stringify(['EVENT', event])
    for (const relay of this.relays.values()) {
      if (relay.enabled && relay.ws && relay.ws.readyState === WebSocket.OPEN) {
        relay.ws.send(frame)
        relay.txEvents += 1
        sent += 1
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
    if (typeof WebSocket === 'undefined') return
    if (relay.ws && (relay.ws.readyState === WebSocket.OPEN || relay.ws.readyState === WebSocket.CONNECTING)) {
      return
    }

    relay.state = 'connecting'
    this.#emitState()

    let ws
    try {
      ws = new WebSocket(relay.url)
    } catch {
      relay.state = 'disconnected'
      this.#scheduleRelayReconnect(relay)
      this.#emitState()
      return
    }

    relay.ws = ws

    ws.addEventListener('open', () => {
      if (relay.ws !== ws) return
      relay.state = 'connected'
      relay.reconnectDelay = 1200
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
      if (relay.ws !== ws) return
      this.#handleRelayFrame(relay, ev.data)
    })

    ws.addEventListener('close', () => {
      if (relay.ws !== ws) return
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

      if (relay.enabled) {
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
    const delay = relay.reconnectDelay
    relay.reconnectDelay = Math.min(Math.round(relay.reconnectDelay * 1.8), 15000)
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
    if (!relay.enabled || !relay.ws || relay.ws.readyState !== WebSocket.OPEN) return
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
    if (typeof raw !== 'string') return
    let tuple
    try {
      tuple = JSON.parse(raw)
    } catch {
      return
    }
    if (!Array.isArray(tuple) || typeof tuple[0] !== 'string') return

    const verb = tuple[0]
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
    }
  }
}
