import { createNostrRelay } from '../../lib/nostr.js'

const MAX_WS_PAYLOAD_BYTES = 65536
const MAX_ATTACHMENT_BYTES = 4096
const MAX_ATTACHMENT_SUBS = 16
const MAX_ATTACHMENT_FILTERS_PER_SUB = 4
const DEFAULT_RATE_LIMIT_PER_SEC = 20
const DEFAULT_RATE_LIMIT_BURST = 20
const DEFAULT_PRESENCE_TTL_MS = 180 * 1000
const DEFAULT_MAX_REPLACEABLE_EVENTS = 1024

const textEncoder = new TextEncoder()
const textDecoder = new TextDecoder()

export const CORS_HEADERS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, HEAD, OPTIONS',
  'Access-Control-Allow-Headers': 'Accept, Content-Type',
  Link: '<https://status.codin.gg>; rel="status"'
}

export class WorkerTokenBucket {
  constructor (ratePerSec = DEFAULT_RATE_LIMIT_PER_SEC, capacity = DEFAULT_RATE_LIMIT_BURST, nowMs = Date.now()) {
    this.ratePerSec = ratePerSec
    this.capacity = capacity
    this.tokens = capacity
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
}

export function buildStatelessNip11Document (env = {}) {
  return {
    name: env.RELAY_NAME || 'nostr.codin.gg',
    description: env.RELAY_DESCRIPTION || 'Zero-dependency NIP-01/NIP-11 ephemeral WebRTC signaling & presence relay for chat.codin.gg',
    pubkey: env.RELAY_PUBKEY || '',
    contact: env.RELAY_CONTACT || '',
    supported_nips: [1, 11, 16, 33],
    software: env.RELAY_SOFTWARE || 'https://chat.codin.gg',
    version: env.RELAY_VERSION || '1.0.0',
    limitation: {
      max_message_length: MAX_WS_PAYLOAD_BYTES,
      max_subscriptions: 32,
      max_filters: 16,
      max_limit: DEFAULT_MAX_REPLACEABLE_EVENTS,
      max_subid_length: 128,
      max_event_tags: 128,
      max_content_length: 49152,
      min_pow_difficulty: 0,
      auth_required: false,
      payment_required: false,
      restricted_writes: true
    }
  }
}

function buildUpgradeRequiredResponse () {
  return new Response('Upgrade Required: connect via WebSocket (wss://) or query NIP-11 with Accept: application/nostr+json', {
    status: 426,
    headers: {
      'Content-Type': 'text/plain; charset=utf-8',
      Upgrade: 'websocket',
      Connection: 'Upgrade',
      ...CORS_HEADERS
    }
  })
}

export class NostrRelayDurableObject {
  constructor (ctx, env = {}) {
    this.ctx = ctx
    this.env = env
    this.nowFn = typeof env.__nowFn === 'function' ? env.__nowFn : () => Date.now()
    this.rateLimitPerSec = env.RATE_LIMIT_PER_SEC ?? DEFAULT_RATE_LIMIT_PER_SEC
    this.rateLimitBurst = env.RATE_LIMIT_BURST ?? DEFAULT_RATE_LIMIT_BURST
    this.presenceTtlMs = env.PRESENCE_TTL_MS ?? DEFAULT_PRESENCE_TTL_MS
    this.sql = typeof this.ctx?.storage?.sql?.exec === 'function'
      ? this.ctx.storage.sql
      : null

    /** @type {Map<object, { ws: object, bucket: WorkerTokenBucket, send: (payload: string) => void }>} */
    this.clientsByWs = new Map()

    this.relay = createNostrRelay({
      name: env.RELAY_NAME || 'nostr.codin.gg',
      software: env.RELAY_SOFTWARE || 'https://chat.codin.gg',
      pubkey: env.RELAY_PUBKEY || '',
      contact: env.RELAY_CONTACT || '',
      presenceTtlMs: this.presenceTtlMs,
      maxReplaceableEvents: DEFAULT_MAX_REPLACEABLE_EVENTS,
      nowFn: this.nowFn,
      onReplaceableStored: (storeKey, entry) => {
        this.#persistReplaceableToSql(storeKey, entry)
      }
    })

    this.#registerAutoPingPong()
    this.#initAndRestoreSqlPresence()

    const hibernatedSockets = typeof this.ctx?.getWebSockets === 'function'
      ? this.ctx.getWebSockets()
      : []

    for (const ws of hibernatedSockets) {
      const client = this.#getOrWrapClient(ws)
      const attachment = typeof ws.deserializeAttachment === 'function'
        ? ws.deserializeAttachment()
        : null
      if (attachment && attachment.subs && typeof attachment.subs === 'object') {
        this.relay.restoreClientSubscriptions(client, attachment.subs)
      } else {
        this.relay.attachClient(client)
      }
    }
  }

  #registerAutoPingPong () {
    if (typeof this.ctx?.setWebSocketAutoResponse !== 'function') return
    const PairCtor = this.env.__WebSocketRequestResponsePair || globalThis.WebSocketRequestResponsePair
    if (typeof PairCtor === 'function') {
      try {
        this.ctx.setWebSocketAutoResponse(new PairCtor('["PING"]', '["PONG"]'))
      } catch {
        // Ignore unsupported auto-response pair environments
      }
    }
  }

  #initAndRestoreSqlPresence () {
    if (!this.sql) return
    try {
      this.sql.exec(
        `CREATE TABLE IF NOT EXISTS replaceable_presence (
          store_key TEXT PRIMARY KEY,
          event_json TEXT NOT NULL,
          stored_at INTEGER NOT NULL,
          expires_at INTEGER NOT NULL
        )`
      )
      const nowMs = this.nowFn()
      this.sql.exec('DELETE FROM replaceable_presence WHERE expires_at <= ?', nowMs)

      const cursor = this.sql.exec(
        'SELECT store_key, event_json, stored_at, expires_at FROM replaceable_presence WHERE expires_at > ? ORDER BY stored_at ASC LIMIT ?',
        nowMs,
        DEFAULT_MAX_REPLACEABLE_EVENTS
      )

      const entries = []
      if (cursor) {
        for (const row of cursor) {
          try {
            const event = JSON.parse(row.event_json)
            entries.push({
              storeKey: row.store_key,
              event,
              storedAt: Number(row.stored_at) || nowMs,
              expiresAt: Number(row.expires_at) || (nowMs + this.presenceTtlMs)
            })
          } catch {
            // Skip corrupted row
          }
        }
      }
      if (entries.length > 0) {
        this.relay.hydrateReplaceableEvents(entries)
      }
    } catch {
      // Fallback gracefully to in-memory replaceable cache if SQL storage is unavailable
    }
  }

  #persistReplaceableToSql (storeKey, entry) {
    if (!this.sql || !entry?.event) return
    if (entry.event.kind !== 30242) return
    try {
      const nowMs = this.nowFn()
      this.sql.exec('DELETE FROM replaceable_presence WHERE expires_at <= ?', nowMs)
      this.sql.exec(
        `INSERT OR REPLACE INTO replaceable_presence (store_key, event_json, stored_at, expires_at)
         VALUES (?, ?, ?, ?)`,
        storeKey,
        JSON.stringify(entry.event),
        entry.storedAt,
        entry.expiresAt
      )
    } catch {
      // Ignore transient SQLite write errors
    }
  }

  #getOrWrapClient (ws) {
    let client = this.clientsByWs.get(ws)
    if (!client) {
      client = {
        ws,
        bucket: new WorkerTokenBucket(this.rateLimitPerSec, this.rateLimitBurst, this.nowFn()),
        send: (jsonStr) => {
          try {
            ws.send(jsonStr)
          } catch {
            this.#cleanupSocket(ws)
          }
        }
      }
      this.clientsByWs.set(ws, client)
    }
    return client
  }

  #buildBoundedAttachment (client) {
    const allSubs = this.relay.getClientSubscriptions(client)
    const boundedSubs = {}
    let count = 0

    for (const [subId, filters] of Object.entries(allSubs)) {
      if (count >= MAX_ATTACHMENT_SUBS) break
      if (!Array.isArray(filters) || filters.length === 0) continue
      const candidateFilters = filters.slice(0, MAX_ATTACHMENT_FILTERS_PER_SUB)
      boundedSubs[subId] = candidateFilters

      const serialized = JSON.stringify({ subs: boundedSubs })
      if (textEncoder.encode(serialized).byteLength > MAX_ATTACHMENT_BYTES) {
        delete boundedSubs[subId]
        break
      }
      count += 1
    }

    return { subs: boundedSubs }
  }

  #persistSubscriptions (ws, client) {
    if (typeof ws.serializeAttachment !== 'function') return
    try {
      ws.serializeAttachment(this.#buildBoundedAttachment(client))
    } catch {
      // Ignore serialization errors on closing sockets
    }
  }

  #cleanupSocket (ws) {
    const client = this.clientsByWs.get(ws)
    if (client) {
      this.relay.detachClient(client)
      this.clientsByWs.delete(ws)
    }
  }

  acceptSocket (serverWs) {
    if (typeof this.ctx?.acceptWebSocket === 'function') {
      this.ctx.acceptWebSocket(serverWs)
    } else if (typeof serverWs.accept === 'function') {
      serverWs.accept()
    }
    const client = this.#getOrWrapClient(serverWs)
    this.relay.attachClient(client)
    return client
  }

  async fetch (request) {
    if (request.method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: CORS_HEADERS })
    }

    const upgrade = request.headers.get('upgrade') || ''
    if (upgrade.toLowerCase() !== 'websocket') {
      return buildUpgradeRequiredResponse()
    }

    const PairCtor = this.env.__WebSocketPair || globalThis.WebSocketPair
    if (typeof PairCtor !== 'function') {
      return new Response('WebSocketPair runtime unavailable', {
        status: 501,
        headers: CORS_HEADERS
      })
    }

    const pair = new PairCtor()
    const clientWs = pair[0]
    const serverWs = pair[1]
    this.acceptSocket(serverWs)

    if (typeof this.env.__createUpgradeResponse === 'function') {
      return this.env.__createUpgradeResponse(clientWs)
    }
    return new Response(null, { status: 101, webSocket: clientWs })
  }

  async webSocketMessage (ws, message) {
    const client = this.#getOrWrapClient(ws)
    let rawText
    let byteLength

    if (typeof message === 'string') {
      rawText = message
      byteLength = textEncoder.encode(message).byteLength
    } else if (message instanceof ArrayBuffer) {
      byteLength = message.byteLength
      if (byteLength <= MAX_WS_PAYLOAD_BYTES) {
        rawText = textDecoder.decode(new Uint8Array(message))
      }
    } else if (ArrayBuffer.isView(message)) {
      byteLength = message.byteLength
      if (byteLength <= MAX_WS_PAYLOAD_BYTES) {
        rawText = textDecoder.decode(message)
      }
    } else {
      return
    }

    if (byteLength > MAX_WS_PAYLOAD_BYTES) {
      client.send(JSON.stringify(['NOTICE', 'error: max frame payload size exceeded (64 KiB)']))
      this.#cleanupSocket(ws)
      try {
        ws.close(1009, 'Message Too Big')
      } catch {}
      return
    }

    if (!client.bucket.consume(1, this.nowFn())) {
      client.send(JSON.stringify(['NOTICE', 'rate-limited: exceeded 20 messages/sec']))
      return
    }

    let parsed
    try {
      parsed = JSON.parse(rawText)
    } catch {
      client.send(JSON.stringify(['NOTICE', 'error: invalid JSON']))
      return
    }

    if (Array.isArray(parsed) && parsed.length === 1 && parsed[0] === 'PING') {
      client.send('["PONG"]')
      return
    }

    this.relay.handleMessage(client, parsed)

    if (Array.isArray(parsed) && (parsed[0] === 'REQ' || parsed[0] === 'CLOSE')) {
      this.#persistSubscriptions(ws, client)
    }
  }

  async webSocketClose (ws, code, reason, _wasClean) {
    this.#cleanupSocket(ws)
    try {
      ws.close(code || 1000, reason || 'Closed')
    } catch {}
  }

  async webSocketError (ws, _error) {
    this.#cleanupSocket(ws)
    try {
      ws.close(1011, 'WebSocket Error')
    } catch {}
  }
}

export default {
  async fetch (request, env = {}) {
    if (request.method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: CORS_HEADERS })
    }

    const upgrade = (request.headers.get('upgrade') || '').toLowerCase()
    if (upgrade !== 'websocket') {
      const url = new URL(request.url)
      const accept = request.headers.get('accept') || ''

      if ((request.method === 'GET' || request.method === 'HEAD') && url.pathname === '/api/health') {
        return new Response(request.method === 'HEAD' ? null : 'ok', {
          status: 200,
          headers: {
            'Content-Type': 'text/plain; charset=utf-8',
            ...CORS_HEADERS
          }
        })
      }

      if (
        (request.method === 'GET' || request.method === 'HEAD') &&
        (accept.includes('application/nostr+json') || url.pathname === '/api/nip11')
      ) {
        const body = request.method === 'HEAD'
          ? null
          : JSON.stringify(buildStatelessNip11Document(env))
        return new Response(body, {
          status: 200,
          headers: {
            'Content-Type': 'application/nostr+json; charset=utf-8',
            'Cache-Control': 'public, max-age=300',
            ...CORS_HEADERS
          }
        })
      }

      return buildUpgradeRequiredResponse()
    }

    if (request.method !== 'GET') {
      return new Response('Method Not Allowed', {
        status: 405,
        headers: CORS_HEADERS
      })
    }

    if (!env.NOSTR_RELAY || typeof env.NOSTR_RELAY.idFromName !== 'function') {
      return new Response('Missing NOSTR_RELAY Durable Object binding', {
        status: 500,
        headers: CORS_HEADERS
      })
    }

    const shardName = env.RELAY_SHARD || 'global'
    const id = env.NOSTR_RELAY.idFromName(shardName)
    const stub = env.NOSTR_RELAY.get(id)
    return stub.fetch(request)
  }
}
