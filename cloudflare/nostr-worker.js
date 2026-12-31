import { createNostrRelay } from '../lib/nostr.js'

const MAX_WS_PAYLOAD_BYTES = 65536
const textEncoder = new TextEncoder()
const textDecoder = new TextDecoder()

export const CORS_HEADERS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, OPTIONS',
  'Access-Control-Allow-Headers': 'Accept, Content-Type'
}

function renderStatusText (nip11, stats) {
  return [
    `${nip11.name} — NIP-01 / NIP-11 WebRTC Signaling Relay`,
    `status: online`,
    `endpoint: wss://${nip11.name}`,
    `supported_nips: ${nip11.supported_nips.join(', ')}`,
    `clients: ${stats.clients}`,
    `subscriptions: ${stats.subscriptions}`,
    `presence_records: ${stats.replaceableEvents}`,
    `software: ${nip11.software} (${nip11.version})`
  ].join('\n') + '\n'
}

function renderStatusHtml (nip11, stats) {
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>${nip11.name} · NIP-01 Relay</title>
  <style>
    :root { color-scheme: dark; }
    body {
      margin: 0;
      min-height: 100vh;
      display: grid;
      place-items: center;
      background: #0b0d10;
      color: #e6edf3;
      font: 13px/1.6 ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    }
    main {
      width: min(520px, calc(100vw - 32px));
      border: 1px solid #22272e;
      background: #11141a;
      padding: 20px 24px;
    }
    h1 {
      margin: 0 0 6px;
      font-size: 15px;
      font-weight: 600;
      letter-spacing: -0.01em;
    }
    p {
      margin: 0 0 16px;
      color: #8b949e;
    }
    dl {
      margin: 0;
      display: grid;
      grid-template-columns: 150px 1fr;
      row-gap: 6px;
      border-top: 1px solid #22272e;
      padding-top: 12px;
    }
    dt { color: #8b949e; }
    dd { margin: 0; color: #e6edf3; }
    .ok { color: #43a9a3; }
  </style>
</head>
<body>
  <main>
    <h1>${nip11.name}</h1>
    <p>${nip11.description}</p>
    <dl>
      <dt>status</dt><dd class="ok">online (hibernatable durable object)</dd>
      <dt>websocket</dt><dd>wss://${nip11.name}</dd>
      <dt>supported_nips</dt><dd>${nip11.supported_nips.join(', ')}</dd>
      <dt>active_clients</dt><dd>${stats.clients}</dd>
      <dt>subscriptions</dt><dd>${stats.subscriptions}</dd>
      <dt>presence_cache</dt><dd>${stats.replaceableEvents}</dd>
      <dt>nip11_metadata</dt><dd>Accept: application/nostr+json</dd>
    </dl>
  </main>
</body>
</html>
`
}

export class NostrRelayDurableObject {
  constructor (ctx, env = {}) {
    this.ctx = ctx
    this.env = env
    /** @type {Map<object, { ws: object, send: (payload: string) => void }>} */
    this.clientsByWs = new Map()
    this.relay = createNostrRelay({
      name: env.RELAY_NAME || 'nostr.codin.gg',
      software: env.RELAY_SOFTWARE || 'https://chat.codin.gg',
      pubkey: env.RELAY_PUBKEY || '',
      contact: env.RELAY_CONTACT || ''
    })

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

  #getOrWrapClient (ws) {
    let client = this.clientsByWs.get(ws)
    if (!client) {
      client = {
        ws,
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

  #persistSubscriptions (ws, client) {
    if (typeof ws.serializeAttachment === 'function') {
      try {
        ws.serializeAttachment({
          subs: this.relay.getClientSubscriptions(client)
        })
      } catch {
        // Ignore serialization errors on closing sockets
      }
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
    this.#persistSubscriptions(serverWs, client)
    return client
  }

  async fetch (request) {
    if (request.method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: CORS_HEADERS })
    }

    const upgrade = request.headers.get('upgrade') || ''
    if (upgrade.toLowerCase() === 'websocket') {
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

    const url = new URL(request.url)
    const accept = request.headers.get('accept') || ''

    if (request.method === 'GET' && url.pathname === '/api/health') {
      return new Response('ok', {
        status: 200,
        headers: {
          'Content-Type': 'text/plain; charset=utf-8',
          ...CORS_HEADERS
        }
      })
    }

    if (
      request.method === 'GET' &&
      (accept.includes('application/nostr+json') || url.pathname === '/api/nip11')
    ) {
      return new Response(JSON.stringify(this.relay.getNip11Document()), {
        status: 200,
        headers: {
          'Content-Type': 'application/nostr+json; charset=utf-8',
          'Cache-Control': 'public, max-age=300',
          ...CORS_HEADERS
        }
      })
    }

    if (request.method === 'GET' && url.pathname === '/') {
      const nip11 = this.relay.getNip11Document()
      const stats = this.relay.getStats()
      if (accept.includes('text/html')) {
        return new Response(renderStatusHtml(nip11, stats), {
          status: 200,
          headers: {
            'Content-Type': 'text/html; charset=utf-8',
            ...CORS_HEADERS
          }
        })
      }
      return new Response(renderStatusText(nip11, stats), {
        status: 200,
        headers: {
          'Content-Type': 'text/plain; charset=utf-8',
          ...CORS_HEADERS
        }
      })
    }

    return new Response('Not Found', {
      status: 404,
      headers: {
        'Content-Type': 'text/plain; charset=utf-8',
        ...CORS_HEADERS
      }
    })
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
      rawText = textDecoder.decode(new Uint8Array(message))
    } else if (ArrayBuffer.isView(message)) {
      byteLength = message.byteLength
      rawText = textDecoder.decode(message)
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

    this.relay.handleMessage(client, rawText)
    this.#persistSubscriptions(ws, client)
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
