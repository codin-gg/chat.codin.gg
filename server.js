import fs from 'node:fs/promises'
import http from 'node:http'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

import { createNostrRelay } from './lib/nostr.js'
import {
  DEFAULT_RATE_LIMIT_BURST,
  DEFAULT_RATE_LIMIT_PER_SEC,
  MAX_FRAME_BYTES,
  OPCODES,
  TokenBucket,
  acceptWebSocketConnection,
  computeAcceptKey,
  createClosePayload,
  decodeFrames,
  encodeFrame
} from './lib/ws.js'

export {
  MAX_FRAME_BYTES,
  OPCODES,
  TokenBucket,
  computeAcceptKey,
  createClosePayload,
  decodeFrames,
  encodeFrame
}

const __dirname = path.dirname(fileURLToPath(import.meta.url))
const DEFAULT_PUBLIC_DIR = path.join(__dirname, 'public')
const ALLOWED_WS_PATHS = new Set(['/', '/nostr', '/ws'])

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.webmanifest': 'application/manifest+json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
  '.txt': 'text/plain; charset=utf-8',
  '.woff2': 'font/woff2'
}

export const CONTENT_SECURITY_POLICY = [
  "default-src 'self'",
  "script-src 'self'",
  "worker-src 'self'",
  "style-src 'self' 'unsafe-inline'",
  "img-src 'self' blob: data:",
  "connect-src 'self' https://ice.codin.gg https://api.github.com wss: ws:",
  "manifest-src 'self'",
  "media-src 'none'",
  "object-src 'none'",
  "base-uri 'self'",
  "form-action 'self'"
].join('; ')

export function normalizeRoom (raw) {
  if (typeof raw !== 'string') return null
  const trimmed = raw.trim().toLowerCase()
  const withHash = trimmed.startsWith('#') ? trimmed : `#${trimmed}`
  if (!/^#[a-z0-9][a-z0-9._-]{0,31}$/.test(withHash)) return null
  return withHash
}

export function sanitizeNick (raw) {
  if (typeof raw !== 'string') return 'anon'
  const cleaned = raw
    .replace(/\p{Cc}/gu, '')
    .trim()
    .replace(/^[@~]+/, '')
    .slice(0, 24)
  return cleaned || 'anon'
}

export function createSignalingServer (options = {}) {
  const publicDir = path.resolve(options.publicDir || DEFAULT_PUBLIC_DIR)
  const heartbeatMs = options.heartbeatMs ?? 25000
  const maxFrameBytes = options.maxFrameBytes ?? MAX_FRAME_BYTES
  const rateLimitPerSec = options.rateLimitPerSec ?? DEFAULT_RATE_LIMIT_PER_SEC
  const rateLimitBurst = options.rateLimitBurst ?? DEFAULT_RATE_LIMIT_BURST

  const relay = options.relay || createNostrRelay(options.nostr || {})
  /** @type {Set<object>} */
  const wsConnections = new Set()

  function writeNip11 (req, res) {
    const body = Buffer.from(JSON.stringify(relay.getNip11Document()), 'utf8')
    res.writeHead(200, {
      'Content-Type': 'application/nostr+json; charset=utf-8',
      'Content-Length': body.length,
      'Cache-Control': 'no-store',
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Headers': 'Accept, Content-Type',
      'Access-Control-Allow-Methods': 'GET, HEAD, OPTIONS'
    })
    if (req.method === 'HEAD') {
      res.end()
    } else {
      res.end(body)
    }
  }

  async function handleHttpRequest (req, res) {
    let urlObj
    try {
      urlObj = new URL(req.url || '/', 'http://localhost')
    } catch {
      res.writeHead(400, { 'Content-Type': 'text/plain; charset=utf-8' })
      res.end('Bad Request')
      return
    }

    const acceptHeader = (req.headers.accept || '').toLowerCase()
    const wantsNip11 = acceptHeader.includes('application/nostr+json') || urlObj.pathname === '/api/nip11'

    if (req.method === 'OPTIONS' && (wantsNip11 || ALLOWED_WS_PATHS.has(urlObj.pathname))) {
      res.writeHead(204, {
        'Access-Control-Allow-Origin': '*',
        'Access-Control-Allow-Headers': 'Accept, Content-Type',
        'Access-Control-Allow-Methods': 'GET, HEAD, OPTIONS'
      })
      res.end()
      return
    }

    if ((req.method === 'GET' || req.method === 'HEAD') && urlObj.pathname === '/api/health') {
      res.writeHead(200, {
        'Content-Type': 'text/plain; charset=utf-8',
        'Cache-Control': 'no-store'
      })
      if (req.method === 'HEAD') {
        res.end()
      } else {
        res.end('ok')
      }
      return
    }

    if ((req.method === 'GET' || req.method === 'HEAD') && wantsNip11) {
      writeNip11(req, res)
      return
    }

    if (req.method !== 'GET' && req.method !== 'HEAD') {
      res.writeHead(405, { 'Content-Type': 'text/plain; charset=utf-8' })
      res.end('Method Not Allowed')
      return
    }

    const rawPath = (req.url || '/').split('?')[0]

    let decodedPath
    try {
      decodedPath = decodeURIComponent(rawPath)
    } catch {
      res.writeHead(400, { 'Content-Type': 'text/plain; charset=utf-8' })
      res.end('Bad Request')
      return
    }

    if (decodedPath.includes('\0')) {
      res.writeHead(400, { 'Content-Type': 'text/plain; charset=utf-8' })
      res.end('Bad Request')
      return
    }

    const relativePath = decodedPath === '/' ? 'index.html' : decodedPath.replace(/^\/+/, '')
    const resolvedPath = path.resolve(publicDir, relativePath)

    if (resolvedPath !== publicDir && !resolvedPath.startsWith(publicDir + path.sep)) {
      res.writeHead(403, { 'Content-Type': 'text/plain; charset=utf-8' })
      res.end('Forbidden')
      return
    }

    try {
      const stat = await fs.stat(resolvedPath)
      const targetFile = stat.isDirectory() ? path.join(resolvedPath, 'index.html') : resolvedPath

      if (!targetFile.startsWith(publicDir + path.sep)) {
        res.writeHead(403, { 'Content-Type': 'text/plain; charset=utf-8' })
        res.end('Forbidden')
        return
      }

      const content = await fs.readFile(targetFile)
      const ext = path.extname(targetFile).toLowerCase()
      const contentType = MIME_TYPES[ext] || 'application/octet-stream'

      const headers = {
        'Content-Type': contentType,
        'Content-Length': content.length,
        'Cache-Control': 'no-cache',
        'X-Content-Type-Options': 'nosniff',
        'Referrer-Policy': 'no-referrer',
        'Permissions-Policy': 'camera=(), microphone=(), geolocation=(), payment=()'
      }
      if (ext === '.html') {
        headers['Content-Security-Policy'] = CONTENT_SECURITY_POLICY
      }
      if (path.basename(targetFile) === 'sw.js') {
        headers['Service-Worker-Allowed'] = '/'
      }

      res.writeHead(200, headers)
      if (req.method === 'HEAD') {
        res.end()
      } else {
        res.end(content)
      }
    } catch (err) {
      if (err && (err.code === 'ENOENT' || err.code === 'ENOTDIR')) {
        res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' })
        res.end('Not Found')
        return
      }
      res.writeHead(500, { 'Content-Type': 'text/plain; charset=utf-8' })
      res.end('Internal Server Error')
    }
  }

  const server = http.createServer((req, res) => {
    handleHttpRequest(req, res)
  })

  server.nostrRelay = relay

  server.on('upgrade', (req, socket, head) => {
    let pathname = '/'
    try {
      pathname = new URL(req.url || '/', 'http://localhost').pathname
    } catch {
      socket.write('HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n')
      socket.destroy()
      return
    }

    if (!ALLOWED_WS_PATHS.has(pathname)) {
      socket.write('HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n')
      socket.destroy()
      return
    }

    const conn = acceptWebSocketConnection(req, socket, head, {
      maxFrameBytes,
      rateLimitPerSec,
      rateLimitBurst,
      onMessage (clientConn, text) {
        relay.handleMessage(clientConn, text)
      },
      onRateLimit (clientConn, limit) {
        clientConn.send(JSON.stringify(['NOTICE', `rate-limited: exceeded ${limit} msg/s`]))
      },
      onClose (clientConn) {
        wsConnections.delete(clientConn)
        relay.detachClient(clientConn)
      }
    })

    if (conn) {
      wsConnections.add(conn)
      relay.attachClient(conn)
    }
  })

  let heartbeatTimer = null
  if (heartbeatMs > 0) {
    heartbeatTimer = setInterval(() => {
      for (const conn of wsConnections) {
        if (!conn.alive) {
          conn.socket.destroy()
          wsConnections.delete(conn)
          relay.detachClient(conn)
          continue
        }
        conn.alive = false
        conn.ping()
      }
    }, heartbeatMs)
    heartbeatTimer.unref()
  }

  server.on('close', () => {
    if (heartbeatTimer) {
      clearInterval(heartbeatTimer)
      heartbeatTimer = null
    }
    for (const conn of wsConnections) {
      conn.socket.destroy()
      relay.detachClient(conn)
    }
    wsConnections.clear()
  })

  return server
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)

if (isMain) {
  const port = Number(process.env.PORT) || 3000
  const host = '0.0.0.0'
  const server = createSignalingServer()
  server.listen(port, host, () => {
    console.log(`chat.codin.gg + embedded NIP-01/NIP-11 Nostr relay listening on http://${host}:${port}`)
  })
}
