import assert from 'node:assert/strict'
import crypto from 'node:crypto'
import http from 'node:http'
import net from 'node:net'
import { describe, it } from 'node:test'

import {
  MAX_FRAME_BYTES,
  OPCODES,
  TokenBucket,
  computeAcceptKey,
  createSignalingServer,
  decodeFrames,
  encodeFrame
} from '../server.js'

function createRawWsClient (port, wsPath = '/nostr') {
  return new Promise((resolve, reject) => {
    const key = crypto.randomBytes(16).toString('base64')
    const expectedAccept = computeAcceptKey(key)
    const socket = net.createConnection({ port, host: '127.0.0.1' })

    let handshakeDone = false
    let rxBuffer = Buffer.alloc(0)
    const queue = []
    const waiters = []

    function enqueue (frame) {
      if (waiters.length > 0) {
        const next = waiters.shift()
        next(frame)
      } else {
        queue.push(frame)
      }
    }

    socket.on('connect', () => {
      const req = [
        `GET ${wsPath} HTTP/1.1`,
        `Host: 127.0.0.1:${port}`,
        'Upgrade: websocket',
        'Connection: Upgrade',
        `Sec-WebSocket-Key: ${key}`,
        'Sec-WebSocket-Version: 13',
        '\r\n'
      ].join('\r\n')
      socket.write(req)
    })

    socket.on('data', (chunk) => {
      rxBuffer = Buffer.concat([rxBuffer, chunk])

      if (!handshakeDone) {
        const headerEnd = rxBuffer.indexOf('\r\n\r\n')
        if (headerEnd === -1) return

        const headersText = rxBuffer.subarray(0, headerEnd).toString('utf8')
        rxBuffer = rxBuffer.subarray(headerEnd + 4)

        if (!headersText.includes('101 Switching Protocols') || !headersText.includes(expectedAccept)) {
          reject(new Error(`Invalid WebSocket handshake response: ${headersText}`))
          socket.destroy()
          return
        }

        handshakeDone = true
        resolve(client)
      }

      if (rxBuffer.length > 0) {
        const { frames, remaining } = decodeFrames(rxBuffer, 128 * 1024)
        rxBuffer = remaining
        for (const frame of frames) {
          enqueue(frame)
        }
      }
    })

    socket.on('error', (err) => {
      if (!handshakeDone) reject(err)
    })

    const client = {
      socket,
      sendJson (obj) {
        const payload = JSON.stringify(obj)
        socket.write(encodeFrame(payload, OPCODES.TEXT, { mask: true }))
      },
      sendRawFrame (buf) {
        socket.write(buf)
      },
      sendPing (text = 'hb') {
        socket.write(encodeFrame(text, OPCODES.PING, { mask: true }))
      },
      nextFrame (timeoutMs = 3000) {
        if (queue.length > 0) {
          return Promise.resolve(queue.shift())
        }
        return new Promise((resolve, reject) => {
          const timer = setTimeout(() => {
            const idx = waiters.indexOf(onFrame)
            if (idx !== -1) waiters.splice(idx, 1)
            reject(new Error('Timed out waiting for WebSocket frame'))
          }, timeoutMs)

          function onFrame (frame) {
            clearTimeout(timer)
            resolve(frame)
          }
          waiters.push(onFrame)
        })
      },
      async waitForMessage (predicate, timeoutMs = 3000) {
        const deadline = Date.now() + timeoutMs
        while (Date.now() < deadline) {
          const remaining = Math.max(10, deadline - Date.now())
          const frame = await this.nextFrame(remaining)
          if (frame.opcode !== OPCODES.TEXT) continue
          const msg = JSON.parse(frame.payload.toString('utf8'))
          if (predicate(msg)) return msg
        }
        throw new Error('Timed out waiting for matching WebSocket message')
      },
      close () {
        if (!socket.destroyed) {
          socket.write(encodeFrame(Buffer.alloc(0), OPCODES.CLOSE, { mask: true }))
          socket.end()
        }
      }
    }
  })
}

function httpGet (port, pathName, headers = {}) {
  return new Promise((resolve, reject) => {
    const req = http.get({ host: '127.0.0.1', port, path: pathName, headers }, (res) => {
      const chunks = []
      res.on('data', (c) => chunks.push(c))
      res.on('end', () => {
        const raw = Buffer.concat(chunks)
        resolve({
          statusCode: res.statusCode,
          headers: res.headers,
          raw,
          body: raw.toString('utf8')
        })
      })
    })
    req.on('error', reject)
  })
}

describe('RFC 6455 framing, handshake, and token-bucket hardening', () => {
  it('computes the RFC 6455 Section 1.3 Sec-WebSocket-Accept vector', () => {
    const accept = computeAcceptKey('dGhlIHNhbXBsZSBub25jZQ==')
    assert.equal(accept, 's3pPLMBiTxaQ9kYGzzhZRbK+xOo=')
  })

  it('round-trips short, 16-bit, and 64-bit masked and unmasked frames', () => {
    const shortMsg = 'hello chat.codin.gg'
    const mediumMsg = 'x'.repeat(1024)
    const largeMsg = 'y'.repeat(70000)

    const f1 = encodeFrame(shortMsg, OPCODES.TEXT, { mask: true })
    const f2 = encodeFrame(mediumMsg, OPCODES.TEXT, { mask: true })
    const f3 = encodeFrame(largeMsg, OPCODES.TEXT, { mask: false })

    const combined = Buffer.concat([f1, f2, f3])
    const { frames, remaining, error } = decodeFrames(combined, 128 * 1024)

    assert.equal(error, null)
    assert.equal(remaining.length, 0)
    assert.equal(frames.length, 3)
    assert.equal(frames[0].payload.toString('utf8'), shortMsg)
    assert.equal(frames[0].masked, true)
    assert.equal(frames[1].payload.toString('utf8'), mediumMsg)
    assert.equal(frames[2].payload.toString('utf8'), largeMsg)
    assert.equal(frames[2].masked, false)
  })

  it('handles partial TCP chunks and preserves remaining bytes', () => {
    const frame = encodeFrame('fragment-safe payload', OPCODES.TEXT, { mask: true })
    const splitAt = Math.floor(frame.length / 2)

    const part1 = decodeFrames(frame.subarray(0, splitAt))
    assert.equal(part1.error, null)
    assert.equal(part1.frames.length, 0)
    assert.equal(part1.remaining.length, splitAt)

    const part2 = decodeFrames(Buffer.concat([part1.remaining, frame.subarray(splitAt)]))
    assert.equal(part2.error, null)
    assert.equal(part2.frames.length, 1)
    assert.equal(part2.remaining.length, 0)
    assert.equal(part2.frames[0].payload.toString('utf8'), 'fragment-safe payload')
  })

  it('rejects oversized payloads with RFC 6455 close code 1009', () => {
    const frame = encodeFrame('a'.repeat(512), OPCODES.TEXT, { mask: true })
    const decoded = decodeFrames(frame, 128)
    assert.equal(decoded.error?.code, 1009)
  })

  it('enforces 64 KiB WebSocket payload limit and 20 msg/s token-bucket rate limit', async () => {
    assert.equal(MAX_FRAME_BYTES, 65536)
    const t0 = 10000
    const bucket = new TokenBucket(20, 20, t0)
    for (let i = 0; i < 20; i++) {
      assert.equal(bucket.consume(1, t0), true)
    }
    assert.equal(bucket.consume(1, t0), false)
    assert.equal(bucket.consume(1, t0 + 100), true)

    const server = createSignalingServer({ heartbeatMs: 0, rateLimitPerSec: 20, rateLimitBurst: 3 })
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve))
    const { port } = server.address()

    let wsRate
    let wsOversize
    try {
      wsRate = await createRawWsClient(port, '/nostr')
      wsRate.sendPing('rtt-check')
      const pongFrame = await wsRate.nextFrame()
      assert.equal(pongFrame.opcode, OPCODES.PONG)
      assert.equal(pongFrame.payload.toString('utf8'), 'rtt-check')

      for (let i = 0; i < 5; i++) {
        wsRate.sendJson(['CLOSE', `sub-${i}`])
      }
      const notice = await wsRate.waitForMessage((m) => Array.isArray(m) && m[0] === 'NOTICE' && /rate-limited/i.test(m[1]))
      assert.equal(notice[0], 'NOTICE')

      wsOversize = await createRawWsClient(port, '/')
      const hugePayload = 'z'.repeat(MAX_FRAME_BYTES + 1024)
      wsOversize.sendRawFrame(encodeFrame(hugePayload, OPCODES.TEXT, { mask: true }))
      const closeFrame = await wsOversize.nextFrame()
      assert.equal(closeFrame.opcode, OPCODES.CLOSE)
      assert.equal(closeFrame.payload.readUInt16BE(0), 1009)
    } finally {
      wsRate?.close()
      wsOversize?.close()
      await new Promise((resolve) => server.close(resolve))
    }
  })
})

describe('chat.codin.gg HTTP static, NIP-11, PWA assets, and security headers', () => {
  it('serves /api/health, NIP-11 relay info, PWA manifest/icons/sw, and blocks path traversal', async () => {
    const server = createSignalingServer({ heartbeatMs: 0 })
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve))
    const { port } = server.address()

    try {
      const health = await httpGet(port, '/api/health')
      assert.equal(health.statusCode, 200)
      assert.equal(health.body, 'ok')

      const nip11Accept = await httpGet(port, '/', { Accept: 'application/nostr+json' })
      assert.equal(nip11Accept.statusCode, 200)
      assert.match(nip11Accept.headers['content-type'], /application\/nostr\+json/)
      assert.equal(nip11Accept.headers['access-control-allow-origin'], '*')
      const doc = JSON.parse(nip11Accept.body)
      assert.ok(Array.isArray(doc.supported_nips) && doc.supported_nips.includes(1) && doc.supported_nips.includes(11))

      const nip11Api = await httpGet(port, '/api/nip11')
      assert.equal(nip11Api.statusCode, 200)
      assert.deepEqual(JSON.parse(nip11Api.body), doc)

      const index = await httpGet(port, '/')
      assert.equal(index.statusCode, 200)
      assert.match(index.body, /chat\.codin\.gg/)
      assert.match(index.body, /manifest\.webmanifest/)
      assert.match(index.body, /favicon-32x32\.png/)
      assert.match(index.body, /class="brand-icon"/)
      assert.match(index.body, /rel="status"\s+href="https:\/\/status\.codin\.gg"/)

      const manifest = await httpGet(port, '/manifest.webmanifest')
      assert.equal(manifest.statusCode, 200)
      assert.match(manifest.headers['content-type'], /application\/manifest\+json/)
      const manifestJson = JSON.parse(manifest.body)
      assert.equal(manifestJson.display, 'standalone')
      assert.ok(manifestJson.icons.some((i) => i.src === './favicon-32x32.png'))

      const sw = await httpGet(port, '/sw.js')
      assert.equal(sw.statusCode, 200)
      assert.equal(sw.headers['service-worker-allowed'], '/')
      assert.match(sw.body, /chat-codin-gg-v1\d/)
      assert.match(sw.body, /favicon-32x32\.png/)
      assert.doesNotMatch(sw.body, /icons\/icon\.svg/)

      const orphanSvg = await httpGet(port, '/icons/icon.svg')
      assert.equal(orphanSvg.statusCode, 404)

      const favicon32 = await httpGet(port, '/favicon-32x32.png')
      assert.equal(favicon32.statusCode, 200)
      assert.equal(favicon32.headers['content-type'], 'image/png')
      assert.equal(favicon32.raw[0], 0x89)
      assert.equal(favicon32.raw[1], 0x50)

      const pngIcon = await httpGet(port, '/icons/pwa-192x192.png')
      assert.equal(pngIcon.statusCode, 200)
      assert.equal(pngIcon.headers['content-type'], 'image/png')
      assert.equal(pngIcon.raw[0], 0x89)
      assert.equal(pngIcon.raw[1], 0x50)

      const appleIcon = await httpGet(port, '/apple-touch-icon.png')
      assert.equal(appleIcon.statusCode, 200)
      assert.equal(appleIcon.headers['content-type'], 'image/png')

      const faviconSvg = await httpGet(port, '/favicon.svg')
      assert.equal(faviconSvg.statusCode, 200)
      assert.equal(faviconSvg.headers['content-type'], 'image/svg+xml')
      assert.match(faviconSvg.body, /hood-clip/)

      const traversal = await httpGet(port, '/%2e%2e/server.js')
      assert.equal(traversal.statusCode, 403)
    } finally {
      await new Promise((resolve) => server.close(resolve))
    }
  })
})
