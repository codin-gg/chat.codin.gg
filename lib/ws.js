import crypto from 'node:crypto'
import net from 'node:net'
import tls from 'node:tls'

const WS_MAGIC = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11'
export const MAX_FRAME_BYTES = 64 * 1024
export const DEFAULT_RATE_LIMIT_PER_SEC = 20
export const DEFAULT_RATE_LIMIT_BURST = 20
const MAX_RATE_VIOLATIONS = 40

export const OPCODES = Object.freeze({
  CONTINUATION: 0x0,
  TEXT: 0x1,
  BINARY: 0x2,
  CLOSE: 0x8,
  PING: 0x9,
  PONG: 0xa
})

export class TokenBucket {
  constructor (
    ratePerSec = DEFAULT_RATE_LIMIT_PER_SEC,
    burst = DEFAULT_RATE_LIMIT_BURST,
    now = Date.now()
  ) {
    this.ratePerMs = ratePerSec / 1000
    this.capacity = burst
    this.tokens = burst
    this.lastRefill = now
  }

  consume (cost = 1, now = Date.now()) {
    if (now > this.lastRefill) {
      const elapsed = now - this.lastRefill
      this.tokens = Math.min(this.capacity, this.tokens + elapsed * this.ratePerMs)
      this.lastRefill = now
    }
    if (this.tokens < cost) {
      return false
    }
    this.tokens -= cost
    return true
  }
}

export function computeAcceptKey (secWebSocketKey) {
  return crypto
    .createHash('sha1')
    .update(secWebSocketKey + WS_MAGIC)
    .digest('base64')
}

export function encodeFrame (data, opcode = OPCODES.TEXT, options = {}) {
  const { fin = true, mask = false } = options
  const payload = Buffer.isBuffer(data)
    ? data
    : Buffer.from(typeof data === 'string' ? data : '', 'utf8')
  const length = payload.length

  let headerLen = 2
  if (length >= 126 && length <= 0xffff) {
    headerLen += 2
  } else if (length > 0xffff) {
    headerLen += 8
  }
  if (mask) {
    headerLen += 4
  }

  const frame = Buffer.allocUnsafe(headerLen + length)
  frame[0] = (fin ? 0x80 : 0x00) | (opcode & 0x0f)

  let offset = 2
  if (length < 126) {
    frame[1] = (mask ? 0x80 : 0x00) | length
  } else if (length <= 0xffff) {
    frame[1] = (mask ? 0x80 : 0x00) | 126
    frame.writeUInt16BE(length, 2)
    offset = 4
  } else {
    frame[1] = (mask ? 0x80 : 0x00) | 127
    frame.writeBigUInt64BE(BigInt(length), 2)
    offset = 10
  }

  if (mask) {
    const maskKey = crypto.randomBytes(4)
    maskKey.copy(frame, offset)
    offset += 4
    for (let i = 0; i < length; i++) {
      frame[offset + i] = payload[i] ^ maskKey[i & 3]
    }
  } else {
    payload.copy(frame, offset)
  }

  return frame
}

export function decodeFrames (buffer, maxPayloadBytes = MAX_FRAME_BYTES) {
  const frames = []
  let offset = 0

  while (offset + 2 <= buffer.length) {
    const firstByte = buffer[offset]
    const secondByte = buffer[offset + 1]

    const fin = (firstByte & 0x80) !== 0
    const rsv = firstByte & 0x70
    const opcode = firstByte & 0x0f
    const masked = (secondByte & 0x80) !== 0
    let payloadLen = secondByte & 0x7f
    let cursor = offset + 2

    if (rsv !== 0) {
      return { frames, remaining: Buffer.alloc(0), error: { code: 1002, reason: 'Non-zero RSV bits' } }
    }

    if (payloadLen === 126) {
      if (cursor + 2 > buffer.length) break
      payloadLen = buffer.readUInt16BE(cursor)
      cursor += 2
    } else if (payloadLen === 127) {
      if (cursor + 8 > buffer.length) break
      const bigLen = buffer.readBigUInt64BE(cursor)
      if (bigLen > BigInt(maxPayloadBytes)) {
        return { frames, remaining: Buffer.alloc(0), error: { code: 1009, reason: 'Payload too large' } }
      }
      payloadLen = Number(bigLen)
      cursor += 8
    }

    if (payloadLen > maxPayloadBytes) {
      return { frames, remaining: Buffer.alloc(0), error: { code: 1009, reason: 'Payload too large' } }
    }

    const maskLen = masked ? 4 : 0
    if (cursor + maskLen + payloadLen > buffer.length) break

    let payload
    if (masked) {
      const maskKey = buffer.subarray(cursor, cursor + 4)
      cursor += 4
      payload = Buffer.allocUnsafe(payloadLen)
      for (let i = 0; i < payloadLen; i++) {
        payload[i] = buffer[cursor + i] ^ maskKey[i & 3]
      }
    } else {
      payload = Buffer.from(buffer.subarray(cursor, cursor + payloadLen))
    }

    cursor += payloadLen
    offset = cursor
    frames.push({ fin, opcode, masked, payload })
  }

  return {
    frames,
    remaining: offset === 0 ? buffer : Buffer.from(buffer.subarray(offset)),
    error: null
  }
}

export function createClosePayload (code = 1000, reason = '') {
  const reasonBuf = Buffer.from(reason, 'utf8').subarray(0, 123)
  const buf = Buffer.allocUnsafe(2 + reasonBuf.length)
  buf.writeUInt16BE(code, 0)
  reasonBuf.copy(buf, 2)
  return buf
}

export function acceptWebSocketConnection (req, socket, head, options = {}) {
  const maxFrameBytes = options.maxFrameBytes ?? MAX_FRAME_BYTES
  const rateLimitPerSec = options.rateLimitPerSec ?? DEFAULT_RATE_LIMIT_PER_SEC
  const rateLimitBurst = options.rateLimitBurst ?? DEFAULT_RATE_LIMIT_BURST
  const onMessage = options.onMessage || (() => {})
  const onClose = options.onClose || (() => {})
  const onRateLimit = options.onRateLimit || null

  const upgradeHeader = (req.headers.upgrade || '').toLowerCase()
  const secKey = req.headers['sec-websocket-key']

  if (upgradeHeader !== 'websocket' || typeof secKey !== 'string' || !secKey.trim()) {
    socket.write('HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n')
    socket.destroy()
    return null
  }

  const acceptKey = computeAcceptKey(secKey.trim())
  const responseHeaders = [
    'HTTP/1.1 101 Switching Protocols',
    'Upgrade: websocket',
    'Connection: Upgrade',
    `Sec-WebSocket-Accept: ${acceptKey}`,
    '\r\n'
  ].join('\r\n')

  socket.write(responseHeaders)
  socket.setNoDelay(true)

  const conn = {
    socket,
    alive: true,
    closed: false,
    buffer: Buffer.alloc(0),
    fragments: [],
    fragmentBytes: 0,
    fragmentOpcode: null,
    bucket: new TokenBucket(rateLimitPerSec, rateLimitBurst),
    rateViolations: 0,
    send (text) {
      if (this.closed || socket.destroyed || !socket.writable) return false
      socket.write(encodeFrame(text, OPCODES.TEXT))
      return true
    },
    ping () {
      if (this.closed || socket.destroyed || !socket.writable) return false
      socket.write(encodeFrame(Buffer.alloc(0), OPCODES.PING))
      return true
    },
    close (code = 1000, reason = '') {
      if (this.closed) return
      if (!socket.destroyed && socket.writable) {
        socket.write(encodeFrame(createClosePayload(code, reason), OPCODES.CLOSE))
        socket.end()
      }
      finalizeClose()
    }
  }

  function finalizeClose () {
    if (conn.closed) return
    conn.closed = true
    onClose(conn)
  }

  function dispatchText (text) {
    if (!conn.bucket.consume(1)) {
      conn.rateViolations += 1
      if (onRateLimit) {
        onRateLimit(conn, rateLimitPerSec)
      }
      if (conn.rateViolations >= MAX_RATE_VIOLATIONS) {
        conn.close(1008, 'Rate limit violation')
      }
      return
    }
    onMessage(conn, text)
  }

  function processChunk (chunk) {
    if (conn.closed) return
    conn.alive = true
    conn.buffer = conn.buffer.length === 0 ? chunk : Buffer.concat([conn.buffer, chunk])

    if (conn.buffer.length > maxFrameBytes * 2) {
      conn.close(1009, 'Buffer limit exceeded')
      return
    }

    const { frames, remaining, error } = decodeFrames(conn.buffer, maxFrameBytes)
    conn.buffer = remaining

    if (error) {
      conn.close(error.code, error.reason)
      return
    }

    for (const frame of frames) {
      if (frame.opcode === OPCODES.CLOSE) {
        conn.close(1000, 'Normal closure')
        return
      }

      if (frame.opcode === OPCODES.PING) {
        if (!socket.destroyed && socket.writable) {
          socket.write(encodeFrame(frame.payload, OPCODES.PONG))
        }
        continue
      }

      if (frame.opcode === OPCODES.PONG) {
        conn.alive = true
        continue
      }

      if (frame.opcode === OPCODES.TEXT) {
        if (frame.fin) {
          dispatchText(frame.payload.toString('utf8'))
        } else {
          conn.fragmentOpcode = OPCODES.TEXT
          conn.fragments = [frame.payload]
          conn.fragmentBytes = frame.payload.length
        }
        continue
      }

      if (frame.opcode === OPCODES.CONTINUATION && conn.fragmentOpcode === OPCODES.TEXT) {
        conn.fragmentBytes += frame.payload.length
        if (conn.fragmentBytes > maxFrameBytes) {
          conn.close(1009, 'Fragmented message too large')
          return
        }
        conn.fragments.push(frame.payload)
        if (frame.fin) {
          const full = Buffer.concat(conn.fragments)
          conn.fragments = []
          conn.fragmentBytes = 0
          conn.fragmentOpcode = null
          dispatchText(full.toString('utf8'))
        }
      }
    }
  }

  if (head && head.length > 0) {
    processChunk(head)
  }

  socket.on('data', processChunk)
  socket.on('close', finalizeClose)
  socket.on('end', finalizeClose)
  socket.on('error', finalizeClose)

  return conn
}

export class NodeWebSocketClient extends EventTarget {
  static CONNECTING = 0
  static OPEN = 1
  static CLOSING = 2
  static CLOSED = 3

  constructor (rawUrl, options = {}) {
    super()
    this.CONNECTING = 0
    this.OPEN = 1
    this.CLOSING = 2
    this.CLOSED = 3

    this.url = rawUrl
    this.readyState = NodeWebSocketClient.CONNECTING
    this.maxFrameBytes = options.maxFrameBytes ?? MAX_FRAME_BYTES * 8

    const parsed = new URL(rawUrl)
    if (parsed.protocol !== 'ws:' && parsed.protocol !== 'wss:') {
      throw new Error(`Unsupported WebSocket protocol: ${parsed.protocol}`)
    }

    const isSecure = parsed.protocol === 'wss:'
    const port = Number(parsed.port) || (isSecure ? 443 : 80)
    const host = parsed.hostname
    const pathAndQuery = `${parsed.pathname || '/'}${parsed.search || ''}`
    const hostHeader = parsed.port ? `${host}:${parsed.port}` : host

    const secKey = crypto.randomBytes(16).toString('base64')
    const expectedAccept = computeAcceptKey(secKey)

    this._handshakeDone = false
    this._buffer = Buffer.alloc(0)
    this._fragments = []
    this._fragmentBytes = 0
    this._fragmentOpcode = null

    const socket = isSecure
      ? tls.connect({
          host,
          port,
          servername: host,
          rejectUnauthorized: options.rejectUnauthorized ?? true
        })
      : net.createConnection({ host, port })

    this._socket = socket
    socket.setNoDelay(true)

    const connectEvent = isSecure ? 'secureConnect' : 'connect'
    socket.once(connectEvent, () => {
      if (this.readyState !== NodeWebSocketClient.CONNECTING) return
      const reqLines = [
        `GET ${pathAndQuery} HTTP/1.1`,
        `Host: ${hostHeader}`,
        'Upgrade: websocket',
        'Connection: Upgrade',
        `Sec-WebSocket-Key: ${secKey}`,
        'Sec-WebSocket-Version: 13',
        '\r\n'
      ]
      socket.write(reqLines.join('\r\n'))
    })

    socket.on('data', (chunk) => this.#onData(chunk, expectedAccept))
    socket.on('error', (err) => {
      const ev = new Event('error')
      ev.error = err
      this.dispatchEvent(ev)
      this.#finalizeClose(1006, err.message || 'Socket error')
    })
    socket.on('end', () => this.#finalizeClose(1000, 'EOF'))
    socket.on('close', () => this.#finalizeClose(1000, 'Closed'))
  }

  send (data) {
    if (this.readyState !== NodeWebSocketClient.OPEN) {
      throw new Error('WebSocket is not open')
    }
    if (!this._socket || this._socket.destroyed || !this._socket.writable) {
      return false
    }
    const opcode = Buffer.isBuffer(data) ? OPCODES.BINARY : OPCODES.TEXT
    this._socket.write(encodeFrame(data, opcode, { mask: true }))
    return true
  }

  ping (payload = Buffer.alloc(0)) {
    if (this.readyState !== NodeWebSocketClient.OPEN) return false
    if (!this._socket || this._socket.destroyed || !this._socket.writable) return false
    this._socket.write(encodeFrame(payload, OPCODES.PING, { mask: true }))
    return true
  }

  close (code = 1000, reason = '') {
    if (this.readyState === NodeWebSocketClient.CLOSED || this.readyState === NodeWebSocketClient.CLOSING) {
      return
    }
    const wasOpen = this.readyState === NodeWebSocketClient.OPEN
    this.readyState = NodeWebSocketClient.CLOSING
    if (wasOpen && this._socket && !this._socket.destroyed && this._socket.writable) {
      try {
        this._socket.write(encodeFrame(createClosePayload(code, reason), OPCODES.CLOSE, { mask: true }))
        this._socket.end()
      } catch {
        this._socket.destroy()
      }
    } else if (this._socket && !this._socket.destroyed) {
      this._socket.destroy()
    }
    this.#finalizeClose(code, reason)
  }

  #onData (chunk, expectedAccept) {
    if (this.readyState === NodeWebSocketClient.CLOSED) return
    this._buffer = this._buffer.length === 0 ? chunk : Buffer.concat([this._buffer, chunk])

    if (!this._handshakeDone) {
      const headerEnd = this._buffer.indexOf('\r\n\r\n')
      if (headerEnd === -1) {
        if (this._buffer.length > 16384) {
          this.#failHandshake('Oversized HTTP upgrade response')
        }
        return
      }

      const rawHeaders = this._buffer.subarray(0, headerEnd).toString('utf8')
      this._buffer = Buffer.from(this._buffer.subarray(headerEnd + 4))
      const lines = rawHeaders.split('\r\n')
      const statusLine = lines[0] || ''
      if (!/^HTTP\/1\.1\s+101\b/i.test(statusLine)) {
        this.#failHandshake(`Unexpected upgrade status: ${statusLine}`)
        return
      }

      let acceptHeader = ''
      for (let i = 1; i < lines.length; i++) {
        const idx = lines[i].indexOf(':')
        if (idx === -1) continue
        const key = lines[i].slice(0, idx).trim().toLowerCase()
        if (key === 'sec-websocket-accept') {
          acceptHeader = lines[i].slice(idx + 1).trim()
          break
        }
      }

      if (acceptHeader !== expectedAccept) {
        this.#failHandshake('Invalid Sec-WebSocket-Accept header')
        return
      }

      this._handshakeDone = true
      this.readyState = NodeWebSocketClient.OPEN
      this.dispatchEvent(new Event('open'))
    }

    if (this._buffer.length > 0) {
      this.#drainFrames()
    }
  }

  #failHandshake (message) {
    const ev = new Event('error')
    ev.error = new Error(message)
    this.dispatchEvent(ev)
    if (this._socket && !this._socket.destroyed) {
      this._socket.destroy()
    }
    this.#finalizeClose(1002, message)
  }

  #drainFrames () {
    const { frames, remaining, error } = decodeFrames(this._buffer, this.maxFrameBytes)
    this._buffer = remaining

    if (error) {
      this.close(error.code, error.reason)
      return
    }

    for (const frame of frames) {
      if (frame.opcode === OPCODES.CLOSE) {
        let code = 1000
        let reason = ''
        if (frame.payload.length >= 2) {
          code = frame.payload.readUInt16BE(0)
          reason = frame.payload.subarray(2).toString('utf8')
        }
        this.close(code, reason)
        return
      }

      if (frame.opcode === OPCODES.PING) {
        if (this._socket && !this._socket.destroyed && this._socket.writable) {
          this._socket.write(encodeFrame(frame.payload, OPCODES.PONG, { mask: true }))
        }
        continue
      }

      if (frame.opcode === OPCODES.PONG) {
        this.dispatchEvent(new Event('pong'))
        continue
      }

      if (frame.opcode === OPCODES.TEXT) {
        if (frame.fin) {
          this.#emitMessage(frame.payload.toString('utf8'))
        } else {
          this._fragmentOpcode = OPCODES.TEXT
          this._fragments = [frame.payload]
          this._fragmentBytes = frame.payload.length
        }
        continue
      }

      if (frame.opcode === OPCODES.CONTINUATION && this._fragmentOpcode === OPCODES.TEXT) {
        this._fragmentBytes += frame.payload.length
        if (this._fragmentBytes > this.maxFrameBytes) {
          this.close(1009, 'Fragmented frame too large')
          return
        }
        this._fragments.push(frame.payload)
        if (frame.fin) {
          const text = Buffer.concat(this._fragments).toString('utf8')
          this._fragments = []
          this._fragmentBytes = 0
          this._fragmentOpcode = null
          this.#emitMessage(text)
        }
      }
    }
  }

  #emitMessage (text) {
    const ev = new Event('message')
    ev.data = text
    this.dispatchEvent(ev)
  }

  #finalizeClose (code = 1000, reason = '') {
    if (this.readyState === NodeWebSocketClient.CLOSED) return
    this.readyState = NodeWebSocketClient.CLOSED
    const ev = new Event('close')
    ev.code = code
    ev.reason = reason
    this.dispatchEvent(ev)
  }
}

export function connectWebSocketClient (url, options = {}) {
  return new NodeWebSocketClient(url, options)
}
