import crypto from 'node:crypto'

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
