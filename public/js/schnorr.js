const P = 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2fn
const N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n
const GX = 0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798n
const GY = 0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8n
const SQRT_EXP = (P + 1n) / 4n

const G_JAC = Object.freeze({ x: GX, y: GY, z: 1n })
const INF_JAC = Object.freeze({ x: 0n, y: 1n, z: 0n })

const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
])

const textEncoder = new TextEncoder()
const tagHashCache = new Map()

export function bytesToHex (bytes) {
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes)
  let hex = ''
  for (let i = 0; i < arr.length; i++) {
    hex += arr[i].toString(16).padStart(2, '0')
  }
  return hex
}

export function hexToBytes (hex) {
  if (typeof hex !== 'string' || hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) {
    throw new Error('Invalid hex string')
  }
  const out = new Uint8Array(hex.length / 2)
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16)
  }
  return out
}

export function concatBytes (...arrays) {
  let total = 0
  for (const arr of arrays) total += arr.byteLength
  const out = new Uint8Array(total)
  let offset = 0
  for (const arr of arrays) {
    out.set(arr, offset)
    offset += arr.byteLength
  }
  return out
}

export function sha256 (input) {
  const data = typeof input === 'string'
    ? textEncoder.encode(input)
    : input instanceof Uint8Array
      ? input
      : new Uint8Array(input)

  const bitLen = BigInt(data.byteLength) * 8n
  const padLen = ((56 - ((data.byteLength + 1) % 64)) + 64) % 64
  const totalLen = data.byteLength + 1 + padLen + 8
  const padded = new Uint8Array(totalLen)
  padded.set(data, 0)
  padded[data.byteLength] = 0x80
  const view = new DataView(padded.buffer)
  view.setBigUint64(totalLen - 8, bitLen, false)

  let h0 = 0x6a09e667
  let h1 = 0xbb67ae85
  let h2 = 0x3c6ef372
  let h3 = 0xa54ff53a
  let h4 = 0x510e527f
  let h5 = 0x9b05688c
  let h6 = 0x1f83d9ab
  let h7 = 0x5be0cd19

  const w = new Uint32Array(64)

  for (let chunk = 0; chunk < totalLen; chunk += 64) {
    for (let i = 0; i < 16; i++) {
      w[i] = view.getUint32(chunk + i * 4, false)
    }
    for (let i = 16; i < 64; i++) {
      const w15 = w[i - 15]
      const w2 = w[i - 2]
      const s0 = ((w15 >>> 7) | (w15 << 25)) ^ ((w15 >>> 18) | (w15 << 14)) ^ (w15 >>> 3)
      const s1 = ((w2 >>> 17) | (w2 << 15)) ^ ((w2 >>> 19) | (w2 << 13)) ^ (w2 >>> 10)
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0
    }

    let a = h0
    let b = h1
    let c = h2
    let d = h3
    let e = h4
    let f = h5
    let g = h6
    let h = h7

    for (let i = 0; i < 64; i++) {
      const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7))
      const ch = (e & f) ^ ((~e) & g)
      const temp1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0
      const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10))
      const maj = (a & b) ^ (a & c) ^ (b & c)
      const temp2 = (S0 + maj) >>> 0

      h = g
      g = f
      f = e
      e = (d + temp1) >>> 0
      d = c
      c = b
      b = a
      a = (temp1 + temp2) >>> 0
    }

    h0 = (h0 + a) >>> 0
    h1 = (h1 + b) >>> 0
    h2 = (h2 + c) >>> 0
    h3 = (h3 + d) >>> 0
    h4 = (h4 + e) >>> 0
    h5 = (h5 + f) >>> 0
    h6 = (h6 + g) >>> 0
    h7 = (h7 + h) >>> 0
  }

  const out = new Uint8Array(32)
  const outView = new DataView(out.buffer)
  outView.setUint32(0, h0, false)
  outView.setUint32(4, h1, false)
  outView.setUint32(8, h2, false)
  outView.setUint32(12, h3, false)
  outView.setUint32(16, h4, false)
  outView.setUint32(20, h5, false)
  outView.setUint32(24, h6, false)
  outView.setUint32(28, h7, false)
  return out
}

export function taggedHash (tag, ...messages) {
  let prefix = tagHashCache.get(tag)
  if (!prefix) {
    const th = sha256(tag)
    prefix = concatBytes(th, th)
    tagHashCache.set(tag, prefix)
  }
  return sha256(concatBytes(prefix, ...messages))
}

function mod (a, m = P) {
  const r = a % m
  return r >= 0n ? r : r + m
}

function modPow (base, exp, m = P) {
  let result = 1n
  let b = mod(base, m)
  let e = exp
  while (e > 0n) {
    if ((e & 1n) === 1n) {
      result = (result * b) % m
    }
    b = (b * b) % m
    e >>= 1n
  }
  return result
}

function modInv (a, m = P) {
  let t = 0n
  let newT = 1n
  let r = m
  let newR = mod(a, m)
  while (newR !== 0n) {
    const q = r / newR
    const nextT = t - q * newT
    t = newT
    newT = nextT
    const nextR = r - q * newR
    r = newR
    newR = nextR
  }
  if (r > 1n) {
    throw new Error('Value is not invertible')
  }
  return t < 0n ? t + m : t
}

function bytesToBigInt (bytes) {
  let num = 0n
  for (let i = 0; i < bytes.byteLength; i++) {
    num = (num << 8n) | BigInt(bytes[i])
  }
  return num
}

function bigIntTo32Bytes (num) {
  const out = new Uint8Array(32)
  let v = num
  for (let i = 31; i >= 0; i--) {
    out[i] = Number(v & 0xffn)
    v >>= 8n
  }
  return out
}

function doubleJac (pt) {
  if (pt.z === 0n || pt.y === 0n) return INF_JAC
  const x = pt.x
  const y = pt.y
  const z = pt.z
  const y2 = mod(y * y)
  const s = mod(4n * x * y2)
  const m = mod(3n * x * x)
  const x3 = mod(m * m - 2n * s)
  const y4 = mod(y2 * y2)
  const y3 = mod(m * (s - x3) - 8n * y4)
  const z3 = mod(2n * y * z)
  return { x: x3, y: y3, z: z3 }
}

function addJac (p1, p2) {
  if (p1.z === 0n) return p2
  if (p2.z === 0n) return p1

  const z1z1 = mod(p1.z * p1.z)
  const z2z2 = mod(p2.z * p2.z)
  const u1 = mod(p1.x * z2z2)
  const u2 = mod(p2.x * z1z1)
  const s1 = mod(p1.y * p2.z * z2z2)
  const s2 = mod(p2.y * p1.z * z1z1)

  if (u1 === u2) {
    if (s1 !== s2) return INF_JAC
    return doubleJac(p1)
  }

  const h = mod(u2 - u1)
  const r = mod(s2 - s1)
  const h2 = mod(h * h)
  const h3 = mod(h * h2)
  const u1h2 = mod(u1 * h2)
  const x3 = mod(r * r - h3 - 2n * u1h2)
  const y3 = mod(r * (u1h2 - x3) - s1 * h3)
  const z3 = mod(h * p1.z * p2.z)
  return { x: x3, y: y3, z: z3 }
}

function mulJac (pt, scalar) {
  if (scalar <= 0n || scalar >= N) {
    throw new Error('Scalar out of secp256k1 range')
  }
  let res = INF_JAC
  let addend = pt
  let k = scalar
  while (k > 0n) {
    if ((k & 1n) === 1n) {
      res = addJac(res, addend)
    }
    addend = doubleJac(addend)
    k >>= 1n
  }
  return res
}

function toAffine (pt) {
  if (pt.z === 0n) return null
  const invZ = modInv(pt.z, P)
  const invZ2 = mod(invZ * invZ)
  const invZ3 = mod(invZ2 * invZ)
  return {
    x: mod(pt.x * invZ2),
    y: mod(pt.y * invZ3)
  }
}

function liftX (x) {
  if (x <= 0n || x >= P) return null
  const c = mod(mod(x * x) * x + 7n)
  const y = modPow(c, SQRT_EXP, P)
  if (mod(y * y) !== c) return null
  const evenY = (y & 1n) === 0n ? y : P - y
  return { x, y: evenY }
}

function normalizeBytes32 (input, label) {
  const bytes = typeof input === 'string'
    ? hexToBytes(input)
    : input instanceof Uint8Array
      ? input
      : new Uint8Array(input)
  if (bytes.byteLength !== 32) {
    throw new Error(`${label} must be 32 bytes`)
  }
  return bytes
}

export function generateSecretKey () {
  const buf = new Uint8Array(32)
  while (true) {
    globalThis.crypto.getRandomValues(buf)
    const d = bytesToBigInt(buf)
    if (d >= 1n && d < N) {
      return bytesToHex(buf)
    }
  }
}

export function getPublicKey (seckey) {
  const secBytes = normalizeBytes32(seckey, 'Secret key')
  const d = bytesToBigInt(secBytes)
  if (d < 1n || d >= N) {
    throw new Error('Invalid secp256k1 secret key scalar')
  }
  const pt = toAffine(mulJac(G_JAC, d))
  return bytesToHex(bigIntTo32Bytes(pt.x))
}

export function schnorrSign (msg32, seckey, auxRand) {
  const msgBytes = normalizeBytes32(msg32, 'Message hash')
  const secBytes = normalizeBytes32(seckey, 'Secret key')
  const d0 = bytesToBigInt(secBytes)
  if (d0 < 1n || d0 >= N) {
    throw new Error('Invalid secp256k1 secret key scalar')
  }

  let auxBytes
  if (auxRand !== undefined) {
    auxBytes = normalizeBytes32(auxRand, 'Auxiliary randomness')
  } else {
    auxBytes = new Uint8Array(32)
    globalThis.crypto.getRandomValues(auxBytes)
  }

  const Ppt = toAffine(mulJac(G_JAC, d0))
  const d = (Ppt.y & 1n) === 0n ? d0 : N - d0
  const pxBytes = bigIntTo32Bytes(Ppt.x)
  const dBytes = bigIntTo32Bytes(d)

  const auxHash = taggedHash('BIP0340/aux', auxBytes)
  const t = new Uint8Array(32)
  for (let i = 0; i < 32; i++) {
    t[i] = dBytes[i] ^ auxHash[i]
  }

  const rand = taggedHash('BIP0340/nonce', t, pxBytes, msgBytes)
  const k0 = bytesToBigInt(rand) % N
  if (k0 === 0n) {
    throw new Error('BIP-340 nonce generation yielded zero')
  }

  const R = toAffine(mulJac(G_JAC, k0))
  const k = (R.y & 1n) === 0n ? k0 : N - k0
  const rxBytes = bigIntTo32Bytes(R.x)

  const eHash = taggedHash('BIP0340/challenge', rxBytes, pxBytes, msgBytes)
  const e = bytesToBigInt(eHash) % N
  const s = (k + e * d) % N

  return bytesToHex(concatBytes(rxBytes, bigIntTo32Bytes(s)))
}

export function schnorrVerify (sig64, msg32, pubkey32) {
  try {
    const sigBytes = typeof sig64 === 'string' ? hexToBytes(sig64) : new Uint8Array(sig64)
    if (sigBytes.byteLength !== 64) return false
    const msgBytes = normalizeBytes32(msg32, 'Message hash')
    const pubBytes = normalizeBytes32(pubkey32, 'Public key')

    const px = bytesToBigInt(pubBytes)
    const Ppt = liftX(px)
    if (!Ppt) return false

    const r = bytesToBigInt(sigBytes.subarray(0, 32))
    const s = bytesToBigInt(sigBytes.subarray(32, 64))
    if (r >= P || s >= N) return false

    const eHash = taggedHash('BIP0340/challenge', sigBytes.subarray(0, 32), pubBytes, msgBytes)
    const e = bytesToBigInt(eHash) % N

    const sG = s === 0n ? INF_JAC : mulJac(G_JAC, s)
    const negEP = e === 0n ? INF_JAC : mulJac({ x: Ppt.x, y: P - Ppt.y, z: 1n }, e)
    const R = toAffine(addJac(sG, negEP))

    if (!R) return false
    if ((R.y & 1n) !== 0n) return false
    return R.x === r
  } catch {
    return false
  }
}

export function serializeNostrEvent (event) {
  return JSON.stringify([
    0,
    event.pubkey,
    event.created_at,
    event.kind,
    event.tags,
    event.content
  ])
}

export function computeNostrEventId (event) {
  const serialized = serializeNostrEvent(event)
  return bytesToHex(sha256(serialized))
}

export function finalizeNostrEvent (template, seckey) {
  const pubkey = getPublicKey(seckey)
  const unsigned = {
    pubkey,
    created_at: template.created_at ?? Math.floor(Date.now() / 1000),
    kind: template.kind,
    tags: Array.isArray(template.tags) ? template.tags : [],
    content: typeof template.content === 'string' ? template.content : ''
  }
  const id = computeNostrEventId(unsigned)
  const sig = schnorrSign(id, seckey)
  return {
    id,
    ...unsigned,
    sig
  }
}

export function verifyNostrEvent (event) {
  if (!event || typeof event !== 'object') return false
  if (typeof event.id !== 'string' || !/^[0-9a-f]{64}$/.test(event.id)) return false
  if (typeof event.pubkey !== 'string' || !/^[0-9a-f]{64}$/.test(event.pubkey)) return false
  if (typeof event.sig !== 'string' || !/^[0-9a-f]{128}$/.test(event.sig)) return false
  if (!Number.isInteger(event.created_at) || event.created_at < 0) return false
  if (!Number.isInteger(event.kind) || event.kind < 0 || event.kind > 65535) return false
  if (!Array.isArray(event.tags)) return false
  for (const tag of event.tags) {
    if (!Array.isArray(tag) || tag.some((v) => typeof v !== 'string')) return false
  }
  if (typeof event.content !== 'string') return false

  const expectedId = computeNostrEventId(event)
  if (expectedId !== event.id) return false
  return schnorrVerify(event.sig, event.id, event.pubkey)
}
