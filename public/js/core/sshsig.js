// SPDX-License-Identifier: 0BSD

const SSHSIG_MAGIC = 'SSHSIG'
const SSHSIG_VERSION = 1
export const SSHSIG_NAMESPACE = 'chat.codin.gg'
const GITHUB_KEY_CACHE_TTL_MS = 5 * 60 * 1000
const MAX_KEY_CACHE_ENTRIES = 256

// 12-byte ASN.1 DER SubjectPublicKeyInfo prefix for Ed25519 (OID 1.3.101.112)
const ED25519_SPKI_PREFIX = new Uint8Array([
  0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00
])

const SUPPORTED_SSH_KEY_TYPES = new Set([
  'ssh-ed25519',
  'ssh-rsa',
  'ecdsa-sha2-nistp256'
])

const textEncoder = new TextEncoder()
const textDecoder = new TextDecoder()

/** @type {Map<string, { fetchedAt: number, keys: Array<object> }>} */
const githubKeysCache = new Map()

function toUint8Array (bytes) {
  return bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes)
}

function toMessageBytes (input) {
  return typeof input === 'string' ? textEncoder.encode(input) : toUint8Array(input)
}

export function bytesToHex (bytes) {
  const arr = toUint8Array(bytes)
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

export function bytesToBase64 (bytes) {
  const arr = toUint8Array(bytes)
  let binary = ''
  for (let i = 0; i < arr.length; i++) {
    binary += String.fromCharCode(arr[i])
  }
  return globalThis.btoa(binary)
}

export function bytesToBase64Url (bytes) {
  return bytesToBase64(bytes)
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/, '')
}

export function base64ToBytes (b64) {
  if (typeof b64 !== 'string') {
    throw new Error('Invalid base64 input')
  }
  const clean = b64.replace(/\s+/g, '')
  if (!clean || !/^[A-Za-z0-9+/]+={0,2}$/.test(clean)) {
    throw new Error('Malformed base64 encoding')
  }
  const binary = globalThis.atob(clean)
  const out = new Uint8Array(binary.length)
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i)
  }
  return out
}

export function concatBytes (...arrays) {
  let total = 0
  for (const a of arrays) total += a.byteLength
  const out = new Uint8Array(total)
  let offset = 0
  for (const a of arrays) {
    out.set(a, offset)
    offset += a.byteLength
  }
  return out
}

export function encodeSshString (input) {
  const bytes = toMessageBytes(input)
  const out = new Uint8Array(4 + bytes.byteLength)
  const view = new DataView(out.buffer)
  view.setUint32(0, bytes.byteLength, false)
  out.set(bytes, 4)
  return out
}

export function encodeSshMpint (unsignedBytes) {
  const arr = toUint8Array(unsignedBytes)
  let start = 0
  while (start < arr.byteLength && arr[start] === 0) {
    start += 1
  }
  if (start === arr.byteLength) {
    return encodeSshString(new Uint8Array(0))
  }
  const trimmed = arr.subarray(start)
  if ((trimmed[0] & 0x80) !== 0) {
    const padded = new Uint8Array(trimmed.byteLength + 1)
    padded[0] = 0x00
    padded.set(trimmed, 1)
    return encodeSshString(padded)
  }
  return encodeSshString(trimmed)
}

function stripMpintLeadingZeros (mpintBytes) {
  let start = 0
  while (start < mpintBytes.byteLength - 1 && mpintBytes[start] === 0) {
    start += 1
  }
  return mpintBytes.subarray(start)
}

function mpintToFixedLength (mpintBytes, targetLen) {
  const stripped = stripMpintLeadingZeros(mpintBytes)
  if (stripped.byteLength === 1 && stripped[0] === 0) {
    return new Uint8Array(targetLen)
  }
  if (stripped.byteLength > targetLen) {
    throw new Error(`ECDSA coordinate exceeds ${targetLen} bytes`)
  }
  const out = new Uint8Array(targetLen)
  out.set(stripped, targetLen - stripped.byteLength)
  return out
}

class BinaryReader {
  constructor (bytes) {
    this.bytes = toUint8Array(bytes)
    this.view = new DataView(this.bytes.buffer, this.bytes.byteOffset, this.bytes.byteLength)
    this.offset = 0
  }

  remaining () {
    return this.bytes.byteLength - this.offset
  }

  readBytes (len) {
    if (len < 0 || this.offset + len > this.bytes.byteLength) {
      throw new Error('Unexpected EOF while parsing OpenSSH binary blob')
    }
    const slice = this.bytes.subarray(this.offset, this.offset + len)
    this.offset += len
    return slice
  }

  readUint32 () {
    if (this.offset + 4 > this.bytes.byteLength) {
      throw new Error('Unexpected EOF while reading uint32')
    }
    const val = this.view.getUint32(this.offset, false)
    this.offset += 4
    return val
  }

  readStringBytes () {
    const len = this.readUint32()
    return this.readBytes(len)
  }

  readString () {
    return textDecoder.decode(this.readStringBytes())
  }
}

export function isValidGitHubUsername (username) {
  if (typeof username !== 'string') return false
  return /^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,37}[a-zA-Z0-9])?$/.test(username)
}

export function normalizeGitHubUsername (username) {
  if (!isValidGitHubUsername(username)) return null
  return username.toLowerCase()
}

export function extractEd25519RawFromSpki (spkiBytes) {
  const arr = toUint8Array(spkiBytes)
  if (arr.byteLength !== 44) return null
  for (let i = 0; i < ED25519_SPKI_PREFIX.length; i++) {
    if (arr[i] !== ED25519_SPKI_PREFIX[i]) return null
  }
  return arr.subarray(12, 44)
}

export function extractEd25519RawHexFromSpkiBase64 (spkiB64) {
  try {
    const raw = extractEd25519RawFromSpki(base64ToBytes(spkiB64))
    return raw ? bytesToHex(raw) : null
  } catch {
    return null
  }
}

export function wrapEd25519RawToSpki (rawKeyBytes) {
  const arr = toUint8Array(rawKeyBytes)
  if (arr.byteLength !== 32) {
    throw new Error('Ed25519 raw public key must be 32 bytes')
  }
  return concatBytes(ED25519_SPKI_PREFIX, arr)
}

export async function computeKeyFingerprints (spkiBytes) {
  const arr = toUint8Array(spkiBytes)
  const digest = await globalThis.crypto.subtle.digest('SHA-256', arr)
  const hex = bytesToHex(new Uint8Array(digest))
  return {
    short: hex.slice(0, 4),
    id8: hex.slice(0, 8),
    full: hex.slice(0, 32).match(/.{2}/g).join(':'),
    sha256Hex: hex
  }
}

export async function importEd25519DerPair (spkiBytes, pkcs8Bytes, nick = 'peer', options = {}) {
  const spkiArr = spkiBytes instanceof Uint8Array ? spkiBytes : base64ToBytes(spkiBytes)
  const pkcs8Arr = pkcs8Bytes instanceof Uint8Array ? pkcs8Bytes : base64ToBytes(pkcs8Bytes)
  const extractable = options.extractable !== false
  const [publicKey, privateKey] = await Promise.all([
    globalThis.crypto.subtle.importKey('spki', spkiArr, { name: 'Ed25519' }, true, ['verify']),
    globalThis.crypto.subtle.importKey('pkcs8', pkcs8Arr, { name: 'Ed25519' }, extractable, ['sign'])
  ])
  const fp = await computeKeyFingerprints(spkiArr)
  const rawEd = extractEd25519RawFromSpki(spkiArr)
  const cleanedNick = String(nick || 'peer').replace(/^[@~]+/, '').trim().slice(0, 24) || 'peer'

  return {
    nick: cleanedNick,
    alg: 'Ed25519',
    pubkey: bytesToBase64(spkiArr),
    pkcs8: bytesToBase64(pkcs8Arr),
    sessionPubkeyHex: rawEd ? bytesToHex(rawEd) : null,
    fingerprint: fp.short,
    fingerprint8: fp.id8,
    fullFingerprint: fp.full,
    publicKey,
    privateKey
  }
}

export async function createEd25519Identity (nick = 'peer', options = {}) {
  const keyPair = await globalThis.crypto.subtle.generateKey(
    { name: 'Ed25519' },
    true,
    ['sign', 'verify']
  )
  const [spkiBuf, pkcs8Buf] = await Promise.all([
    globalThis.crypto.subtle.exportKey('spki', keyPair.publicKey),
    globalThis.crypto.subtle.exportKey('pkcs8', keyPair.privateKey)
  ])
  return importEd25519DerPair(new Uint8Array(spkiBuf), new Uint8Array(pkcs8Buf), nick, options)
}

export function exportEd25519Identity (identity) {
  if (!identity || typeof identity.pubkey !== 'string' || typeof identity.pkcs8 !== 'string') {
    throw new Error('Identity does not contain exportable spki/pkcs8 DER fields')
  }
  return {
    spki: identity.pubkey,
    pkcs8: identity.pkcs8,
    nick: identity.nick || 'peer'
  }
}

export async function signEd25519Detached (privateKey, payload) {
  const data = toMessageBytes(payload)
  const sigBuf = await globalThis.crypto.subtle.sign({ name: 'Ed25519' }, privateKey, data)
  return new Uint8Array(sigBuf)
}

export async function verifyEd25519Detached (publicKeyOrSpki, payload, signature) {
  try {
    let cryptoKey = publicKeyOrSpki
    if (typeof publicKeyOrSpki === 'string') {
      const spkiBytes = base64ToBytes(publicKeyOrSpki)
      cryptoKey = await globalThis.crypto.subtle.importKey('spki', spkiBytes, { name: 'Ed25519' }, false, ['verify'])
    } else if (publicKeyOrSpki instanceof Uint8Array) {
      const spkiBytes = publicKeyOrSpki.byteLength === 32
        ? wrapEd25519RawToSpki(publicKeyOrSpki)
        : publicKeyOrSpki
      cryptoKey = await globalThis.crypto.subtle.importKey('spki', spkiBytes, { name: 'Ed25519' }, false, ['verify'])
    }
    const data = toMessageBytes(payload)
    const sigBytes = typeof signature === 'string'
      ? base64ToBytes(signature)
      : toUint8Array(signature)
    return await globalThis.crypto.subtle.verify({ name: 'Ed25519' }, cryptoKey, sigBytes, data)
  } catch {
    return false
  }
}

function isValidNamespaceToken (ns) {
  return typeof ns === 'string' && /^[a-z0-9](?:[a-z0-9.-]{0,62}[a-z0-9])?$/i.test(ns)
}

export function buildDelegationChallenge (ghUser, sessionPubkeyHex, expUnixSec, namespace = SSHSIG_NAMESPACE) {
  if (!isValidNamespaceToken(namespace)) {
    throw new Error('Invalid SSHSIG namespace')
  }
  const normalized = normalizeGitHubUsername(ghUser)
  if (!normalized) {
    throw new Error('Invalid GitHub username')
  }
  if (typeof sessionPubkeyHex !== 'string' || !/^[0-9a-f]{64}$/.test(sessionPubkeyHex.toLowerCase())) {
    throw new Error('Invalid session Ed25519 public key hex')
  }
  if (!Number.isInteger(expUnixSec) || expUnixSec <= 0) {
    throw new Error('Invalid expiration unix timestamp')
  }
  return `${namespace}:v1:${normalized}:${sessionPubkeyHex.toLowerCase()}:exp=${expUnixSec}`
}

export function parseDelegationChallenge (challenge, expectedNamespace = SSHSIG_NAMESPACE) {
  if (typeof challenge !== 'string') return null
  const v1MarkerIdx = challenge.indexOf(':v1:')
  if (v1MarkerIdx <= 0) return null
  const namespace = challenge.slice(0, v1MarkerIdx)
  if (!isValidNamespaceToken(namespace)) return null
  if (expectedNamespace !== null && expectedNamespace !== '*' && namespace !== expectedNamespace) {
    return null
  }

  const rest = challenge.slice(v1MarkerIdx + 4)
  const parts = rest.split(':')
  if (parts.length !== 3) return null

  const [rawUser, rawPubHex, rawExp] = parts
  const ghUser = normalizeGitHubUsername(rawUser)
  if (!ghUser) return null
  if (!/^[0-9a-f]{64}$/.test(rawPubHex)) return null
  if (!/^exp=\d{9,12}$/.test(rawExp)) return null

  const exp = Number(rawExp.slice(4))
  if (!Number.isSafeInteger(exp) || exp <= 0) return null

  return {
    namespace,
    version: 'v1',
    ghUser,
    sessionPubkeyHex: rawPubHex,
    exp
  }
}

function normalizeCompactDtlsFp (fp) {
  if (typeof fp !== 'string') return null
  const cleaned = fp.trim().toLowerCase().replace(/^sha-256\s+/, '')
  if (!/^(?:[0-9a-f]{2}:){31}[0-9a-f]{2}$/.test(cleaned)) return null
  return cleaned.replace(/:/g, '')
}

export function buildChannelBoundChallenge ({
  namespace = 'tty.codin.gg',
  ghUser,
  sessionPubkeyHex,
  hostDtlsFp,
  clientDtlsFp,
  nonceHex,
  expUnixSec
}) {
  if (!isValidNamespaceToken(namespace)) {
    throw new Error('Invalid SSHSIG namespace')
  }
  const normalizedUser = normalizeGitHubUsername(ghUser)
  if (!normalizedUser) {
    throw new Error('Invalid GitHub username')
  }
  if (typeof sessionPubkeyHex !== 'string' || !/^[0-9a-f]{64}$/i.test(sessionPubkeyHex)) {
    throw new Error('Invalid session Ed25519 public key hex')
  }
  const hostHex = normalizeCompactDtlsFp(hostDtlsFp)
  const clientHex = normalizeCompactDtlsFp(clientDtlsFp)
  if (!hostHex || !clientHex) {
    throw new Error('Invalid DTLS SHA-256 fingerprint')
  }
  if (typeof nonceHex !== 'string' || !/^[0-9a-f]{32,64}$/i.test(nonceHex)) {
    throw new Error('Invalid channel challenge nonce hex')
  }
  if (!Number.isInteger(expUnixSec) || expUnixSec <= 0) {
    throw new Error('Invalid expiration unix timestamp')
  }
  return [
    namespace,
    'cb1',
    normalizedUser,
    sessionPubkeyHex.toLowerCase(),
    `host=${hostHex}`,
    `client=${clientHex}`,
    `nonce=${nonceHex.toLowerCase()}`,
    `exp=${expUnixSec}`
  ].join(':')
}

export function parseChannelBoundChallenge (challenge, expectedNamespace = 'tty.codin.gg') {
  if (typeof challenge !== 'string') return null
  const markerIdx = challenge.indexOf(':cb1:')
  if (markerIdx <= 0) return null
  const namespace = challenge.slice(0, markerIdx)
  if (!isValidNamespaceToken(namespace)) return null
  if (expectedNamespace !== null && expectedNamespace !== '*' && namespace !== expectedNamespace) {
    return null
  }
  const parts = challenge.slice(markerIdx + 5).split(':')
  if (parts.length !== 6) return null
  const [rawUser, rawPubHex, rawHost, rawClient, rawNonce, rawExp] = parts
  const ghUser = normalizeGitHubUsername(rawUser)
  if (!ghUser || !/^[0-9a-f]{64}$/.test(rawPubHex)) return null
  if (!/^host=[0-9a-f]{64}$/.test(rawHost) || !/^client=[0-9a-f]{64}$/.test(rawClient)) return null
  if (!/^nonce=[0-9a-f]{32,64}$/.test(rawNonce) || !/^exp=\d{9,12}$/.test(rawExp)) return null
  const exp = Number(rawExp.slice(4))
  if (!Number.isSafeInteger(exp) || exp <= 0) return null
  return {
    namespace,
    version: 'cb1',
    ghUser,
    sessionPubkeyHex: rawPubHex,
    hostDtlsHex: rawHost.slice(5),
    clientDtlsHex: rawClient.slice(7),
    nonceHex: rawNonce.slice(6),
    exp
  }
}

export function parseOpenSshPublicKeyBlob (wireBlob) {
  const wire = new Uint8Array(wireBlob)
  const reader = new BinaryReader(wire)
  const keyType = reader.readString()

  if (keyType === 'ssh-ed25519') {
    const rawPubkey = reader.readStringBytes()
    if (rawPubkey.byteLength !== 32) {
      throw new Error(`Invalid ssh-ed25519 key length: ${rawPubkey.byteLength}`)
    }
    if (reader.remaining() !== 0) {
      throw new Error('Unexpected trailing data in ssh-ed25519 public key blob')
    }
    const raw = new Uint8Array(rawPubkey)
    return {
      keyType,
      raw,
      rawHex: bytesToHex(raw),
      wireBlob: wire,
      wireHex: bytesToHex(wire)
    }
  }

  if (keyType === 'ssh-rsa') {
    const rawE = reader.readStringBytes()
    const rawN = reader.readStringBytes()
    if (reader.remaining() !== 0) {
      throw new Error('Unexpected trailing data in ssh-rsa public key blob')
    }
    if (rawE.byteLength === 0 || rawN.byteLength < 64) {
      throw new Error('Invalid ssh-rsa exponent or modulus length')
    }
    if ((rawE[0] & 0x80) !== 0 || (rawN[0] & 0x80) !== 0) {
      throw new Error('Negative RSA mpint parameter')
    }
    const eBytes = stripMpintLeadingZeros(rawE)
    const nBytes = stripMpintLeadingZeros(rawN)
    if (nBytes.byteLength < 128) {
      throw new Error('RSA modulus must be at least 1024 bits')
    }
    return {
      keyType,
      eBytes: new Uint8Array(eBytes),
      nBytes: new Uint8Array(nBytes),
      jwk: {
        kty: 'RSA',
        e: bytesToBase64Url(eBytes),
        n: bytesToBase64Url(nBytes),
        ext: true
      },
      rawHex: bytesToHex(nBytes),
      wireBlob: wire,
      wireHex: bytesToHex(wire)
    }
  }

  if (keyType === 'ecdsa-sha2-nistp256') {
    const curveName = reader.readString()
    if (curveName !== 'nistp256') {
      throw new Error(`Unsupported ECDSA curve identifier: ${curveName}`)
    }
    const qPoint = reader.readStringBytes()
    if (reader.remaining() !== 0) {
      throw new Error('Unexpected trailing data in ecdsa-sha2-nistp256 public key blob')
    }
    if (qPoint.byteLength !== 65 || qPoint[0] !== 0x04) {
      throw new Error('Unsupported ECDSA P-256 point format (expected uncompressed 65-byte point)')
    }
    const xBytes = qPoint.subarray(1, 33)
    const yBytes = qPoint.subarray(33, 65)
    return {
      keyType,
      curveName,
      raw: new Uint8Array(qPoint),
      rawHex: bytesToHex(qPoint),
      jwk: {
        kty: 'EC',
        crv: 'P-256',
        x: bytesToBase64Url(xBytes),
        y: bytesToBase64Url(yBytes),
        ext: true
      },
      wireBlob: wire,
      wireHex: bytesToHex(wire)
    }
  }

  throw new Error(`Unsupported SSH key type: ${keyType}`)
}

export function parseOpenSshEd25519PublicKeyBlob (wireBlob) {
  const parsed = parseOpenSshPublicKeyBlob(wireBlob)
  if (parsed.keyType !== 'ssh-ed25519') {
    throw new Error(`Unsupported SSH key type: ${parsed.keyType}`)
  }
  return parsed
}

export async function computeOpenSshKeyFingerprint (wireBlob) {
  const digest = await globalThis.crypto.subtle.digest('SHA-256', wireBlob)
  const b64 = bytesToBase64(new Uint8Array(digest)).replace(/=+$/, '')
  return `SHA256:${b64}`
}

export async function parseAuthorizedKeyLine (line) {
  if (typeof line !== 'string') return null
  const trimmed = line.trim()
  if (!trimmed || trimmed.startsWith('#')) return null
  const parts = trimmed.split(/\s+/)
  if (parts.length < 2) return null

  const keyType = parts[0]
  if (!SUPPORTED_SSH_KEY_TYPES.has(keyType)) {
    return null
  }

  try {
    const wireBlob = base64ToBytes(parts[1])
    const parsed = parseOpenSshPublicKeyBlob(wireBlob)
    if (parsed.keyType !== keyType) {
      return null
    }
    const fingerprint = await computeOpenSshKeyFingerprint(wireBlob)
    return {
      ...parsed,
      fingerprint,
      keyLine: `${parts[0]} ${parts[1]}`
    }
  } catch {
    return null
  }
}

export function parseSshSigArmor (armoredText) {
  if (typeof armoredText !== 'string') {
    throw new Error('SSH signature must be a string')
  }
  const match = armoredText.match(
    /-----BEGIN SSH SIGNATURE-----\s*([\s\S]+?)\s*-----END SSH SIGNATURE-----/
  )
  if (!match) {
    throw new Error('Missing OpenSSH SSH SIGNATURE armor header/footer')
  }
  const blob = base64ToBytes(match[1])
  return parseSshSigBinary(blob)
}

export function parseSshSigBinary (blob) {
  const reader = new BinaryReader(blob)
  const magic = textDecoder.decode(reader.readBytes(6))
  if (magic !== SSHSIG_MAGIC) {
    throw new Error(`Invalid SSHSIG magic preamble: ${magic}`)
  }

  const version = reader.readUint32()
  if (version !== SSHSIG_VERSION) {
    throw new Error(`Unsupported SSHSIG version: ${version}`)
  }

  const publicKeyBlob = reader.readStringBytes()
  const namespace = reader.readString()
  const reserved = reader.readStringBytes()
  const hashAlgorithm = reader.readString()
  const signatureBlob = reader.readStringBytes()

  if (reader.remaining() !== 0) {
    throw new Error('Unexpected trailing bytes in SSHSIG blob')
  }

  if (!namespace) {
    throw new Error('Empty SSHSIG namespace')
  }

  const pubKey = parseOpenSshPublicKeyBlob(publicKeyBlob)

  const sigReader = new BinaryReader(signatureBlob)
  const sigType = sigReader.readString()
  const sigRawBytes = sigReader.readStringBytes()
  if (sigReader.remaining() !== 0) {
    throw new Error('Unexpected trailing bytes in SSHSIG signature blob')
  }

  let signatureBytes
  if (sigType === 'ssh-ed25519') {
    if (pubKey.keyType !== 'ssh-ed25519') {
      throw new Error(`Signature type ${sigType} does not match public key type ${pubKey.keyType}`)
    }
    if (sigRawBytes.byteLength !== 64) {
      throw new Error(`Invalid Ed25519 signature length: ${sigRawBytes.byteLength}`)
    }
    signatureBytes = new Uint8Array(sigRawBytes)
  } else if (sigType === 'rsa-sha2-512' || sigType === 'rsa-sha2-256') {
    if (pubKey.keyType !== 'ssh-rsa') {
      throw new Error(`Signature type ${sigType} does not match public key type ${pubKey.keyType}`)
    }
    if (sigRawBytes.byteLength < 64) {
      throw new Error(`Invalid RSA signature length: ${sigRawBytes.byteLength}`)
    }
    signatureBytes = new Uint8Array(sigRawBytes)
  } else if (sigType === 'ecdsa-sha2-nistp256') {
    if (pubKey.keyType !== 'ecdsa-sha2-nistp256') {
      throw new Error(`Signature type ${sigType} does not match public key type ${pubKey.keyType}`)
    }
    const ecReader = new BinaryReader(sigRawBytes)
    const rMpint = ecReader.readStringBytes()
    const sMpint = ecReader.readStringBytes()
    if (ecReader.remaining() !== 0) {
      throw new Error('Unexpected trailing bytes in ECDSA signature inner blob')
    }
    const rFixed = mpintToFixedLength(rMpint, 32)
    const sFixed = mpintToFixedLength(sMpint, 32)
    signatureBytes = concatBytes(rFixed, sFixed)
  } else {
    throw new Error(`Unsupported SSHSIG signature algorithm: ${sigType}`)
  }

  return {
    version,
    namespace,
    reserved: new Uint8Array(reserved),
    hashAlgorithm,
    publicKey: pubKey,
    signatureType: sigType,
    signatureBytes
  }
}

export async function buildSshSigSigningPayload (message, namespace, reserved, hashAlgorithm) {
  let webCryptoHash
  if (hashAlgorithm === 'sha512') {
    webCryptoHash = 'SHA-512'
  } else if (hashAlgorithm === 'sha256') {
    webCryptoHash = 'SHA-256'
  } else {
    throw new Error(`Unsupported SSHSIG hash algorithm: ${hashAlgorithm} (expected sha512 or sha256)`)
  }

  const messageBytes = toMessageBytes(message)
  const digestBuf = await globalThis.crypto.subtle.digest(webCryptoHash, messageBytes)
  const digestBytes = new Uint8Array(digestBuf)

  return concatBytes(
    textEncoder.encode(SSHSIG_MAGIC),
    encodeSshString(namespace),
    encodeSshString(reserved || new Uint8Array(0)),
    encodeSshString(hashAlgorithm),
    encodeSshString(digestBytes)
  )
}

async function importPublicKeyForVerification (pubKey, signatureType) {
  if (pubKey.keyType === 'ssh-ed25519') {
    const spki = wrapEd25519RawToSpki(pubKey.raw)
    const cryptoKey = await globalThis.crypto.subtle.importKey(
      'spki',
      spki,
      { name: 'Ed25519' },
      false,
      ['verify']
    )
    return {
      cryptoKey,
      verifyParams: { name: 'Ed25519' }
    }
  }

  if (pubKey.keyType === 'ssh-rsa') {
    const hashName = signatureType === 'rsa-sha2-256' ? 'SHA-256' : 'SHA-512'
    const cryptoKey = await globalThis.crypto.subtle.importKey(
      'jwk',
      pubKey.jwk,
      { name: 'RSASSA-PKCS1-v1_5', hash: hashName },
      false,
      ['verify']
    )
    return {
      cryptoKey,
      verifyParams: { name: 'RSASSA-PKCS1-v1_5' }
    }
  }

  const cryptoKey = await globalThis.crypto.subtle.importKey(
    'jwk',
    pubKey.jwk,
    { name: 'ECDSA', namedCurve: 'P-256' },
    false,
    ['verify']
  )
  return {
    cryptoKey,
    verifyParams: { name: 'ECDSA', hash: 'SHA-256' }
  }
}

export async function verifySshSig (armoredSig, message, expectedNamespace = SSHSIG_NAMESPACE) {
  let parsed
  try {
    parsed = parseSshSigArmor(armoredSig)
  } catch (err) {
    return { valid: false, error: err.message }
  }

  if (parsed.namespace !== expectedNamespace) {
    return {
      valid: false,
      error: `Namespace mismatch: got "${parsed.namespace}", expected "${expectedNamespace}"`
    }
  }

  if (parsed.hashAlgorithm !== 'sha512' && parsed.hashAlgorithm !== 'sha256') {
    return {
      valid: false,
      error: `Unsupported hash algorithm "${parsed.hashAlgorithm}" (required: sha512 or sha256)`
    }
  }

  try {
    const signingPayload = await buildSshSigSigningPayload(
      message,
      parsed.namespace,
      parsed.reserved,
      parsed.hashAlgorithm
    )

    const { cryptoKey, verifyParams } = await importPublicKeyForVerification(
      parsed.publicKey,
      parsed.signatureType
    )

    const ok = await globalThis.crypto.subtle.verify(
      verifyParams,
      cryptoKey,
      parsed.signatureBytes,
      signingPayload
    )

    if (!ok) {
      return {
        valid: false,
        error: `${parsed.signatureType} SSHSIG signature verification failed`
      }
    }

    const sshKeyFingerprint = await computeOpenSshKeyFingerprint(parsed.publicKey.wireBlob)
    return {
      valid: true,
      parsed,
      keyType: parsed.publicKey.keyType,
      signatureType: parsed.signatureType,
      publicKeyHex: parsed.publicKey.rawHex,
      wireHex: parsed.publicKey.wireHex,
      sshKeyFingerprint
    }
  } catch (err) {
    return { valid: false, error: `Verification error: ${err.message}` }
  }
}

export function clearGitHubKeysCache (ghUser) {
  if (ghUser) {
    githubKeysCache.delete(ghUser.toLowerCase())
  } else {
    githubKeysCache.clear()
  }
}

export async function fetchGitHubSshKeys (ghUser, options = {}) {
  const normalized = normalizeGitHubUsername(ghUser)
  if (!normalized) {
    throw new Error('Invalid GitHub username')
  }

  const now = options.nowMs ?? Date.now()
  const bypassCache = Boolean(options.bypassCache)

  if (!bypassCache) {
    const cached = githubKeysCache.get(normalized)
    if (cached && now - cached.fetchedAt < GITHUB_KEY_CACHE_TTL_MS) {
      return cached.keys
    }
  }

  const fetchImpl = options.fetchImpl || globalThis.fetch
  if (typeof fetchImpl !== 'function') {
    throw new Error('Fetch API is unavailable in this runtime')
  }

  const encodedUser = encodeURIComponent(normalized)
  const urls = [
    `https://api.github.com/users/${encodedUser}/keys`,
    `https://api.github.com/users/${encodedUser}/ssh_signing_keys`
  ]

  const responses = await Promise.allSettled(
    urls.map((url) =>
      fetchImpl(url, {
        headers: {
          Accept: 'application/vnd.github+json'
        }
      })
    )
  )

  let anyOk = false
  let allNotFound = true
  let lastStatus = 0
  const rawKeyLines = []

  for (const settled of responses) {
    if (settled.status !== 'fulfilled' || !settled.value) {
      allNotFound = false
      continue
    }
    const res = settled.value
    lastStatus = res.status
    if (res.status !== 404) {
      allNotFound = false
    }
    if (!res.ok) continue
    anyOk = true
    try {
      const rows = await res.json()
      if (Array.isArray(rows)) {
        for (const row of rows) {
          if (row && typeof row.key === 'string') {
            rawKeyLines.push(row.key)
          }
        }
      }
    } catch {
      // Ignore malformed response body on secondary endpoint
    }
  }

  if (!anyOk) {
    if (allNotFound && lastStatus === 404) {
      throw new Error(`GitHub user "${normalized}" not found`)
    }
    throw new Error(`GitHub API error (${lastStatus || 'network'}) while fetching SSH keys for ${normalized}`)
  }

  const seenWireHex = new Set()
  const keys = []
  for (const line of rawKeyLines) {
    const parsed = await parseAuthorizedKeyLine(line)
    if (parsed && !seenWireHex.has(parsed.wireHex)) {
      seenWireHex.add(parsed.wireHex)
      keys.push(parsed)
    }
  }

  if (githubKeysCache.size >= MAX_KEY_CACHE_ENTRIES) {
    const oldestKey = githubKeysCache.keys().next().value
    githubKeysCache.delete(oldestKey)
  }
  githubKeysCache.set(normalized, { fetchedAt: now, keys })
  return keys
}

export const fetchGitHubEd25519Keys = fetchGitHubSshKeys

export async function verifyGitHubDelegation ({
  ghUser,
  challenge,
  sshsig,
  expectedSessionPubkeyHex,
  namespace = SSHSIG_NAMESPACE,
  nowSec = Math.floor(Date.now() / 1000),
  fetchKeys,
  fetchImpl
}) {
  const parsedChallenge = parseDelegationChallenge(challenge, namespace)
  if (!parsedChallenge) {
    return { valid: false, error: 'Malformed delegation challenge format' }
  }

  const normalizedUser = normalizeGitHubUsername(ghUser || parsedChallenge.ghUser)
  if (!normalizedUser || normalizedUser !== parsedChallenge.ghUser) {
    return { valid: false, error: 'Challenge GitHub username does not match requested handle' }
  }

  if (expectedSessionPubkeyHex) {
    if (parsedChallenge.sessionPubkeyHex !== expectedSessionPubkeyHex.toLowerCase()) {
      return { valid: false, error: 'Challenge session Ed25519 public key does not match peer identity' }
    }
  }

  if (nowSec > parsedChallenge.exp) {
    return { valid: false, error: 'Delegation challenge has expired' }
  }

  const expectedNs = parsedChallenge.namespace
  const sigCheck = await verifySshSig(sshsig, challenge, expectedNs)
  if (!sigCheck.valid) {
    return { valid: false, error: sigCheck.error }
  }

  let keys
  try {
    if (typeof fetchKeys === 'function') {
      keys = await fetchKeys(normalizedUser)
    } else {
      keys = await fetchGitHubSshKeys(normalizedUser, { fetchImpl })
    }
  } catch (err) {
    return { valid: false, error: err.message }
  }

  if (!Array.isArray(keys) || keys.length === 0) {
    return {
      valid: false,
      error: `No supported SSH public keys (ssh-ed25519, ssh-rsa, ecdsa-sha2-nistp256) published on GitHub for @${normalizedUser}`
    }
  }

  const matchedKey = keys.find((k) => {
    if (!k) return false
    if (k.wireHex && sigCheck.wireHex) {
      return k.wireHex === sigCheck.wireHex
    }
    return k.rawHex === sigCheck.publicKeyHex
  })

  if (!matchedKey) {
    return {
      valid: false,
      error: `Signing key (${sigCheck.sshKeyFingerprint}) is not listed on github.com/${normalizedUser} SSH keys`
    }
  }

  return {
    valid: true,
    namespace: expectedNs,
    ghUser: normalizedUser,
    keyType: sigCheck.keyType,
    signatureType: sigCheck.signatureType,
    sessionPubkeyHex: parsedChallenge.sessionPubkeyHex,
    exp: parsedChallenge.exp,
    sshKeyFingerprint: matchedKey.fingerprint || sigCheck.sshKeyFingerprint,
    publicKeyHex: sigCheck.publicKeyHex
  }
}
