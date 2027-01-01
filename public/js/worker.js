import {
  bytesToHex,
  finalizeNostrEvent,
  sha256,
  verifyNostrEvent
} from './core/schnorr.js'

const CHUNK_BYTES = 16384

async function hashBufferSha256 (buffer) {
  const bytes = buffer instanceof Uint8Array ? buffer : new Uint8Array(buffer)
  const totalChunks = Math.ceil(bytes.byteLength / CHUNK_BYTES)
  let digestHex
  if (globalThis.crypto?.subtle) {
    const digest = await globalThis.crypto.subtle.digest('SHA-256', bytes)
    digestHex = bytesToHex(new Uint8Array(digest))
  } else {
    digestHex = bytesToHex(sha256(bytes))
  }
  return {
    sha256: digestHex,
    byteLength: bytes.byteLength,
    totalChunks
  }
}

self.addEventListener('message', async (event) => {
  const { id, op, payload } = event.data || {}
  if (id === undefined) return

  try {
    let result
    switch (op) {
      case 'nostr:sign': {
        result = finalizeNostrEvent(payload.template, payload.seckey)
        break
      }
      case 'nostr:verify': {
        result = verifyNostrEvent(payload.event)
        break
      }
      case 'file:sha256': {
        result = await hashBufferSha256(payload.buffer)
        break
      }
      default:
        throw new Error(`Unknown worker operation: ${op}`)
    }
    self.postMessage({ id, ok: true, result })
  } catch (err) {
    self.postMessage({ id, ok: false, error: err?.message || String(err) })
  }
})
