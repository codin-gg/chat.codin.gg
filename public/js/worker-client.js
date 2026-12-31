import {
  bytesToHex,
  finalizeNostrEvent,
  sha256,
  verifyNostrEvent
} from './schnorr.js'

let workerInstance = null
let workerFailed = false
let nextReqId = 1
/** @type {Map<number, { resolve: Function, reject: Function }>} */
const pending = new Map()

function getWorker () {
  if (workerFailed || typeof Worker === 'undefined') {
    return null
  }
  if (workerInstance) {
    return workerInstance
  }
  try {
    const w = new Worker(new URL('./worker.js', import.meta.url), { type: 'module' })
    w.addEventListener('message', (event) => {
      const { id, ok, result, error } = event.data || {}
      const entry = pending.get(id)
      if (!entry) return
      pending.delete(id)
      if (ok) {
        entry.resolve(result)
      } else {
        entry.reject(new Error(error || 'Worker task failed'))
      }
    })
    w.addEventListener('error', () => {
      workerFailed = true
      for (const [, entry] of pending.entries()) {
        entry.reject(new Error('Crypto Web Worker crashed'))
      }
      pending.clear()
      workerInstance = null
    })
    workerInstance = w
    return w
  } catch {
    workerFailed = true
    return null
  }
}

function callWorker (op, payload, transfer = []) {
  const w = getWorker()
  if (!w) return null
  const id = nextReqId++
  return new Promise((resolve, reject) => {
    pending.set(id, { resolve, reject })
    w.postMessage({ id, op, payload }, transfer)
  })
}

export async function signNostrEventAsync (template, seckey) {
  const workerPromise = callWorker('nostr:sign', { template, seckey })
  if (workerPromise) {
    try {
      return await workerPromise
    } catch {
      // Fallback to main thread if worker fails
    }
  }
  return finalizeNostrEvent(template, seckey)
}

export async function verifyNostrEventAsync (event) {
  const workerPromise = callWorker('nostr:verify', { event })
  if (workerPromise) {
    try {
      return await workerPromise
    } catch {
      // Fallback to main thread if worker fails
    }
  }
  return verifyNostrEvent(event)
}

export async function hashArrayBufferSha256Async (arrayBuffer) {
  const copy = arrayBuffer.slice(0)
  const workerPromise = callWorker('file:sha256', { buffer: copy }, [copy])
  if (workerPromise) {
    try {
      return await workerPromise
    } catch {
      // Fallback to main thread if worker fails
    }
  }
  const bytes = new Uint8Array(arrayBuffer)
  if (globalThis.crypto?.subtle) {
    const digest = await globalThis.crypto.subtle.digest('SHA-256', bytes)
    return {
      sha256: bytesToHex(new Uint8Array(digest)),
      byteLength: bytes.byteLength,
      totalChunks: Math.ceil(bytes.byteLength / 16384)
    }
  }
  return {
    sha256: bytesToHex(sha256(bytes)),
    byteLength: bytes.byteLength,
    totalChunks: Math.ceil(bytes.byteLength / 16384)
  }
}
