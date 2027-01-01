const DB_NAME = 'chat.codin.gg:history:v1'
const DB_VERSION = 1
const STORE_NAME = 'envelopes'
export const MAX_ROOM_HISTORY = 200

/** @type {Map<string, Map<string, object>>} */
const memoryFallback = new Map()
let dbPromise = null

function sortEnvelopes (list) {
  return list.sort((a, b) => {
    const tsDiff = (a.ts || 0) - (b.ts || 0)
    if (tsDiff !== 0) return tsDiff
    return String(a.id || '').localeCompare(String(b.id || ''))
  })
}

function openHistoryDb () {
  if (typeof indexedDB === 'undefined') {
    return Promise.resolve(null)
  }
  if (dbPromise) return dbPromise

  dbPromise = new Promise((resolve) => {
    try {
      const req = indexedDB.open(DB_NAME, DB_VERSION)
      req.onupgradeneeded = () => {
        const db = req.result
        if (!db.objectStoreNames.contains(STORE_NAME)) {
          const store = db.createObjectStore(STORE_NAME, { keyPath: 'storageKey' })
          store.createIndex('by_room', 'room', { unique: false })
        }
      }
      req.onsuccess = () => resolve(req.result)
      req.onerror = () => resolve(null)
    } catch {
      resolve(null)
    }
  })

  return dbPromise
}

function saveMemoryEnvelope (room, envelope) {
  if (!memoryFallback.has(room)) {
    memoryFallback.set(room, new Map())
  }
  const map = memoryFallback.get(room)
  map.set(envelope.id, envelope)
  if (map.size > MAX_ROOM_HISTORY) {
    const sorted = sortEnvelopes([...map.values()])
    const trimmed = sorted.slice(sorted.length - MAX_ROOM_HISTORY)
    map.clear()
    for (const item of trimmed) {
      map.set(item.id, item)
    }
  }
}

export async function loadRoomEnvelopes (room, limit = MAX_ROOM_HISTORY) {
  const db = await openHistoryDb()
  if (!db) {
    const map = memoryFallback.get(room)
    if (!map) return []
    const sorted = sortEnvelopes([...map.values()])
    return sorted.slice(Math.max(0, sorted.length - limit))
  }

  return new Promise((resolve) => {
    try {
      const tx = db.transaction(STORE_NAME, 'readonly')
      const store = tx.objectStore(STORE_NAME)
      const idx = store.index('by_room')
      const req = idx.getAll(IDBKeyRange.only(room))
      req.onsuccess = () => {
        const rows = Array.isArray(req.result) ? req.result : []
        const envelopes = sortEnvelopes(rows.map((r) => r.envelope).filter(Boolean))
        resolve(envelopes.slice(Math.max(0, envelopes.length - limit)))
      }
      req.onerror = () => resolve([])
    } catch {
      resolve([])
    }
  })
}

export async function saveRoomEnvelope (room, envelope) {
  if (!room || !envelope || typeof envelope.id !== 'string') return

  const db = await openHistoryDb()
  if (!db) {
    saveMemoryEnvelope(room, envelope)
    return
  }

  await new Promise((resolve) => {
    try {
      const tx = db.transaction(STORE_NAME, 'readwrite')
      const store = tx.objectStore(STORE_NAME)
      store.put({
        storageKey: `${room}:${envelope.id}`,
        room,
        ts: envelope.ts || 0,
        id: envelope.id,
        envelope
      })

      const idx = store.index('by_room')
      const allReq = idx.getAll(IDBKeyRange.only(room))
      allReq.onsuccess = () => {
        const rows = Array.isArray(allReq.result) ? allReq.result : []
        if (rows.length > MAX_ROOM_HISTORY) {
          rows.sort((a, b) => {
            if ((a.ts || 0) !== (b.ts || 0)) return (a.ts || 0) - (b.ts || 0)
            return String(a.id || '').localeCompare(String(b.id || ''))
          })
          const toDelete = rows.slice(0, rows.length - MAX_ROOM_HISTORY)
          for (const row of toDelete) {
            store.delete(row.storageKey)
          }
        }
      }

      tx.oncomplete = () => resolve()
      tx.onerror = () => resolve()
    } catch {
      resolve()
    }
  })
}

export async function clearRoomEnvelopes (room) {
  memoryFallback.delete(room)
  const db = await openHistoryDb()
  if (!db) return

  await new Promise((resolve) => {
    try {
      const tx = db.transaction(STORE_NAME, 'readwrite')
      const store = tx.objectStore(STORE_NAME)
      const idx = store.index('by_room')
      const req = idx.getAllKeys(IDBKeyRange.only(room))
      req.onsuccess = () => {
        const keys = Array.isArray(req.result) ? req.result : []
        for (const k of keys) {
          store.delete(k)
        }
      }
      tx.oncomplete = () => resolve()
      tx.onerror = () => resolve()
    } catch {
      resolve()
    }
  })
}
