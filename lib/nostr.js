import { verifyNostrEvent } from '../public/js/schnorr.js'

const DEFAULT_MAX_SUBS_PER_CLIENT = 32
const DEFAULT_MAX_FILTERS_PER_REQ = 16
const DEFAULT_MAX_REPLACEABLE_EVENTS = 1024
const DEFAULT_PRESENCE_TTL_MS = 180 * 1000
const DEFAULT_MAX_CONTENT_LENGTH = 49152
const DEFAULT_MAX_EVENT_TAGS = 128
const HEX64_RE = /^[0-9a-f]{64}$/

function isPlainObject (val) {
  return Boolean(val) && typeof val === 'object' && !Array.isArray(val)
}

function validateFilter (filter) {
  if (!isPlainObject(filter)) return false
  if (filter.ids !== undefined) {
    if (!Array.isArray(filter.ids) || filter.ids.some((id) => typeof id !== 'string' || !HEX64_RE.test(id))) {
      return false
    }
  }
  if (filter.authors !== undefined) {
    if (!Array.isArray(filter.authors) || filter.authors.some((a) => typeof a !== 'string' || !HEX64_RE.test(a))) {
      return false
    }
  }
  if (filter.kinds !== undefined) {
    if (!Array.isArray(filter.kinds) || filter.kinds.some((k) => !Number.isInteger(k) || k < 0)) {
      return false
    }
  }
  if (filter.since !== undefined && (!Number.isInteger(filter.since) || filter.since < 0)) {
    return false
  }
  if (filter.until !== undefined && (!Number.isInteger(filter.until) || filter.until < 0)) {
    return false
  }
  if (filter.limit !== undefined && (!Number.isInteger(filter.limit) || filter.limit < 0)) {
    return false
  }
  for (const [key, val] of Object.entries(filter)) {
    if (key.startsWith('#')) {
      if (key.length !== 2) return false
      if (!Array.isArray(val) || val.some((v) => typeof v !== 'string')) return false
    }
  }
  return true
}

export function matchFilter (filter, event) {
  if (filter.ids && !filter.ids.includes(event.id)) {
    return false
  }
  if (filter.authors && !filter.authors.includes(event.pubkey)) {
    return false
  }
  if (filter.kinds && !filter.kinds.includes(event.kind)) {
    return false
  }
  if (filter.since !== undefined && event.created_at < filter.since) {
    return false
  }
  if (filter.until !== undefined && event.created_at > filter.until) {
    return false
  }

  for (const [key, wantedValues] of Object.entries(filter)) {
    if (!key.startsWith('#') || key.length !== 2) continue
    const tagName = key.slice(1)
    let matched = false
    for (const tag of event.tags) {
      if (tag[0] === tagName && tag.length > 1 && wantedValues.includes(tag[1])) {
        matched = true
        break
      }
    }
    if (!matched) return false
  }

  return true
}

export function matchFilters (filters, event) {
  for (const f of filters) {
    if (matchFilter(f, event)) return true
  }
  return false
}

export function createNostrRelay (options = {}) {
  const name = options.name || 'nostr.codin.gg'
  const description = options.description || 'Zero-dependency NIP-01/NIP-11 ephemeral WebRTC signaling & presence relay for chat.codin.gg'
  const pubkey = options.pubkey || ''
  const contact = options.contact || ''
  const software = options.software || 'https://chat.codin.gg'
  const version = options.version || '1.0.0'
  const maxSubscriptions = options.maxSubscriptionsPerClient ?? DEFAULT_MAX_SUBS_PER_CLIENT
  const maxFilters = options.maxFiltersPerReq ?? DEFAULT_MAX_FILTERS_PER_REQ
  const maxReplaceableEvents = options.maxReplaceableEvents ?? DEFAULT_MAX_REPLACEABLE_EVENTS
  const presenceTtlMs = options.presenceTtlMs ?? DEFAULT_PRESENCE_TTL_MS
  const maxContentLength = options.maxContentLength ?? DEFAULT_MAX_CONTENT_LENGTH
  const maxEventTags = options.maxEventTags ?? DEFAULT_MAX_EVENT_TAGS
  const onReplaceableStored = typeof options.onReplaceableStored === 'function' ? options.onReplaceableStored : null
  const nowFn = options.nowFn || (() => Date.now())

  /** @type {Map<object, Map<string, Array<object>>>} */
  const subscriptionsByClient = new Map()
  /** @type {Map<string, { event: object, storedAt: number, expiresAt: number }>} */
  const replaceableStore = new Map()

  function sendArray (client, tuple) {
    if (!client || typeof client.send !== 'function') return
    client.send(JSON.stringify(tuple))
  }

  function pruneExpiredReplaceable (nowMs = nowFn()) {
    for (const [key, entry] of replaceableStore.entries()) {
      if (nowMs >= entry.expiresAt) {
        replaceableStore.delete(key)
      }
    }
  }

  function storeReplaceableEvent (event) {
    const nowMs = nowFn()
    pruneExpiredReplaceable(nowMs)

    const dTag = event.tags.find((t) => t[0] === 'd')?.[1] || ''
    const storeKey = `${event.pubkey}:${event.kind}:${dTag}`
    const existing = replaceableStore.get(storeKey)

    if (existing) {
      if (event.created_at < existing.event.created_at) {
        return false
      }
      if (event.created_at === existing.event.created_at && event.id >= existing.event.id) {
        return false
      }
      replaceableStore.delete(storeKey)
    }

    while (replaceableStore.size >= maxReplaceableEvents) {
      const oldestKey = replaceableStore.keys().next().value
      if (!oldestKey) break
      replaceableStore.delete(oldestKey)
    }

    const entry = {
      event,
      storedAt: nowMs,
      expiresAt: nowMs + presenceTtlMs
    }
    replaceableStore.set(storeKey, entry)
    if (onReplaceableStored) {
      onReplaceableStored(storeKey, entry)
    }
    return true
  }

  function hydrateReplaceableEvents (entries) {
    if (!Array.isArray(entries)) return
    const nowMs = nowFn()
    for (const item of entries) {
      if (!item || typeof item.storeKey !== 'string' || !isPlainObject(item.event)) continue
      const expiresAt = typeof item.expiresAt === 'number' ? item.expiresAt : (nowMs + presenceTtlMs)
      if (nowMs >= expiresAt) continue
      const storedAt = typeof item.storedAt === 'number' ? item.storedAt : nowMs
      if (replaceableStore.has(item.storeKey)) {
        replaceableStore.delete(item.storeKey)
      }
      while (replaceableStore.size >= maxReplaceableEvents) {
        const oldestKey = replaceableStore.keys().next().value
        if (!oldestKey) break
        replaceableStore.delete(oldestKey)
      }
      replaceableStore.set(item.storeKey, {
        event: item.event,
        storedAt,
        expiresAt
      })
    }
  }

  function queryReplaceableByFilters (filters) {
    pruneExpiredReplaceable()
    const allLive = [...replaceableStore.values()].map((entry) => entry.event)
    const collectedById = new Map()

    for (const filter of filters) {
      const matches = allLive.filter((ev) => matchFilter(filter, ev))
      matches.sort((a, b) => {
        if (b.created_at !== a.created_at) return b.created_at - a.created_at
        return a.id.localeCompare(b.id)
      })
      const limited = filter.limit !== undefined ? matches.slice(0, filter.limit) : matches
      for (const ev of limited) {
        collectedById.set(ev.id, ev)
      }
    }

    const merged = [...collectedById.values()]
    merged.sort((a, b) => {
      if (b.created_at !== a.created_at) return b.created_at - a.created_at
      return a.id.localeCompare(b.id)
    })
    return merged
  }

  function broadcastToSubscribers (event) {
    for (const [client, subs] of subscriptionsByClient.entries()) {
      for (const [subId, filters] of subs.entries()) {
        if (matchFilters(filters, event)) {
          sendArray(client, ['EVENT', subId, event])
        }
      }
    }
  }

  function attachClient (client) {
    if (!subscriptionsByClient.has(client)) {
      subscriptionsByClient.set(client, new Map())
    }
    return client
  }

  function detachClient (client) {
    subscriptionsByClient.delete(client)
  }

  function handleEventCommand (client, event) {
    if (!isPlainObject(event)) {
      sendArray(client, ['NOTICE', 'invalid: EVENT payload must be an object'])
      return
    }

    const candidateId = typeof event.id === 'string' ? event.id : ''

    if (!Array.isArray(event.tags) || event.tags.length > maxEventTags) {
      sendArray(client, ['OK', candidateId, false, `invalid: event tags exceed relay limit (${maxEventTags})`])
      return
    }

    if (typeof event.content === 'string' && event.content.length > maxContentLength) {
      sendArray(client, ['OK', candidateId, false, 'invalid: event content exceeds relay limit'])
      return
    }

    if (!verifyNostrEvent(event)) {
      sendArray(client, ['OK', candidateId, false, 'invalid: event id or BIP-340 signature verification failed'])
      return
    }

    const isEphemeral = event.kind >= 20000 && event.kind < 30000
    const isReplaceable = event.kind >= 30000 && event.kind < 40000

    if (!isEphemeral && !isReplaceable) {
      sendArray(client, ['OK', event.id, false, 'blocked: ephemeral signaling relay'])
      return
    }

    if (isReplaceable) {
      storeReplaceableEvent(event)
    }

    sendArray(client, ['OK', event.id, true, ''])
    broadcastToSubscribers(event)
  }

  function handleReqCommand (client, subId, filters) {
    if (typeof subId !== 'string' || subId.length === 0 || subId.length > 128) {
      sendArray(client, ['NOTICE', 'invalid: subscription id must be a 1..128 char string'])
      return
    }

    if (filters.length === 0 || filters.length > maxFilters) {
      sendArray(client, ['CLOSED', subId, `invalid: REQ must specify 1..${maxFilters} filters`])
      return
    }

    for (const f of filters) {
      if (!validateFilter(f)) {
        sendArray(client, ['CLOSED', subId, 'invalid: malformed filter object'])
        return
      }
    }

    attachClient(client)
    const clientSubs = subscriptionsByClient.get(client)
    if (!clientSubs.has(subId) && clientSubs.size >= maxSubscriptions) {
      sendArray(client, ['CLOSED', subId, 'rate-limited: too many active subscriptions'])
      return
    }

    clientSubs.set(subId, filters)

    const storedMatches = queryReplaceableByFilters(filters)
    for (const ev of storedMatches) {
      sendArray(client, ['EVENT', subId, ev])
    }
    sendArray(client, ['EOSE', subId])
  }

  function handleCloseCommand (client, subId) {
    if (typeof subId !== 'string') return
    const clientSubs = subscriptionsByClient.get(client)
    if (clientSubs) {
      clientSubs.delete(subId)
    }
  }

  function handleMessage (client, rawMessage) {
    attachClient(client)
    let parsed
    if (typeof rawMessage === 'string') {
      try {
        parsed = JSON.parse(rawMessage)
      } catch {
        sendArray(client, ['NOTICE', 'error: invalid JSON'])
        return
      }
    } else {
      parsed = rawMessage
    }

    if (!Array.isArray(parsed) || parsed.length < 2 || typeof parsed[0] !== 'string') {
      sendArray(client, ['NOTICE', 'invalid: NIP-01 message must be a JSON array'])
      return
    }

    const verb = parsed[0]
    switch (verb) {
      case 'EVENT':
        handleEventCommand(client, parsed[1])
        break
      case 'REQ':
        handleReqCommand(client, parsed[1], parsed.slice(2))
        break
      case 'CLOSE':
        handleCloseCommand(client, parsed[1])
        break
      default:
        sendArray(client, ['NOTICE', `unsupported: unknown command ${verb}`])
        break
    }
  }

  function getNip11Document () {
    return {
      name,
      description,
      pubkey,
      contact,
      supported_nips: [1, 11, 16, 33],
      software,
      version,
      limitation: {
        max_message_length: 65536,
        max_subscriptions: maxSubscriptions,
        max_filters: maxFilters,
        max_limit: maxReplaceableEvents,
        max_subid_length: 128,
        max_event_tags: maxEventTags,
        max_content_length: maxContentLength,
        min_pow_difficulty: 0,
        auth_required: false,
        payment_required: false,
        restricted_writes: true
      }
    }
  }

  function getStats () {
    pruneExpiredReplaceable()
    let activeSubscriptions = 0
    for (const subs of subscriptionsByClient.values()) {
      activeSubscriptions += subs.size
    }
    return {
      clients: subscriptionsByClient.size,
      subscriptions: activeSubscriptions,
      replaceableEvents: replaceableStore.size
    }
  }

  function getClientSubscriptions (client) {
    const subs = subscriptionsByClient.get(client)
    if (!subs) return {}
    const out = {}
    for (const [subId, filters] of subs.entries()) {
      out[subId] = filters
    }
    return out
  }

  function restoreClientSubscriptions (client, subsRecord) {
    attachClient(client)
    if (!isPlainObject(subsRecord)) return
    const clientSubs = subscriptionsByClient.get(client)
    for (const [subId, filters] of Object.entries(subsRecord)) {
      if (
        typeof subId === 'string' &&
        subId.length > 0 &&
        subId.length <= 128 &&
        Array.isArray(filters) &&
        filters.length > 0 &&
        filters.length <= maxFilters &&
        filters.every((f) => validateFilter(f))
      ) {
        if (clientSubs.size < maxSubscriptions || clientSubs.has(subId)) {
          clientSubs.set(subId, filters)
        }
      }
    }
  }

  return {
    attachClient,
    detachClient,
    handleMessage,
    getClientSubscriptions,
    restoreClientSubscriptions,
    hydrateReplaceableEvents,
    getNip11Document,
    getStats
  }
}
