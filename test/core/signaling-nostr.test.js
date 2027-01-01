// SPDX-License-Identifier: 0BSD

import assert from 'node:assert/strict'
import test from 'node:test'

import {
  DEFAULT_SIGNAL_NAMESPACE,
  NOSTR_PRESENCE_KIND,
  NOSTR_SIGNAL_KIND,
  NostrSignalingPool,
  PRIMARY_PROD_RELAY,
  computeReconnectBackoffMs,
  decryptRoomSignal,
  encryptRoomSignal,
  getOrCreateSessionNostrKeys,
  getRoomTopicTag,
  isBlockedCustomRelayHost,
  isDevEmbeddedRelayHost,
  isLoopbackRelayHost,
  isPrivateOrLoopbackRelayHost,
  isStaticRelaylessHost,
  resolveDefaultRelayList,
  validateCustomRelayUrl
} from '../../public/js/core/signaling-nostr.js'

class MockSocket extends EventTarget {
  static CONNECTING = 0
  static OPEN = 1
  static CLOSING = 2
  static CLOSED = 3

  constructor (url, hub) {
    super()
    this.url = url
    this.hub = hub
    this.readyState = MockSocket.CONNECTING
    this.sent = []
    this.hub.register(this)
  }

  open () {
    this.readyState = MockSocket.OPEN
    this.dispatchEvent(new Event('open'))
  }

  send (frame) {
    if (this.throwOnSend) throw new Error('send failed')
    this.sent.push(frame)
    this.hub.onClientSend(this, frame)
  }

  receiveServerFrame (frameObj) {
    const raw = typeof frameObj === 'string' ? frameObj : JSON.stringify(frameObj)
    this.dispatchEvent(new MessageEvent('message', { data: raw }))
  }

  close () {
    if (this.readyState === MockSocket.CLOSED) return
    this.readyState = MockSocket.CLOSED
    this.dispatchEvent(new Event('close'))
  }
}

class MockRelayHub {
  constructor () {
    this.sockets = []
  }

  register (sock) {
    this.sockets.push(sock)
  }

  openAll () {
    for (const s of this.sockets) {
      if (s.readyState === MockSocket.CONNECTING) s.open()
    }
  }

  onClientSend (sender, rawFrame) {
    const tuple = JSON.parse(rawFrame)
    if (tuple[0] === 'REQ' && tuple[1] === '__hc_probe') {
      if (!this.dropHealthProbe) {
        queueMicrotask(() => sender.receiveServerFrame(['EOSE', '__hc_probe']))
      }
      return
    }
    if (tuple[0] === 'EVENT') {
      const ev = tuple[1]
      for (const s of this.sockets) {
        if (s !== sender && s.url === sender.url && s.readyState === MockSocket.OPEN) {
          queueMicrotask(() => s.receiveServerFrame(['EVENT', 'sub', ev]))
        }
      }
    }
  }
}

test('core/signaling-nostr: namespace domain separation, HKDF secrets, and SSRF validation', async () => {
  assert.equal(getRoomTopicTag('#lobby'), `${DEFAULT_SIGNAL_NAMESPACE}:#lobby`)
  assert.equal(getRoomTopicTag('s1', 'drop.codin.gg'), 'drop.codin.gg:s1')
  assert.equal(getRoomTopicTag('s1', 'pair.codin.gg:'), 'pair.codin.gg:s1')

  const encDrop = await encryptRoomSignal('roomA', { hello: 'drop' }, 'drop.codin.gg', 'k_secret_1')
  assert.equal(encDrop.startsWith('v1:'), true)

  // Cannot decrypt under wrong namespace or wrong secret
  assert.equal(await decryptRoomSignal('roomA', encDrop, 'chat.codin.gg', 'k_secret_1'), null)
  assert.equal(await decryptRoomSignal('roomA', encDrop, 'drop.codin.gg', 'wrong_secret'), null)
  assert.equal(await decryptRoomSignal('roomA', 'invalid', 'drop.codin.gg', 'k_secret_1'), null)
  assert.equal(await decryptRoomSignal('roomA', 'v1:bad', 'drop.codin.gg', 'k_secret_1'), null)

  const decDrop = await decryptRoomSignal('roomA', encDrop, 'drop.codin.gg', 'k_secret_1')
  assert.deepEqual(decDrop, { hello: 'drop' })

  const keys = getOrCreateSessionNostrKeys(true, 'tty.codin.gg')
  assert.equal(keys.seckey.length, 64)
  assert.equal(keys.pubkey.length, 64)

  // Host & relay list resolution
  assert.equal(isDevEmbeddedRelayHost('localhost'), true)
  assert.equal(isDevEmbeddedRelayHost('192.168.1.25'), true)
  assert.equal(isDevEmbeddedRelayHost('preview.ai.studio'), true)
  assert.equal(isDevEmbeddedRelayHost('drop.codin.gg'), false)
  assert.equal(isDevEmbeddedRelayHost(''), false)

  assert.equal(isStaticRelaylessHost('drop.codin.gg'), true)
  assert.equal(isStaticRelaylessHost('nostr.codin.gg'), false)
  assert.equal(isStaticRelaylessHost('localhost'), false)
  assert.equal(isStaticRelaylessHost(''), false)

  const prodRelays = resolveDefaultRelayList({ origin: 'https://drop.codin.gg', hostname: 'drop.codin.gg' })
  assert.equal(prodRelays[0].url, PRIMARY_PROD_RELAY)
  assert.equal(prodRelays[0].enabled, true)

  const devRelays = resolveDefaultRelayList({ protocol: 'http:', host: 'localhost:3000', hostname: 'localhost' })
  assert.equal(devRelays[0].url, 'ws://localhost:3000/nostr')
  assert.equal(devRelays[0].isEmbedded, true)

  const explicitRelays = resolveDefaultRelayList(null, 'wss://nostr.codin.gg')
  assert.equal(explicitRelays[0].isPrimary, true)
  const explicitEmpty = resolveDefaultRelayList(null, '')
  assert.equal(explicitEmpty.some((r) => r.enabled), true)

  assert.equal(computeReconnectBackoffMs(0, 0.5), 1500)
  assert.equal(computeReconnectBackoffMs(20, 1) <= 60000, true)

  // SSRF rules
  assert.equal(isLoopbackRelayHost('127.0.0.1'), true)
  assert.equal(isLoopbackRelayHost('[::1]'), true)
  assert.equal(isLoopbackRelayHost(''), false)
  assert.equal(isPrivateOrLoopbackRelayHost('10.0.0.5'), true)
  assert.equal(isPrivateOrLoopbackRelayHost('169.254.169.254'), true)
  assert.equal(isBlockedCustomRelayHost('intranet'), true)
  assert.equal(isBlockedCustomRelayHost(''), true)

  assert.equal(
    validateCustomRelayUrl('wss://relay.damus.io', { origin: 'https://drop.codin.gg', hostname: 'drop.codin.gg' }),
    'wss://relay.damus.io'
  )
  assert.equal(
    validateCustomRelayUrl('ws://localhost:8080/nostr', { origin: 'http://localhost:3000', hostname: 'localhost' }),
    'ws://localhost:8080/nostr'
  )
  assert.throws(() => validateCustomRelayUrl(123), /must be a string/)
  assert.throws(() => validateCustomRelayUrl('https://not-ws.example'), /must start with wss/)
  assert.throws(() => validateCustomRelayUrl('wss://user:pass@relay.example.com'), /credentials/)
  assert.throws(
    () => validateCustomRelayUrl('ws://relay.example.com', { origin: 'http://localhost:3000', hostname: 'localhost' }),
    /encrypted wss/
  )
  assert.throws(
    () => validateCustomRelayUrl('wss://192.168.1.1/nostr', { origin: 'https://drop.codin.gg', hostname: 'drop.codin.gg' }),
    /blocked/
  )
})

test('core/signaling-nostr: NostrSignalingPool pub/sub, secret rooms, fallback, and health probes', async () => {
  const hub = new MockRelayHub()
  const poolA = new NostrSignalingPool({
    namespace: 'pair.codin.gg',
    primaryUrl: 'wss://nostr.codin.gg',
    wsFactory: (url) => new MockSocket(url, hub),
    healthCheckTimeoutMs: 40
  })
  const poolB = new NostrSignalingPool({
    namespace: 'pair.codin.gg',
    primaryUrl: 'wss://nostr.codin.gg',
    wsFactory: (url) => new MockSocket(url, hub),
    healthCheckTimeoutMs: 40
  })

  poolA.subscribeRoom('doc-42', 'secret-fragment')
  poolB.subscribeRoom('doc-42', 'secret-fragment')

  poolA.connect()
  poolB.connect()
  assert.equal(poolA.getAggregateState(), 'connecting')
  hub.openAll()

  assert.equal(poolA.getAggregateState(), 'connected')
  assert.equal(poolA.hasOpenRelay(), true)
  assert.equal(poolA.hasVerifiedOpenRelay(), true)

  const received = []
  poolB.addEventListener('signal', (ev) => received.push(ev.detail))

  const sentPresence = await poolA.publishRoomPresence('doc-42', 'p_alice', { type: 'announce', peerId: 'p_alice' })
  assert.equal(sentPresence, true)

  const sentOnlyReplaceable = await poolA.publishRoomPresence(
    'doc-42',
    'p_alice',
    { type: 'announce', peerId: 'p_alice' },
    { onlyReplaceable: true, targetRelayUrls: ['wss://nostr.codin.gg'] }
  )
  assert.equal(sentOnlyReplaceable, true)

  const sentUnicast = await poolA.publishRoomEphemeral(
    'doc-42',
    { type: 'offer', sdp: 'v=0' },
    poolB.pubkey
  )
  assert.equal(sentUnicast, true)

  await new Promise((resolve) => setTimeout(resolve, 25))
  assert.equal(received.length >= 2, true)
  assert.equal(received.some((r) => r.kind === NOSTR_PRESENCE_KIND), true)
  assert.equal(received.some((r) => r.kind === NOSTR_SIGNAL_KIND && r.payload.type === 'offer'), true)

  // Health check probe succeeds via EOSE
  let healthyCount = 0
  poolA.addEventListener('relay-healthy', () => { healthyCount += 1 })
  poolA.forceHealthCheckAndReconnect('wifi-to-5g')
  assert.equal(poolA.hasVerifiedOpenRelay(), false)
  await new Promise((resolve) => setTimeout(resolve, 20))
  assert.equal(healthyCount, 1)
  assert.equal(poolA.hasVerifiedOpenRelay(), true)

  // Health check timeout triggers automatic stale socket reconnect
  hub.dropHealthProbe = true
  poolA.forceHealthCheckAndReconnect('stale-5g')
  await new Promise((resolve) => setTimeout(resolve, 65))
  hub.dropHealthProbe = false
  hub.openAll()
  assert.equal(poolA.getAggregateState(), 'connected')

  // NOTICE, OK false, malformed frame handling, custom relay add/toggle, key rotation, unsubscribe
  const sockA = [...poolA.relays.values()][0].ws
  sockA.receiveServerFrame('not-json')
  sockA.receiveServerFrame(['NOTICE', 'rate limit info'])
  sockA.receiveServerFrame(['OK', 'id1', false, 'blocked'])

  const customUrl = poolA.addCustomRelay('wss://relay.damus.io')
  assert.equal(customUrl, 'wss://relay.damus.io')
  assert.equal(poolA.addCustomRelay('wss://relay.damus.io'), 'wss://relay.damus.io')
  poolA.setRelayEnabled('wss://relay.damus.io', false)
  assert.equal(poolA.getRelaySnapshots().find((r) => r.url === 'wss://relay.damus.io').state, 'disabled')

  const rotated = poolA.rotateSessionKeys()
  assert.equal(rotated.pubkey, poolA.pubkey)

  poolA.setRoomSecret('doc-42', '')
  poolA.unsubscribeRoom('doc-42')

  // Auto-fallback when primary fails on initial boot
  const failPool = new NostrSignalingPool({
    namespace: 'drop.codin.gg',
    primaryUrl: 'wss://nostr.codin.gg',
    wsFactory: (url) => new MockSocket(url, hub)
  })
  failPool.connect()
  const primarySock = failPool.relays.get('wss://nostr.codin.gg').ws
  primarySock.close()
  assert.equal(failPool.autoFallbackTriggered, true)

  failPool.destroy()
  poolA.destroy()
  poolB.destroy()
})

function saveGlobalProp (name) {
  return Object.getOwnPropertyDescriptor(globalThis, name)
}

function setGlobalProp (name, value) {
  Object.defineProperty(globalThis, name, {
    value,
    configurable: true,
    writable: true
  })
}

function restoreGlobalProp (name, desc) {
  if (desc) {
    Object.defineProperty(globalThis, name, desc)
  } else {
    delete globalThis[name]
  }
}

test('core/signaling-nostr: Node 25+ experimental Web Storage getters are never triggered in headless mode', async (t) => {
  const prevWinDesc = saveGlobalProp('window')
  const prevDocDesc = saveGlobalProp('document')
  const prevLocalDesc = saveGlobalProp('localStorage')
  const prevSessionDesc = saveGlobalProp('sessionStorage')

  delete globalThis.window
  delete globalThis.document

  let localGetterCalls = 0
  const sharedNodeSessionMap = new Map()
  const sharedNodeSessionStorage = {
    getItem: (k) => (sharedNodeSessionMap.has(k) ? sharedNodeSessionMap.get(k) : null),
    setItem: (k, v) => sharedNodeSessionMap.set(k, String(v))
  }

  // Exact Node 25+ shape: configurable getter-only accessors (set: undefined)
  Object.defineProperty(globalThis, 'localStorage', {
    get () {
      localGetterCalls += 1
      return undefined
    },
    configurable: true
  })
  Object.defineProperty(globalThis, 'sessionStorage', {
    get () {
      return sharedNodeSessionStorage
    },
    configurable: true
  })

  t.after(() => {
    restoreGlobalProp('window', prevWinDesc)
    restoreGlobalProp('document', prevDocDesc)
    restoreGlobalProp('localStorage', prevLocalDesc)
    restoreGlobalProp('sessionStorage', prevSessionDesc)
  })

  const hub = new MockRelayHub()
  const poolA = new NostrSignalingPool({
    namespace: 'pair.codin.gg',
    primaryUrl: PRIMARY_PROD_RELAY,
    wsFactory: (url) => new MockSocket(url, hub)
  })
  const poolB = new NostrSignalingPool({
    namespace: 'pair.codin.gg',
    primaryUrl: PRIMARY_PROD_RELAY,
    wsFactory: (url) => new MockSocket(url, hub)
  })

  assert.equal(localGetterCalls, 0)
  assert.equal(sharedNodeSessionMap.size, 0)
  assert.notEqual(poolA.pubkey, poolB.pubkey)

  poolA.subscribeRoom('doc-node25', 'sec')
  poolB.subscribeRoom('doc-node25', 'sec')
  poolA.connect()
  poolB.connect()
  hub.openAll()

  const received = []
  poolB.addEventListener('signal', (ev) => received.push(ev.detail))
  await poolA.publishRoomEphemeral('doc-node25', { type: 'offer', sdp: 'v=0' }, poolB.pubkey)
  await new Promise((resolve) => setTimeout(resolve, 20))

  assert.equal(received.length, 1)
  assert.equal(localGetterCalls, 0)

  poolA.destroy()
  poolB.destroy()
})

test('core/signaling-nostr: browser storage, offline/5G/visibility hooks, and frame guardrails', async (t) => {
  const prevWinDesc = saveGlobalProp('window')
  const prevDocDesc = saveGlobalProp('document')
  const prevNavDesc = saveGlobalProp('navigator')
  const prevLocalDesc = saveGlobalProp('localStorage')
  const prevSessionDesc = saveGlobalProp('sessionStorage')

  const makeStorage = () => {
    const map = new Map()
    return {
      getItem: (k) => (map.has(k) ? map.get(k) : null),
      setItem: (k, v) => map.set(k, String(v)),
      clear: () => map.clear()
    }
  }

  const mockLocal = makeStorage()
  const mockSession = makeStorage()
  const mockWin = Object.assign(new EventTarget(), {
    location: { origin: 'https://drop.codin.gg', protocol: 'https:', hostname: 'drop.codin.gg', host: 'drop.codin.gg' },
    localStorage: mockLocal,
    sessionStorage: mockSession
  })
  const mockDoc = Object.assign(new EventTarget(), { hidden: false })
  const mockNetConn = new EventTarget()
  const mockNav = { onLine: true, connection: mockNetConn }

  setGlobalProp('localStorage', mockLocal)
  setGlobalProp('sessionStorage', mockSession)
  setGlobalProp('window', mockWin)
  setGlobalProp('document', mockDoc)
  setGlobalProp('navigator', mockNav)

  t.after(() => {
    restoreGlobalProp('window', prevWinDesc)
    restoreGlobalProp('document', prevDocDesc)
    restoreGlobalProp('navigator', prevNavDesc)
    restoreGlobalProp('localStorage', prevLocalDesc)
    restoreGlobalProp('sessionStorage', prevSessionDesc)
  })

  // Session storage persistence
  const k1 = getOrCreateSessionNostrKeys(false, 'drop.codin.gg')
  const k2 = getOrCreateSessionNostrKeys(false, 'drop.codin.gg')
  assert.equal(k1.seckey, k2.seckey)

  // Pre-seed localStorage relay prefs (including valid custom & blocked legacy /nostr static URL)
  mockLocal.setItem('drop.codin.gg:relays:v3', JSON.stringify({
    'wss://nos.lol': true,
    custom: [
      { url: 'wss://relay.damus.io', enabled: true },
      { url: 'wss://drop.codin.gg/nostr', enabled: true }, // legacy static /nostr ignored
      { url: 'wss://192.168.1.1/nostr', enabled: true } // SSRF blocked ignored
    ]
  }))

  const hub = new MockRelayHub()
  let failNextConnect = false
  const pool = new NostrSignalingPool({
    namespace: 'drop.codin.gg',
    wsFactory: (url) => {
      if (failNextConnect) throw new Error('ws ctor failed')
      return new MockSocket(url, hub)
    }
  })

  assert.equal(pool.relays.has('wss://relay.damus.io'), true)
  assert.equal(pool.relays.has('wss://drop.codin.gg/nostr'), false)

  // Offline before connect pauses reconnects
  mockNav.onLine = false
  pool.connect()
  assert.equal(pool.getAggregateState(), 'disconnected')

  // Come online -> connects and probes
  mockNav.onLine = true
  mockWin.dispatchEvent(new Event('online'))
  hub.openAll()
  assert.equal(pool.getAggregateState(), 'connected')

  // wsFactory throw schedules reconnect timer, then offline pauses timer, visibilitychange resumes
  failNextConnect = true
  pool.addCustomRelay('wss://relay.snort.social')
  failNextConnect = false
  mockWin.dispatchEvent(new Event('offline'))
  mockDoc.hidden = true
  mockDoc.dispatchEvent(new Event('visibilitychange'))
  mockDoc.hidden = false
  mockDoc.dispatchEvent(new Event('visibilitychange'))
  hub.openAll()
  assert.equal(pool.relays.get('wss://relay.snort.social').state, 'connected')

  // 5G navigator.connection change while online and while offline
  mockNetConn.dispatchEvent(new Event('change'))
  await new Promise((resolve) => setTimeout(resolve, 15))

  // Health probe send failure recovers cleanly
  const primarySock = pool.relays.get(PRIMARY_PROD_RELAY).ws
  primarySock.throwOnSend = true
  pool.forceHealthCheckAndReconnect('broken-pipe')
  hub.openAll()

  // Frame rejection guardrails: non-string, self-event, wrong p-tag, wrong t-prefix, unsubscribed room, bad sig, bad ciphertext
  pool.subscribeRoom('r1')
  const liveSock = pool.relays.get(PRIMARY_PROD_RELAY).ws
  liveSock.dispatchEvent(new MessageEvent('message', { data: 12345 }))
  liveSock.receiveServerFrame(['CLOSED', '__hc_probe', 'done'])

  const selfEv = await pool.signEventFn({
    kind: NOSTR_SIGNAL_KIND,
    tags: [['t', 'drop.codin.gg:r1']],
    content: 'v1:aa:bb'
  }, pool.seckey)
  liveSock.receiveServerFrame(['EVENT', 'sub', selfEv])

  const otherKeys = getOrCreateSessionNostrKeys(true, 'other.ns')
  const wrongPTag = await pool.signEventFn({
    kind: NOSTR_SIGNAL_KIND,
    tags: [['t', 'drop.codin.gg:r1'], ['p', '00'.repeat(32)]],
    content: 'v1:aa:bb'
  }, otherKeys.seckey)
  liveSock.receiveServerFrame(['EVENT', 'sub', wrongPTag])

  const wrongPrefix = await pool.signEventFn({
    kind: NOSTR_SIGNAL_KIND,
    tags: [['t', 'chat.codin.gg:r1']],
    content: 'v1:aa:bb'
  }, otherKeys.seckey)
  liveSock.receiveServerFrame(['EVENT', 'sub', wrongPrefix])

  const unsubRoom = await pool.signEventFn({
    kind: NOSTR_SIGNAL_KIND,
    tags: [['t', 'drop.codin.gg:unsubscribed']],
    content: 'v1:aa:bb'
  }, otherKeys.seckey)
  liveSock.receiveServerFrame(['EVENT', 'sub', unsubRoom])

  const invalidSigEv = { ...wrongPrefix, id: '11'.repeat(32), tags: [['t', 'drop.codin.gg:r1']] }
  liveSock.receiveServerFrame(['EVENT', 'sub', invalidSigEv])

  const badCipherEv = await pool.signEventFn({
    kind: NOSTR_SIGNAL_KIND,
    tags: [['t', 'drop.codin.gg:r1']],
    content: 'v1:bad:cipher'
  }, otherKeys.seckey)
  liveSock.receiveServerFrame(['EVENT', 'sub', badCipherEv])

  await new Promise((resolve) => setTimeout(resolve, 15))

  // Empty namespace fallback, malformed URL port, and disconnected hasOpenRelay
  assert.equal(getRoomTopicTag('r', ''), `${DEFAULT_SIGNAL_NAMESPACE}:r`)
  assert.throws(() => validateCustomRelayUrl('wss://relay.example.com:99999'), /Invalid relay WebSocket URL/)

  // Hidden tab during connection-change and forceHealthCheckAndReconnect pauses reconnects
  mockDoc.hidden = true
  mockNetConn.dispatchEvent(new Event('change'))
  pool.forceHealthCheckAndReconnect('while-hidden')
  mockDoc.hidden = false

  // Reconnect timer cleared by forceHealthCheckAndReconnect & setRelayEnabled
  failNextConnect = true
  pool.addCustomRelay('wss://relay.nostr.band')
  failNextConnect = false
  assert.equal(Boolean(pool.relays.get('wss://relay.nostr.band').reconnectTimer), true)
  pool.forceHealthCheckAndReconnect('clear-timer')
  hub.openAll()

  failNextConnect = true
  pool.addCustomRelay('wss://purplepag.es')
  failNextConnect = false
  pool.setRelayEnabled('wss://purplepag.es', true)
  pool.setRelayEnabled('wss://unknown.invalid', false)
  assert.equal(pool.addCustomRelay(null), null)
  pool.setRoomSecret('', 'ignored')

  // Broadcast swallows mid-send socket error cleanly
  for (const r of pool.relays.values()) {
    if (r.ws) r.ws.throwOnSend = true
  }
  assert.equal(await pool.publishRoomEphemeral('r1', { ping: 1 }), false)

  // Storage throwing / malformed JSON in loadRelayPrefs handled gracefully
  const badLocal = {
    getItem () { return '{malformed-json' },
    setItem () { throw new Error('quota') }
  }
  mockWin.localStorage = badLocal
  setGlobalProp('localStorage', badLocal)
  const badJsonPool = new NostrSignalingPool({ wsFactory: (url) => new MockSocket(url, hub) })
  badJsonPool.connect()
  hub.openAll()
  mockNav.onLine = false
  badJsonPool.relays.get(PRIMARY_PROD_RELAY).ws.close() // hits #scheduleRelayReconnect while paused
  mockNav.onLine = true
  badJsonPool.destroy()

  const badSession = {
    getItem () { throw new Error('denied') },
    setItem () { throw new Error('denied') }
  }
  mockWin.sessionStorage = badSession
  setGlobalProp('sessionStorage', badSession)
  const fallbackKeys = getOrCreateSessionNostrKeys(false, 'drop.codin.gg')
  assert.equal(fallbackKeys.pubkey.length, 64)

  // Safari/iframe SecurityError when accessing window.sessionStorage getter itself
  Object.defineProperty(mockWin, 'sessionStorage', {
    get () { throw new Error('SecurityError') },
    configurable: true
  })
  assert.equal(getOrCreateSessionNostrKeys(false, 'drop.codin.gg').pubkey.length, 64)

  const hub2 = new MockRelayHub()
  const offlinePool = new NostrSignalingPool({
    namespace: 'drop.codin.gg',
    nostrKeys: fallbackKeys,
    baseReconnectMs: 15,
    relays: [{ url: PRIMARY_PROD_RELAY, enabled: true, isPrimary: true }],
    signEventFn: async (t) => pool.signEventFn(t, fallbackKeys.seckey),
    verifyEventFn: async () => true,
    wsFactory: (url) => new MockSocket(url, hub2)
  })
  assert.equal(offlinePool.hasOpenRelay(), false)
  offlinePool.subscribeRoom('r1')
  offlinePool.subscribeRoom('r1') // duplicate subscribe no-op
  offlinePool.unsubscribeRoom('never-subscribed')
  offlinePool.connect()
  offlinePool.connect() // already connecting guard
  hub2.openAll()

  // Trigger close + fast reconnect timer callback
  offlinePool.relays.get(PRIMARY_PROD_RELAY).ws.dispatchEvent(new Event('error'))
  offlinePool.relays.get(PRIMARY_PROD_RELAY).ws.close()
  await new Promise((resolve) => setTimeout(resolve, 25))
  hub2.openAll()
  assert.equal(offlinePool.hasOpenRelay(), true)

  // EOSE on __hc_probe when CLOSE send throws
  const eoseSock = offlinePool.relays.get(PRIMARY_PROD_RELAY).ws
  eoseSock.throwOnSend = true
  eoseSock.receiveServerFrame(['EOSE', '__hc_probe'])
  eoseSock.throwOnSend = false

  // Short IV/CT rejection & null secret coercion + host classification variants
  assert.equal(await decryptRoomSignal('r1', 'v1:AAAA:BBBB', 'drop.codin.gg', null), null)
  assert.equal(resolveDefaultRelayList({ protocol: 'https:', host: 'localhost:8443', hostname: 'localhost' })[0].url, 'wss://localhost:8443/nostr')
  assert.equal(resolveDefaultRelayList().length >= 3, true)
  assert.equal(computeReconnectBackoffMs('nan', 0.5), 1500)
  assert.equal(isDevEmbeddedRelayHost('box.local.'), true)
  assert.equal(isDevEmbeddedRelayHost('svc.run.app'), true)
  assert.equal(isDevEmbeddedRelayHost('x.usercontent.goog'), true)
  assert.equal(isDevEmbeddedRelayHost('   '), false)
  assert.equal(isStaticRelaylessHost('   '), false)
  assert.throws(
    () => validateCustomRelayUrl('ws://127.0.0.1:7777', { origin: 'https://drop.codin.gg', protocol: 'https:', hostname: 'drop.codin.gg' }),
    /encrypted wss/
  )

  // Event edge frames & non-object decrypted JSON & seenEventIds LRU eviction (>4096)
  for (let i = 0; i < 4096; i++) {
    offlinePool.seenEventIds.add(`ev_${i}`)
  }
  const offSock = offlinePool.relays.get(PRIMARY_PROD_RELAY).ws
  offSock.receiveServerFrame('42')
  offSock.receiveServerFrame(['NOTICE'])
  offSock.receiveServerFrame(['OK', 'id', false])
  offSock.receiveServerFrame(['EVENT', 'sub', {}])
  offSock.receiveServerFrame(['EVENT', 'sub', { id: 'ev_no_tags', pubkey: '11'.repeat(32) }])
  const nonObjCipher = await encryptRoomSignal('r1', 'primitive-string', 'drop.codin.gg')
  const nonObjEv = await pool.signEventFn({
    kind: NOSTR_SIGNAL_KIND,
    tags: [['t', 'drop.codin.gg:r1']],
    content: nonObjCipher
  }, otherKeys.seckey)
  offSock.receiveServerFrame(['EVENT', 'sub', nonObjEv])
  await new Promise((resolve) => setTimeout(resolve, 15))
  assert.equal(offlinePool.seenEventIds.has('ev_0'), false)

  offlinePool.setRelayEnabled(PRIMARY_PROD_RELAY, false)
  offlinePool.destroy()
  offlinePool.connect() // destroyed no-op

  // Non-object JSON in localStorage + headless non-DOM environment without global WebSocket
  const nullLocal = {
    getItem () { return 'null' },
    setItem () {}
  }
  mockWin.localStorage = nullLocal
  setGlobalProp('localStorage', nullLocal)
  const loadedNullPool = new NostrSignalingPool({ wsFactory: (url) => new MockSocket(url, hub2) })
  loadedNullPool.destroy()

  const prevWsDesc = saveGlobalProp('WebSocket')
  delete globalThis.WebSocket
  delete globalThis.window
  delete globalThis.document
  delete globalThis.navigator
  delete globalThis.localStorage
  delete globalThis.sessionStorage
  try {
    const noWsPool = new NostrSignalingPool()
    noWsPool.setRelayEnabled(PRIMARY_PROD_RELAY, true)
    noWsPool.connect()
    noWsPool.destroy()
  } finally {
    restoreGlobalProp('WebSocket', prevWsDesc)
  }

  pool.destroy()
})
