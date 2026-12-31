import assert from 'node:assert/strict'
import crypto from 'node:crypto'
import net from 'node:net'
import { describe, it } from 'node:test'

import nostrWorker, { NostrRelayDurableObject } from '../cloudflare/nostr-worker.js'
import { createNostrRelay } from '../lib/nostr.js'
import {
  clearRoomEnvelopes,
  loadRoomEnvelopes,
  saveRoomEnvelope
} from '../public/js/history.js'
import {
  loadOrCreateIdentity,
  signDtlsProof,
  signEnvelope,
  verifyDtlsProof,
  verifyEnvelope
} from '../public/js/mesh.js'
import {
  finalizeNostrEvent,
  generateSecretKey,
  getPublicKey,
  schnorrSign,
  schnorrVerify,
  verifyNostrEvent
} from '../public/js/schnorr.js'
import {
  FALLBACK_RELAYS,
  NOSTR_PRESENCE_KIND,
  NOSTR_SIGNAL_KIND,
  decryptRoomSignal,
  encryptRoomSignal,
  getRoomTopicTag,
  isStaticRelaylessHost,
  resolveDefaultRelayList
} from '../public/js/signaling-nostr.js'
import {
  hashArrayBufferSha256Async,
  signNostrEventAsync,
  verifyNostrEventAsync
} from '../public/js/worker-client.js'
import {
  OPCODES,
  computeAcceptKey,
  createSignalingServer,
  decodeFrames,
  encodeFrame
} from '../server.js'

function createMockClient () {
  const sent = []
  return {
    sent,
    send (jsonStr) {
      sent.push(JSON.parse(jsonStr))
    },
    drain () {
      const copy = [...sent]
      sent.length = 0
      return copy
    }
  }
}

function connectNostrWsClient (port, wsPath = '/nostr') {
  return new Promise((resolve, reject) => {
    const key = crypto.randomBytes(16).toString('base64')
    const expectedAccept = computeAcceptKey(key)
    const socket = net.createConnection({ port, host: '127.0.0.1' })

    let handshakeDone = false
    let rxBuffer = Buffer.alloc(0)
    const queue = []
    const waiters = []

    function enqueue (tuple) {
      if (waiters.length > 0) {
        waiters.shift()(tuple)
      } else {
        queue.push(tuple)
      }
    }

    socket.on('connect', () => {
      socket.write([
        `GET ${wsPath} HTTP/1.1`,
        `Host: 127.0.0.1:${port}`,
        'Upgrade: websocket',
        'Connection: Upgrade',
        `Sec-WebSocket-Key: ${key}`,
        'Sec-WebSocket-Version: 13',
        '\r\n'
      ].join('\r\n'))
    })

    socket.on('data', (chunk) => {
      rxBuffer = Buffer.concat([rxBuffer, chunk])
      if (!handshakeDone) {
        const end = rxBuffer.indexOf('\r\n\r\n')
        if (end === -1) return
        const headers = rxBuffer.subarray(0, end).toString('utf8')
        rxBuffer = rxBuffer.subarray(end + 4)
        if (!headers.includes('101 Switching Protocols') || !headers.includes(expectedAccept)) {
          reject(new Error(`Handshake failed: ${headers}`))
          socket.destroy()
          return
        }
        handshakeDone = true
        resolve(client)
      }
      if (rxBuffer.length > 0) {
        const { frames, remaining } = decodeFrames(rxBuffer)
        rxBuffer = remaining
        for (const f of frames) {
          if (f.opcode === OPCODES.TEXT) {
            enqueue(JSON.parse(f.payload.toString('utf8')))
          }
        }
      }
    })

    socket.on('error', (err) => {
      if (!handshakeDone) reject(err)
    })

    const client = {
      send (tuple) {
        socket.write(encodeFrame(JSON.stringify(tuple), OPCODES.TEXT, { mask: true }))
      },
      async waitFor (predicate, timeoutMs = 3000) {
        for (let i = 0; i < queue.length; i++) {
          if (predicate(queue[i])) {
            const [hit] = queue.splice(i, 1)
            return hit
          }
        }
        return new Promise((resolveTuple, rejectTuple) => {
          const timer = setTimeout(() => {
            rejectTuple(new Error('Timed out waiting for NIP-01 tuple'))
          }, timeoutMs)

          function checkNext (tuple) {
            if (predicate(tuple)) {
              clearTimeout(timer)
              resolveTuple(tuple)
            } else {
              queue.push(tuple)
              waiters.push(checkNext)
            }
          }
          waiters.push(checkNext)
        })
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

describe('Pure JS BigInt secp256k1 + BIP-340 Schnorr & NIP-01 Event IDs', () => {
  it('matches official BIP-340 test vectors 0, 1, and 2', () => {
    const vectors = [
      {
        seckey: '0000000000000000000000000000000000000000000000000000000000000003',
        pubkey: 'f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9',
        auxRand: '0000000000000000000000000000000000000000000000000000000000000000',
        msg: '0000000000000000000000000000000000000000000000000000000000000000',
        sig: 'e907831f80848d1069a5371b402410364bdf1c5f8307b0084c55f1ce2dca821525f66a4a85ea8b71e482a74f382d2ce5ebeee8fdb2172f477df4900d310536c0'
      },
      {
        seckey: 'b7e151628aed2a6abf7158809cf4f3c762e7160f38b4da56a784d9045190cfef',
        pubkey: 'dff1d77f2a671c5f36183726db2341be58feae1da2deced843240f7b502ba659',
        auxRand: '0000000000000000000000000000000000000000000000000000000000000001',
        msg: '243f6a8885a308d313198a2e03707344a4093822299f31d0082efa98ec4e6c89',
        sig: '6896bd60eeae296db48a229ff71dfe071bde413e6d43f917dc8dcf8c78de33418906d11ac976abccb20b091292bff4ea897efcb639ea871cfa95f6de339e4b0a'
      },
      {
        seckey: 'c90fdaa22168c234c4c6628b80dc1cd129024e088a67cc74020bbea63b14e5c9',
        pubkey: 'dd308afec5777e13121fa72b9cc1b7cc0139715309b086c960e18fd969774eb8',
        auxRand: 'c87aa53824b4d7ae2eb035a2b5bbbccc080e76cdc6d1692c4b0b62d798e6d906',
        msg: '7e2d58d8b3bcdf1abadec7829054f90dda9805aab56c77333024b9d0a508b75c',
        sig: '5831aaeed7b44bb74e5eab94ba9d4294c49bcf2a60728d8b4c200f50dd313c1bab745879a5ad954a72c45a91c3a51d3c7adea98d82f8481e0e1e03674a6f3fb7'
      }
    ]

    for (const vec of vectors) {
      assert.equal(getPublicKey(vec.seckey), vec.pubkey)
      const computedSig = schnorrSign(vec.msg, vec.seckey, vec.auxRand)
      assert.equal(computedSig, vec.sig)
      assert.equal(schnorrVerify(computedSig, vec.msg, vec.pubkey), true)

      const flippedSig = (computedSig[0] === 'a' ? 'b' : 'a') + computedSig.slice(1)
      assert.equal(schnorrVerify(flippedSig, vec.msg, vec.pubkey), false)
    }
  })

  it('signs and verifies NIP-01 events and worker bridge fallbacks', async () => {
    const sk = generateSecretKey()
    const pk = getPublicKey(sk)
    assert.equal(pk.length, 64)

    const ev = await signNostrEventAsync({
      kind: NOSTR_SIGNAL_KIND,
      created_at: 1767190000,
      tags: [['t', 'chat.codin.gg:#lobby']],
      content: 'encrypted-test'
    }, sk)

    assert.equal(ev.pubkey, pk)
    assert.equal(await verifyNostrEventAsync(ev), true)
    assert.equal(verifyNostrEvent({ ...ev, content: 'tampered' }), false)

    const sampleBytes = new TextEncoder().encode('webrtc-sctp-16kib-chunk').buffer
    const hashed = await hashArrayBufferSha256Async(sampleBytes)
    const expectedHex = crypto.createHash('sha256').update('webrtc-sctp-16kib-chunk').digest('hex')
    assert.equal(hashed.sha256, expectedHex)
  })
})

describe('Runtime-agnostic lib/nostr.js NIP-01 / NIP-11 relay engine', () => {
  it('handles REQ/EVENT/EOSE/OK/CLOSE, filter matching, replaceable TTL, and blocks kind:1 spam', () => {
    let clockMs = 1767190000 * 1000
    const relay = createNostrRelay({
      name: 'nostr.codin.gg',
      presenceTtlMs: 60000,
      nowFn: () => clockMs
    })

    const nip11 = relay.getNip11Document()
    assert.equal(nip11.name, 'nostr.codin.gg')
    assert.deepEqual(nip11.supported_nips, [1, 11, 16, 33])

    const aliceSk = generateSecretKey()
    const bobSk = generateSecretKey()
    const bobPk = getPublicKey(bobSk)

    const clientA = createMockClient()
    const clientB = createMockClient()

    // Reject kind: 1 text notes on ephemeral signaling relay
    const note1 = finalizeNostrEvent({
      kind: 1,
      created_at: 1767190000,
      tags: [],
      content: 'hello world note'
    }, aliceSk)
    relay.handleMessage(clientA, JSON.stringify(['EVENT', note1]))
    const noteRes = clientA.drain()
    assert.equal(noteRes.length, 1)
    assert.deepEqual(noteRes[0], ['OK', note1.id, false, 'blocked: ephemeral signaling relay'])

    // Store parameterized replaceable presence kind: 30242 before Client B subscribes
    const presOld = finalizeNostrEvent({
      kind: NOSTR_PRESENCE_KIND,
      created_at: 1767190010,
      tags: [['d', 'p_alice:#webrtc'], ['t', 'chat.codin.gg:#webrtc']],
      content: 'v1-old'
    }, aliceSk)
    const presNew = finalizeNostrEvent({
      kind: NOSTR_PRESENCE_KIND,
      created_at: 1767190020,
      tags: [['d', 'p_alice:#webrtc'], ['t', 'chat.codin.gg:#webrtc']],
      content: 'v1-new'
    }, aliceSk)

    relay.handleMessage(clientA, JSON.stringify(['EVENT', presOld]))
    relay.handleMessage(clientA, JSON.stringify(['EVENT', presNew]))
    clientA.drain()

    // Client B subscribes to #webrtc -> receives replaced presNew followed by EOSE
    relay.handleMessage(clientB, JSON.stringify([
      'REQ',
      'sub-webrtc',
      {
        kinds: [NOSTR_SIGNAL_KIND, NOSTR_PRESENCE_KIND],
        '#t': ['chat.codin.gg:#webrtc'],
        since: 1767190000,
        limit: 10
      }
    ]))

    const initialBatch = clientB.drain()
    assert.equal(initialBatch.length, 2)
    assert.deepEqual(initialBatch[0], ['EVENT', 'sub-webrtc', presNew])
    assert.deepEqual(initialBatch[1], ['EOSE', 'sub-webrtc'])

    // Ephemeral kind: 24242 routed live to matching subscriber, but NOT stored for later REQ
    const ephOffer = finalizeNostrEvent({
      kind: NOSTR_SIGNAL_KIND,
      created_at: 1767190025,
      tags: [['t', 'chat.codin.gg:#webrtc'], ['p', bobPk]],
      content: 'ephemeral-offer'
    }, aliceSk)
    relay.handleMessage(clientA, JSON.stringify(['EVENT', ephOffer]))

    const aAck = clientA.drain()
    assert.deepEqual(aAck[0], ['OK', ephOffer.id, true, ''])

    const bLive = clientB.drain()
    assert.equal(bLive.length, 1)
    assert.deepEqual(bLive[0], ['EVENT', 'sub-webrtc', ephOffer])

    // Filter by #p and CLOSE subscription
    relay.handleMessage(clientB, JSON.stringify(['CLOSE', 'sub-webrtc']))
    const ephAfterClose = finalizeNostrEvent({
      kind: NOSTR_SIGNAL_KIND,
      created_at: 1767190030,
      tags: [['t', 'chat.codin.gg:#webrtc']],
      content: 'after-close'
    }, aliceSk)
    relay.handleMessage(clientA, JSON.stringify(['EVENT', ephAfterClose]))
    assert.equal(clientB.drain().length, 0)

    // Advance clock past presence TTL -> replaceable presence expires from memory
    clockMs += 65000
    const clientC = createMockClient()
    relay.handleMessage(clientC, JSON.stringify([
      'REQ',
      'sub-late',
      { kinds: [NOSTR_PRESENCE_KIND], '#t': ['chat.codin.gg:#webrtc'] }
    ]))
    assert.deepEqual(clientC.drain(), [['EOSE', 'sub-late']])
  })
})

describe('End-to-end encrypted NIP-01 Nostr WebRTC signaling & gossip ring-buffer', () => {
  it('exchanges HKDF/AES-256-GCM encrypted kind:24242 SDP offer/answer frames over server.js /nostr', async () => {
    const server = createSignalingServer({ heartbeatMs: 0 })
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve))
    const { port } = server.address()

    const aliceNostrSk = generateSecretKey()
    const aliceNostrPk = getPublicKey(aliceNostrSk)
    const bobNostrSk = generateSecretKey()
    const bobNostrPk = getPublicKey(bobNostrSk)

    const aliceIdentity = await loadOrCreateIdentity()
    const bobIdentity = await loadOrCreateIdentity()

    let wsAlice
    let wsBob
    try {
      wsAlice = await connectNostrWsClient(port, '/nostr')
      wsBob = await connectNostrWsClient(port, '/nostr')

      const room = '#webrtc'
      const topic = getRoomTopicTag(room)

      wsAlice.send(['REQ', 'sig:#webrtc', { kinds: [NOSTR_SIGNAL_KIND], '#t': [topic] }])
      wsBob.send(['REQ', 'sig:#webrtc', { kinds: [NOSTR_SIGNAL_KIND], '#t': [topic] }])

      await Promise.all([
        wsAlice.waitFor((t) => t[0] === 'EOSE' && t[1] === 'sig:#webrtc'),
        wsBob.waitFor((t) => t[0] === 'EOSE' && t[1] === 'sig:#webrtc')
      ])

      // Alice encrypts and publishes an SDP offer + Ed25519 DTLS proof to Bob over kind: 24242
      const aliceFp = 'sha-256 aa:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff'
      const aliceSdp = `v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\na=fingerprint:${aliceFp}\r\n`
      const aliceDtlsProof = await signDtlsProof(aliceIdentity, {
        from: 'p_alice_01',
        to: 'p_bob_02',
        room,
        dtlsFingerprint: aliceFp
      })

      const offerCiphertext = await encryptRoomSignal(room, {
        type: 'offer',
        room,
        from: 'p_alice_01',
        to: 'p_bob_02',
        pubkey: aliceIdentity.pubkey,
        data: { type: 'offer', sdp: aliceSdp },
        dtlsProof: aliceDtlsProof
      })

      // Different room key cannot decrypt #webrtc signaling payload
      assert.equal(await decryptRoomSignal('#lobby', offerCiphertext), null)

      const offerEvent = finalizeNostrEvent({
        kind: NOSTR_SIGNAL_KIND,
        tags: [['t', topic], ['p', bobNostrPk]],
        content: offerCiphertext
      }, aliceNostrSk)

      wsAlice.send(['EVENT', offerEvent])
      const okOffer = await wsAlice.waitFor((t) => t[0] === 'OK' && t[1] === offerEvent.id)
      assert.equal(okOffer[2], true)

      const rxOfferTuple = await wsBob.waitFor((t) => t[0] === 'EVENT' && t[2]?.id === offerEvent.id)
      const decryptedOffer = await decryptRoomSignal(room, rxOfferTuple[2].content)
      assert.equal(decryptedOffer.type, 'offer')
      assert.equal(decryptedOffer.from, 'p_alice_01')

      const bobVerifyAliceDtls = await verifyDtlsProof(decryptedOffer.dtlsProof, {
        expectedFrom: 'p_alice_01',
        expectedTo: 'p_bob_02',
        expectedRoom: room,
        remoteSdp: decryptedOffer.data.sdp,
        expectedPubkey: decryptedOffer.pubkey
      })
      assert.equal(bobVerifyAliceDtls.valid, true)

      // Bob replies with encrypted SDP answer + DTLS proof to Alice
      const bobFp = 'sha-256 bb:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff'
      const bobSdp = `v=0\r\no=- 2 2 IN IP4 127.0.0.1\r\na=fingerprint:${bobFp}\r\n`
      const bobDtlsProof = await signDtlsProof(bobIdentity, {
        from: 'p_bob_02',
        to: 'p_alice_01',
        room,
        dtlsFingerprint: bobFp
      })

      const answerCiphertext = await encryptRoomSignal(room, {
        type: 'answer',
        room,
        from: 'p_bob_02',
        to: 'p_alice_01',
        pubkey: bobIdentity.pubkey,
        data: { type: 'answer', sdp: bobSdp },
        dtlsProof: bobDtlsProof
      })

      const answerEvent = finalizeNostrEvent({
        kind: NOSTR_SIGNAL_KIND,
        tags: [['t', topic], ['p', aliceNostrPk]],
        content: answerCiphertext
      }, bobNostrSk)

      wsBob.send(['EVENT', answerEvent])
      const rxAnswerTuple = await wsAlice.waitFor((t) => t[0] === 'EVENT' && t[2]?.id === answerEvent.id)
      const decryptedAnswer = await decryptRoomSignal(room, rxAnswerTuple[2].content)
      assert.equal(decryptedAnswer.type, 'answer')
      assert.equal(decryptedAnswer.from, 'p_bob_02')

      const aliceVerifyBobDtls = await verifyDtlsProof(decryptedAnswer.dtlsProof, {
        expectedFrom: 'p_bob_02',
        expectedTo: 'p_alice_01',
        expectedRoom: room,
        remoteSdp: decryptedAnswer.data.sdp,
        expectedPubkey: decryptedAnswer.pubkey
      })
      assert.equal(aliceVerifyBobDtls.valid, true)
    } finally {
      wsAlice?.close()
      wsBob?.close()
      await new Promise((resolve) => server.close(resolve))
    }
  })

  it('caps signed room gossip ring-buffer at 200 envelopes and verifies Ed25519 signatures', async () => {
    const room = '#gossip-test'
    await clearRoomEnvelopes(room)
    const author = await loadOrCreateIdentity()

    for (let i = 0; i < 205; i++) {
      const env = await signEnvelope(author, {
        id: `msg_${String(i).padStart(4, '0')}`,
        kind: 'msg',
        room,
        from: 'p_author',
        nick: author.nick,
        fingerprint: author.fingerprint,
        ts: 1767190000000 + i * 10,
        body: `message #${i}`
      })
      await saveRoomEnvelope(room, env)
    }

    const stored = await loadRoomEnvelopes(room)
    assert.equal(stored.length, 200)
    assert.equal(stored[0].id, 'msg_0005')
    assert.equal(stored[199].id, 'msg_0204')
    assert.equal(await verifyEnvelope(stored[0]), true)
    assert.equal(await verifyEnvelope({ ...stored[0], body: 'tampered' }), false)
  })
})

describe('Static GitHub Pages relay defaults & Cloudflare Durable Object wrapper', () => {
  it('disables local /nostr and enables external relays on chat.codin.gg and *.github.io while keeping /nostr first on localhost and preview hosts', () => {
    assert.deepEqual(FALLBACK_RELAYS, [
      'wss://nostr.codin.gg',
      'wss://nos.lol',
      'wss://relay.primal.net'
    ])

    assert.equal(isStaticRelaylessHost('chat.codin.gg'), true)
    assert.equal(isStaticRelaylessHost('codin-gg.github.io'), true)
    assert.equal(isStaticRelaylessHost('localhost'), false)
    assert.equal(isStaticRelaylessHost('ais-dev-abc123.usercontent.goog'), false)
    assert.equal(isStaticRelaylessHost('preview.ai.studio'), false)
    assert.equal(isStaticRelaylessHost('ais-dev-abc123.run.app'), false)

    const staticProd = resolveDefaultRelayList({
      protocol: 'https:',
      host: 'chat.codin.gg',
      hostname: 'chat.codin.gg'
    })
    assert.equal(staticProd[0].url, 'wss://chat.codin.gg/nostr')
    assert.equal(staticProd[0].enabled, false)
    assert.equal(staticProd.filter((r) => !r.isPrimary).every((r) => r.enabled), true)

    const ghPages = resolveDefaultRelayList({
      protocol: 'https:',
      host: 'org.github.io',
      hostname: 'org.github.io'
    })
    assert.equal(ghPages[0].enabled, false)
    assert.equal(ghPages.filter((r) => !r.isPrimary).length, 3)
    assert.equal(ghPages.filter((r) => !r.isPrimary).every((r) => r.enabled), true)

    const localDev = resolveDefaultRelayList({
      protocol: 'http:',
      host: 'localhost:3000',
      hostname: 'localhost'
    })
    assert.equal(localDev[0].url, 'ws://localhost:3000/nostr')
    assert.equal(localDev[0].enabled, true)
    assert.equal(localDev.filter((r) => !r.isPrimary).every((r) => !r.enabled), true)

    const userContentPreview = resolveDefaultRelayList({
      origin: 'https://ais-dev-xyz.usercontent.goog',
      protocol: 'https:',
      host: 'ais-dev-xyz.usercontent.goog',
      hostname: 'ais-dev-xyz.usercontent.goog'
    })
    assert.equal(userContentPreview[0].url, 'wss://ais-dev-xyz.usercontent.goog/nostr')
    assert.equal(userContentPreview[0].enabled, true)
    assert.equal(userContentPreview.filter((r) => !r.isPrimary).every((r) => !r.enabled), true)

    const previewHost = resolveDefaultRelayList({
      protocol: 'https:',
      host: 'ais-dev-preview.run.app',
      hostname: 'ais-dev-preview.run.app'
    })
    assert.equal(previewHost[0].url, 'wss://ais-dev-preview.run.app/nostr')
    assert.equal(previewHost[0].enabled, true)
  })

  it('serves NIP-11 JSON, monochrome status, and survives WebSocket Hibernation cycles in NostrRelayDurableObject', async () => {
    const activeSockets = new Set()

    function createHibernatableMockWs () {
      let attachment = null
      const sent = []
      let closedCode = null
      return {
        sent,
        get closedCode () { return closedCode },
        send (str) {
          sent.push(JSON.parse(str))
        },
        close (code = 1000) {
          closedCode = code
          activeSockets.delete(this)
        },
        serializeAttachment (val) {
          attachment = JSON.parse(JSON.stringify(val))
        },
        deserializeAttachment () {
          return attachment ? JSON.parse(JSON.stringify(attachment)) : null
        },
        drain () {
          const copy = [...sent]
          sent.length = 0
          return copy
        }
      }
    }

    const ctx = {
      acceptWebSocket (ws) {
        activeSockets.add(ws)
      },
      getWebSockets () {
        return [...activeSockets]
      }
    }

    let doInstance = new NostrRelayDurableObject(ctx, { RELAY_NAME: 'nostr.codin.gg' })
    const env = {
      NOSTR_RELAY: {
        idFromName (name) { return name },
        get () { return doInstance }
      }
    }

    // 1. NIP-11 metadata response with CORS headers
    const nip11Res = await nostrWorker.fetch(new Request('https://nostr.codin.gg/', {
      headers: { Accept: 'application/nostr+json' }
    }), env)
    assert.equal(nip11Res.status, 200)
    assert.equal(nip11Res.headers.get('access-control-allow-origin'), '*')
    const nip11Body = await nip11Res.json()
    assert.equal(nip11Body.name, 'nostr.codin.gg')
    assert.deepEqual(nip11Body.supported_nips, [1, 11, 16, 33])

    // 2. Monochrome status responses (plain text & HTML)
    const txtRes = await nostrWorker.fetch(new Request('https://nostr.codin.gg/'), env)
    assert.equal(txtRes.status, 200)
    assert.match(await txtRes.text(), /status: online/)

    const htmlRes = await nostrWorker.fetch(new Request('https://nostr.codin.gg/', {
      headers: { Accept: 'text/html' }
    }), env)
    assert.equal(htmlRes.status, 200)
    assert.match(await htmlRes.text(), /hibernatable durable object/)

    // 3. Accept two sockets, subscribe wsBob, then simulate DO hibernation & wake-up!
    const wsAlice = createHibernatableMockWs()
    const wsBob = createHibernatableMockWs()
    doInstance.acceptSocket(wsAlice)
    doInstance.acceptSocket(wsBob)

    const topic = getRoomTopicTag('#lobby')
    await doInstance.webSocketMessage(wsBob, JSON.stringify([
      'REQ',
      'sub-hib',
      { kinds: [NOSTR_SIGNAL_KIND], '#t': [topic] }
    ]))
    assert.deepEqual(wsBob.drain(), [['EOSE', 'sub-hib']])

    // Simulate Cloudflare evicting the Durable Object from memory and waking a fresh instance
    doInstance = new NostrRelayDurableObject(ctx, { RELAY_NAME: 'nostr.codin.gg' })

    const aliceSk = generateSecretKey()
    const ephEv = finalizeNostrEvent({
      kind: NOSTR_SIGNAL_KIND,
      tags: [['t', topic]],
      content: 'post-hibernation-offer'
    }, aliceSk)

    await doInstance.webSocketMessage(wsAlice, JSON.stringify(['EVENT', ephEv]))
    assert.deepEqual(wsAlice.drain(), [['OK', ephEv.id, true, '']])
    assert.deepEqual(wsBob.drain(), [['EVENT', 'sub-hib', ephEv]])

    await doInstance.webSocketClose(wsBob, 1000, 'Normal Closure', true)
    assert.equal(wsBob.closedCode, 1000)
  })
})
