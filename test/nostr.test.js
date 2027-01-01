import assert from 'node:assert/strict'
import crypto from 'node:crypto'
import net from 'node:net'
import { describe, it } from 'node:test'

import iceWorker, {
  hasValidIceBearerToken,
  isAllowedIceOrigin,
  isAllowedIceRequest
} from '../cloudflare/ice/worker.js'
import nostrWorker, { NostrRelayDurableObject } from '../cloudflare/nostr/worker.js'
import { createNostrRelay } from '../lib/nostr.js'
import {
  clearRoomEnvelopes,
  loadRoomEnvelopes,
  saveRoomEnvelope
} from '../public/js/history.js'
import {
  CHUNK_SIZE,
  DEFAULT_ICE_SERVERS,
  MAX_ACTIVE_TRANSFERS_GLOBAL,
  MAX_ENVELOPE_BODY_CHARS,
  PeerMesh,
  extractSha256Fingerprint,
  loadOrCreateIdentity,
  packFileChunk,
  resolveIceServers,
  sanitizeFileMime,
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
  computeReconnectBackoffMs,
  decryptRoomSignal,
  encryptRoomSignal,
  getRoomTopicTag,
  isDevEmbeddedRelayHost,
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
        return new Promise((resolve, reject) => {
          const timer = setTimeout(() => {
            reject(new Error('Timed out waiting for NIP-01 tuple'))
          }, timeoutMs)

          function checkNext (tuple) {
            if (predicate(tuple)) {
              clearTimeout(timer)
              resolve(tuple)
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
    assert.equal(sampleBytes.byteLength, 23)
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
    clientA.drain()

    // Reject events exceeding 128 tags limit
    const tooManyTags = finalizeNostrEvent({
      kind: NOSTR_SIGNAL_KIND,
      created_at: 1767190040,
      tags: Array.from({ length: 129 }, (_, idx) => ['t', `tag-${idx}`]),
      content: 'tag-flood'
    }, aliceSk)
    relay.handleMessage(clientA, JSON.stringify(['EVENT', tooManyTags]))
    const tagFloodRes = clientA.drain()
    assert.equal(tagFloodRes.length, 1)
    assert.equal(tagFloodRes[0][0], 'OK')
    assert.equal(tagFloodRes[0][2], false)
    assert.match(tagFloodRes[0][3], /tags exceed relay limit/)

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
  it('omits embedded /nostr and makes wss://nostr.codin.gg primary on production hosts while keeping /nostr first on dev and preview hosts', () => {
    assert.deepEqual(FALLBACK_RELAYS, [
      'wss://nostr.codin.gg',
      'wss://nos.lol',
      'wss://relay.primal.net'
    ])

    assert.equal(isDevEmbeddedRelayHost('localhost'), true)
    assert.equal(isDevEmbeddedRelayHost('127.0.0.1'), true)
    assert.equal(isDevEmbeddedRelayHost('[::1]'), true)
    assert.equal(isDevEmbeddedRelayHost('192.168.1.42'), true)
    assert.equal(isDevEmbeddedRelayHost('ais-dev-abc123.usercontent.goog'), true)
    assert.equal(isDevEmbeddedRelayHost('ais-dev-abc123.run.app'), true)
    assert.equal(isDevEmbeddedRelayHost('chat.codin.gg'), false)
    assert.equal(isDevEmbeddedRelayHost('codin-gg.github.io'), false)

    assert.equal(isStaticRelaylessHost('chat.codin.gg'), true)
    assert.equal(isStaticRelaylessHost('staging.codin.gg'), true)
    assert.equal(isStaticRelaylessHost('preview.chat.codin.gg'), true)
    assert.equal(isStaticRelaylessHost('codin.gg'), true)
    assert.equal(isStaticRelaylessHost('codin-gg.github.io'), true)
    assert.equal(isStaticRelaylessHost('nostr.codin.gg'), false)
    assert.equal(isStaticRelaylessHost('eu.nostr.codin.gg'), false)
    assert.equal(isStaticRelaylessHost('relay.codin.gg'), false)
    assert.equal(isStaticRelaylessHost('localhost'), false)
    assert.equal(isStaticRelaylessHost('ais-dev-abc123.usercontent.goog'), false)
    assert.equal(isStaticRelaylessHost('preview.ai.studio'), false)
    assert.equal(isStaticRelaylessHost('ais-dev-abc123.run.app'), false)

    const staticProd = resolveDefaultRelayList({
      protocol: 'https:',
      host: 'chat.codin.gg',
      hostname: 'chat.codin.gg'
    })
    assert.equal(staticProd.some((r) => r.url.endsWith('/nostr')), false)
    assert.equal(staticProd[0].url, 'wss://nostr.codin.gg')
    assert.equal(staticProd[0].enabled, true)
    assert.equal(staticProd[0].isPrimary, true)
    assert.equal(staticProd[0].isEmbedded, false)
    assert.equal(staticProd.filter((r) => !r.isPrimary).every((r) => !r.enabled), true)

    const ghPages = resolveDefaultRelayList({
      protocol: 'https:',
      host: 'org.github.io',
      hostname: 'org.github.io'
    })
    assert.equal(ghPages.length, 3)
    assert.equal(ghPages.some((r) => r.url.endsWith('/nostr')), false)
    assert.equal(ghPages[0].url, 'wss://nostr.codin.gg')
    assert.equal(ghPages[0].enabled, true)
    assert.equal(ghPages[0].isPrimary, true)

    const localDev = resolveDefaultRelayList({
      protocol: 'http:',
      host: 'localhost:3000',
      hostname: 'localhost'
    })
    assert.equal(localDev[0].url, 'ws://localhost:3000/nostr')
    assert.equal(localDev[0].enabled, true)
    assert.equal(localDev[0].isEmbedded, true)
    assert.equal(localDev.filter((r) => !r.isPrimary).every((r) => !r.enabled), true)

    const userContentPreview = resolveDefaultRelayList({
      origin: 'https://ais-dev-xyz.usercontent.goog',
      protocol: 'https:',
      host: 'ais-dev-xyz.usercontent.goog',
      hostname: 'ais-dev-xyz.usercontent.goog'
    })
    assert.equal(userContentPreview[0].url, 'wss://ais-dev-xyz.usercontent.goog/nostr')
    assert.equal(userContentPreview[0].enabled, true)
    assert.equal(userContentPreview[0].isEmbedded, true)
    assert.equal(userContentPreview.filter((r) => !r.isPrimary).every((r) => !r.enabled), true)

    const previewHost = resolveDefaultRelayList({
      protocol: 'https:',
      host: 'ais-dev-preview.run.app',
      hostname: 'ais-dev-preview.run.app'
    })
    assert.equal(previewHost[0].url, 'wss://ais-dev-preview.run.app/nostr')
    assert.equal(previewHost[0].enabled, true)
    assert.equal(previewHost[0].isEmbedded, true)
  })

  it('serves stateless NIP-11/health/426 without waking the DO, rate-limits sockets, persists REQ/CLOSE attachments selectively, and restores kind:30242 presence from SQLite across hibernation', async () => {
    const activeSockets = new Set()
    let clockMs = 1767190000 * 1000
    let autoResponsePair = null

    // Lightweight in-memory mock for Cloudflare ctx.storage.sql
    const sqlRows = new Map()
    const mockSql = {
      exec (query, ...params) {
        const normalized = query.replace(/\s+/g, ' ').trim().toUpperCase()
        if (normalized.startsWith('CREATE TABLE')) {
          return []
        }
        if (normalized.startsWith('DELETE FROM REPLACEABLE_PRESENCE WHERE EXPIRES_AT <=')) {
          const cutoff = params[0]
          for (const [k, row] of sqlRows.entries()) {
            if (row.expires_at <= cutoff) sqlRows.delete(k)
          }
          return []
        }
        if (normalized.startsWith('INSERT OR REPLACE INTO REPLACEABLE_PRESENCE')) {
          const [storeKey, eventJson, storedAt, expiresAt] = params
          sqlRows.set(storeKey, {
            store_key: storeKey,
            event_json: eventJson,
            stored_at: storedAt,
            expires_at: expiresAt
          })
          return []
        }
        if (normalized.startsWith('SELECT STORE_KEY, EVENT_JSON, STORED_AT, EXPIRES_AT FROM REPLACEABLE_PRESENCE')) {
          const [nowParam, limitParam] = params
          return [...sqlRows.values()]
            .filter((r) => r.expires_at > nowParam)
            .sort((a, b) => a.stored_at - b.stored_at)
            .slice(0, limitParam)
        }
        return []
      }
    }

    function createHibernatableMockWs () {
      let attachment = null
      let serializeCalls = 0
      const sent = []
      let closedCode = null
      return {
        sent,
        get closedCode () { return closedCode },
        get serializeCalls () { return serializeCalls },
        send (str) {
          sent.push(JSON.parse(str))
        },
        close (code = 1000) {
          closedCode = code
          activeSockets.delete(this)
        },
        serializeAttachment (val) {
          serializeCalls += 1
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
      storage: { sql: mockSql },
      acceptWebSocket (ws) {
        activeSockets.add(ws)
      },
      getWebSockets () {
        return [...activeSockets]
      },
      setWebSocketAutoResponse (pair) {
        autoResponsePair = pair
      }
    }

    class MockRequestResponsePair {
      constructor (request, response) {
        this.request = request
        this.response = response
      }
    }

    let doWakeCount = 0
    const baseDoEnv = {
      RELAY_NAME: 'nostr.codin.gg',
      PRESENCE_TTL_MS: 60000,
      RATE_LIMIT_PER_SEC: 20,
      RATE_LIMIT_BURST: 5,
      __nowFn: () => clockMs,
      __WebSocketRequestResponsePair: MockRequestResponsePair
    }

    let doInstance = null
    const env = {
      ...baseDoEnv,
      NOSTR_RELAY: {
        idFromName (name) { return name },
        get () {
          doWakeCount += 1
          if (!doInstance) {
            doInstance = new NostrRelayDurableObject(ctx, baseDoEnv)
          }
          return doInstance
        }
      }
    }

    // 1. Stateless outer-Worker responses MUST NOT wake the Durable Object
    const healthRes = await nostrWorker.fetch(new Request('https://nostr.codin.gg/api/health'), env)
    assert.equal(healthRes.status, 200)
    assert.equal(await healthRes.text(), 'ok')

    const nip11Res = await nostrWorker.fetch(new Request('https://nostr.codin.gg/', {
      headers: { Accept: 'application/nostr+json' }
    }), env)
    assert.equal(nip11Res.status, 200)
    assert.equal(nip11Res.headers.get('access-control-allow-origin'), '*')
    const nip11Body = await nip11Res.json()
    assert.equal(nip11Body.name, 'nostr.codin.gg')
    assert.deepEqual(nip11Body.supported_nips, [1, 11, 16, 33])

    const nip11PathRes = await nostrWorker.fetch(new Request('https://nostr.codin.gg/api/nip11'), env)
    assert.equal(nip11PathRes.status, 200)
    assert.deepEqual(await nip11PathRes.json(), nip11Body)

    // Non-WebSocket HTTP requests return 426 Upgrade Required directly at the outer edge
    const plainHttpRes = await nostrWorker.fetch(new Request('https://nostr.codin.gg/'), env)
    assert.equal(plainHttpRes.status, 426)
    assert.equal(plainHttpRes.headers.get('upgrade'), 'websocket')

    const scannerRes = await nostrWorker.fetch(new Request('https://nostr.codin.gg/.env', {
      headers: { Accept: 'text/html' }
    }), env)
    assert.equal(scannerRes.status, 426)
    assert.equal(doWakeCount, 0)

    // 2. Wake DO for WebSocket traffic and verify auto-PING/PONG registration
    doInstance = new NostrRelayDurableObject(ctx, baseDoEnv)
    assert.equal(autoResponsePair?.request, '["PING"]')
    assert.equal(autoResponsePair?.response, '["PONG"]')

    const wsAlice = createHibernatableMockWs()
    const wsBob = createHibernatableMockWs()
    doInstance.acceptSocket(wsAlice)
    doInstance.acceptSocket(wsBob)
    assert.equal(wsAlice.serializeCalls, 0)
    assert.equal(wsBob.serializeCalls, 0)

    const topic = getRoomTopicTag('#lobby')
    await doInstance.webSocketMessage(wsBob, JSON.stringify([
      'REQ',
      'sub-hib',
      { kinds: [NOSTR_SIGNAL_KIND, NOSTR_PRESENCE_KIND], '#t': [topic] }
    ]))
    assert.deepEqual(wsBob.drain(), [['EOSE', 'sub-hib']])
    assert.equal(wsBob.serializeCalls, 1)

    // Alice publishes replaceable kind: 30242 presence -> stored in SQLite, ZERO serializeAttachment calls on EVENT
    const aliceSk = generateSecretKey()
    const presenceEv = finalizeNostrEvent({
      kind: NOSTR_PRESENCE_KIND,
      created_at: Math.floor(clockMs / 1000),
      tags: [['d', 'p_alice:#lobby'], ['t', topic]],
      content: 'encrypted-presence-v1'
    }, aliceSk)
    await doInstance.webSocketMessage(wsAlice, JSON.stringify(['EVENT', presenceEv]))
    assert.deepEqual(wsAlice.drain(), [['OK', presenceEv.id, true, '']])
    assert.deepEqual(wsBob.drain(), [['EVENT', 'sub-hib', presenceEv]])
    assert.equal(wsAlice.serializeCalls, 0)
    assert.equal(wsBob.serializeCalls, 1)
    assert.equal(sqlRows.size, 1)

    // 3. Simulate Cloudflare evicting the Durable Object from memory and waking a fresh instance
    doInstance = new NostrRelayDurableObject(ctx, baseDoEnv)

    const ephEv = finalizeNostrEvent({
      kind: NOSTR_SIGNAL_KIND,
      created_at: Math.floor(clockMs / 1000) + 1,
      tags: [['t', topic]],
      content: 'post-hibernation-offer'
    }, aliceSk)

    await doInstance.webSocketMessage(wsAlice, JSON.stringify(['EVENT', ephEv]))
    assert.deepEqual(wsAlice.drain(), [['OK', ephEv.id, true, '']])
    assert.deepEqual(wsBob.drain(), [['EVENT', 'sub-hib', ephEv]])

    // Latecomer wsCarol connects AFTER hibernation and discovers Alice's kind:30242 presence restored from SQLite
    const wsCarol = createHibernatableMockWs()
    doInstance.acceptSocket(wsCarol)
    await doInstance.webSocketMessage(wsCarol, JSON.stringify([
      'REQ',
      'sub-carol',
      { kinds: [NOSTR_PRESENCE_KIND], '#t': [topic] }
    ]))
    assert.deepEqual(wsCarol.drain(), [
      ['EVENT', 'sub-carol', presenceEv],
      ['EOSE', 'sub-carol']
    ])

    // 4. Token-bucket rate limit (burst = 5) blocks rapid message flood
    const wsFlood = createHibernatableMockWs()
    doInstance.acceptSocket(wsFlood)
    for (let i = 0; i < 7; i++) {
      await doInstance.webSocketMessage(wsFlood, JSON.stringify(['CLOSE', `s-${i}`]))
    }
    const floodNotices = wsFlood.drain()
    assert.ok(floodNotices.some((m) => m[0] === 'NOTICE' && /rate-limited/i.test(m[1])))

    // 5. Advance clock past TTL -> hibernation wake prunes expired SQLite presence rows
    clockMs += 65000
    doInstance = new NostrRelayDurableObject(ctx, baseDoEnv)
    assert.equal(sqlRows.size, 0)

    await doInstance.webSocketClose(wsBob, 1000, 'Normal Closure', true)
    assert.equal(wsBob.closedCode, 1000)
  })
})

describe('Pass 1 security & protocol regressions: multi-fingerprint SDP, blob MIME XSS, incomingFiles OOM, and PeerMesh state machine', () => {
  it('rejects multi-fingerprint SDP injection and missing fingerprints while allowing normalized identical session/media sha-256 lines', async () => {
    const alice = await loadOrCreateIdentity()
    const legitFp = 'sha-256 11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff:00'
    const attackerFp = 'sha-256 ff:ee:dd:cc:bb:aa:99:88:77:66:55:44:33:22:11:00:ff:ee:dd:cc:bb:aa:99:88:77:66:55:44:33:22:11:00'

    const proof = await signDtlsProof(alice, {
      from: 'p_alice',
      to: 'p_bob',
      room: '#webrtc',
      dtlsFingerprint: legitFp
    })

    // Session + media level identical fingerprints (mixed case / extra space) -> valid
    const matchingMultiSdp = [
      'v=0',
      'o=- 1 1 IN IP4 127.0.0.1',
      `a=fingerprint:${legitFp.toUpperCase()}`,
      'm=application 9 UDP/DTLS/SCTP webrtc-datachannel',
      `a=fingerprint:SHA-256   ${legitFp.slice('sha-256 '.length)}`,
      ''
    ].join('\r\n')
    assert.equal(extractSha256Fingerprint(matchingMultiSdp), legitFp)
    const okRes = await verifyDtlsProof(proof, {
      expectedFrom: 'p_alice',
      expectedTo: 'p_bob',
      expectedRoom: '#webrtc',
      remoteSdp: matchingMultiSdp,
      expectedPubkey: alice.pubkey
    })
    assert.equal(okRes.valid, true)

    // Session-level legit fingerprint + injected media-level attacker sha-256 fingerprint -> MUST REJECT
    const injectedSha256Sdp = [
      'v=0',
      'o=- 1 1 IN IP4 127.0.0.1',
      `a=fingerprint:${legitFp}`,
      'm=application 9 UDP/DTLS/SCTP webrtc-datachannel',
      `a=fingerprint:${attackerFp}`,
      ''
    ].join('\r\n')
    assert.equal(extractSha256Fingerprint(injectedSha256Sdp), null)
    const injectedRes = await verifyDtlsProof(proof, {
      expectedFrom: 'p_alice',
      expectedTo: 'p_bob',
      expectedRoom: '#webrtc',
      remoteSdp: injectedSha256Sdp,
      expectedPubkey: alice.pubkey
    })
    assert.equal(injectedRes.valid, false)
    assert.match(injectedRes.error, /mismatch/i)

    // Session-level legit sha-256 + injected media-level sha-512 -> MUST REJECT
    const injectedSha512Sdp = [
      'v=0',
      `a=fingerprint:${legitFp}`,
      'm=application 9 UDP/DTLS/SCTP webrtc-datachannel',
      'a=fingerprint:sha-512 aa:bb:cc:dd',
      ''
    ].join('\r\n')
    const sha512Res = await verifyDtlsProof(proof, {
      expectedFrom: 'p_alice',
      expectedTo: 'p_bob',
      expectedRoom: '#webrtc',
      remoteSdp: injectedSha512Sdp,
      expectedPubkey: alice.pubkey
    })
    assert.equal(sha512Res.valid, false)

    // Zero fingerprint lines -> MUST REJECT
    const noFpRes = await verifyDtlsProof(proof, {
      expectedFrom: 'p_alice',
      expectedTo: 'p_bob',
      expectedRoom: '#webrtc',
      remoteSdp: 'v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\n',
      expectedPubkey: alice.pubkey
    })
    assert.equal(noFpRes.valid, false)
  })

  it('sanitizes unsafe blob MIME types, caps envelope body at 32 KiB, and bounds backoff + ICE servers', async () => {
    assert.equal(sanitizeFileMime('image/png'), 'image/png')
    assert.equal(sanitizeFileMime('IMAGE/JPEG; charset=binary'), 'image/jpeg')
    assert.equal(sanitizeFileMime('image/webp'), 'image/webp')
    assert.equal(sanitizeFileMime('image/gif'), 'image/gif')

    // XSS-capable or active document MIME types MUST be forced to application/octet-stream
    assert.equal(sanitizeFileMime('text/html'), 'application/octet-stream')
    assert.equal(sanitizeFileMime('text/html; charset=utf-8'), 'application/octet-stream')
    assert.equal(sanitizeFileMime('image/svg+xml'), 'application/octet-stream')
    assert.equal(sanitizeFileMime('text/javascript'), 'application/octet-stream')
    assert.equal(sanitizeFileMime('application/xhtml+xml'), 'application/octet-stream')
    assert.equal(sanitizeFileMime(null), 'application/octet-stream')

    // Envelope body > 32768 chars is rejected by verifyEnvelope
    const id = await loadOrCreateIdentity()
    const validEnv = await signEnvelope(id, {
      id: 'env_ok',
      kind: 'msg',
      room: '#lobby',
      from: 'p_1',
      nick: id.nick,
      fingerprint: id.fingerprint,
      ts: Date.now(),
      body: 'x'.repeat(MAX_ENVELOPE_BODY_CHARS)
    })
    assert.equal(await verifyEnvelope(validEnv), true)
    assert.equal(await verifyEnvelope({ ...validEnv, body: 'x'.repeat(MAX_ENVELOPE_BODY_CHARS + 1) }), false)

    // Default STUN ICE config + authenticated TURN pass-through + port 53 filtering + unauthenticated TURN rejection
    assert.deepEqual(resolveIceServers(), [
      { urls: ['stun:stun.cloudflare.com:3478'] }
    ])
    assert.equal(DEFAULT_ICE_SERVERS.length, 1)
    assert.deepEqual(DEFAULT_ICE_SERVERS[0].urls, [
      'stun:stun.cloudflare.com:3478'
    ])
    assert.deepEqual(resolveIceServers([
      {
        urls: [
          'stun:stun.cloudflare.com:3478',
          'stun:stun.cloudflare.com:53',
          'turn:turn.cloudflare.com:3478?transport=udp',
          'turn:turn.cloudflare.com:53?transport=udp',
          'turns:turn.cloudflare.com:5349?transport=tcp'
        ],
        username: 'u1',
        credential: 'p1'
      }
    ]), [
      {
        urls: [
          'stun:stun.cloudflare.com:3478',
          'turn:turn.cloudflare.com:3478?transport=udp',
          'turns:turn.cloudflare.com:5349?transport=tcp'
        ],
        username: 'u1',
        credential: 'p1'
      }
    ])
    // TURN without credentials is stripped so RTCPeerConnection never throws InvalidAccessError
    assert.deepEqual(resolveIceServers([{ urls: 'turn:turn.cloudflare.com:3478?transport=udp' }]), [])
    assert.deepEqual(resolveIceServers([]), [])

    assert.equal(computeReconnectBackoffMs(0, 0.5), 1500)
    assert.ok(computeReconnectBackoffMs(20, 1) <= 60000)
    assert.ok(computeReconnectBackoffMs(0, 0) >= 1500)
  })

  it('enforces PeerMesh incomingFiles OOM bounds, blob MIME sanitization, DTLS mismatch teardown, and tab-reload cert rotation', async () => {
    class FakeSignaling extends EventTarget {
      constructor (pubkey = 'a'.repeat(64)) {
        super()
        this.pubkey = pubkey
        this.publishedEphemeral = []
      }

      hasOpenRelay () { return true }
      getAggregateState () { return 'connected' }
      getRelaySnapshots () { return [] }
      connect () {}
      subscribeRoom () {}
      unsubscribeRoom () {}
      rotateSessionKeys () {}
      destroy () {}

      async publishRoomPresence () { return true }

      async publishRoomEphemeral (room, payload, targetPubkey) {
        this.publishedEphemeral.push({ room, payload, targetPubkey })
        return true
      }
    }

    function createPairableFakeRtc () {
      let certCounter = 0
      return (pcConfig) => {
        certCounter += 1
        const hexByte = String(certCounter).padStart(2, '0')
        const localFp = `sha-256 ${Array.from({ length: 32 }, () => hexByte).join(':')}`
        const channels = new Map()
        let closed = false

        const pc = new EventTarget()
        pc.iceServers = pcConfig.iceServers
        pc.signalingState = 'stable'
        pc.iceConnectionState = 'connected'
        pc.connectionState = 'connected'
        pc.localDescription = null
        pc.remoteDescription = null
        pc.currentRemoteDescription = null

        pc.createDataChannel = (label, opts = {}) => {
          const dc = new EventTarget()
          dc.label = label
          dc.id = opts.id ?? 0
          dc.readyState = 'open'
          dc.bufferedAmount = 0
          dc.sent = []
          dc.send = (data) => { dc.sent.push(data) }
          dc.close = () => { dc.readyState = 'closed' }
          channels.set(dc.id, dc)
          return dc
        }
        pc.createOffer = async () => ({
          type: 'offer',
          sdp: `v=0\r\no=- ${certCounter} 1 IN IP4 127.0.0.1\r\na=fingerprint:${localFp}\r\n`
        })
        pc.createAnswer = async () => ({
          type: 'answer',
          sdp: `v=0\r\no=- ${certCounter} 2 IN IP4 127.0.0.1\r\na=fingerprint:${localFp}\r\n`
        })
        pc.setLocalDescription = async (desc) => {
          if (closed) throw new Error('closed')
          const type = desc?.type || (pc.signalingState === 'have-remote-offer' ? 'answer' : 'offer')
          const sdp = desc?.sdp || `v=0\r\no=- ${certCounter} 1 IN IP4 127.0.0.1\r\na=fingerprint:${localFp}\r\n`
          pc.localDescription = { type, sdp }
          pc.signalingState = type === 'offer' ? 'have-local-offer' : 'stable'
        }
        pc.setRemoteDescription = async (desc) => {
          if (closed) throw new Error('closed')
          pc.remoteDescription = desc
          if (desc.type === 'offer') {
            pc.signalingState = 'have-remote-offer'
          } else {
            pc.currentRemoteDescription = desc
            pc.signalingState = 'stable'
          }
        }
        pc.addIceCandidate = async () => {}
        pc.close = () => {
          closed = true
          pc.connectionState = 'closed'
          pc.iceConnectionState = 'closed'
        }
        pc._channels = channels
        pc._isClosed = () => closed
        return pc
      }
    }

    const bobId = await loadOrCreateIdentity()
    const signaling = new FakeSignaling()
    const mesh = new PeerMesh(bobId, {
      peerId: 'p_bob_local',
      signaling,
      rtcFactory: createPairableFakeRtc(),
      fileInactivityTimeoutMs: 80,
      pingIntervalMs: 0,
      statsIntervalMs: 0,
      presenceIntervalMs: 0
    })
    mesh.joinRoom('#webrtc')

    try {
      // 1. Forged / MITM offer -> emits dtls-mitm-alert, destroys pc immediately, sends NO SDP answer
      const mitmAlerts = []
      mesh.addEventListener('dtls-mitm-alert', ({ detail }) => mitmAlerts.push(detail))

      const malloryId = await loadOrCreateIdentity()
      const malloryFp = 'sha-256 aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa'
      const mitmSdp = 'v=0\r\no=- 9 1 IN IP4 127.0.0.1\r\na=fingerprint:sha-256 bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb\r\n'
      const malloryProof = await signDtlsProof(malloryId, {
        from: 'p_mallory',
        to: 'p_bob_local',
        room: '#webrtc',
        dtlsFingerprint: malloryFp
      })

      signaling.dispatchEvent(new CustomEvent('signal', {
        detail: {
          room: '#webrtc',
          nostrPubkey: 'b'.repeat(64),
          payload: {
            msgId: 'mitm_1',
            type: 'offer',
            room: '#webrtc',
            from: 'p_mallory',
            to: 'p_bob_local',
            pubkey: malloryId.pubkey,
            data: { type: 'offer', sdp: mitmSdp },
            dtlsProof: malloryProof
          }
        }
      }))
      await new Promise((resolve) => setTimeout(resolve, 25))
      assert.equal(mitmAlerts.length, 1)
      assert.equal(mesh.peers.has('p_mallory'), false)
      assert.equal(signaling.publishedEphemeral.filter((m) => m.payload.to === 'p_mallory').length, 0)

      // 2. Establish 5 verified peers and test tab-reload DTLS rotation on peer 0
      const remotePeers = []
      for (let i = 0; i < 5; i++) {
        const rId = await loadOrCreateIdentity()
        const peerId = `p_remote_${i}`
        const hex = String(i + 10).padStart(2, '0')
        const fp = `sha-256 ${Array.from({ length: 32 }, () => hex).join(':')}`
        const sdp = `v=0\r\no=- ${i} 1 IN IP4 127.0.0.1\r\na=fingerprint:${fp}\r\n`
        const proof = await signDtlsProof(rId, {
          from: peerId,
          to: 'p_bob_local',
          room: '#webrtc',
          dtlsFingerprint: fp
        })
        signaling.dispatchEvent(new CustomEvent('signal', {
          detail: {
            room: '#webrtc',
            nostrPubkey: `${i}`.repeat(64).slice(0, 64),
            payload: {
              msgId: `offer_init_${i}`,
              type: 'offer',
              room: '#webrtc',
              from: peerId,
              to: 'p_bob_local',
              pubkey: rId.pubkey,
              nick: `peer${i}`,
              fingerprint: rId.fingerprint,
              data: { type: 'offer', sdp },
              dtlsProof: proof
            }
          }
        }))
        remotePeers.push({ rId, peerId, fp })
      }
      await new Promise((resolve) => setTimeout(resolve, 40))
      assert.equal(mitmAlerts.length, 1)
      assert.equal(mesh.peers.size, 5)

      // Peer 0 reloads tab -> same sessionStorage peerId & Ed25519 key, rotated DTLS cert -> NO false MITM alert!
      const oldPc0 = mesh.peers.get('p_remote_0').pc
      const rotatedFp0 = 'sha-256 99:99:99:99:99:99:99:99:99:99:99:99:99:99:99:99:99:99:99:99:99:99:99:99:99:99:99:99:99:99:99:99'
      const rotatedProof0 = await signDtlsProof(remotePeers[0].rId, {
        from: 'p_remote_0',
        to: 'p_bob_local',
        room: '#webrtc',
        dtlsFingerprint: rotatedFp0
      })
      signaling.dispatchEvent(new CustomEvent('signal', {
        detail: {
          room: '#webrtc',
          nostrPubkey: '0'.repeat(64),
          payload: {
            msgId: 'offer_reloaded_0',
            type: 'offer',
            room: '#webrtc',
            from: 'p_remote_0',
            to: 'p_bob_local',
            pubkey: remotePeers[0].rId.pubkey,
            nick: 'peer0',
            fingerprint: remotePeers[0].rId.fingerprint,
            data: {
              type: 'offer',
              sdp: `v=0\r\no=- 99 1 IN IP4 127.0.0.1\r\na=fingerprint:${rotatedFp0}\r\n`
            },
            dtlsProof: rotatedProof0
          }
        }
      }))
      await new Promise((resolve) => setTimeout(resolve, 30))
      assert.equal(mitmAlerts.length, 1)
      assert.equal(oldPc0._isClosed(), true)
      assert.notEqual(mesh.peers.get('p_remote_0').pc, oldPc0)
      assert.equal(mesh.peers.get('p_remote_0').dtlsStatus, 'verified')

      // 3. Test incoming file MIME sanitization (text/html -> application/octet-stream)
      const completedFiles = []
      mesh.addEventListener('file-complete', ({ detail }) => completedFiles.push(detail))

      const dc0 = mesh.peers.get('p_remote_0').chatChannel
      const htmlBytes = new TextEncoder().encode('<script>alert(1)</script>')
      const htmlTid = 'a1'.repeat(16)
      const htmlMeta = await signEnvelope(remotePeers[0].rId, {
        id: 'fm_html',
        kind: 'file-meta',
        room: '#webrtc',
        from: 'p_remote_0',
        nick: 'peer0',
        fingerprint: remotePeers[0].rId.fingerprint,
        ts: Date.now(),
        body: 'exploit.html',
        meta: {
          transferId: htmlTid,
          name: 'exploit.html',
          size: htmlBytes.byteLength,
          mime: 'text/html',
          totalChunks: 1
        }
      })
      const msgEvMeta = new Event('message')
      msgEvMeta.data = JSON.stringify(htmlMeta)
      dc0.dispatchEvent(msgEvMeta)
      await new Promise((resolve) => setTimeout(resolve, 20))

      const chunkEv = new Event('message')
      chunkEv.data = packFileChunk(htmlTid, 0, 1, htmlBytes)
      dc0.dispatchEvent(chunkEv)
      await new Promise((resolve) => setTimeout(resolve, 25))

      assert.equal(completedFiles.length, 1)
      assert.equal(completedFiles[0].mime, 'application/octet-stream')
      assert.equal(completedFiles[0].blob.type, 'application/octet-stream')

      // 4. Test incomingFiles per-peer cap (1), global cap (4), byte-overflow abort, and inactivity TTL cleanup
      for (let i = 0; i < 5; i++) {
        const { rId, peerId } = remotePeers[i]
        const dc = mesh.peers.get(peerId).chatChannel
        const tidA = `${i}a`.padStart(2, '0').repeat(16)
        const envA = await signEnvelope(rId, {
          id: `fm_cap_a_${i}`,
          kind: 'file-meta',
          room: '#webrtc',
          from: peerId,
          nick: `peer${i}`,
          fingerprint: rId.fingerprint,
          ts: Date.now(),
          body: `f_${i}.bin`,
          meta: {
            transferId: tidA,
            name: `f_${i}.bin`,
            size: 100,
            mime: 'image/png',
            totalChunks: 1
          }
        })
        const ev1 = new Event('message')
        ev1.data = JSON.stringify(envA)
        dc.dispatchEvent(ev1)

        // Second concurrent transfer from same peer -> rejected by per-peer cap (1)
        const tidB = `${i}b`.padStart(2, '0').repeat(16)
        const envB = await signEnvelope(rId, {
          id: `fm_cap_b_${i}`,
          kind: 'file-meta',
          room: '#webrtc',
          from: peerId,
          nick: `peer${i}`,
          fingerprint: rId.fingerprint,
          ts: Date.now(),
          body: `f2_${i}.bin`,
          meta: {
            transferId: tidB,
            name: `f2_${i}.bin`,
            size: 100,
            mime: 'image/png',
            totalChunks: 1
          }
        })
        const ev2 = new Event('message')
        ev2.data = JSON.stringify(envB)
        dc.dispatchEvent(ev2)
      }
      await new Promise((resolve) => setTimeout(resolve, 30))
      assert.equal(mesh.incomingFiles.size, MAX_ACTIVE_TRANSFERS_GLOBAL)

      // Oversized chunk (> declared 100 bytes or > CHUNK_SIZE) aborts transfer immediately
      const firstActiveTid = [...mesh.incomingFiles.keys()][0]
      const firstTransfer = mesh.incomingFiles.get(firstActiveTid)
      const firstDc = mesh.peers.get(firstTransfer.from).chatChannel
      const overflowChunkEv = new Event('message')
      overflowChunkEv.data = packFileChunk(firstActiveTid, 0, 1, new Uint8Array(CHUNK_SIZE + 16))
      firstDc.dispatchEvent(overflowChunkEv)
      await new Promise((resolve) => setTimeout(resolve, 20))
      assert.equal(mesh.incomingFiles.has(firstActiveTid), false)

      // Wait past 80ms inactivity timeout -> all remaining stalled transfers are aborted & freed
      await new Promise((resolve) => setTimeout(resolve, 110))
      assert.equal(mesh.incomingFiles.size, 0)
    } finally {
      mesh.destroy()
    }
  })

  it('mints short-lived Cloudflare TURN credentials on ice.codin.gg, enforces Origin + rate limits, filters port 53, and recovers Wi-Fi -> 5G handoff', async () => {
    // 1. Strict *.codin.gg Origin + Sec-Fetch-Site + Bearer token checks
    assert.equal(isAllowedIceOrigin('https://chat.codin.gg', {}), true)
    assert.equal(isAllowedIceOrigin('https://codin.gg', {}), true)
    assert.equal(isAllowedIceOrigin('http://chat.codin.gg', {}), false)
    assert.equal(isAllowedIceOrigin('', {}), false)
    assert.equal(isAllowedIceOrigin('http://localhost:3000', {}), false)
    assert.equal(isAllowedIceOrigin('http://localhost:3000', { ALLOW_LOCALHOST_ORIGIN: 'true' }), true)
    assert.equal(isAllowedIceOrigin('https://evil.example.com', {}), false)

    assert.equal(hasValidIceBearerToken('Bearer bot_secret_123', { ICE_AUTH_TOKEN: 'bot_secret_123' }), true)
    assert.equal(hasValidIceBearerToken('Bearer wrong_secret', { ICE_AUTH_TOKEN: 'bot_secret_123' }), false)
    assert.equal(hasValidIceBearerToken('', { ICE_AUTH_TOKEN: 'bot_secret_123' }), false)

    assert.equal(
      isAllowedIceRequest(
        new Request('https://ice.codin.gg/v1/ice', {
          headers: { Origin: 'https://chat.codin.gg', 'Sec-Fetch-Site': 'same-site' }
        }),
        {}
      ),
      true
    )
    assert.equal(
      isAllowedIceRequest(
        new Request('https://ice.codin.gg/v1/ice', {
          headers: { Origin: 'https://chat.codin.gg', 'Sec-Fetch-Site': 'cross-site' }
        }),
        {}
      ),
      false
    )

    // 2. Health endpoint + unconfigured STUN fallback
    const healthRes = await iceWorker.fetch(
      new Request('https://ice.codin.gg/api/health', {
        headers: { Accept: 'application/json', Origin: 'https://chat.codin.gg' }
      }),
      {}
    )
    assert.equal(healthRes.status, 200)
    assert.equal(healthRes.headers.get('Access-Control-Allow-Origin'), 'https://chat.codin.gg')
    assert.deepEqual(await healthRes.json(), {
      status: 'ok',
      service: 'ice.codin.gg',
      turnConfigured: false
    })

    const fallbackRes = await iceWorker.fetch(
      new Request('https://ice.codin.gg/v1/ice', {
        headers: { Origin: 'https://chat.codin.gg' }
      }),
      { __rateMap: new Map() }
    )
    assert.equal(fallbackRes.status, 200)
    const fallbackBody = await fallbackRes.json()
    assert.equal(fallbackBody.relayAvailable, false)
    assert.deepEqual(fallbackBody.iceServers, [{ urls: ['stun:stun.cloudflare.com:3478'] }])

    // 3. Rejects unauthorized third-party Origin AND missing Origin (scraper / no-referrer) with 403,
    //    while allowing headless bot with valid ICE_AUTH_TOKEN Bearer header
    const forbiddenRes = await iceWorker.fetch(
      new Request('https://ice.codin.gg/v1/ice', {
        headers: { Origin: 'https://attacker.invalid' }
      }),
      { __rateMap: new Map() }
    )
    assert.equal(forbiddenRes.status, 403)
    assert.equal(forbiddenRes.headers.get('Access-Control-Allow-Origin'), 'null')

    const missingOriginRes = await iceWorker.fetch(
      new Request('https://ice.codin.gg/v1/ice'),
      { __rateMap: new Map(), ICE_AUTH_TOKEN: 'headless_bot_secret' }
    )
    assert.equal(missingOriginRes.status, 403)

    const authedHeadlessRes = await iceWorker.fetch(
      new Request('https://ice.codin.gg/v1/ice', {
        headers: { Authorization: 'Bearer headless_bot_secret' }
      }),
      { __rateMap: new Map(), ICE_AUTH_TOKEN: 'headless_bot_secret' }
    )
    assert.equal(authedHeadlessRes.status, 200)

    // 4. Mints Cloudflare Realtime TURN credentials and strips port 53 while keeping 3478 & 5349
    let upstreamUrlCalled = null
    let upstreamAuthHeader = null
    const rateMap = new Map()
    const workerEnv = {
      TURN_KEY_ID: 'key_cf_123',
      TURN_KEY_API_TOKEN: 'secret_cf_token',
      TURN_TTL_SECONDS: '7200',
      RATE_LIMIT_PER_MIN: '2',
      RATE_LIMIT_BURST: '2',
      __rateMap: rateMap,
      __nowFn: () => 1_700_000_000_000,
      __fetchImpl: async (url, init) => {
        upstreamUrlCalled = url
        upstreamAuthHeader = init?.headers?.Authorization
        return new Response(JSON.stringify({
          iceServers: [
            {
              urls: [
                'stun:stun.cloudflare.com:3478',
                'stun:stun.cloudflare.com:53',
                'turn:turn.cloudflare.com:3478?transport=udp',
                'turn:turn.cloudflare.com:53?transport=udp',
                'turns:turn.cloudflare.com:5349?transport=tcp'
              ],
              username: 'ephemeral_user',
              credential: 'ephemeral_pass'
            }
          ]
        }), { status: 201 })
      }
    }

    const turnRes = await iceWorker.fetch(
      new Request('https://ice.codin.gg/v1/ice', {
        headers: {
          Origin: 'https://chat.codin.gg',
          'CF-Connecting-IP': '203.0.113.42'
        }
      }),
      workerEnv
    )
    assert.equal(turnRes.status, 200)
    assert.equal(
      upstreamUrlCalled,
      'https://rtc.live.cloudflare.com/v1/turn/keys/key_cf_123/credentials/generate-ice-servers'
    )
    assert.equal(upstreamAuthHeader, 'Bearer secret_cf_token')
    const turnBody = await turnRes.json()
    assert.equal(turnBody.relayAvailable, true)
    assert.equal(turnBody.ttl, 7200)
    assert.deepEqual(turnBody.iceServers, [
      {
        urls: [
          'stun:stun.cloudflare.com:3478',
          'turn:turn.cloudflare.com:3478?transport=udp',
          'turns:turn.cloudflare.com:5349?transport=tcp'
        ],
        username: 'ephemeral_user',
        credential: 'ephemeral_pass'
      }
    ])

    // 5. Enforces per-IP token-bucket rate limit (burst 2 -> 3rd immediate call returns 429)
    const secondRes = await iceWorker.fetch(
      new Request('https://ice.codin.gg/v1/ice', {
        headers: {
          Origin: 'https://chat.codin.gg',
          'CF-Connecting-IP': '203.0.113.42'
        }
      }),
      workerEnv
    )
    assert.equal(secondRes.status, 200)

    const limitedRes = await iceWorker.fetch(
      new Request('https://ice.codin.gg/v1/ice', {
        headers: {
          Origin: 'https://chat.codin.gg',
          'CF-Connecting-IP': '203.0.113.42'
        }
      }),
      workerEnv
    )
    assert.equal(limitedRes.status, 429)
    assert.ok(Number(limitedRes.headers.get('Retry-After')) >= 1)

    // 6. PeerMesh Wi-Fi -> 5G handoff: holds ICE restart while old socket is probing, refreshes TURN via ice.codin.gg, and flushes on verified 5G relay
    class HandoffSignaling extends EventTarget {
      constructor () {
        super()
        this.pubkey = 'c'.repeat(64)
        this.verifiedOpen = true
        this.publishedOffers = []
      }

      hasOpenRelay () { return true }
      hasVerifiedOpenRelay () { return this.verifiedOpen }
      getAggregateState () { return 'connected' }
      getRelaySnapshots () { return [] }
      connect () {}
      subscribeRoom () {}
      unsubscribeRoom () {}
      rotateSessionKeys () {}
      destroy () {}

      forceHealthCheckAndReconnect () {
        // Simulate zombie Wi-Fi WebSocket entering health probe after 5G switch
        this.verifiedOpen = false
      }

      async publishRoomPresence () { return true }

      async publishRoomEphemeral (room, payload) {
        if (payload?.type === 'offer') {
          this.publishedOffers.push({ room, payload, verifiedAtSend: this.verifiedOpen })
        }
        return true
      }
    }

    const createdPcConfigs = []
    function createHandoffRtc () {
      let idx = 0
      return (pcConfig) => {
        idx += 1
        createdPcConfigs.push(pcConfig)
        const fp = Array.from({ length: 32 }, () => String(idx).padStart(2, '0')).join(':')
        const pc = new EventTarget()
        pc.signalingState = 'stable'
        pc.iceConnectionState = 'connected'
        pc.connectionState = 'connected'
        pc.localDescription = null
        pc.createDataChannel = (label) => {
          const dc = new EventTarget()
          dc.label = label
          dc.readyState = 'open'
          dc.bufferedAmount = 0
          dc.send = () => {}
          dc.close = () => { dc.readyState = 'closed' }
          return dc
        }
        // Simulate iOS WebKit throwing when upgrading existing PC from STUN-only to STUN+TURN
        pc.setConfiguration = () => {
          throw new Error('InvalidModificationError')
        }
        pc.restartIce = () => {}
        pc.createOffer = async (opts) => ({
          type: 'offer',
          sdp: `v=0\r\na=fingerprint:sha-256 ${fp}\r\na=ice-options:${opts?.iceRestart ? 'restart' : 'initial'}\r\n`
        })
        pc.createAnswer = async () => ({
          type: 'answer',
          sdp: `v=0\r\na=fingerprint:sha-256 ${fp}\r\n`
        })
        pc.setLocalDescription = async (desc) => {
          if (desc?.type === 'rollback') {
            pc.signalingState = 'stable'
            return
          }
          const nextType = desc?.type || (pc.signalingState === 'have-remote-offer' ? 'answer' : 'offer')
          pc.localDescription = desc || {
            type: nextType,
            sdp: `v=0\r\na=fingerprint:sha-256 ${fp}\r\n`
          }
          pc.signalingState = nextType === 'offer' ? 'have-local-offer' : 'stable'
        }
        pc.setRemoteDescription = async (desc) => {
          pc.signalingState = desc?.type === 'offer' ? 'have-remote-offer' : 'stable'
        }
        pc.close = () => { pc.connectionState = 'closed' }
        return pc
      }
    }

    const localId = await loadOrCreateIdentity()
    const sig = new HandoffSignaling()
    let iceFetchCount = 0
    const handoffMesh = new PeerMesh(localId, {
      peerId: 'p_5g_0001',
      signaling: sig,
      rtcFactory: createHandoffRtc(),
      iceEndpoint: 'https://ice.codin.gg/v1/ice',
      fetchImpl: async (url) => {
        iceFetchCount += 1
        return iceWorker.fetch(
          new Request(url, { headers: { Origin: 'https://chat.codin.gg' } }),
          {
            ...workerEnv,
            __rateMap: new Map()
          }
        )
      },
      pingIntervalMs: 0,
      statsIntervalMs: 0,
      presenceIntervalMs: 0,
      offerTimeoutMs: 0
    })

    try {
      handoffMesh.joinRoom('#webrtc')
      const remoteId = await loadOrCreateIdentity()
      const remotePeerId = 'p_desk_9999'
      const remoteFp = Array.from({ length: 32 }, () => 'EE').join(':')
      const remoteSdp = `v=0\r\na=fingerprint:sha-256 ${remoteFp}\r\n`
      const remoteProof = await signDtlsProof(remoteId, {
        from: remotePeerId,
        to: handoffMesh.localPeerId,
        room: '#webrtc',
        dtlsFingerprint: extractSha256Fingerprint(remoteSdp),
        ts: Date.now()
      })

      sig.dispatchEvent(new CustomEvent('signal', {
        detail: {
          room: '#webrtc',
          nostrPubkey: 'd'.repeat(64),
          eventId: 'ev_init_offer',
          kind: NOSTR_SIGNAL_KIND,
          createdAt: Math.floor(Date.now() / 1000),
          relayUrl: 'wss://nostr.codin.gg',
          payload: {
            msgId: 'm_init_offer',
            type: 'offer',
            room: '#webrtc',
            from: remotePeerId,
            to: handoffMesh.localPeerId,
            pubkey: remoteId.pubkey,
            nick: 'desk',
            fingerprint: remoteId.fingerprint,
            data: { type: 'offer', sdp: remoteSdp },
            dtlsProof: remoteProof
          }
        }
      }))

      await new Promise((resolve) => setTimeout(resolve, 40))
      assert.equal(handoffMesh.peers.has(remotePeerId), true)
      assert.equal(sig.publishedOffers.length, 0)

      // Simulate Wi-Fi -> 5G switch via online event / network interface change:
      // 1. Relay enters unverified probe state -> offer MUST NOT be sent over zombie Wi-Fi socket
      sig.forceHealthCheckAndReconnect()
      const peerBefore = handoffMesh.peers.get(remotePeerId)
      peerBefore.pendingIceRestart = true
      await handoffMesh.refreshIceServers({ force: true, reason: '5g-switch' })
      assert.equal(iceFetchCount, 1)
      assert.equal(sig.publishedOffers.length, 0)

      // 2. Fresh 5G WebSocket connects -> PeerConnection recreates with newly minted TURN servers and sends offer over verified 5G socket
      sig.verifiedOpen = true
      sig.dispatchEvent(new CustomEvent('relay-open', { detail: { url: 'wss://nostr.codin.gg' } }))
      await new Promise((resolve) => setTimeout(resolve, 50))

      assert.equal(sig.publishedOffers.length, 1)
      assert.equal(sig.publishedOffers[0].verifiedAtSend, true)
      const latestPcConfig = createdPcConfigs[createdPcConfigs.length - 1]
      assert.ok(
        latestPcConfig.iceServers.some((s) =>
          Array.isArray(s.urls) && s.urls.some((u) => u.startsWith('turn:'))
        )
      )
    } finally {
      handoffMesh.destroy()
    }
  })
})
