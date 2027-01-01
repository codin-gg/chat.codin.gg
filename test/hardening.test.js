import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import { createSignalingServer } from '../server.js'
import {
  validateCustomRelayUrl,
  isBlockedCustomRelayHost,
  isLoopbackRelayHost
} from '../public/js/signaling-nostr.js'
import {
  PeerMesh,
  loadOrCreateIdentity,
  exportEncryptedIdentityBackup,
  importEncryptedIdentityBackup,
  signEnvelope,
  signPresencePayload,
  isValidEnvelopeTimestamp,
  MAX_FUTURE_SKEW_MS,
  buildDmRoomId
} from '../public/js/mesh.js'

function createInMemoryMeshBus () {
  const signalings = new Set()
  const pcsByFp = new Map()
  let certSeq = 10

  function createSignaling (nostrHex) {
    class BusSignaling extends EventTarget {
      constructor () {
        super()
        this.pubkey = nostrHex
        this.rooms = new Set()
      }

      hasOpenRelay () { return true }
      getAggregateState () { return 'connected' }
      getRelaySnapshots () { return [] }
      connect () {}
      rotateSessionKeys () {}

      subscribeRoom (room) {
        this.rooms.add(room)
      }

      unsubscribeRoom (room) {
        this.rooms.delete(room)
      }

      destroy () {
        signalings.delete(this)
      }

      async publishRoomPresence (room, _peerId, payload) {
        return this.publishRoomEphemeral(room, payload)
      }

      async publishRoomEphemeral (room, payload, targetPubkey) {
        for (const peerSig of signalings) {
          if (peerSig === this) continue
          if (!peerSig.rooms.has(room)) continue
          if (targetPubkey && peerSig.pubkey !== targetPubkey) continue
          queueMicrotask(() => {
            peerSig.dispatchEvent(new CustomEvent('signal', {
              detail: {
                room,
                nostrPubkey: this.pubkey,
                payload: structuredClone(payload)
              }
            }))
          })
        }
        return true
      }
    }

    const sig = new BusSignaling()
    signalings.add(sig)
    return sig
  }

  function extractFp (sdp = '') {
    const m = /a=fingerprint:(sha-256 [0-9a-f:]+)/i.exec(sdp)
    return m ? m[1].toLowerCase() : null
  }

  function linkPcPair (pcA, pcB) {
    if (pcA._pairedPc === pcB) return
    pcA._pairedPc = pcB
    pcB._pairedPc = pcA
    for (const [id, dcA] of pcA._channels.entries()) {
      const dcB = pcB._channels.get(id)
      if (dcB) bridgeChannels(dcA, dcB)
    }
  }

  function bridgeChannels (dcA, dcB) {
    if (dcA._bridged === dcB) return
    dcA._bridged = dcB
    dcB._bridged = dcA
    queueMicrotask(() => {
      if (dcA.readyState === 'open') dcA.dispatchEvent(new Event('open'))
      if (dcB.readyState === 'open') dcB.dispatchEvent(new Event('open'))
    })
  }

  function createRtcFactory (recordedConfigs = []) {
    return (pcConfig) => {
      recordedConfigs.push(pcConfig)
      certSeq += 1
      const byteHex = (certSeq % 250 + 1).toString(16).padStart(2, '0')
      const localFp = `sha-256 ${Array.from({ length: 32 }, () => byteHex).join(':')}`
      const channels = new Map()
      let closed = false

      const pc = new EventTarget()
      pc.iceServers = pcConfig.iceServers
      pc.iceTransportPolicy = pcConfig.iceTransportPolicy || 'all'
      pc.signalingState = 'stable'
      pc.iceConnectionState = 'connected'
      pc.connectionState = 'connected'
      pc.localDescription = null
      pc.remoteDescription = null
      pc.currentRemoteDescription = null
      pc._channels = channels
      pc._pairedPc = null
      pc._localFp = localFp
      pcsByFp.set(localFp, pc)

      pc.createDataChannel = (label, opts = {}) => {
        const dc = new EventTarget()
        dc.label = label
        dc.id = opts.id ?? 0
        dc.readyState = 'open'
        dc.bufferedAmount = 0
        dc.binaryType = 'arraybuffer'
        dc._bridged = null
        dc.send = (data) => {
          if (closed || dc.readyState !== 'open') return
          const remote = dc._bridged
          if (!remote || remote.readyState !== 'open') return
          const payload = data instanceof Uint8Array
            ? data.buffer.slice(data.byteOffset, data.byteOffset + data.byteLength)
            : data
          queueMicrotask(() => {
            if (remote.readyState !== 'open') return
            const ev = new Event('message')
            ev.data = payload
            remote.dispatchEvent(ev)
          })
        }
        dc.close = () => {
          dc.readyState = 'closed'
        }
        channels.set(dc.id, dc)
        if (pc._pairedPc && pc._pairedPc._channels.has(dc.id)) {
          bridgeChannels(dc, pc._pairedPc._channels.get(dc.id))
        }
        queueMicrotask(() => {
          if (!closed) pc.dispatchEvent(new Event('negotiationneeded'))
        })
        return dc
      }

      pc.createOffer = async () => ({
        type: 'offer',
        sdp: `v=0\r\no=- ${certSeq} 1 IN IP4 127.0.0.1\r\na=fingerprint:${localFp}\r\n`
      })

      pc.createAnswer = async () => ({
        type: 'answer',
        sdp: `v=0\r\no=- ${certSeq} 2 IN IP4 127.0.0.1\r\na=fingerprint:${localFp}\r\n`
      })

      pc.setLocalDescription = async (desc) => {
        if (closed) throw new Error('closed')
        const type = desc?.type || (pc.signalingState === 'have-remote-offer' ? 'answer' : 'offer')
        const sdp = desc?.sdp || `v=0\r\no=- ${certSeq} 1 IN IP4 127.0.0.1\r\na=fingerprint:${localFp}\r\n`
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
        const remoteFp = extractFp(desc.sdp)
        const remotePc = remoteFp ? pcsByFp.get(remoteFp) : null
        if (remotePc && desc.type === 'answer') {
          linkPcPair(pc, remotePc)
        }
      }

      pc.addIceCandidate = async () => {}
      pc.close = () => {
        if (closed) return
        closed = true
        pc.connectionState = 'closed'
        pc.iceConnectionState = 'closed'
        for (const dc of channels.values()) {
          dc.readyState = 'closed'
        }
      }

      return pc
    }
  }

  return { createSignaling, createRtcFactory }
}

function wait (ms = 35) {
  return new Promise((resolve) => setTimeout(resolve, ms))
}

describe('Security hardening: CSP, SSRF relay validation, non-extractable keys & encrypted backups', () => {
  it('serves strict Content-Security-Policy & Permissions-Policy headers and embeds a static CSP meta tag in index.html', async () => {
    const html = await readFile(new URL('../public/index.html', import.meta.url), 'utf8')
    assert.match(html, /http-equiv="Content-Security-Policy"/)
    assert.match(html, /script-src 'self'/)
    assert.match(html, /object-src 'none'/)

    const server = createSignalingServer({ heartbeatMs: 0 })
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve))
    const { port } = server.address()
    try {
      const res = await fetch(`http://127.0.0.1:${port}/`)
      assert.equal(res.status, 200)
      const csp = res.headers.get('content-security-policy') || ''
      assert.match(csp, /default-src 'self'/)
      assert.match(csp, /script-src 'self'/)
      assert.match(csp, /object-src 'none'/)
      assert.ok(res.headers.get('permissions-policy'))
    } finally {
      await new Promise((resolve) => server.close(resolve))
    }
  })

  it('blocks SSRF / private / CGNAT / link-local / mDNS / plaintext ws:// custom Nostr relays', () => {
    assert.equal(isLoopbackRelayHost('localhost'), true)
    assert.equal(isLoopbackRelayHost('127.0.0.1'), true)
    assert.equal(isLoopbackRelayHost('[::1]'), true)
    assert.equal(isLoopbackRelayHost('192.168.1.10'), false)

    assert.equal(isBlockedCustomRelayHost('10.0.0.5'), true)
    assert.equal(isBlockedCustomRelayHost('172.20.1.4'), true)
    assert.equal(isBlockedCustomRelayHost('192.168.1.1'), true)
    assert.equal(isBlockedCustomRelayHost('169.254.169.254'), true)
    assert.equal(isBlockedCustomRelayHost('100.64.12.3'), true)
    assert.equal(isBlockedCustomRelayHost('[fd12:3456::1]'), true)
    assert.equal(isBlockedCustomRelayHost('[fe80::1]'), true)
    assert.equal(isBlockedCustomRelayHost('[::ffff:169.254.169.254]'), true)
    assert.equal(isBlockedCustomRelayHost('printer.local'), true)
    assert.equal(isBlockedCustomRelayHost('metadata.internal'), true)
    assert.equal(isBlockedCustomRelayHost('router.home.arpa'), true)
    assert.equal(isBlockedCustomRelayHost('nostr.codin.gg'), false)

    const httpsOrigin = { protocol: 'https:', hostname: 'chat.codin.gg' }
    const devOrigin = { protocol: 'http:', hostname: 'localhost' }

    assert.equal(validateCustomRelayUrl('wss://relay.damus.io/', httpsOrigin), 'wss://relay.damus.io/')
    assert.throws(() => validateCustomRelayUrl('ws://relay.damus.io', httpsOrigin), /wss:\/\//)
    assert.throws(() => validateCustomRelayUrl('ws://relay.damus.io', devOrigin), /wss:\/\//)
    assert.throws(() => validateCustomRelayUrl('wss://192.168.1.25:7777', devOrigin), /Private|internal/i)
    assert.throws(() => validateCustomRelayUrl('wss://169.254.169.254/nostr', httpsOrigin), /Private|internal/i)
    assert.throws(() => validateCustomRelayUrl('ws://localhost:8080/nostr', httpsOrigin), /HTTPS|Loopback/i)
    assert.equal(validateCustomRelayUrl('ws://localhost:8080/nostr', devOrigin), 'ws://localhost:8080/nostr')
  })

  it('generates non-extractable session private keys and round-trips passphrase-encrypted identity backups', async () => {
    const id = await loadOrCreateIdentity()
    assert.equal(id.privateKey.extractable, false)

    await assert.rejects(
      () => exportEncryptedIdentityBackup(id, 'short'),
      /at least 8 characters/
    )

    const backup = await exportEncryptedIdentityBackup(id, 'correct-horse-battery')
    assert.equal(backup.format, 'chat.codin.gg:identity-backup:v1')
    assert.equal(backup.fingerprint, id.fingerprint)
    assert.ok(backup.ciphertext)
    assert.equal('pkcs8' in backup, false)

    await assert.rejects(
      () => importEncryptedIdentityBackup(backup, 'wrong-passphrase-123'),
      /Incorrect passphrase|tampered/i
    )

    const restored = await importEncryptedIdentityBackup(backup, 'correct-horse-battery')
    assert.equal(restored.fingerprint, id.fingerprint)
    assert.equal(restored.pubkey, id.pubkey)
    assert.equal(restored.privateKey.extractable, false)
    const testEnv = await signEnvelope(restored, {
      id: 'backup_sig_check',
      kind: 'msg',
      room: '#lobby',
      from: 'p_test',
      nick: restored.nick,
      fingerprint: restored.fingerprint,
      ts: Date.now(),
      body: 'verified restored key'
    })
    assert.equal(testEnv.pubkey, id.pubkey)
  })
})

describe('Signed presence, peer ownership, clock skew bounds, opt-in files, moderation, DMs & private channels', () => {
  it('rejects unsigned presence, peerId spoofing, and +5m future clock skew', async () => {
    assert.equal(isValidEnvelopeTimestamp(Date.now()), true)
    assert.equal(isValidEnvelopeTimestamp(Date.now() + MAX_FUTURE_SKEW_MS + 10_000), false)
    assert.equal(isValidEnvelopeTimestamp(-1), false)

    const bus = createInMemoryMeshBus()
    const aliceId = await loadOrCreateIdentity()
    const bobId = await loadOrCreateIdentity()
    const malloryId = await loadOrCreateIdentity()

    const bobSig = bus.createSignaling('b'.repeat(64))
    const bob = new PeerMesh(bobId, {
      peerId: 'p_bob_sec',
      signaling: bobSig,
      rtcFactory: bus.createRtcFactory(),
      pingIntervalMs: 0,
      statsIntervalMs: 0,
      presenceIntervalMs: 0,
      gossipIntervalMs: 0
    })
    bob.joinRoom('#lobby')

    try {
      // 1. Unsigned announce is ignored
      bobSig.dispatchEvent(new CustomEvent('signal', {
        detail: {
          room: '#lobby',
          nostrPubkey: 'a'.repeat(64),
          payload: {
            msgId: 'unsigned_ann_1',
            type: 'announce',
            room: '#lobby',
            peerId: 'p_alice_sec',
            nostrPubkey: 'a'.repeat(64),
            nick: 'alice',
            fingerprint: aliceId.fingerprint,
            ts: Date.now()
          }
        }
      }))
      await wait(25)
      assert.equal(bob.roomPeers.get('#lobby').size, 0)

      // 2. Valid signed announce from Alice registers p_alice_sec -> aliceId.pubkey
      const validAnn = await signPresencePayload(aliceId, {
        msgId: 'signed_ann_1',
        type: 'announce',
        room: '#lobby',
        peerId: 'p_alice_sec',
        nostrPubkey: 'a'.repeat(64),
        nick: 'alice',
        fingerprint: aliceId.fingerprint,
        ts: Date.now()
      })
      bobSig.dispatchEvent(new CustomEvent('signal', {
        detail: {
          room: '#lobby',
          nostrPubkey: 'a'.repeat(64),
          payload: validAnn
        }
      }))
      await wait(25)
      assert.equal(bob.roomPeers.get('#lobby').has('p_alice_sec'), true)

      // 3. Mallory signs a spoofed leave claiming peerId: p_alice_sec -> rejected by peerId ownership check!
      const spoofedLeave = await signPresencePayload(malloryId, {
        msgId: 'spoof_leave_1',
        type: 'leave',
        room: '#lobby',
        peerId: 'p_alice_sec',
        nostrPubkey: 'c'.repeat(64),
        nick: 'mallory',
        fingerprint: malloryId.fingerprint,
        ts: Date.now()
      })
      bobSig.dispatchEvent(new CustomEvent('signal', {
        detail: {
          room: '#lobby',
          nostrPubkey: 'c'.repeat(64),
          payload: spoofedLeave
        }
      }))
      await wait(25)
      assert.equal(bob.roomPeers.get('#lobby').has('p_alice_sec'), true)

      // 4. Future-skewed announce (+15 minutes) is rejected
      const futureAnn = await signPresencePayload(malloryId, {
        msgId: 'future_ann_1',
        type: 'announce',
        room: '#lobby',
        peerId: 'p_mallory_sec',
        nostrPubkey: 'c'.repeat(64),
        nick: 'mallory',
        fingerprint: malloryId.fingerprint,
        ts: Date.now() + 15 * 60 * 1000
      })
      bobSig.dispatchEvent(new CustomEvent('signal', {
        detail: {
          room: '#lobby',
          nostrPubkey: 'c'.repeat(64),
          payload: futureAnn
        }
      }))
      await wait(25)
      assert.equal(bob.roomPeers.get('#lobby').has('p_mallory_sec'), false)
    } finally {
      bob.destroy()
    }
  })

  it('enforces recipient opt-in file consent, TURN relay ICE policy, peer blocklist, DMs, reactions, ACKs & private /channel invites', async () => {
    const bus = createInMemoryMeshBus()
    const aliceConfigs = []
    const aliceId = await loadOrCreateIdentity()
    const bobId = await loadOrCreateIdentity()
    const eveId = await loadOrCreateIdentity()

    const alice = new PeerMesh(aliceId, {
      peerId: 'p_alice_1',
      signaling: bus.createSignaling('1'.repeat(64)),
      rtcFactory: bus.createRtcFactory(aliceConfigs),
      requireFileAccept: true,
      pingIntervalMs: 0,
      statsIntervalMs: 0,
      presenceIntervalMs: 0,
      gossipIntervalMs: 0
    })
    const bob = new PeerMesh(bobId, {
      peerId: 'p_bob_2',
      signaling: bus.createSignaling('2'.repeat(64)),
      rtcFactory: bus.createRtcFactory(),
      requireFileAccept: true,
      pingIntervalMs: 0,
      statsIntervalMs: 0,
      presenceIntervalMs: 0,
      gossipIntervalMs: 0
    })
    const eve = new PeerMesh(eveId, {
      peerId: 'p_eve_3',
      signaling: bus.createSignaling('3'.repeat(64)),
      rtcFactory: bus.createRtcFactory(),
      requireFileAccept: true,
      pingIntervalMs: 0,
      statsIntervalMs: 0,
      presenceIntervalMs: 0,
      gossipIntervalMs: 0
    })

    try {
      // Enable TURN IP Privacy policy on Alice before connecting
      assert.equal(alice.setIceTransportPolicy('relay'), 'relay')

      alice.joinRoom('#lobby')
      bob.joinRoom('#lobby')
      eve.joinRoom('#lobby')
      await wait(80)

      assert.equal(alice.getPeersInRoom('#lobby').length, 2)
      assert.equal(bob.getPeersInRoom('#lobby').length, 2)
      assert.ok(aliceConfigs.length > 0)
      assert.equal(aliceConfigs[0].iceTransportPolicy, 'relay')

      // 1. Dedicated 1:1 DM thread + Delivery ACK + Signed Reaction + Reply
      const bobDms = []
      const aliceAcks = []
      const aliceReactions = []
      bob.addEventListener('direct-message', ({ detail }) => bobDms.push(detail))
      alice.addEventListener('message-ack', ({ detail }) => aliceAcks.push(detail))
      alice.addEventListener('chat-reaction', ({ detail }) => aliceReactions.push(detail))

      const dmRes = await alice.sendDirectMessage('#lobby', `~${bobId.nick}#${bobId.fingerprint}`, 'hey bob!')
      await wait(45)

      const expectedDmRoom = buildDmRoomId(aliceId.fingerprint, bobId.fingerprint)
      assert.equal(dmRes.dmRoom, expectedDmRoom)
      assert.equal(bobDms.length, 1)
      assert.equal(bobDms[0].body, 'hey bob!')
      assert.equal(bobDms[0].dmRoom, expectedDmRoom)
      assert.ok(aliceAcks.some((a) => a.id === dmRes.envelope.id && a.ackCount >= 1))

      // Bob reacts to Alice's message & replies inside the DM room
      await bob.sendReaction(expectedDmRoom, dmRes.envelope.id, '👍')
      const aliceDms = []
      alice.addEventListener('direct-message', ({ detail }) => aliceDms.push(detail))
      await bob.sendRoomMessage(expectedDmRoom, 'loud and clear', 'msg', {
        replyTo: { id: dmRes.envelope.id, author: `~${aliceId.nick}#${aliceId.fingerprint}`, preview: 'hey bob!' }
      })
      await wait(45)

      assert.equal(aliceReactions.length, 1)
      assert.equal(aliceReactions[0].emoji, '👍')
      assert.equal(aliceReactions[0].targetId, dmRes.envelope.id)
      assert.equal(aliceDms.length, 1)
      assert.equal(aliceDms[0].meta?.replyTo?.id, dmRes.envelope.id)

      // 2. Opt-in P2P File Transfer: offer -> zero incoming chunk buffer -> accept -> complete
      const bobOffers = []
      const bobCompleted = []
      const eveDeclined = []
      bob.addEventListener('file-offer', ({ detail }) => bobOffers.push(detail))
      bob.addEventListener('file-complete', ({ detail }) => bobCompleted.push(detail))
      alice.addEventListener('file-declined', ({ detail }) => eveDeclined.push(detail))

      const payloadBytes = new TextEncoder().encode('hello opt-in p2p file transfer!')
      const fileObj = new File([payloadBytes], 'notes.txt', { type: 'text/plain' })
      await alice.sendFileToRoom('#lobby', fileObj)
      await wait(40)

      assert.equal(bobOffers.length, 1)
      assert.equal(bobOffers[0].name, 'notes.txt')
      // Before consent, Bob has NOT allocated an incomingFiles transfer buffer!
      assert.equal(bob.incomingFiles.size, 0)

      // Eve declines -> Alice receives file-declined
      const evePendingId = [...eve.pendingFileOffers.keys()][0]
      assert.ok(evePendingId)
      assert.equal(await eve.declineFileTransfer(evePendingId), true)
      await wait(35)
      assert.equal(eveDeclined.length, 1)

      // Bob accepts -> Alice streams file-meta + chunks -> Bob verifies SHA-256 and emits file-complete
      assert.equal(await bob.acceptFileTransfer(bobOffers[0].transferId), true)
      await wait(60)
      assert.equal(bobCompleted.length, 1)
      assert.equal(await bobCompleted[0].blob.text(), 'hello opt-in p2p file transfer!')

      // 3. Passwordless invite-only private /channel + /invite
      const bobInvited = []
      bob.addEventListener('private-channel-invited', ({ detail }) => bobInvited.push(detail))

      const priv = await alice.createPrivateChannel([`~${bobId.nick}#${bobId.fingerprint}`])
      assert.match(priv.room, /^#priv-[0-9a-f]{10}$/)
      await wait(80)

      assert.equal(bobInvited.length, 1)
      assert.equal(bob.joinedRooms.has(priv.room), true)
      assert.equal(eve.joinedRooms.has(priv.room), false)

      // Uninvited Eve is blocked locally by joinRoom AND rejected on the wire if she spoofs presence in priv.room
      assert.throws(() => eve.joinRoom(priv.room), /invite-only/i)

      const eveIntrusionAnn = await signPresencePayload(eveId, {
        msgId: 'eve_intrude_1',
        type: 'announce',
        room: priv.room,
        peerId: 'p_eve_3',
        nostrPubkey: '3'.repeat(64),
        nick: eveId.nick,
        fingerprint: eveId.fingerprint,
        ts: Date.now()
      })
      await eve.signaling.publishRoomPresence(priv.room, 'p_eve_3', eveIntrusionAnn)
      await wait(45)
      assert.equal(alice.roomPeers.get(priv.room)?.has('p_eve_3') || false, false)
      assert.equal(bob.roomPeers.get(priv.room)?.has('p_eve_3') || false, false)

      const evePrivateMsgs = []
      const bobPrivateMsgs = []
      eve.addEventListener('chat-message', ({ detail }) => {
        if (detail.room === priv.room) evePrivateMsgs.push(detail)
      })
      bob.addEventListener('chat-message', ({ detail }) => {
        if (detail.room === priv.room) bobPrivateMsgs.push(detail)
      })

      await alice.sendRoomMessage(priv.room, 'secret plan for bob only')
      await wait(45)
      assert.equal(bobPrivateMsgs.length, 1)
      assert.equal(bobPrivateMsgs[0].body, 'secret plan for bob only')
      assert.equal(evePrivateMsgs.length, 0)

      // Now Alice invites Eve via /invite -> updated signed ACL admits Eve!
      const invRes = await alice.inviteToPrivateChannel(priv.room, [`~${eveId.nick}#${eveId.fingerprint}`])
      assert.equal(invRes.added.length, 1)
      await wait(80)

      await alice.sendRoomMessage(priv.room, 'welcome aboard eve!')
      await wait(45)
      assert.equal(evePrivateMsgs.some((m) => m.body === 'welcome aboard eve!'), true)

      // 4. Local peer blocklist drops messages from blocked user
      bob.blockPeer(`~${eveId.nick}#${eveId.fingerprint}`)
      const bobLobbyMsgs = []
      bob.addEventListener('chat-message', ({ detail }) => {
        if (detail.room === '#lobby') bobLobbyMsgs.push(detail)
      })
      const forgedOrRelayEnv = await signEnvelope(eveId, {
        id: 'eve_blocked_msg_1',
        kind: 'msg',
        room: '#lobby',
        from: 'p_eve_3',
        nick: eveId.nick,
        fingerprint: eveId.fingerprint,
        ts: Date.now(),
        body: 'spam from eve'
      })
      // Even if relayed over Alice's open channel to Bob, Bob drops Eve's pubkey/fingerprint
      const alicePeerOnBob = bob.peers.get('p_alice_1')
      if (alicePeerOnBob?.chatChannel) {
        const ev = new Event('message')
        ev.data = JSON.stringify(forgedOrRelayEnv)
        alicePeerOnBob.chatChannel.dispatchEvent(ev)
      }
      await wait(30)
      assert.equal(bobLobbyMsgs.length, 0)
      assert.equal(bob.unblockPeer(eveId.fingerprint), true)
    } finally {
      alice.destroy()
      bob.destroy()
      eve.destroy()
    }
  })

  it('forwards signed chat envelopes across multi-hop mesh overlays when direct-peer fanout is capped', async () => {
    const bus = createInMemoryMeshBus()
    const id1 = await loadOrCreateIdentity()
    const id2 = await loadOrCreateIdentity()
    const id3 = await loadOrCreateIdentity()
    const id4 = await loadOrCreateIdentity()

    // 4-node ring with maxDirectPeersPerRoom: 2 -> each node connects only to its 2 ring neighbors (1<->2<->3<->4<->1), so 1 and 3 have NO direct link
    const mesh1 = new PeerMesh(id1, {
      peerId: 'p_node_1',
      signaling: bus.createSignaling('a'.repeat(64)),
      rtcFactory: bus.createRtcFactory(),
      maxDirectPeersPerRoom: 2,
      pingIntervalMs: 0,
      statsIntervalMs: 0,
      presenceIntervalMs: 0,
      gossipIntervalMs: 0
    })
    const mesh2 = new PeerMesh(id2, {
      peerId: 'p_node_2',
      signaling: bus.createSignaling('b'.repeat(64)),
      rtcFactory: bus.createRtcFactory(),
      maxDirectPeersPerRoom: 2,
      pingIntervalMs: 0,
      statsIntervalMs: 0,
      presenceIntervalMs: 0,
      gossipIntervalMs: 0
    })
    const mesh3 = new PeerMesh(id3, {
      peerId: 'p_node_3',
      signaling: bus.createSignaling('c'.repeat(64)),
      rtcFactory: bus.createRtcFactory(),
      maxDirectPeersPerRoom: 2,
      pingIntervalMs: 0,
      statsIntervalMs: 0,
      presenceIntervalMs: 0,
      gossipIntervalMs: 0
    })
    const mesh4 = new PeerMesh(id4, {
      peerId: 'p_node_4',
      signaling: bus.createSignaling('d'.repeat(64)),
      rtcFactory: bus.createRtcFactory(),
      maxDirectPeersPerRoom: 2,
      pingIntervalMs: 0,
      statsIntervalMs: 0,
      presenceIntervalMs: 0,
      gossipIntervalMs: 0
    })

    try {
      mesh1.joinRoom('#scale')
      mesh2.joinRoom('#scale')
      mesh3.joinRoom('#scale')
      mesh4.joinRoom('#scale')
      await wait(90)

      assert.equal(mesh1.peers.has('p_node_2'), true)
      assert.equal(mesh1.peers.has('p_node_4'), true)
      assert.equal(mesh1.peers.has('p_node_3'), false)
      assert.equal(mesh3.peers.has('p_node_1'), false)

      const node3Received = []
      mesh3.addEventListener('chat-message', ({ detail }) => node3Received.push(detail))

      await mesh1.sendRoomMessage('#scale', 'multi-hop signed message across ring!')
      await wait(60)

      assert.equal(node3Received.length, 1)
      assert.equal(node3Received[0].body, 'multi-hop signed message across ring!')
      assert.equal(node3Received[0].fingerprint, id1.fingerprint)
      assert.equal(node3Received[0].verified, true)
    } finally {
      mesh1.destroy()
      mesh2.destroy()
      mesh3.destroy()
      mesh4.destroy()
    }
  })
})
