// SPDX-License-Identifier: 0BSD

import assert from 'node:assert/strict'
import test from 'node:test'

import {
  DEFAULT_ANON_TURN_CAP_BYTES,
  DEFAULT_ICE_ENDPOINT,
  DEFAULT_SHORT_TURN_TTL_SECONDS,
  DEFAULT_VERIFIED_TURN_CAP_BYTES,
  IceServerManager,
  RtcPeerSession,
  TurnBudgetTracker,
  buildIceEndpointUrl,
  cloneIceServerList,
  extractAllNormalizedSdpFingerprints,
  extractSdpFingerprints,
  extractSha256Fingerprint,
  fetchRemoteIceServers,
  hasTurnIceServer,
  inspectActiveCandidatePair,
  normalizeCandidateType,
  parseIceCandidate,
  resolveIceServers,
  signDtlsProof,
  verifyDtlsProof
} from '../../public/js/core/rtc-session.js'
import { createEd25519Identity } from '../../public/js/core/sshsig.js'

const FP_A = 'sha-256 ' + Array.from({ length: 32 }, (_, i) => (i + 1).toString(16).padStart(2, '0')).join(':')
const FP_B = 'sha-256 ' + Array.from({ length: 32 }, (_, i) => (254 - i).toString(16).padStart(2, '0')).join(':')
const FP_MITM = 'sha-256 ' + Array.from({ length: 32 }, () => 'ee').join(':')

function makeSdp (type, fp) {
  return [
    'v=0',
    `a=setup:${type === 'offer' ? 'actpass' : 'active'}`,
    `a=fingerprint:${fp}`,
    ''
  ].join('\r\n')
}

class MockDataChannel extends EventTarget {
  constructor (label, options = {}) {
    super()
    this.label = label
    this.id = options.id ?? 0
    this.readyState = 'connecting'
    this.binaryType = 'arraybuffer'
    this.peerChannel = null
  }

  open () {
    if (this.readyState === 'open') return
    this.readyState = 'open'
    this.dispatchEvent(new Event('open'))
  }

  send (data) {
    if (this.peerChannel && this.peerChannel.readyState === 'open') {
      queueMicrotask(() => {
        this.peerChannel.dispatchEvent(new MessageEvent('message', { data }))
      })
    }
  }

  close () {
    if (this.readyState === 'closed') return
    this.readyState = 'closed'
    this.dispatchEvent(new Event('close'))
  }
}

class MockPeerConnection extends EventTarget {
  constructor (config, fingerprint, linkPair) {
    super()
    this.config = config
    this.fingerprint = fingerprint
    this.linkPair = linkPair
    this.signalingState = 'stable'
    this.iceConnectionState = 'new'
    this.connectionState = 'new'
    this.localDescription = null
    this.remoteDescription = null
    this.channels = new Map()
    this.addedCandidates = []
    this.statsReport = new Map()
    this.onnegotiationneeded = null
  }

  createDataChannel (label, options = {}) {
    const ch = new MockDataChannel(label, options)
    this.channels.set(label, ch)
    queueMicrotask(() => {
      this.dispatchEvent(new Event('negotiationneeded'))
    })
    return ch
  }

  async createOffer () {
    return { type: 'offer', sdp: makeSdp('offer', this.fingerprint) }
  }

  async createAnswer () {
    return { type: 'answer', sdp: makeSdp('answer', this.fingerprint) }
  }

  async setLocalDescription (desc) {
    if (desc?.type === 'rollback') {
      this.signalingState = 'stable'
      this.localDescription = null
      return
    }
    const effective = desc || (this.signalingState === 'have-remote-offer'
      ? await this.createAnswer()
      : await this.createOffer())
    this.localDescription = effective
    this.signalingState = effective.type === 'offer' ? 'have-local-offer' : 'stable'
    if (this.signalingState === 'stable' && this.remoteDescription) {
      this.linkPair(this)
    }
    queueMicrotask(() => {
      const endEv = Object.assign(new Event('icecandidate'), { candidate: null })
      this.dispatchEvent(endEv)
    })
  }

  async setRemoteDescription (desc) {
    this.remoteDescription = desc
    this.signalingState = desc.type === 'offer' ? 'have-remote-offer' : 'stable'
    if (this.signalingState === 'stable' && this.localDescription) {
      this.linkPair(this)
    }
  }

  async addIceCandidate (cand) {
    this.addedCandidates.push(cand)
  }

  restartIce () {
    this.restarted = true
  }

  async getStats () {
    return this.statsReport
  }

  close () {
    this.connectionState = 'closed'
    this.signalingState = 'closed'
    for (const ch of this.channels.values()) ch.close()
  }
}

test('core/rtc-session: ICE/TURN URL builder, ?ttl=300 resolution, and IceServerManager', async () => {
  assert.equal(buildIceEndpointUrl(null), null)
  assert.equal(buildIceEndpointUrl('   '), null)
  assert.equal(buildIceEndpointUrl(DEFAULT_ICE_ENDPOINT), DEFAULT_ICE_ENDPOINT)
  assert.equal(
    buildIceEndpointUrl(DEFAULT_ICE_ENDPOINT, { ttlSeconds: DEFAULT_SHORT_TURN_TTL_SECONDS }),
    'https://ice.codin.gg/v1/ice?ttl=300'
  )
  // Clamping [60, 7200] and relative URL fallback
  assert.equal(buildIceEndpointUrl('/v1/ice', { ttlSeconds: 10 }), '/v1/ice?ttl=60')
  assert.equal(buildIceEndpointUrl('/v1/ice?foo=1', { ttlSeconds: 99999 }), '/v1/ice?foo=1&ttl=7200')

  // Default fallback & port 53 filtering
  const defaults = resolveIceServers()
  assert.equal(hasTurnIceServer(defaults), false)

  const filtered = resolveIceServers([
    null,
    { urls: ['stun:stun.cloudflare.com:53', 'stun:stun.cloudflare.com:3478'] },
    { urls: 'turn:turn.cloudflare.com:3478?transport=udp' }, // dropped: missing creds
    {
      urls: ['stun:stun.cloudflare.com:3478', 'turns:turn.cloudflare.com:5349?transport=tcp'],
      username: 'u1',
      credential: 'c1'
    }
  ])
  assert.equal(filtered.length, 2)
  assert.equal(hasTurnIceServer(filtered), true)

  const seenRequests = []
  const mockFetch = async (url, init) => {
    seenRequests.push({ url, headers: init.headers })
    return {
      ok: true,
      json: async () => ({
        ttl: 300,
        iceServers: [{
          urls: ['stun:stun.cloudflare.com:3478', 'turns:turn.cloudflare.com:5349?transport=tcp'],
          username: 'ephem',
          credential: 'secret'
        }]
      })
    }
  }

  const remote = await fetchRemoteIceServers(DEFAULT_ICE_ENDPOINT, {
    fetchImpl: mockFetch,
    authToken: 'tok_123',
    ttlSeconds: 300
  })
  assert.equal(remote.ttlSeconds, 300)
  assert.equal(remote.relayAvailable, true)
  assert.equal(seenRequests[0].url, 'https://ice.codin.gg/v1/ice?ttl=300')
  assert.equal(seenRequests[0].headers.Authorization, 'Bearer tok_123')

  // Failure returns null gracefully
  assert.equal(await fetchRemoteIceServers(DEFAULT_ICE_ENDPOINT, {
    fetchImpl: async () => ({ ok: false })
  }), null)

  // IceServerManager lifecycle
  const mgr = new IceServerManager({
    fetchImpl: mockFetch,
    ttlSeconds: 300,
    minRefreshIntervalMs: 60000
  })
  let updatedEvent = null
  let policyEvent = null
  mgr.addEventListener('updated', (e) => { updatedEvent = e.detail })
  mgr.addEventListener('policy-changed', (e) => { policyEvent = e.detail })

  await mgr.refresh()
  assert.equal(mgr.hasTurnRelay(), true)
  assert.equal(updatedEvent.ttlSeconds, 300)
  // Cached within minRefreshIntervalMs
  await mgr.refresh()
  assert.equal(seenRequests.length, 2)

  mgr.setIceTransportPolicy('relay')
  assert.equal(mgr.getRtcConfiguration().iceTransportPolicy, 'relay')
  assert.equal(policyEvent.iceTransportPolicy, 'relay')
  mgr.destroy()
})

test('core/rtc-session: DTLS fingerprint extraction, multi-section MITM guard, and Ed25519 proof', async () => {
  const idA = await createEd25519Identity('alice')
  const idEve = await createEd25519Identity('eve')

  const validSdp = makeSdp('offer', FP_A)
  assert.equal(extractAllNormalizedSdpFingerprints(validSdp).length, 1)
  assert.equal(extractSdpFingerprints(validSdp)[0], FP_A)
  assert.equal(extractSha256Fingerprint(validSdp), FP_A)

  // Conflicting fingerprints across media sections must be rejected
  const splitMitmSdp = `${validSdp}a=fingerprint:${FP_MITM}\r\n`
  assert.equal(extractSha256Fingerprint(splitMitmSdp), null)

  const proof = await signDtlsProof(idA, {
    from: 'p_alice',
    to: 'p_bob',
    room: 'drop-1',
    dtlsFingerprint: FP_A,
    ts: 1735689600000
  })

  const ok = await verifyDtlsProof(proof, {
    expectedFrom: 'p_alice',
    expectedTo: 'p_bob',
    expectedRoom: 'drop-1',
    remoteSdp: validSdp,
    expectedPubkey: idA.pubkey,
    nowMs: 1735689605000
  })
  assert.equal(ok.valid, true)
  assert.equal(ok.dtlsFingerprint, FP_A)

  // Reject split-SDP MITM, missing proof, routing mismatch, expired timestamp, wrong pubkey, forged sig
  assert.equal((await verifyDtlsProof(proof, {
    expectedFrom: 'p_alice',
    expectedTo: 'p_bob',
    expectedRoom: 'drop-1',
    remoteSdp: splitMitmSdp,
    nowMs: 1735689605000
  })).valid, false)

  assert.equal((await verifyDtlsProof(null, {
    expectedFrom: 'p_alice',
    expectedTo: 'p_bob',
    expectedRoom: 'drop-1',
    remoteSdp: validSdp
  })).valid, false)

  assert.equal((await verifyDtlsProof(proof, {
    expectedFrom: 'p_alice',
    expectedTo: 'p_wrong',
    expectedRoom: 'drop-1',
    remoteSdp: validSdp,
    nowMs: 1735689605000
  })).valid, false)

  assert.equal((await verifyDtlsProof(proof, {
    expectedFrom: 'p_alice',
    expectedTo: 'p_bob',
    expectedRoom: 'drop-1',
    remoteSdp: validSdp,
    nowMs: 1735699999999
  })).valid, false)

  assert.equal((await verifyDtlsProof(proof, {
    expectedFrom: 'p_alice',
    expectedTo: 'p_bob',
    expectedRoom: 'drop-1',
    remoteSdp: validSdp,
    expectedPubkey: idEve.pubkey,
    nowMs: 1735689605000
  })).valid, false)

  const parsedCand = parseIceCandidate('candidate:1 1 UDP 2122252543 192.168.1.10 54321 typ host')
  assert.equal(parsedCand.type, 'host')
  assert.equal(parsedCand.protocol, 'udp')
  assert.equal(parseIceCandidate(''), null)
  assert.equal(parseIceCandidate('short line'), null)
})

test('core/rtc-session: inspectActiveCandidatePair across host/srflx/prflx/relay and TurnBudgetTracker', async () => {
  assert.equal(normalizeCandidateType('host'), 'host')
  assert.equal(normalizeCandidateType('serverreflexive'), 'srflx')
  assert.equal(normalizeCandidateType('peerreflexive'), 'prflx')
  assert.equal(normalizeCandidateType('relayed'), 'relay')
  assert.equal(normalizeCandidateType('other'), 'unknown')
  assert.equal(normalizeCandidateType(''), 'unknown')

  const emptyInfo = await inspectActiveCandidatePair(null)
  assert.equal(emptyInfo.candidateType, 'unknown')
  assert.equal(emptyInfo.isRelay, false)

  // Direct srflx -> prflx path via W3C transport.selectedCandidatePairId
  const directStats = new Map([
    ['t1', { id: 't1', type: 'transport', selectedCandidatePairId: 'cp1' }],
    ['cp1', {
      id: 'cp1',
      type: 'candidate-pair',
      state: 'succeeded',
      nominated: true,
      localCandidateId: 'loc1',
      remoteCandidateId: 'rem1',
      currentRoundTripTime: 0.018,
      availableOutgoingBitrate: 25000000,
      bytesSent: 1048576,
      bytesReceived: 2048
    }],
    ['loc1', { id: 'loc1', type: 'local-candidate', candidateType: 'srflx', protocol: 'udp' }],
    ['rem1', { id: 'rem1', type: 'remote-candidate', candidateType: 'prflx', protocol: 'udp' }]
  ])
  const directRes = await inspectActiveCandidatePair({ getStats: async () => directStats })
  assert.equal(directRes.candidateType, 'srflx')
  assert.equal(directRes.remoteCandidateType, 'prflx')
  assert.equal(directRes.isRelay, false)
  assert.equal(directRes.currentRoundTripTimeMs, 18)
  assert.equal(directRes.bytesSent, 1048576)

  // Relay path (local host, remote relay -> still consumes TURN relay!)
  const relayStats = [
    {
      id: 'cp2',
      type: 'candidate-pair',
      state: 'succeeded',
      selected: true,
      localCandidateId: 'loc2',
      remoteCandidateId: 'rem2',
      bytesSent: 4096,
      bytesReceived: 8192
    },
    { id: 'loc2', type: 'local-candidate', candidateType: 'host', protocol: 'tcp' },
    { id: 'rem2', type: 'remote-candidate', candidateType: 'relay', protocol: 'tcp' }
  ]
  const relayRes = await inspectActiveCandidatePair({ getStats: async () => relayStats })
  assert.equal(relayRes.candidateType, 'relay')
  assert.equal(relayRes.isRelay, true)
  assert.equal(relayRes.protocol, 'tcp')

  // TurnBudgetTracker: unlimited on direct P2P, 64 MiB anonymous cap, 256 MiB verified @github SSHSIG cap
  const tracker = new TurnBudgetTracker()
  assert.equal(DEFAULT_ANON_TURN_CAP_BYTES, 64 * 1024 * 1024)
  assert.equal(DEFAULT_VERIFIED_TURN_CAP_BYTES, 256 * 1024 * 1024)

  // 10 GiB over direct P2P is unrestricted
  const tenGib = 10 * 1024 * 1024 * 1024
  assert.equal(tracker.canTransfer(tenGib, { isRelay: false }).allowed, true)
  assert.equal(tracker.recordBytes(tenGib, { isRelay: false }).exceeded, false)

  // Anonymous over TURN relay capped at 64 MiB
  assert.equal(tracker.canTransfer(65 * 1024 * 1024, { isRelay: true, isVerified: false }).allowed, false)
  assert.equal(tracker.canTransfer(64 * 1024 * 1024, { isRelay: true, isVerified: false }).allowed, true)

  // Verified @github SSHSIG over TURN relay allowed up to 256 MiB
  assert.equal(tracker.canTransfer(128 * 1024 * 1024, { isRelay: true, isVerified: true }).allowed, true)
  const rec1 = tracker.recordBytes(60 * 1024 * 1024, { isRelay: true, isVerified: false })
  assert.equal(rec1.allowed, true)
  const rec2 = tracker.recordBytes(10 * 1024 * 1024, { isRelay: true, isVerified: false })
  assert.equal(rec2.exceeded, true)
  tracker.reset()
  assert.equal(tracker.relayBytesUsed, 0)
})

test('core/rtc-session: RtcPeerSession polite/impolite handshake, 5G restartIce, and MITM teardown', async () => {
  const idAlice = await createEd25519Identity('alice')
  const idBob = await createEd25519Identity('bob')
  const idMitm = await createEd25519Identity('mallory')

  function linkPair () {
    const chA = sessionA?.getChannel('data')
    const chB = sessionB?.getChannel('data')
    if (chA && chB && sessionA.pc.signalingState === 'stable' && sessionB.pc.signalingState === 'stable') {
      chA.peerChannel = chB
      chB.peerChannel = chA
      chA.open()
      chB.open()
    }
  }

  const sessionA = new RtcPeerSession({
    localPeerId: 'p_alice',
    remotePeerId: 'p_bob',
    room: 'drop-room',
    identity: idAlice,
    rtcFactory: (cfg) => new MockPeerConnection(cfg, FP_A, linkPair),
    sendSignal: async (pkt) => {
      queueMicrotask(() => sessionB.handleSignal(pkt))
      return true
    }
  })

  const sessionB = new RtcPeerSession({
    localPeerId: 'p_bob',
    remotePeerId: 'p_alice',
    room: 'drop-room',
    identity: idBob,
    rtcFactory: (cfg) => new MockPeerConnection(cfg, FP_B, linkPair),
    sendSignal: async (pkt) => {
      queueMicrotask(() => sessionA.handleSignal(pkt))
      return true
    }
  })

  assert.equal(sessionA.polite, true)
  assert.equal(sessionB.polite, false)

  const messagesAtB = []
  sessionB.addEventListener('message', (e) => messagesAtB.push(e.detail.data))

  await new Promise((resolve) => setTimeout(resolve, 40))
  assert.equal(sessionA.dtlsStatus, 'verified')
  assert.equal(sessionB.dtlsStatus, 'verified')

  sessionA.getChannel('data').send('hello-over-verified-dtls')
  await new Promise((resolve) => setTimeout(resolve, 15))
  assert.deepEqual(messagesAtB, ['hello-over-verified-dtls'])

  // ICE candidate forwarding & 5G ICE restart
  await sessionB.handleSignal({
    type: 'ice',
    room: 'drop-room',
    from: 'p_alice',
    to: 'p_bob',
    data: { candidate: 'candidate:1 1 UDP 2122252543 10.0.0.2 50000 typ host' }
  })
  assert.equal(sessionB.pc.addedCandidates.length, 1)

  await sessionA.restartIce('5g-handoff')
  await new Promise((resolve) => setTimeout(resolve, 30))
  assert.equal(sessionA.pc.restarted, true)
  assert.equal(sessionA.pc.signalingState, 'stable')

  // MITM injection with different signing key or tampered SDP fingerprint immediately destroys session
  let mitmAlert = null
  sessionB.addEventListener('dtls-mitm-alert', (e) => { mitmAlert = e.detail })
  const forgedProof = await signDtlsProof(idMitm, {
    from: 'p_alice',
    to: 'p_bob',
    room: 'drop-room',
    dtlsFingerprint: FP_MITM
  })
  await sessionB.handleSignal({
    type: 'offer',
    room: 'drop-room',
    from: 'p_alice',
    to: 'p_bob',
    data: { type: 'offer', sdp: makeSdp('offer', FP_MITM) },
    dtlsProof: forgedProof
  })
  assert.equal(Boolean(mitmAlert), true)
  assert.equal(sessionB.destroyed, true)

  sessionA.destroy()
})

test('core/rtc-session: glare resolution, DTLS cert rotation, headless @dgram/rtc mode, and ECDSA proofs', async (t) => {
  const idAlice = await createEd25519Identity('alice')
  const idBob = await createEd25519Identity('bob')

  // 1. ECDSA P-256 DTLS proof signing & verification + remaining proof error branches
  const ecPair = await globalThis.crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' },
    true,
    ['sign', 'verify']
  )
  const ecSpki = new Uint8Array(await globalThis.crypto.subtle.exportKey('spki', ecPair.publicKey))
  const ecPubB64 = globalThis.btoa(String.fromCharCode(...ecSpki))
  const ecIdentity = {
    alg: 'ECDSA',
    pubkey: ecPubB64,
    privateKey: ecPair.privateKey
  }
  const ecProof = await signDtlsProof(ecIdentity, {
    from: 'p_ec',
    to: 'p_bob',
    room: 'r1',
    dtlsFingerprint: FP_A
  })
  const ecVerify = await verifyDtlsProof(ecProof, {
    expectedFrom: 'p_ec',
    expectedTo: 'p_bob',
    expectedRoom: 'r1',
    remoteSdp: makeSdp('offer', FP_A)
  })
  assert.equal(ecVerify.valid, true)

  // Missing SDP fingerprint, non-sha256 proof fp, incomplete fields, tampered sig, invalid base64
  assert.equal((await verifyDtlsProof(ecProof, {
    expectedFrom: 'p_ec',
    expectedTo: 'p_bob',
    expectedRoom: 'r1',
    remoteSdp: 'v=0\r\n'
  })).valid, false)
  assert.equal(extractSha256Fingerprint('v=0\r\na=fingerprint:sha-1 aa:bb\r\n'), null)
  assert.equal((await verifyDtlsProof({ ...ecProof, dtlsFingerprint: 'sha-1 aa:bb' }, {
    expectedFrom: 'p_ec',
    expectedTo: 'p_bob',
    expectedRoom: 'r1',
    remoteSdp: makeSdp('offer', FP_A)
  })).valid, false)
  assert.equal((await verifyDtlsProof({ ...ecProof, sig: '' }, {
    expectedFrom: 'p_ec',
    expectedTo: 'p_bob',
    expectedRoom: 'r1',
    remoteSdp: makeSdp('offer', FP_A)
  })).valid, false)
  assert.equal((await verifyDtlsProof({ ...ecProof, sig: idAlice.pubkey }, {
    expectedFrom: 'p_ec',
    expectedTo: 'p_bob',
    expectedRoom: 'r1',
    remoteSdp: makeSdp('offer', FP_A)
  })).valid, false)
  assert.equal((await verifyDtlsProof({ ...ecProof, pubkey: '***bad***' }, {
    expectedFrom: 'p_ec',
    expectedTo: 'p_bob',
    expectedRoom: 'r1',
    remoteSdp: makeSdp('offer', FP_A)
  })).valid, false)

  // 2. Plain object stats report & throwing getStats in inspectActiveCandidatePair
  const objStats = {
    cp: { id: 'cp', type: 'candidate-pair', nominated: true, localCandidateId: 'l', remoteCandidateId: 'r' },
    l: { id: 'l', type: 'local-candidate', candidateType: 'prflx', protocol: 'udp' },
    r: { id: 'r', type: 'remote-candidate', candidateType: 'host', protocol: 'udp' }
  }
  const objPath = await inspectActiveCandidatePair({ getStats: async () => objStats })
  assert.equal(objPath.candidateType, 'prflx')
  const errPath = await inspectActiveCandidatePair({ getStats: async () => { throw new Error('stats err') } })
  assert.equal(errPath.candidateType, 'unknown')

  // 3. Headless @dgram/rtc style PC (no addEventListener, no onnegotiationneeded, 0-arg setLocalDescription)
  class HeadlessPc {
    constructor (fp) {
      this.fp = fp
      this.signalingState = 'stable'
      this.iceConnectionState = 'new'
      this.connectionState = 'new'
      this.localDescription = null
      this.remoteDescription = null
      this.onicecandidate = null
      this.oniceconnectionstatechange = null
      this.onconnectionstatechange = null
    }

    createDataChannel (label) {
      return {
        label,
        readyState: 'open',
        onopen: null,
        onclose: null,
        onmessage: null,
        close () { this.readyState = 'closed' }
      }
    }

    async setLocalDescription (desc) {
      if (desc?.type === 'rollback') {
        if (this.failRollback) throw new Error('rollback unsupported')
        this.signalingState = 'stable'
        this.localDescription = null
        return
      }
      const type = desc?.type || (this.signalingState === 'have-remote-offer' ? 'answer' : 'offer')
      this.localDescription = desc || { type, sdp: makeSdp(type, this.fp) }
      this.signalingState = type === 'offer' ? 'have-local-offer' : 'stable'
      if (this.onicecandidate) {
        this.onicecandidate({ candidate: 'candidate:1 1 UDP 100 127.0.0.1 9000 typ host' })
      }
    }

    async setRemoteDescription (desc) {
      this.remoteDescription = desc
      this.signalingState = desc.type === 'offer' ? 'have-remote-offer' : 'stable'
    }

    async addIceCandidate () {
      if (this.failAddIce) throw new Error('bad ice')
    }

    async getStats () {
      return objStats
    }

    close () {
      this.connectionState = 'closed'
    }
  }

  // Missing global RTCPeerConnection throws when rtcFactory omitted
  const prevRtc = globalThis.RTCPeerConnection
  delete globalThis.RTCPeerConnection
  assert.throws(() => new RtcPeerSession({
    localPeerId: 'p_a',
    remotePeerId: 'p_b',
    room: 'r1',
    identity: idAlice,
    sendSignal: async () => true
  }), /No WebRTC RTCPeerConnection/)

  // Global RTCPeerConnection fallback works when defined
  globalThis.RTCPeerConnection = class extends HeadlessPc {
    constructor () { super(FP_A) }
  }
  t.after(() => {
    if (prevRtc) globalThis.RTCPeerConnection = prevRtc
    else delete globalThis.RTCPeerConnection
  })

  const sentByPolite = []
  const politeHeadless = new RtcPeerSession({
    localPeerId: 'p_alice',
    remotePeerId: 'p_bob',
    room: 'r1',
    identity: idAlice,
    sendSignal: async (pkt) => {
      sentByPolite.push(pkt)
      return true
    }
  })

  // Impolite headless initiates immediately via queueMicrotask; test sendSignal returning false rollback first
  let allowImpoliteSend = false
  const sentByImpolite = []
  const impoliteHeadless = new RtcPeerSession({
    localPeerId: 'p_bob',
    remotePeerId: 'p_alice',
    room: 'r1',
    identity: idBob,
    rtcFactory: () => new HeadlessPc(FP_B),
    sendSignal: async (pkt) => {
      if (!allowImpoliteSend && pkt.type === 'offer') return false
      sentByImpolite.push(pkt)
      return true
    }
  })

  await new Promise((resolve) => setTimeout(resolve, 20))
  assert.equal(impoliteHeadless.pendingIceRestart, true)
  allowImpoliteSend = true

  // Wait for polite fallback timer (180ms) to fire offer, creating glare when impolite also restarts
  await new Promise((resolve) => setTimeout(resolve, 210))
  assert.equal(sentByPolite.some((p) => p.type === 'offer'), true)

  // Put impolite into have-local-offer and feed polite's offer -> impolite ignores glare!
  await impoliteHeadless.restartIce('wake')
  const politeOffer = sentByPolite.find((p) => p.type === 'offer')
  const impoliteGlareRes = await impoliteHeadless.handleSignal(politeOffer)
  assert.equal(impoliteGlareRes, false)

  // Feed impolite's offer into polite while polite is in have-local-offer with failRollback = true -> recreates PC and answers!
  politeHeadless.pc.failRollback = true
  const impoliteOffer = sentByImpolite.find((p) => p.type === 'offer')
  const politeGlareRes = await politeHeadless.handleSignal(impoliteOffer)
  assert.equal(politeGlareRes, true)

  const answerForImpolite = sentByPolite.find((p) => p.type === 'answer')
  assert.equal(await impoliteHeadless.handleSignal(answerForImpolite), true)

  // Inspect path on RtcPeerSession
  const sessionPath = await politeHeadless.inspectPath()
  assert.equal(sessionPath.candidateType, 'prflx')

  // Certificate rotation: Bob re-offers with a brand new DTLS fingerprint signed by Bob's same Ed25519 identity
  const rotatedFp = FP_MITM
  const rotatedProof = await signDtlsProof(idBob, {
    from: 'p_bob',
    to: 'p_alice',
    room: 'r1',
    dtlsFingerprint: rotatedFp
  })
  const rotRes = await politeHeadless.handleSignal({
    type: 'offer',
    room: 'r1',
    from: 'p_bob',
    to: 'p_alice',
    data: { type: 'offer', sdp: makeSdp('offer', rotatedFp) },
    dtlsProof: rotatedProof
  })
  assert.equal(rotRes, true)
  assert.equal(politeHeadless.establishedRemoteDtlsFp, rotatedFp)

  // Trigger iceconnectionstatechange 'failed' & connectionstatechange & bad ice / unknown signal
  politeHeadless.pc.failAddIce = true
  assert.equal(await politeHeadless.handleSignal({ type: 'ice', data: { candidate: 'bad' } }), false)
  assert.equal(await politeHeadless.handleSignal({ type: 'unknown' }), false)
  assert.equal(await politeHeadless.handleSignal({ type: 'answer', data: { type: 'answer', sdp: 'v=0' } }), false)

  politeHeadless.pc.connectionState = 'connected'
  politeHeadless.pc.onconnectionstatechange?.()
  politeHeadless.pc.iceConnectionState = 'failed'
  politeHeadless.pc.oniceconnectionstatechange?.()
  await new Promise((resolve) => setTimeout(resolve, 20))

  // restartIce while in have-local-offer (with working rollback and with failing rollback)
  impoliteHeadless.pc.signalingState = 'have-local-offer'
  impoliteHeadless.pc.failRollback = false
  assert.equal(await impoliteHeadless.restartIce('from-offer-ok'), true)

  impoliteHeadless.pc.signalingState = 'have-local-offer'
  impoliteHeadless.pc.failRollback = true
  assert.equal(await impoliteHeadless.restartIce('from-offer-recreate'), true)

  // Malformed offer & throwing sendSignal emits error event
  assert.equal(await impoliteHeadless.handleSignal({ type: 'offer', data: null }), false)
  let caughtErr = null
  const errSession = new RtcPeerSession({
    localPeerId: 'p_err_b',
    remotePeerId: 'p_err_a',
    room: 'r1',
    identity: idBob,
    polite: false,
    iceTransportPolicy: 'relay',
    channels: [{ label: 'ctrl', binaryType: 'arraybuffer', options: { negotiated: true, id: 0, ordered: true } }],
    rtcFactory: () => new HeadlessPc(FP_B),
    sendSignal: async () => { throw new Error('signal boom') }
  })
  errSession.addEventListener('error', (e) => { caughtErr = e.detail.error })
  await new Promise((resolve) => setTimeout(resolve, 20))
  assert.equal(caughtErr.message, 'signal boom')
  errSession.destroy()
  errSession.destroy() // idempotent
  assert.equal(await errSession.restartIce(), false)

  // Edge branches in resolveIceServers, buildIceEndpointUrl, fetchRemoteIceServers, IceServerManager, inspectActiveCandidatePair
  assert.equal(resolveIceServers('not-an-array').length, 1)
  assert.equal(resolveIceServers({ iceServers: [{ urls: '' }] }).length, 0)
  assert.equal(hasTurnIceServer(null), false)
  assert.equal(hasTurnIceServer([null, { urls: 'stun:stun.cloudflare.com:3478' }]), false)
  assert.equal(buildIceEndpointUrl(DEFAULT_ICE_ENDPOINT, { ttlSeconds: -10 }), DEFAULT_ICE_ENDPOINT)
  assert.equal(await fetchRemoteIceServers(''), null)
  assert.equal(await fetchRemoteIceServers(DEFAULT_ICE_ENDPOINT, {
    fetchImpl: async () => { throw new Error('network error') }
  }), null)
  assert.equal(await fetchRemoteIceServers(DEFAULT_ICE_ENDPOINT, {
    fetchImpl: async () => ({ ok: true, json: async () => ({ iceServers: [] }) })
  }), null)

  let ttlRefreshCalls = 0
  const fastMgr = new IceServerManager({
    refreshDelayMs: 18,
    minRefreshIntervalMs: 5,
    fetchImpl: async () => {
      ttlRefreshCalls += 1
      if (ttlRefreshCalls === 3) return { ok: false }
      return {
        ok: true,
        json: async () => ({
          ttl: 0,
          iceServers: [{ urls: 'stun:stun.cloudflare.com:3478' }]
        })
      }
    }
  })
  const [rA, rB] = await Promise.all([fastMgr.refresh(), fastMgr.refresh()])
  assert.equal(rA.length, 1)
  assert.equal(rB.length, 1)
  await fastMgr.refresh({ force: true }) // clears previous _timer
  await fastMgr.refresh({ force: true }) // hits failed fetch branch (result === null)
  await fastMgr.refresh({ force: true }) // schedules 18ms ttl-renewal timer
  await new Promise((resolve) => setTimeout(resolve, 30))
  assert.equal(ttlRefreshCalls >= 5, true)
  fastMgr.setIceTransportPolicy('relay')
  fastMgr.setIceTransportPolicy('relay') // unchanged branch
  fastMgr.setIceTransportPolicy('all')
  fastMgr.destroy()
  assert.equal((await fastMgr.refresh()).length, 1)

  assert.equal((await inspectActiveCandidatePair({ connectionState: 'closed', getStats: async () => null })).candidateType, 'unknown')
  assert.equal((await inspectActiveCandidatePair({ getStats: async () => null })).candidateType, 'unknown')
  assert.equal((await inspectActiveCandidatePair({ getStats: async () => [null, { id: 'x', type: 'inbound-rtp' }] })).candidateType, 'unknown')
  const remoteOnlyStats = [
    { id: 'cp', type: 'candidate-pair', state: 'succeeded', localCandidateId: 'missing', remoteCandidateId: 'rem' },
    { id: 'rem', type: 'remote-candidate', candidateType: 'srflx', protocol: 'udp' }
  ]
  assert.equal((await inspectActiveCandidatePair({ getStats: async () => remoteOnlyStats })).candidateType, 'srflx')
  assert.deepEqual(extractAllNormalizedSdpFingerprints(null), [])

  // Duplicate STUN/TURN dedupe, non-string urls, multi-STUN array, TurnBudgetTracker custom caps & defaults
  const deduped = resolveIceServers([
    { urls: 123 },
    { urls: ['stun:a.example:3478', 'stun:a.example:3478', 'stun:b.example:3478'] },
    { urls: ['turn:t.example:3478', 'turn:t.example:3478'], username: 'u', credential: 'c' }
  ])
  assert.equal(Array.isArray(deduped[0].urls), true)
  assert.equal(deduped[1].urls, 'turn:t.example:3478')

  const customBudget = new TurnBudgetTracker({ anonCapBytes: 1024, verifiedCapBytes: 4096 })
  const fallbackBudget = new TurnBudgetTracker({ anonCapBytes: -1, verifiedCapBytes: 0 })
  assert.equal(fallbackBudget.anonCapBytes, DEFAULT_ANON_TURN_CAP_BYTES)
  assert.equal(customBudget.getCapBytes(), Number.POSITIVE_INFINITY)
  assert.equal(customBudget.canTransfer(0).allowed, true)
  assert.equal(customBudget.recordBytes(0).allowed, true)

  // parseIceCandidate component != '1' & missing typ
  const rawCand = parseIceCandidate('1 2 TCP 0 127.0.0.1 9000 generation 0')
  assert.equal(rawCand.component, '2')
  assert.equal(rawCand.type, 'unknown')

  // fetchRemoteIceServers with timeoutMs: 0, whitespace authToken, and direct array payload
  const directArrFetch = await fetchRemoteIceServers(DEFAULT_ICE_ENDPOINT, {
    timeoutMs: 0,
    authToken: '   ',
    fetchImpl: async () => ({
      ok: true,
      json: async () => [{ urls: 'stun:stun.cloudflare.com:3478' }]
    })
  })
  assert.equal(directArrFetch.ttlSeconds, 3600)

  const prevFetch = globalThis.fetch
  delete globalThis.fetch
  try {
    assert.equal(await fetchRemoteIceServers(DEFAULT_ICE_ENDPOINT), null)
    const noFetchMgr = new IceServerManager({ iceEndpoint: null, iceTransportPolicy: 'relay' })
    assert.equal(noFetchMgr.iceTransportPolicy, 'relay')
    noFetchMgr.destroy()
  } finally {
    globalThis.fetch = prevFetch
  }

  // Browser-style PC negotiationneeded guards (after initial negotiation & non-stable state)
  const mockSession = new RtcPeerSession({
    localPeerId: 'p_m1',
    remotePeerId: 'p_m2',
    room: 'r1',
    identity: idAlice,
    rtcFactory: (cfg) => new MockPeerConnection(cfg, FP_A, () => {}),
    sendSignal: async () => true
  })
  await new Promise((resolve) => setTimeout(resolve, 25))
  mockSession.pc.signalingState = 'stable'
  mockSession.pc.dispatchEvent(new Event('negotiationneeded')) // hasCompletedInitialNegotiation && !pendingIceRestart
  mockSession.pc.signalingState = 'have-local-offer'
  mockSession.pc.dispatchEvent(new Event('negotiationneeded')) // non-stable guard
  await new Promise((resolve) => setTimeout(resolve, 15))
  mockSession.destroy()

  // Polite headless session cancelled before 180ms timer fires + default getChannel() + handleSignal edge guards
  const quickPolite = new RtcPeerSession({
    localPeerId: 'p_a1',
    remotePeerId: 'p_z9',
    room: 'r1',
    identity: idAlice,
    getRtcConfig: () => ({ iceServers: [], iceTransportPolicy: 'all' }),
    rtcFactory: () => new HeadlessPc(FP_A),
    sendSignal: async () => true
  })
  assert.equal(quickPolite.getChannel().label, 'data')
  assert.equal(quickPolite.getChannel('missing'), null)
  assert.equal(await quickPolite.handleSignal(null), false)
  assert.equal(await quickPolite.handleSignal({ type: 'ice', data: null }), false)
  quickPolite.getChannel().onopen?.()
  quickPolite.getChannel().onmessage?.('raw-pre-verify-dropped')
  quickPolite.getChannel().onclose?.()
  quickPolite.destroy() // clears _politeTimer while active!

  // Headless session with incomingOfferPending=true, bare channel spec, raw candidate, and non-sha256 local SDP fingerprint
  assert.equal(cloneIceServerList([{ urls: 'stun:s:3478', username: 'u', credential: 'c' }])[0].urls, 'stun:s:3478')
  const defMgr = new IceServerManager()
  defMgr.destroy()

  const noShaSession = new RtcPeerSession({
    localPeerId: 'p_nosha_b',
    remotePeerId: 'p_nosha_a',
    room: 'r1',
    identity: idBob,
    incomingOfferPending: true,
    channels: [{ label: 'bare' }],
    rtcFactory: () => new HeadlessPc('sha-1 aa:bb:cc'),
    sendSignal: async () => true
  })
  noShaSession.pc.onicecandidate?.('candidate:1 1 UDP 1 127.0.0.1 9 typ host')
  await noShaSession.restartIce('no-sha')
  noShaSession.destroy()

  politeHeadless.destroy()
  impoliteHeadless.destroy()
})
