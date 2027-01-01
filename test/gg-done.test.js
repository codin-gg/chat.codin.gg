import assert from 'node:assert/strict'
import crypto from 'node:crypto'
import fs from 'node:fs/promises'
import os from 'node:os'
import path from 'node:path'
import { describe, it } from 'node:test'

import {
  attachGgDoneBot,
  ensureBotSshIdentity,
  parseCliArgs,
  parseGgDoneCommand
} from '../bin/gg-done.js'
import {
  DEFAULT_RING_BUFFER_MAX,
  createEd25519Identity,
  createPeerNode,
  decodeDataChannelFrame,
  loadNodeIdentity
} from '../lib/peer-node.js'
import {
  packFileChunk,
  signEnvelope
} from '../public/js/mesh.js'
import {
  SSHSIG_NAMESPACE,
  buildDelegationChallenge,
  buildSshSigSigningPayload,
  bytesToBase64,
  clearGitHubKeysCache
} from '../public/js/sshsig.js'
import { createSignalingServer } from '../server.js'

const textEncoder = new TextEncoder()

function encodeSshBytes (bytes) {
  const buf = Buffer.allocUnsafe(4 + bytes.length)
  buf.writeUInt32BE(bytes.length, 0)
  Buffer.from(bytes).copy(buf, 4)
  return buf
}

function encodeSshStr (str) {
  return encodeSshBytes(textEncoder.encode(str))
}

async function generateEd25519SshFixture (ghUser, sessionPubkeyHex, expSec) {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519')
  const spkiDer = publicKey.export({ type: 'spki', format: 'der' })
  const rawPub32 = new Uint8Array(spkiDer.subarray(spkiDer.length - 32))

  const pubKeyBlob = Buffer.concat([
    encodeSshStr('ssh-ed25519'),
    encodeSshBytes(rawPub32)
  ])
  const authorizedKeyLine = `ssh-ed25519 ${bytesToBase64(new Uint8Array(pubKeyBlob))} ${ghUser}@test`

  const challenge = buildDelegationChallenge(ghUser, sessionPubkeyHex, expSec)
  const signingPayload = await buildSshSigSigningPayload(
    challenge,
    SSHSIG_NAMESPACE,
    new Uint8Array(0),
    'sha512'
  )
  const rawSig = crypto.sign(null, Buffer.from(signingPayload), privateKey)
  const sigBlob = Buffer.concat([
    encodeSshStr('ssh-ed25519'),
    encodeSshBytes(rawSig)
  ])

  const versionBuf = Buffer.allocUnsafe(4)
  versionBuf.writeUInt32BE(1, 0)

  const binarySshSig = Buffer.concat([
    Buffer.from('SSHSIG', 'utf8'),
    versionBuf,
    encodeSshBytes(pubKeyBlob),
    encodeSshStr(SSHSIG_NAMESPACE),
    encodeSshBytes(new Uint8Array(0)),
    encodeSshStr('sha512'),
    encodeSshBytes(sigBlob)
  ])
  const b64Lines = (bytesToBase64(new Uint8Array(binarySshSig)).match(/.{1,70}/g) || []).join('\n')
  const sshsig = `-----BEGIN SSH SIGNATURE-----\n${b64Lines}\n-----END SSH SIGNATURE-----`

  return {
    ghUser,
    challenge,
    sshsig,
    authorizedKeyLine
  }
}

function createInMemoryRtcNetwork (options = {}) {
  const canLink = options.canLink || (() => true)
  const endpoints = new Map()

  class MockRTCDataChannel extends EventTarget {
    constructor (label, opts = {}) {
      super()
      this.label = label
      this.id = opts.id ?? 0
      this.ordered = opts.ordered ?? true
      this.negotiated = Boolean(opts.negotiated)
      this.binaryType = 'arraybuffer'
      this.bufferedAmount = 0
      this.bufferedAmountLowThreshold = 0
      this.readyState = 'connecting'
      this._peerChannel = null
    }

    send (data) {
      if (this.readyState !== 'open') {
        throw new Error('DataChannel is not open')
      }
      const target = this._peerChannel
      if (!target || target.readyState !== 'open') return
      queueMicrotask(() => {
        if (target.readyState !== 'open') return
        const ev = new Event('message')
        ev.data = data
        target.dispatchEvent(ev)
      })
    }

    close () {
      if (this.readyState === 'closed') return
      this.readyState = 'closed'
      const peer = this._peerChannel
      this._peerChannel = null
      this.dispatchEvent(new Event('close'))
      if (peer && peer.readyState !== 'closed') {
        peer.readyState = 'closed'
        peer._peerChannel = null
        queueMicrotask(() => peer.dispatchEvent(new Event('close')))
      }
    }
  }

  class MockRTCPeerConnection extends EventTarget {
    constructor (_pcConfig = {}, context = {}) {
      super()
      this.localPeerId = context.localPeerId || `local_${crypto.randomBytes(4).toString('hex')}`
      this.remotePeerId = context.remotePeerId || `remote_${crypto.randomBytes(4).toString('hex')}`
      this.ufrag = crypto.randomBytes(6).toString('hex')
      const fpBytes = crypto.randomBytes(32)
      this.fingerprint = `sha-256 ${[...fpBytes].map((b) => b.toString(16).padStart(2, '0')).join(':')}`

      this.signalingState = 'stable'
      this.iceConnectionState = 'new'
      this.connectionState = 'new'
      this.localDescription = null
      this.remoteDescription = null
      this.currentLocalDescription = null
      this.currentRemoteDescription = null

      this.channels = new Map()
      this._pairedPc = null
      this._closed = false
      this._negotiationScheduled = false

      endpoints.set(this.ufrag, this)
    }

    createDataChannel (label, opts = {}) {
      const id = opts.id ?? this.channels.size
      const dc = new MockRTCDataChannel(label, { ...opts, id })
      this.channels.set(id, dc)
      this.#scheduleNegotiation()
      return dc
    }

    #scheduleNegotiation () {
      if (this._negotiationScheduled || this._closed) return
      this._negotiationScheduled = true
      queueMicrotask(() => {
        this._negotiationScheduled = false
        if (this._closed) return
        if (this.signalingState === 'stable' && !this.currentRemoteDescription) {
          this.dispatchEvent(new Event('negotiationneeded'))
        }
      })
    }

    #buildSdp () {
      return [
        'v=0',
        `o=- ${this.ufrag} 2 IN IP4 127.0.0.1`,
        's=-',
        `a=ice-ufrag:${this.ufrag}`,
        `a=fingerprint:${this.fingerprint}`,
        'm=application 9 UDP/DTLS/SCTP webrtc-datachannel',
        ''
      ].join('\r\n')
    }

    async setLocalDescription (desc) {
      if (this._closed) throw new Error('PeerConnection closed')
      const type = desc?.type || (
        (this.signalingState === 'stable' || this.signalingState === 'have-local-offer')
          ? 'offer'
          : 'answer'
      )
      const sdp = desc?.sdp || this.#buildSdp()
      const full = { type, sdp }
      this.localDescription = full

      if (type === 'offer') {
        this.signalingState = 'have-local-offer'
      } else if (type === 'answer') {
        this.currentLocalDescription = full
        this.currentRemoteDescription = this.remoteDescription
        this.signalingState = 'stable'
      }

      queueMicrotask(() => {
        if (this._closed) return
        const ev = new Event('icecandidate')
        ev.candidate = {
          candidate: 'candidate:1 1 udp 2122260223 127.0.0.1 54321 typ host',
          sdpMid: '0',
          sdpMLineIndex: 0
        }
        this.dispatchEvent(ev)
      })

      if (type === 'answer') {
        this.#tryLinkEndpoints()
      }
    }

    async setRemoteDescription (desc) {
      if (this._closed) throw new Error('PeerConnection closed')
      this.remoteDescription = { type: desc.type, sdp: desc.sdp }

      if (desc.type === 'offer') {
        this.signalingState = 'have-remote-offer'
      } else if (desc.type === 'answer') {
        this.currentRemoteDescription = this.remoteDescription
        this.currentLocalDescription = this.localDescription
        this.signalingState = 'stable'
        this.#tryLinkEndpoints()
      }
    }

    async addIceCandidate () {
      // No-op for in-memory loopback transport
    }

    #extractRemoteUfrag () {
      const sdp = this.currentRemoteDescription?.sdp || ''
      const m = sdp.match(/a=ice-ufrag:([0-9a-f]+)/i)
      return m ? m[1] : null
    }

    #tryLinkEndpoints () {
      if (this._closed || this._pairedPc || this.signalingState !== 'stable') return
      const remoteUfrag = this.#extractRemoteUfrag()
      if (!remoteUfrag) return
      const remotePc = endpoints.get(remoteUfrag)
      if (!remotePc || remotePc._closed || remotePc.signalingState !== 'stable') return
      if (remotePc.#extractRemoteUfrag() !== this.ufrag) return

      if (!canLink(this.localPeerId, this.remotePeerId) || !canLink(remotePc.localPeerId, remotePc.remotePeerId)) {
        this.iceConnectionState = 'failed'
        this.connectionState = 'failed'
        remotePc.iceConnectionState = 'failed'
        remotePc.connectionState = 'failed'
        this.dispatchEvent(new Event('iceconnectionstatechange'))
        remotePc.dispatchEvent(new Event('iceconnectionstatechange'))
        return
      }

      this._pairedPc = remotePc
      remotePc._pairedPc = this

      this.iceConnectionState = 'connected'
      this.connectionState = 'connected'
      remotePc.iceConnectionState = 'connected'
      remotePc.connectionState = 'connected'

      this.dispatchEvent(new Event('iceconnectionstatechange'))
      this.dispatchEvent(new Event('connectionstatechange'))
      remotePc.dispatchEvent(new Event('iceconnectionstatechange'))
      remotePc.dispatchEvent(new Event('connectionstatechange'))

      for (const [id, dcA] of this.channels.entries()) {
        const dcB = remotePc.channels.get(id)
        if (!dcB) continue
        dcA._peerChannel = dcB
        dcB._peerChannel = dcA
        queueMicrotask(() => {
          if (this._closed || remotePc._closed) return
          dcA.readyState = 'open'
          dcB.readyState = 'open'
          dcA.dispatchEvent(new Event('open'))
          dcB.dispatchEvent(new Event('open'))
        })
      }
    }

    close () {
      if (this._closed) return
      this._closed = true
      endpoints.delete(this.ufrag)
      this.connectionState = 'closed'
      this.iceConnectionState = 'closed'
      for (const dc of this.channels.values()) {
        dc.close()
      }
    }
  }

  return {
    createPeerConnection (pcConfig, context) {
      return new MockRTCPeerConnection(pcConfig, context)
    }
  }
}

function waitForEvent (node, eventName, predicate = () => true, timeoutMs = 4000) {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      off()
      reject(new Error(`Timed out waiting for "${eventName}" on ${node.getDisplayHandle()}`))
    }, timeoutMs)

    const off = node.on(eventName, (detail) => {
      if (predicate(detail)) {
        clearTimeout(timer)
        off()
        resolve(detail)
      }
    })
  })
}

describe('Deterministic @gg-done command parser & identity loader', () => {
  it('parses !cmd and @gg-done <cmd> deterministically while ignoring code negations', () => {
    assert.deepEqual(parseGgDoneCommand('!help'), { trigger: 'bang', cmd: 'help', arg: '' })
    assert.deepEqual(parseGgDoneCommand('!echo hello mesh'), { trigger: 'bang', cmd: 'echo', arg: 'hello mesh' })
    assert.deepEqual(parseGgDoneCommand('@gg-done wire'), { trigger: 'mention', cmd: 'wire', arg: '' })
    assert.deepEqual(parseGgDoneCommand('@gg-done !seen @alice'), { trigger: 'mention', cmd: 'seen', arg: '@alice' })
    assert.deepEqual(parseGgDoneCommand('~gg-done#a1b2 ping'), { trigger: 'mention', cmd: 'ping', arg: '' })

    // Must ignore arbitrary !tokens like !important or !ready in chat discussions
    assert.equal(parseGgDoneCommand('!important'), null)
    assert.equal(parseGgDoneCommand('if (!ready) return'), null)

    // Direct @gg-done mention with unknown subcommand yields deterministic unknown token
    assert.deepEqual(parseGgDoneCommand('@gg-done bogus arg1'), {
      trigger: 'mention',
      cmd: 'unknown',
      unknownCmd: 'bogus',
      arg: 'arg1'
    })
  })

  it('loads Ed25519 key + pre-signed @gg-done SSHSIG bundle from disk and falls back to ephemeral ~gg-done#xxxx', async () => {
    const fallback = await loadNodeIdentity({ keyFile: null, sshsigFile: null })
    assert.equal(fallback.identity.nick, 'gg-done')
    assert.equal(fallback.identity.fingerprint.length, 4)
    assert.equal(fallback.delegation, null)

    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'gg-done-id-'))
    try {
      const id = await createEd25519Identity('gg-done')
      const exp = Math.floor(Date.now() / 1000) + 3600
      const fixture = await generateEd25519SshFixture('gg-done', id.sessionPubkeyHex, exp)

      const keyPath = path.join(tmpDir, 'gg-done.key.json')
      const sigPath = path.join(tmpDir, 'gg-done.sshsig.json')
      await fs.writeFile(keyPath, JSON.stringify({ spki: id.pubkey, pkcs8: id.pkcs8, nick: 'gg-done' }), 'utf8')
      await fs.writeFile(sigPath, JSON.stringify({
        ghUser: 'gg-done',
        challenge: fixture.challenge,
        sshsig: fixture.sshsig
      }), 'utf8')

      const loaded = await loadNodeIdentity({
        keyFile: keyPath,
        sshsigFile: sigPath,
        strictFiles: true
      })
      assert.equal(loaded.identity.fingerprint, id.fingerprint)
      assert.equal(loaded.delegation.ghUser, 'gg-done')
      assert.ok(loaded.delegation.sshKeyFingerprint.startsWith('SHA256:'))
    } finally {
      await fs.rm(tmpDir, { recursive: true, force: true })
    }
  })

  it('auto-generates 0600 keyFile, auto-signs SSHSIG claim via ~/.ssh/id_gg_done on boot, reuses valid claims, and auto-renews expiring claims', async () => {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'gg-done-autosign-'))
    try {
      const sshKeyPath = path.join(tmpDir, 'id_gg_done')
      const keyFile = path.join(tmpDir, '.gg-done-key.json')
      const sshsigFile = path.join(tmpDir, '.gg-done-claim.json')
      await fs.writeFile(sshKeyPath, 'mock-openssh-ed25519-key', { mode: 0o600 })

      const sshKeyPair = crypto.generateKeyPairSync('ed25519')
      const spkiDer = sshKeyPair.publicKey.export({ type: 'spki', format: 'der' })
      const rawPub32 = new Uint8Array(spkiDer.subarray(spkiDer.length - 32))
      const pubKeyBlob = Buffer.concat([
        encodeSshStr('ssh-ed25519'),
        encodeSshBytes(rawPub32)
      ])
      const authorizedKeyLine = `ssh-ed25519 ${bytesToBase64(new Uint8Array(pubKeyBlob))} gg-done@local`

      let signCalls = 0
      const mockSignChallenge = async (challenge, keyPathArg) => {
        signCalls += 1
        assert.equal(keyPathArg, path.resolve(sshKeyPath))
        const signingPayload = await buildSshSigSigningPayload(
          challenge,
          SSHSIG_NAMESPACE,
          new Uint8Array(0),
          'sha512'
        )
        const rawSig = crypto.sign(null, Buffer.from(signingPayload), sshKeyPair.privateKey)
        const sigBlob = Buffer.concat([
          encodeSshStr('ssh-ed25519'),
          encodeSshBytes(rawSig)
        ])
        const versionBuf = Buffer.allocUnsafe(4)
        versionBuf.writeUInt32BE(1, 0)
        const binarySshSig = Buffer.concat([
          Buffer.from('SSHSIG', 'utf8'),
          versionBuf,
          encodeSshBytes(pubKeyBlob),
          encodeSshStr(SSHSIG_NAMESPACE),
          encodeSshBytes(new Uint8Array(0)),
          encodeSshStr('sha512'),
          encodeSshBytes(sigBlob)
        ])
        const b64Lines = (bytesToBase64(new Uint8Array(binarySshSig)).match(/.{1,70}/g) || []).join('\n')
        return `-----BEGIN SSH SIGNATURE-----\n${b64Lines}\n-----END SSH SIGNATURE-----`
      }

      clearGitHubKeysCache()
      const mockFetchImpl = async () => ({
        ok: true,
        status: 200,
        async json () {
          return [{ id: 1, key: authorizedKeyLine }]
        }
      })

      const nowSec = 1_800_000_000

      // 1. First startup: generates keyFile + signs 1-year SSHSIG claim automatically
      const firstBoot = await ensureBotSshIdentity({
        nick: 'gg-done',
        keyFile,
        sshsigFile,
        sshKeyPath,
        nowSec,
        signChallengeFn: mockSignChallenge,
        verifyOnline: true,
        fetchImpl: mockFetchImpl,
        strictOnline: true
      })
      assert.equal(firstBoot.keyGenerated, true)
      assert.equal(firstBoot.claimSigned, true)
      assert.equal(signCalls, 1)
      assert.equal(firstBoot.delegation?.ghUser, 'gg-done')

      const keyStat = await fs.stat(keyFile)
      const sigStat = await fs.stat(sshsigFile)
      assert.equal(keyStat.mode & 0o777, 0o600)
      assert.equal(sigStat.mode & 0o777, 0o600)

      // 2. Second startup: reuses existing key + un-expired claim without calling ssh-keygen again
      const secondBoot = await ensureBotSshIdentity({
        nick: 'gg-done',
        keyFile,
        sshsigFile,
        sshKeyPath,
        nowSec: nowSec + 3600,
        signChallengeFn: mockSignChallenge,
        verifyOnline: true,
        fetchImpl: mockFetchImpl,
        strictOnline: true
      })
      assert.equal(secondBoot.keyGenerated, false)
      assert.equal(secondBoot.claimSigned, false)
      assert.equal(signCalls, 1)
      assert.equal(secondBoot.identity.fingerprint, firstBoot.identity.fingerprint)

      // 3. Startup within 7-day renewal window: preserves Ed25519 keypair and re-signs a fresh 1-year SSHSIG claim
      const nearExpiryBoot = await ensureBotSshIdentity({
        nick: 'gg-done',
        keyFile,
        sshsigFile,
        sshKeyPath,
        nowSec: nowSec + (363 * 86400),
        signChallengeFn: mockSignChallenge,
        verifyOnline: true,
        fetchImpl: mockFetchImpl,
        strictOnline: true
      })
      assert.equal(nearExpiryBoot.keyGenerated, false)
      assert.equal(nearExpiryBoot.claimSigned, true)
      assert.equal(signCalls, 2)
      assert.equal(nearExpiryBoot.identity.fingerprint, firstBoot.identity.fingerprint)

      const verifiedNode = createPeerNode({
        nick: 'gg-done',
        identity: nearExpiryBoot.identity,
        delegation: nearExpiryBoot.delegation,
        relays: [],
        rtcFactory: createInMemoryRtcNetwork()
      })
      await verifiedNode.start()
      assert.equal(verifiedNode.getDisplayHandle(), '@gg-done')
      await verifiedNode.stop()

      // 4. Verify CLI argument parser supports --relay, --key, --sshsig, --ssh-key, and --ice-token
      const parsedCli = parseCliArgs([
        '--relay', 'wss://nostr.codin.gg',
        '--key', './.gg-done-key.json',
        '--sshsig', './.gg-done-claim.json',
        '--ssh-key', '~/.ssh/id_gg_done',
        '--ice-token', 'turn_bot_tok'
      ], {})
      assert.deepEqual(parsedCli.relays, ['wss://nostr.codin.gg'])
      assert.equal(parsedCli.keyFile, './.gg-done-key.json')
      assert.equal(parsedCli.sshsigFile, './.gg-done-claim.json')
      assert.equal(parsedCli.sshKeyPath, '~/.ssh/id_gg_done')
      assert.equal(parsedCli.iceEndpoint, 'https://ice.codin.gg/v1/ice')
      assert.equal(parsedCli.iceAuthToken, 'turn_bot_tok')
    } finally {
      clearGitHubKeysCache()
      await fs.rm(tmpDir, { recursive: true, force: true })
    }
  })
})

describe('Headless PeerNode + @gg-done bot over embedded Nostr relay & loopback DataChannels', () => {
  it('discovers peers over Nostr, verifies DTLS + SSHSIG, and answers !help, !ping, !echo, !wire, !backlog, !seen, !uptime', async () => {
    const server = createSignalingServer({ heartbeatMs: 0 })
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve))
    const { port } = server.address()
    const relayUrl = `ws://127.0.0.1:${port}/nostr`
    const rtcNetwork = createInMemoryRtcNetwork()

    const exp = Math.floor(Date.now() / 1000) + 3600
    const botIdentity = await createEd25519Identity('gg-done')
    const botFixture = await generateEd25519SshFixture('gg-done', botIdentity.sessionPubkeyHex, exp)

    const aliceIdentity = await createEd25519Identity('alice')
    const aliceFixture = await generateEd25519SshFixture('alice', aliceIdentity.sessionPubkeyHex, exp)

    const keyDirectory = new Map([
      ['gg-done', botFixture.authorizedKeyLine],
      ['alice', aliceFixture.authorizedKeyLine]
    ])

    const mockFetchImpl = async (url) => {
      const match = String(url).match(/\/users\/([^/]+)\/(keys|ssh_signing_keys)/)
      const user = match ? decodeURIComponent(match[1]).toLowerCase() : ''
      const line = keyDirectory.get(user)
      if (!line) {
        return { ok: false, status: 404, async json () { return {} } }
      }
      return {
        ok: true,
        status: 200,
        async json () {
          return [{ id: 1, key: line }]
        }
      }
    }

    const botNode = createPeerNode({
      peerId: 'p_bot_0001',
      identity: botIdentity,
      delegation: {
        ghUser: 'gg-done',
        challenge: botFixture.challenge,
        sshsig: botFixture.sshsig
      },
      relays: [relayUrl],
      rtcFactory: rtcNetwork,
      fetchImpl: mockFetchImpl,
      reconnectRelays: false,
      pingIntervalMs: 0,
      presenceIntervalMs: 0
    })

    const aliceNode = createPeerNode({
      peerId: 'p_alice_9001',
      identity: aliceIdentity,
      delegation: {
        ghUser: 'alice',
        challenge: aliceFixture.challenge,
        sshsig: aliceFixture.sshsig
      },
      relays: [relayUrl],
      rooms: ['#lobby'],
      rtcFactory: rtcNetwork,
      fetchImpl: mockFetchImpl,
      reconnectRelays: false,
      pingIntervalMs: 0,
      presenceIntervalMs: 0
    })

    let fixedNowMs = Date.now()
    const bot = attachGgDoneBot(botNode, {
      maxCommands: 20,
      windowMs: 5000,
      nowFn: () => fixedNowMs
    })

    try {
      const openBotToAlice = waitForEvent(botNode, 'peer-open', (d) => d.peerId === 'p_alice_9001')
      const openAliceToBot = waitForEvent(aliceNode, 'peer-open', (d) => d.peerId === 'p_bot_0001')

      await botNode.start()
      await aliceNode.start()
      await Promise.all([openBotToAlice, openAliceToBot])

      assert.equal(botNode.getDisplayHandle(), '@gg-done')
      assert.equal(botNode.getPeerSession('p_alice_9001').dtlsStatus, 'verified')
      assert.equal(aliceNode.getPeerSession('p_bot_0001').dtlsStatus, 'verified')

      // 1. !echo <text>
      const echoReplyPromise = waitForEvent(aliceNode, 'chat-message', (m) => m.body.startsWith('[echo]'))
      await aliceNode.sendRoomMessage('#lobby', '!echo deterministic mesh check', {
        ts: fixedNowMs - 12
      })
      const echoReply = await echoReplyPromise
      assert.equal(echoReply.ghUser, 'gg-done')
      assert.match(echoReply.body, /caller=@alice \(Ed25519\+SSHSIG verified\)/)
      assert.match(echoReply.body, /bytes=24 B/)
      assert.match(echoReply.body, /delta=\+12ms/)
      assert.match(echoReply.body, /text="deterministic mesh check"/)

      // 2. @gg-done wire (triggered via /gg wire browser alias format)
      const wireReplyPromise = waitForEvent(aliceNode, 'chat-message', (m) => m.body.startsWith('[wire]'))
      await aliceNode.sendRoomMessage('#lobby', '@gg-done wire')
      const wireReply = await wireReplyPromise
      assert.match(wireReply.body, /peer=@alice/)
      assert.match(wireReply.body, /role=polite \(daemon=impolite\)/)
      assert.match(wireReply.body, /dtls=verified \(sha-256 /)
      assert.match(wireReply.body, /cand=host \(ice=connected\)/)
      assert.match(wireReply.body, /sctp=\[ch0:chat=open, ch1:telemetry=open\]/)
      assert.match(wireReply.body, /rx=\d+ B tx=\d+ B/)

      // 3. !backlog
      const backlogPromise = waitForEvent(aliceNode, 'chat-message', (m) => m.body.startsWith('[backlog]'))
      await aliceNode.sendRoomMessage('#lobby', '!backlog')
      const backlogReply = await backlogPromise
      assert.match(backlogReply.body, /#lobby: \d+\/250 msgs, 1 peer\(s\)/)
      assert.match(backlogReply.body, /#general: 0\/250 msgs, 0 peer\(s\)/)
      assert.match(backlogReply.body, /#webrtc: 0\/250 msgs, 0 peer\(s\)/)

      // 4. !seen @alice
      fixedNowMs += 5000
      const seenPromise = waitForEvent(aliceNode, 'chat-message', (m) => m.body.startsWith('[seen]'))
      await aliceNode.sendRoomMessage('#lobby', '!seen @alice', { ts: fixedNowMs })
      const seenReply = await seenPromise
      assert.match(seenReply.body, /\[seen\] @alice last verified in #lobby at 20\d\d-/)

      // 5. !help & !uptime
      const helpPromise = waitForEvent(aliceNode, 'chat-message', (m) => m.body.startsWith('[gg-done] deterministic'))
      await aliceNode.sendRoomMessage('#lobby', '!help')
      const helpReply = await helpPromise
      assert.match(helpReply.body, /!ping/)
      assert.match(helpReply.body, /!uptime/)

      const uptimePromise = waitForEvent(aliceNode, 'chat-message', (m) => m.body.startsWith('[uptime]'))
      await aliceNode.sendRoomMessage('#lobby', '!uptime')
      const uptimeReply = await uptimePromise
      assert.ok(uptimeReply.body.includes(`node=${process.version}`))
      assert.match(uptimeReply.body, /rss=\d+\.\d MiB/)
    } finally {
      bot.detach()
      await aliceNode.stop()
      await botNode.stop()
      await new Promise((resolve) => server.close(resolve))
    }
  })

  it('syncs bounded 250-msg ring buffer + JSONL snapshot to late joiners and prevents bot self/twin loops & spam', async () => {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'gg-done-sync-'))
    const snapshotPath = path.join(tmpDir, 'history.jsonl')
    const server = createSignalingServer({ heartbeatMs: 0 })
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve))
    const { port } = server.address()
    const relayUrl = `ws://127.0.0.1:${port}/nostr`

    // Block direct link between earlyPeer (p_early) and latePeer (p_late) so only daemon bridges them
    const rtcNetwork = createInMemoryRtcNetwork({
      canLink (a, b) {
        const pair = [a, b].sort().join(':')
        return pair !== 'p_early:p_late'
      }
    })

    const daemonNode = createPeerNode({
      peerId: 'p_daemon',
      rooms: ['#lobby'],
      relays: [relayUrl],
      rtcFactory: rtcNetwork,
      snapshotFile: snapshotPath,
      maxHistoryPerRoom: DEFAULT_RING_BUFFER_MAX,
      reconnectRelays: false,
      pingIntervalMs: 0,
      presenceIntervalMs: 0
    })

    const twinBotNode = createPeerNode({
      peerId: 'p_twin_bot',
      nick: 'gg-done',
      rooms: ['#lobby'],
      relays: [relayUrl],
      rtcFactory: rtcNetwork,
      reconnectRelays: false,
      pingIntervalMs: 0,
      presenceIntervalMs: 0
    })

    const earlyPeer = createPeerNode({
      peerId: 'p_early',
      nick: 'early',
      rooms: ['#lobby'],
      relays: [relayUrl],
      rtcFactory: rtcNetwork,
      relayEnvelopes: false,
      reconnectRelays: false,
      pingIntervalMs: 0,
      presenceIntervalMs: 0
    })

    let latePeer = null
    let reloadedDaemon = null

    let clockMs = Date.now()
    const botA = attachGgDoneBot(daemonNode, {
      maxCommands: 3,
      windowMs: 5000,
      nowFn: () => clockMs
    })
    const botB = attachGgDoneBot(twinBotNode, {
      maxCommands: 3,
      windowMs: 5000,
      nowFn: () => clockMs
    })

    try {
      const p1 = waitForEvent(daemonNode, 'peer-open', (d) => d.peerId === 'p_early')
      const p2 = waitForEvent(earlyPeer, 'peer-open', (d) => d.peerId === 'p_daemon')
      const p3 = waitForEvent(daemonNode, 'peer-open', (d) => d.peerId === 'p_twin_bot')
      const p4 = waitForEvent(twinBotNode, 'peer-open', (d) => d.peerId === 'p_daemon')

      await daemonNode.start()
      await twinBotNode.start()
      await earlyPeer.start()
      await Promise.all([p1, p2, p3, p4])

      // Twin bot sends "!ping" -> daemon bot MUST ignore messages from other gg-done bots (zero echo loops!)
      await twinBotNode.sendRoomMessage('#lobby', '!ping', { meta: { bot: true } })
      await new Promise((resolve) => setTimeout(resolve, 60))
      assert.equal(botA.stats.replied, 0)
      assert.ok(botA.stats.ignoredSelfOrBot >= 1)

      // Per-peer rate limit: 5 rapid !ping commands from earlyPeer within 5s -> max 3 replies, 2 rate-limited
      for (let i = 0; i < 5; i++) {
        await earlyPeer.sendRoomMessage('#lobby', `!ping burst-${i}`, { ts: clockMs + i })
      }
      await new Promise((resolve) => setTimeout(resolve, 120))
      assert.equal(botA.stats.replied, 3)
      assert.equal(botA.stats.rateLimited, 2)
      assert.equal(botB.stats.replied, 3)
      assert.equal(botB.stats.rateLimited, 2)

      // Now latePeer joins (with direct link to earlyPeer blocked!)
      latePeer = createPeerNode({
        peerId: 'p_late',
        nick: 'late',
        rooms: ['#lobby'],
        relays: [relayUrl],
        rtcFactory: rtcNetwork,
        relayEnvelopes: false,
        reconnectRelays: false,
        pingIntervalMs: 0,
        presenceIntervalMs: 0
      })

      const backfilled = []
      latePeer.on('gossip-message', (m) => backfilled.push(m))

      const lateOpen = waitForEvent(latePeer, 'peer-open', (d) => d.peerId === 'p_daemon')
      await latePeer.start()
      await lateOpen
      await new Promise((resolve) => setTimeout(resolve, 120))

      // Late joiner backfilled the room history via sync:have -> sync:backfill from daemonNode
      assert.ok(backfilled.length >= 8)
      assert.ok(backfilled.some((m) => m.body === '!ping burst-0'))
      // And daemon bot did NOT re-trigger replies during gossip backfill
      assert.equal(botA.stats.replied, 3)

      // 1-hop ttl:1 signed envelope relay: earlyPeer sends a message -> latePeer has NO direct link to earlyPeer,
      // yet receives earlyPeer's signed message via daemonNode with earlyPeer's verified Ed25519 signature intact!
      const relayedMsgPromise = waitForEvent(
        latePeer,
        'chat-message',
        (m) => m.body === 'bridged across partition'
      )
      await earlyPeer.sendRoomMessage('#lobby', 'bridged across partition')
      const relayedMsg = await relayedMsgPromise
      assert.equal(relayedMsg.nick, 'early')
      assert.equal(relayedMsg.pubkey, earlyPeer.identity.pubkey)
      assert.equal(relayedMsg.verified, true)
      assert.ok(daemonNode.totals.relayedEnvelopes >= 1)

      // Verify 250-cap ring buffer bound and JSONL disk snapshot reload
      for (let i = 0; i < 255; i++) {
        await daemonNode.sendRoomMessage('#lobby', `cap-msg-${i}`, {
          ts: clockMs + 10000 + i
        })
      }
      assert.equal(daemonNode.getRoomHistory('#lobby').length, 250)
      await daemonNode.stop()

      reloadedDaemon = createPeerNode({
        peerId: 'p_daemon_reloaded',
        rooms: ['#lobby'],
        relays: [],
        rtcFactory: rtcNetwork,
        snapshotFile: snapshotPath,
        reconnectRelays: false,
        pingIntervalMs: 0,
        presenceIntervalMs: 0
      })
      await reloadedDaemon.start()
      const reloadedHistory = reloadedDaemon.getRoomHistory('#lobby')
      assert.equal(reloadedHistory.length, 250)
      assert.equal(reloadedHistory[249].body, 'cap-msg-254')

      // Advance clock past 5000ms rate-limit window -> stale peer rate windows prune to 0
      clockMs += 6000
      assert.equal(botA.getTrackedRatePeers(), 0)
    } finally {
      botA.detach()
      botB.detach()
      await latePeer?.stop()
      await earlyPeer.stop()
      await twinBotNode.stop()
      await daemonNode.stop()
      await reloadedDaemon?.stop()
      await new Promise((resolve) => server.close(resolve))
      await fs.rm(tmpDir, { recursive: true, force: true })
    }
  })

  it('handles ArrayBuffer and TypedArray DataChannel JSON frames, routes binary file chunks past JSON.parse, and clears pubkey claim caches on unclaim', async () => {
    const server = createSignalingServer({ heartbeatMs: 0 })
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve))
    const { port } = server.address()
    const relayUrl = `ws://127.0.0.1:${port}/nostr`
    const rtcNetwork = createInMemoryRtcNetwork()

    const exp = Math.floor(Date.now() / 1000) + 3600
    const botIdentity = await createEd25519Identity('gg-done')
    const carolIdentity = await createEd25519Identity('carol')
    const carolFixture = await generateEd25519SshFixture('carol', carolIdentity.sessionPubkeyHex, exp)

    const mockFetchImpl = async (url) => {
      const match = String(url).match(/\/users\/([^/]+)\/(keys|ssh_signing_keys)/)
      const user = match ? decodeURIComponent(match[1]).toLowerCase() : ''
      if (user !== 'carol') {
        return { ok: false, status: 404, async json () { return {} } }
      }
      return {
        ok: true,
        status: 200,
        async json () {
          return [{ id: 1, key: carolFixture.authorizedKeyLine }]
        }
      }
    }

    const botNode = createPeerNode({
      peerId: 'p_bot_ab',
      identity: botIdentity,
      rooms: ['#lobby'],
      relays: [relayUrl],
      rtcFactory: rtcNetwork,
      fetchImpl: mockFetchImpl,
      reconnectRelays: false,
      pingIntervalMs: 0,
      presenceIntervalMs: 0
    })

    const aliceNode = createPeerNode({
      peerId: 'p_carol_ab',
      identity: carolIdentity,
      delegation: {
        ghUser: 'carol',
        challenge: carolFixture.challenge,
        sshsig: carolFixture.sshsig
      },
      rooms: ['#lobby'],
      relays: [relayUrl],
      rtcFactory: rtcNetwork,
      fetchImpl: mockFetchImpl,
      reconnectRelays: false,
      pingIntervalMs: 0,
      presenceIntervalMs: 0
    })

    const bot = attachGgDoneBot(botNode, { maxCommands: 20, windowMs: 5000 })

    try {
      const openA = waitForEvent(botNode, 'peer-open', (d) => d.peerId === 'p_carol_ab')
      const openB = waitForEvent(aliceNode, 'peer-open', (d) => d.peerId === 'p_bot_ab')
      await botNode.start()
      await aliceNode.start()
      await Promise.all([openA, openB])

      const aliceToBotPeer = aliceNode.peers.get('p_bot_ab')

      // 1. Send signed chat envelope as raw ArrayBuffer over ch0:chat -> PeerNode decodes & @gg-done replies!
      const abEnv = await signEnvelope(carolIdentity, {
        id: 'ab_ping_01',
        kind: 'msg',
        room: '#lobby',
        from: aliceNode.localPeerId,
        nick: carolIdentity.nick,
        fingerprint: carolIdentity.fingerprint,
        ts: Date.now(),
        body: '!ping arraybuffer-frame',
        meta: {
          claim: {
            ghUser: 'carol',
            challenge: carolFixture.challenge,
            sshsig: carolFixture.sshsig
          }
        }
      })
      const abBytes = textEncoder.encode(JSON.stringify(abEnv))
      const rawArrayBuffer = abBytes.buffer.slice(abBytes.byteOffset, abBytes.byteOffset + abBytes.byteLength)

      const abReplyPromise = waitForEvent(aliceNode, 'chat-message', (m) => m.body.includes('arraybuffer-frame'))
      aliceToBotPeer.chatChannel.send(rawArrayBuffer)
      const abReply = await abReplyPromise
      assert.match(abReply.body, /caller=@carol \(Ed25519\+SSHSIG verified\)/)

      // 2. Send signed chat envelope as Uint8Array view over ch0:chat -> PeerNode decodes & @gg-done replies!
      const u8Env = await signEnvelope(carolIdentity, {
        id: 'u8_ping_02',
        kind: 'msg',
        room: '#lobby',
        from: aliceNode.localPeerId,
        nick: carolIdentity.nick,
        fingerprint: carolIdentity.fingerprint,
        ts: Date.now(),
        body: '!echo typedarray-view'
      })
      const u8ReplyPromise = waitForEvent(aliceNode, 'chat-message', (m) => m.body.includes('typedarray-view'))
      aliceToBotPeer.chatChannel.send(textEncoder.encode(JSON.stringify(u8Env)))
      const u8Reply = await u8ReplyPromise
      assert.match(u8Reply.body, /text="typedarray-view"/)

      // 3. Send binary 16 KiB file chunk (even crafting transferId starting with 0x7b 0x22 '{"' and ending slice with 0x7d '}')
      //    after file-meta -> MUST bypass JSON.parse and emit binary-chunk!
      const trickyTid = '7b22' + 'aa'.repeat(14)
      const trickyPayload = new Uint8Array(64)
      trickyPayload.fill(0x41)
      trickyPayload[63] = 0x7d // '}'

      const fileMetaEnv = await signEnvelope(carolIdentity, {
        id: 'fm_tricky',
        kind: 'file-meta',
        room: '#lobby',
        from: aliceNode.localPeerId,
        nick: carolIdentity.nick,
        fingerprint: carolIdentity.fingerprint,
        ts: Date.now(),
        body: 'chunk.bin',
        meta: {
          transferId: trickyTid,
          name: 'chunk.bin',
          size: 64,
          mime: 'application/octet-stream',
          totalChunks: 1
        }
      })
      aliceToBotPeer.chatChannel.send(JSON.stringify(fileMetaEnv))
      await new Promise((resolve) => setTimeout(resolve, 25))

      const origJsonParse = JSON.parse
      let binaryPassedToJsonParse = false
      JSON.parse = function (str, ...rest) {
        if (typeof str === 'string' && str.includes('AAAA')) {
          binaryPassedToJsonParse = true
        }
        return origJsonParse.call(this, str, ...rest)
      }

      try {
        const binChunkPromise = waitForEvent(botNode, 'binary-chunk', (c) => c.transferId === trickyTid)
        const binaryFrame = packFileChunk(trickyTid, 0, 1, trickyPayload)
        aliceToBotPeer.chatChannel.send(binaryFrame)
        const rxBin = await binChunkPromise
        assert.equal(rxBin.byteLength, 24 + 64)
        assert.equal(botNode.totals.binaryChunksRx, 1)
        assert.equal(binaryPassedToJsonParse, false)

        // Unit check decodeDataChannelFrame on non-JSON raw binary Buffer without prior file-meta
        const rawRandomChunk = Buffer.from(packFileChunk('deadbeef'.repeat(4), 0, 1, crypto.randomBytes(32)))
        const decodedRandom = decodeDataChannelFrame(rawRandomChunk)
        assert.equal(decodedRandom.kind, 'binary')
      } finally {
        JSON.parse = origJsonParse
      }

      // 4. Send signed unclaim envelope -> clears BOTH verifiedClaimsByPeerId and verifiedClaimsByPubkey
      const unclaimEnv = await signEnvelope(carolIdentity, {
        id: 'unclaim_01',
        kind: 'unclaim',
        room: '',
        from: aliceNode.localPeerId,
        nick: carolIdentity.nick,
        fingerprint: carolIdentity.fingerprint,
        ts: Date.now(),
        body: 'carol'
      })
      aliceToBotPeer.chatChannel.send(JSON.stringify(unclaimEnv))
      await new Promise((resolve) => setTimeout(resolve, 30))

      assert.equal(botNode.verifiedClaimsByPeerId.has('p_carol_ab'), false)
      assert.equal(botNode.verifiedClaimsByPubkey.has(carolIdentity.pubkey), false)

      const postUnclaimEnv = await signEnvelope(carolIdentity, {
        id: 'post_unclaim_ping',
        kind: 'msg',
        room: '#lobby',
        from: aliceNode.localPeerId,
        nick: carolIdentity.nick,
        fingerprint: carolIdentity.fingerprint,
        ts: Date.now(),
        body: '!ping after-unclaim'
      })
      const unclaimedReplyPromise = waitForEvent(aliceNode, 'chat-message', (m) => m.body.includes('after-unclaim'))
      aliceToBotPeer.chatChannel.send(JSON.stringify(postUnclaimEnv))
      const unclaimedReply = await unclaimedReplyPromise
      assert.match(unclaimedReply.body, /Ed25519 verified \(unclaimed ~\)/)
    } finally {
      bot.detach()
      await aliceNode.stop()
      await botNode.stop()
      await new Promise((resolve) => server.close(resolve))
    }
  })
})

describe('Real @dgram/rtc UDP / DTLS 1.2 / SCTP wire integration over server.js Nostr relay', () => {
  it('connects two default createPeerNode() instances over real UDP/DTLS/SCTP, binds DTLS fingerprints, frames ArrayBuffer/Uint8Array on SCTP stream id:0, and answers @gg-done !wire & !echo', async () => {
    clearGitHubKeysCache()
    const server = createSignalingServer({ heartbeatMs: 0 })
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve))
    const { port } = server.address()
    const relayUrl = `ws://127.0.0.1:${port}/nostr`

    const exp = Math.floor(Date.now() / 1000) + 3600
    const botIdentity = await createEd25519Identity('gg-done')
    const botFixture = await generateEd25519SshFixture('gg-done', botIdentity.sessionPubkeyHex, exp)

    const daveIdentity = await createEd25519Identity('dave')
    const daveFixture = await generateEd25519SshFixture('dave', daveIdentity.sessionPubkeyHex, exp)

    const keyMap = new Map([
      ['gg-done', botFixture.authorizedKeyLine],
      ['dave', daveFixture.authorizedKeyLine]
    ])

    const mockFetchImpl = async (url) => {
      const match = String(url).match(/\/users\/([^/]+)\/(keys|ssh_signing_keys)/)
      const user = match ? decodeURIComponent(match[1]).toLowerCase() : ''
      const line = keyMap.get(user)
      if (!line) {
        return { ok: false, status: 404, async json () { return {} } }
      }
      return {
        ok: true,
        status: 200,
        async json () {
          return [{ id: 1, key: line }]
        }
      }
    }

    // No rtcFactory supplied -> createPeerNode dynamically imports real @dgram/rtc RTCPeerConnection!
    const botNode = createPeerNode({
      peerId: 'p_bot_dgram_01',
      identity: botIdentity,
      delegation: {
        ghUser: 'gg-done',
        challenge: botFixture.challenge,
        sshsig: botFixture.sshsig
      },
      rooms: ['#webrtc'],
      relays: [relayUrl],
      iceServers: [],
      rtcConfig: {
        discoverAddresses: () => ['127.0.0.1']
      },
      fetchImpl: mockFetchImpl,
      reconnectRelays: false,
      pingIntervalMs: 0,
      presenceIntervalMs: 0
    })

    const daveNode = createPeerNode({
      peerId: 'p_dave_dgram_02',
      identity: daveIdentity,
      delegation: {
        ghUser: 'dave',
        challenge: daveFixture.challenge,
        sshsig: daveFixture.sshsig
      },
      rooms: ['#webrtc'],
      relays: [relayUrl],
      iceServers: [],
      rtcConfig: {
        discoverAddresses: () => ['127.0.0.1']
      },
      fetchImpl: mockFetchImpl,
      reconnectRelays: false,
      pingIntervalMs: 0,
      presenceIntervalMs: 0
    })

    const bot = attachGgDoneBot(botNode, { maxCommands: 20, windowMs: 5000 })

    try {
      const botPeerOpen = waitForEvent(botNode, 'peer-open', (d) => d.peerId === 'p_dave_dgram_02', 8000)
      const davePeerOpen = waitForEvent(daveNode, 'peer-open', (d) => d.peerId === 'p_bot_dgram_01', 8000)

      await botNode.start()
      await daveNode.start()
      await Promise.all([botPeerOpen, davePeerOpen])

      // Verify real DTLS 1.2 X.509 certificate SHA-256 fingerprint cross-binding & SCTP stream id:0
      const botSession = botNode.getPeerSession('p_dave_dgram_02')
      const daveSession = daveNode.getPeerSession('p_bot_dgram_01')

      assert.ok(botSession)
      assert.ok(daveSession)
      assert.equal(botSession.dtlsStatus, 'verified')
      assert.equal(daveSession.dtlsStatus, 'verified')
      assert.equal(botSession.iceState, 'connected')
      assert.equal(daveSession.iceState, 'connected')
      assert.equal(botSession.chatState, 'open')
      assert.equal(botSession.telemetryState, 'open')
      assert.equal(botSession.localFingerprints[0], daveSession.remoteFingerprints[0])
      assert.equal(daveSession.localFingerprints[0], botSession.remoteFingerprints[0])

      const daveToBotPeer = daveNode.peers.get('p_bot_dgram_01')
      assert.equal(daveToBotPeer.chatChannel.id, 0)
      assert.equal(daveToBotPeer.telemetryChannel.id, 1)

      // 1. Standard string message (!wire) over SCTP stream id:0 (PPID WebRTC String)
      const wireReplyPromise = waitForEvent(
        daveNode,
        'chat-message',
        (m) => m.room === '#webrtc' && m.body.startsWith('[wire]'),
        6000
      )
      await daveNode.sendRoomMessage('#webrtc', '!wire')
      const wireReply = await wireReplyPromise
      assert.equal(wireReply.ghUser, 'gg-done')
      assert.match(wireReply.body, /dtls=verified/)
      assert.match(wireReply.body, /ice=connected/)
      assert.match(wireReply.body, /sctp=\[ch0:chat=open, ch1:telemetry=open\]/)

      // 2. Raw ArrayBuffer JSON envelope (!echo) over real @dgram/rtc SCTP stream id:0 (PPID WebRTC Binary)
      const abEchoEnv = await signEnvelope(daveIdentity, {
        id: 'dgram_ab_echo',
        kind: 'msg',
        room: '#webrtc',
        from: daveNode.localPeerId,
        nick: daveIdentity.nick,
        fingerprint: daveIdentity.fingerprint,
        ts: Date.now(),
        body: '!echo real-udp-dtls-sctp-arraybuffer',
        meta: {
          claim: {
            ghUser: 'dave',
            challenge: daveFixture.challenge,
            sshsig: daveFixture.sshsig
          }
        }
      })
      const abEncoded = textEncoder.encode(JSON.stringify(abEchoEnv))
      const abFrame = abEncoded.buffer.slice(abEncoded.byteOffset, abEncoded.byteOffset + abEncoded.byteLength)

      const abEchoReplyPromise = waitForEvent(
        daveNode,
        'chat-message',
        (m) => m.body.includes('real-udp-dtls-sctp-arraybuffer'),
        6000
      )
      daveToBotPeer.chatChannel.send(abFrame)
      const abEchoReply = await abEchoReplyPromise
      assert.match(abEchoReply.body, /caller=@dave \(Ed25519\+SSHSIG verified\)/)
      assert.match(abEchoReply.body, /text="real-udp-dtls-sctp-arraybuffer"/)

      // 3. Raw Uint8Array TypedArray JSON envelope (!echo) over real @dgram/rtc SCTP stream id:0
      const u8EchoEnv = await signEnvelope(daveIdentity, {
        id: 'dgram_u8_echo',
        kind: 'msg',
        room: '#webrtc',
        from: daveNode.localPeerId,
        nick: daveIdentity.nick,
        fingerprint: daveIdentity.fingerprint,
        ts: Date.now(),
        body: '!echo real-sctp-uint8array'
      })
      const u8EchoReplyPromise = waitForEvent(
        daveNode,
        'chat-message',
        (m) => m.body.includes('real-sctp-uint8array'),
        6000
      )
      daveToBotPeer.chatChannel.send(textEncoder.encode(JSON.stringify(u8EchoEnv)))
      const u8EchoReply = await u8EchoReplyPromise
      assert.match(u8EchoReply.body, /text="real-sctp-uint8array"/)

      // 4. Binary file chunk over real @dgram/rtc SCTP stream id:0 bypasses JSON.parse
      const transferId = 'cafe1234'.repeat(4)
      const chunkBytes = crypto.randomBytes(128)
      const binPromise = waitForEvent(botNode, 'binary-chunk', (c) => c.transferId === transferId, 6000)
      daveToBotPeer.chatChannel.send(packFileChunk(transferId, 0, 1, new Uint8Array(chunkBytes)))
      const rxChunk = await binPromise
      assert.equal(rxChunk.byteLength, 24 + 128)
    } finally {
      bot.detach()
      await daveNode.stop()
      await botNode.stop()
      await new Promise((resolve) => server.close(resolve))
    }
  })
})
