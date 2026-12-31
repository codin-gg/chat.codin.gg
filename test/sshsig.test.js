import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import crypto from 'node:crypto'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { describe, it } from 'node:test'

import {
  signDtlsProof,
  verifyDtlsProof
} from '../public/js/mesh.js'
import {
  SSHSIG_NAMESPACE,
  buildDelegationChallenge,
  bytesToBase64,
  bytesToHex,
  clearGitHubKeysCache,
  concatBytes,
  encodeSshMpint,
  encodeSshString,
  extractEd25519RawFromSpki,
  parseAuthorizedKeyLine,
  parseSshSigArmor,
  verifyGitHubDelegation,
  verifySshSig
} from '../public/js/sshsig.js'

function base64UrlToUint8Array (b64url) {
  const b64 = b64url.replace(/-/g, '+').replace(/_/g, '/')
  const pad = b64.length % 4 === 0 ? '' : '='.repeat(4 - (b64.length % 4))
  return new Uint8Array(Buffer.from(b64 + pad, 'base64'))
}

function wrapArmoredSshSig (wirePubBlob, namespace, hashAlgorithm, sigBlob) {
  const versionBuf = new Uint8Array(4)
  new DataView(versionBuf.buffer).setUint32(0, 1, false)
  const sshsigBlob = concatBytes(
    Buffer.from('SSHSIG', 'utf8'),
    versionBuf,
    encodeSshString(wirePubBlob),
    encodeSshString(namespace),
    encodeSshString(new Uint8Array(0)),
    encodeSshString(hashAlgorithm),
    encodeSshString(sigBlob)
  )
  const b64 = bytesToBase64(sshsigBlob)
  const wrapped = b64.match(/.{1,70}/g).join('\n')
  return `-----BEGIN SSH SIGNATURE-----\n${wrapped}\n-----END SSH SIGNATURE-----`
}

function buildSshSigPreimage (message, namespace, hashAlgorithm) {
  const nodeHash = hashAlgorithm === 'sha256' ? 'sha256' : 'sha512'
  const hashBytes = new Uint8Array(
    crypto.createHash(nodeHash).update(Buffer.from(message, 'utf8')).digest()
  )
  return concatBytes(
    Buffer.from('SSHSIG', 'utf8'),
    encodeSshString(namespace),
    encodeSshString(new Uint8Array(0)),
    encodeSshString(hashAlgorithm),
    encodeSshString(hashBytes)
  )
}

function createEd25519SshFixture () {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519')
  const spkiDer = new Uint8Array(publicKey.export({ type: 'spki', format: 'der' }))
  const rawPub = extractEd25519RawFromSpki(spkiDer)
  assert.ok(rawPub && rawPub.byteLength === 32)

  const wirePubBlob = concatBytes(
    encodeSshString('ssh-ed25519'),
    encodeSshString(rawPub)
  )
  const authorizedKeyLine = `ssh-ed25519 ${bytesToBase64(wirePubBlob)} ed25519@chat.codin.gg`

  function signMessage (message, namespace = SSHSIG_NAMESPACE, hashAlgorithm = 'sha512') {
    const preimage = buildSshSigPreimage(message, namespace, hashAlgorithm)
    const rawSig = new Uint8Array(crypto.sign(null, Buffer.from(preimage), privateKey))
    const sigBlob = concatBytes(
      encodeSshString('ssh-ed25519'),
      encodeSshString(rawSig)
    )
    return wrapArmoredSshSig(wirePubBlob, namespace, hashAlgorithm, sigBlob)
  }

  return {
    rawPubHex: bytesToHex(rawPub),
    wirePubBlob,
    authorizedKeyLine,
    signMessage
  }
}

function createRsaSshFixture () {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicExponent: 0x10001
  })
  const jwk = publicKey.export({ format: 'jwk' })
  const eBytes = base64UrlToUint8Array(jwk.e)
  const nBytes = base64UrlToUint8Array(jwk.n)

  const wirePubBlob = concatBytes(
    encodeSshString('ssh-rsa'),
    encodeSshMpint(eBytes),
    encodeSshMpint(nBytes)
  )
  const authorizedKeyLine = `ssh-rsa ${bytesToBase64(wirePubBlob)} rsa@chat.codin.gg`

  function signMessage (
    message,
    namespace = SSHSIG_NAMESPACE,
    sigType = 'rsa-sha2-512',
    hashAlgorithm = 'sha512'
  ) {
    const preimage = buildSshSigPreimage(message, namespace, hashAlgorithm)
    const signHash = sigType === 'rsa-sha2-256' ? 'sha256' : 'sha512'
    const rawSig = new Uint8Array(crypto.sign(signHash, Buffer.from(preimage), privateKey))
    const sigBlob = concatBytes(
      encodeSshString(sigType),
      encodeSshString(rawSig)
    )
    return wrapArmoredSshSig(wirePubBlob, namespace, hashAlgorithm, sigBlob)
  }

  return {
    wirePubBlob,
    authorizedKeyLine,
    signMessage
  }
}

function createEcdsaP256SshFixture () {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', {
    namedCurve: 'prime256v1'
  })
  const jwk = publicKey.export({ format: 'jwk' })
  const xBytes = base64UrlToUint8Array(jwk.x)
  const yBytes = base64UrlToUint8Array(jwk.y)
  const qPoint = concatBytes(new Uint8Array([0x04]), xBytes, yBytes)

  const wirePubBlob = concatBytes(
    encodeSshString('ecdsa-sha2-nistp256'),
    encodeSshString('nistp256'),
    encodeSshString(qPoint)
  )
  const authorizedKeyLine = `ecdsa-sha2-nistp256 ${bytesToBase64(wirePubBlob)} ecdsa@chat.codin.gg`

  function signMessage (message, namespace = SSHSIG_NAMESPACE, hashAlgorithm = 'sha512') {
    const preimage = buildSshSigPreimage(message, namespace, hashAlgorithm)
    const ieeeSig = new Uint8Array(
      crypto.sign('sha256', Buffer.from(preimage), { key: privateKey, dsaEncoding: 'ieee-p1363' })
    )
    const r = ieeeSig.subarray(0, 32)
    const s = ieeeSig.subarray(32, 64)
    const innerEcdsaBlob = concatBytes(encodeSshMpint(r), encodeSshMpint(s))
    const sigBlob = concatBytes(
      encodeSshString('ecdsa-sha2-nistp256'),
      encodeSshString(innerEcdsaBlob)
    )
    return wrapArmoredSshSig(wirePubBlob, namespace, hashAlgorithm, sigBlob)
  }

  return {
    wirePubBlob,
    authorizedKeyLine,
    signMessage
  }
}

async function createWebCryptoSessionIdentity () {
  const keyPair = await globalThis.crypto.subtle.generateKey(
    { name: 'Ed25519' },
    true,
    ['sign', 'verify']
  )
  const spki = new Uint8Array(await globalThis.crypto.subtle.exportKey('spki', keyPair.publicKey))
  const raw = extractEd25519RawFromSpki(spki)
  return {
    alg: 'Ed25519',
    publicKey: keyPair.publicKey,
    privateKey: keyPair.privateKey,
    pubkey: bytesToBase64(spki),
    sessionPubkeyHex: bytesToHex(raw)
  }
}

describe('OpenSSH SSHSIG v1 parser (ssh-ed25519, ssh-rsa, ecdsa-sha2-nistp256) and GitHub delegation verifier', () => {
  it('fetches /keys and /ssh_signing_keys in parallel, ignores unknown key types, and caches keys', async () => {
    clearGitHubKeysCache()
    const edFixture = createEd25519SshFixture()
    const session = await createWebCryptoSessionIdentity()
    const nowSec = 1767190000
    const exp = nowSec + 3600
    const challenge = buildDelegationChallenge('octocat', session.sessionPubkeyHex, exp)
    const sshsig = edFixture.signMessage(challenge, SSHSIG_NAMESPACE)

    const parsedSig = parseSshSigArmor(sshsig)
    assert.equal(parsedSig.version, 1)
    assert.equal(parsedSig.namespace, 'chat.codin.gg')
    assert.equal(parsedSig.publicKey.keyType, 'ssh-ed25519')
    assert.equal(parsedSig.publicKey.rawHex, edFixture.rawPubHex)

    const requestedUrls = []
    const mockFetch = async (url) => {
      requestedUrls.push(url)
      if (url.endsWith('/keys')) {
        return {
          ok: true,
          status: 200,
          async json () {
            return [
              { id: 1, key: 'sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29t unknown-key-ignored' }
            ]
          }
        }
      }
      if (url.endsWith('/ssh_signing_keys')) {
        return {
          ok: true,
          status: 200,
          async json () {
            return [
              { id: 2, key: edFixture.authorizedKeyLine }
            ]
          }
        }
      }
      throw new Error(`Unexpected URL ${url}`)
    }

    const result1 = await verifyGitHubDelegation({
      ghUser: 'octocat',
      challenge,
      sshsig,
      expectedSessionPubkeyHex: session.sessionPubkeyHex,
      nowSec,
      fetchImpl: mockFetch
    })

    assert.equal(result1.valid, true)
    assert.equal(result1.ghUser, 'octocat')
    assert.equal(result1.keyType, 'ssh-ed25519')
    assert.match(result1.sshKeyFingerprint, /^SHA256:/)
    assert.equal(requestedUrls.length, 2)
    assert.ok(requestedUrls.includes('https://api.github.com/users/octocat/keys'))
    assert.ok(requestedUrls.includes('https://api.github.com/users/octocat/ssh_signing_keys'))

    // Second verification uses in-memory cache without re-fetching GitHub API
    const result2 = await verifyGitHubDelegation({
      ghUser: 'octocat',
      challenge,
      sshsig,
      expectedSessionPubkeyHex: session.sessionPubkeyHex,
      nowSec: nowSec + 60,
      fetchImpl: mockFetch
    })
    assert.equal(result2.valid, true)
    assert.equal(requestedUrls.length, 2)
  })

  it('verifies ssh-rsa (rsa-sha2-512 and rsa-sha2-256) OpenSSH SSHSIG delegations via WebCrypto JWK', async () => {
    clearGitHubKeysCache()
    const rsaFixture = createRsaSshFixture()
    const edOther = createEd25519SshFixture()
    const session = await createWebCryptoSessionIdentity()
    const nowSec = 1767190000
    const challenge = buildDelegationChallenge('rsa-dev', session.sessionPubkeyHex, nowSec + 3600)

    const rsaSig512 = rsaFixture.signMessage(challenge, SSHSIG_NAMESPACE, 'rsa-sha2-512', 'sha512')
    const rsaSig256 = rsaFixture.signMessage(challenge, SSHSIG_NAMESPACE, 'rsa-sha2-256', 'sha256')

    const mockFetch = async (url) => ({
      ok: true,
      status: 200,
      async json () {
        if (url.endsWith('/keys')) {
          return [
            { id: 10, key: edOther.authorizedKeyLine },
            { id: 11, key: rsaFixture.authorizedKeyLine }
          ]
        }
        return []
      }
    })

    const res512 = await verifyGitHubDelegation({
      ghUser: 'rsa-dev',
      challenge,
      sshsig: rsaSig512,
      expectedSessionPubkeyHex: session.sessionPubkeyHex,
      nowSec,
      fetchImpl: mockFetch
    })
    assert.equal(res512.valid, true, res512.error)
    assert.equal(res512.ghUser, 'rsa-dev')
    assert.equal(res512.keyType, 'ssh-rsa')
    assert.equal(res512.signatureType, 'rsa-sha2-512')
    assert.match(res512.sshKeyFingerprint, /^SHA256:/)

    const res256 = await verifyGitHubDelegation({
      ghUser: 'rsa-dev',
      challenge,
      sshsig: rsaSig256,
      expectedSessionPubkeyHex: session.sessionPubkeyHex,
      nowSec,
      fetchImpl: mockFetch
    })
    assert.equal(res256.valid, true, res256.error)
    assert.equal(res256.signatureType, 'rsa-sha2-256')

    // Tampered challenge fails RSA verification
    const badChallenge = buildDelegationChallenge('rsa-dev', session.sessionPubkeyHex, nowSec + 3601)
    const badRes = await verifyGitHubDelegation({
      ghUser: 'rsa-dev',
      challenge: badChallenge,
      sshsig: rsaSig512,
      expectedSessionPubkeyHex: session.sessionPubkeyHex,
      nowSec,
      fetchImpl: mockFetch
    })
    assert.equal(badRes.valid, false)
    assert.match(badRes.error, /verification failed/i)
  })

  it('verifies ecdsa-sha2-nistp256 OpenSSH SSHSIG delegations via WebCrypto JWK', async () => {
    clearGitHubKeysCache()
    const ecFixture = createEcdsaP256SshFixture()
    const parsedKey = await parseAuthorizedKeyLine(ecFixture.authorizedKeyLine)
    assert.ok(parsedKey)
    assert.equal(parsedKey.keyType, 'ecdsa-sha2-nistp256')

    const session = await createWebCryptoSessionIdentity()
    const nowSec = 1767190000
    const challenge = buildDelegationChallenge('ecdsa-user', session.sessionPubkeyHex, nowSec + 3600)
    const ecSig = ecFixture.signMessage(challenge, SSHSIG_NAMESPACE)

    const res = await verifyGitHubDelegation({
      ghUser: 'ecdsa-user',
      challenge,
      sshsig: ecSig,
      expectedSessionPubkeyHex: session.sessionPubkeyHex,
      nowSec,
      fetchKeys: async () => [parsedKey]
    })
    assert.equal(res.valid, true, res.error)
    assert.equal(res.keyType, 'ecdsa-sha2-nistp256')
    assert.equal(res.sshKeyFingerprint, parsedKey.fingerprint)
  })

  it('rejects expired challenges, wrong namespace, and replayed session keys', async () => {
    const sshFixture = createEd25519SshFixture()
    const sessionA = await createWebCryptoSessionIdentity()
    const sessionB = await createWebCryptoSessionIdentity()
    const parsedKey = await parseAuthorizedKeyLine(sshFixture.authorizedKeyLine)

    const exp = 1700000000
    const challenge = buildDelegationChallenge('octocat', sessionA.sessionPubkeyHex, exp)
    const sshsig = sshFixture.signMessage(challenge, SSHSIG_NAMESPACE)

    const expired = await verifyGitHubDelegation({
      ghUser: 'octocat',
      challenge,
      sshsig,
      expectedSessionPubkeyHex: sessionA.sessionPubkeyHex,
      nowSec: exp + 1,
      fetchKeys: async () => [parsedKey]
    })
    assert.equal(expired.valid, false)
    assert.match(expired.error, /expired/i)

    const wrongNsSig = sshFixture.signMessage(challenge, 'file')
    const wrongNs = await verifySshSig(wrongNsSig, challenge, SSHSIG_NAMESPACE)
    assert.equal(wrongNs.valid, false)
    assert.match(wrongNs.error, /namespace mismatch/i)

    // Session B tries to replay Session A's SSHSIG in P2P verification
    const replayed = await verifyGitHubDelegation({
      ghUser: 'octocat',
      challenge,
      sshsig,
      expectedSessionPubkeyHex: sessionB.sessionPubkeyHex,
      nowSec: exp - 10,
      fetchKeys: async () => [parsedKey]
    })
    assert.equal(replayed.valid, false)
    assert.match(replayed.error, /does not match peer identity/i)
  })

  it('cross-verifies real ssh-keygen -Y sign output when OpenSSH is installed', async (t) => {
    const check = spawnSync('ssh-keygen', ['-V'], { encoding: 'utf8' })
    if (check.error) {
      t.skip('ssh-keygen not installed in container')
      return
    }

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'codin-sshsig-'))
    try {
      const keyPath = path.join(tmpDir, 'id_ed25519')
      const gen = spawnSync('ssh-keygen', ['-t', 'ed25519', '-N', '', '-f', keyPath, '-q'], { encoding: 'utf8' })
      assert.equal(gen.status, 0, gen.stderr)

      const pubLine = fs.readFileSync(`${keyPath}.pub`, 'utf8').trim()
      const parsedKey = await parseAuthorizedKeyLine(pubLine)
      assert.ok(parsedKey)

      const session = await createWebCryptoSessionIdentity()
      const nowSec = Math.floor(Date.now() / 1000)
      const challenge = buildDelegationChallenge('torvalds', session.sessionPubkeyHex, nowSec + 3600)

      const signProc = spawnSync(
        'ssh-keygen',
        ['-Y', 'sign', '-f', keyPath, '-n', SSHSIG_NAMESPACE],
        { input: challenge, encoding: 'utf8' }
      )
      assert.equal(signProc.status, 0, signProc.stderr)

      const result = await verifyGitHubDelegation({
        ghUser: 'torvalds',
        challenge,
        sshsig: signProc.stdout,
        expectedSessionPubkeyHex: session.sessionPubkeyHex,
        nowSec,
        fetchKeys: async () => [parsedKey]
      })

      assert.equal(result.valid, true)
      assert.equal(result.ghUser, 'torvalds')
      assert.equal(result.sshKeyFingerprint, parsedKey.fingerprint)
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true })
    }
  })
})

describe('DTLS fingerprint MITM protection', () => {
  it('verifies valid Ed25519-signed DTLS fingerprint proof and rejects tampered SDP fingerprint', async () => {
    const alice = await createWebCryptoSessionIdentity()
    const realFp = 'sha-256 11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff:00'
    const mitmFp = 'sha-256 ff:ff:ff:ff:ff:ff:ff:ff:ff:ff:ff:ff:ff:ff:ff:ff:ff:ff:ff:ff:ff:ff:ff:ff:ff:ff:ff:ff:ff:ff:ff:ff'

    const validSdp = `v=0\r\no=- 1 2 IN IP4 127.0.0.1\r\na=fingerprint:${realFp}\r\n`
    const tamperedSdp = `v=0\r\no=- 1 2 IN IP4 127.0.0.1\r\na=fingerprint:${mitmFp}\r\n`

    const nowMs = Date.now()
    const proof = await signDtlsProof(alice, {
      from: 'peer_alice_01',
      to: 'peer_bob_02',
      room: '#webrtc',
      dtlsFingerprint: realFp,
      ts: nowMs
    })

    const ok = await verifyDtlsProof(proof, {
      expectedFrom: 'peer_alice_01',
      expectedTo: 'peer_bob_02',
      expectedRoom: '#webrtc',
      remoteSdp: validSdp,
      expectedPubkey: alice.pubkey,
      nowMs
    })
    assert.equal(ok.valid, true)
    assert.equal(ok.dtlsFingerprint, realFp)

    // Untrusted Nostr relay MITM rewrites SDP a=fingerprint:sha-256
    const mitmCheck = await verifyDtlsProof(proof, {
      expectedFrom: 'peer_alice_01',
      expectedTo: 'peer_bob_02',
      expectedRoom: '#webrtc',
      remoteSdp: tamperedSdp,
      expectedPubkey: alice.pubkey,
      nowMs
    })
    assert.equal(mitmCheck.valid, false)
    assert.match(mitmCheck.error, /fingerprint mismatch/i)

    const forgedProof = { ...proof, dtlsFingerprint: mitmFp }
    const forgedCheck = await verifyDtlsProof(forgedProof, {
      expectedFrom: 'peer_alice_01',
      expectedTo: 'peer_bob_02',
      expectedRoom: '#webrtc',
      remoteSdp: tamperedSdp,
      expectedPubkey: alice.pubkey,
      nowMs
    })
    assert.equal(forgedCheck.valid, false)
    assert.match(forgedCheck.error, /invalid ed25519 signature/i)
  })
})
