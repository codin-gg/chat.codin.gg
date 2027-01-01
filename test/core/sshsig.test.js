// SPDX-License-Identifier: 0BSD

import assert from 'node:assert/strict'
import test from 'node:test'

import {
  SSHSIG_NAMESPACE,
  base64ToBytes,
  buildChannelBoundChallenge,
  buildDelegationChallenge,
  buildSshSigSigningPayload,
  bytesToBase64,
  bytesToBase64Url,
  bytesToHex,
  clearGitHubKeysCache,
  computeKeyFingerprints,
  computeOpenSshKeyFingerprint,
  concatBytes,
  createEd25519Identity,
  encodeSshMpint,
  encodeSshString,
  exportEd25519Identity,
  extractEd25519RawFromSpki,
  extractEd25519RawHexFromSpkiBase64,
  fetchGitHubSshKeys,
  hexToBytes,
  importEd25519DerPair,
  isValidGitHubUsername,
  normalizeGitHubUsername,
  parseAuthorizedKeyLine,
  parseChannelBoundChallenge,
  parseDelegationChallenge,
  parseOpenSshEd25519PublicKeyBlob,
  parseOpenSshPublicKeyBlob,
  parseSshSigArmor,
  parseSshSigBinary,
  signEd25519Detached,
  verifyEd25519Detached,
  verifyGitHubDelegation,
  verifySshSig,
  wrapEd25519RawToSpki
} from '../../public/js/core/sshsig.js'

async function makeMockEd25519SshSig (message, namespace = 'drop.codin.gg', hashAlg = 'sha512') {
  const kp = await globalThis.crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify'])
  const spki = new Uint8Array(await globalThis.crypto.subtle.exportKey('spki', kp.publicKey))
  const rawPub = extractEd25519RawFromSpki(spki)
  const pubBlob = concatBytes(encodeSshString('ssh-ed25519'), encodeSshString(rawPub))

  const signingPayload = await buildSshSigSigningPayload(message, namespace, new Uint8Array(0), hashAlg)
  const sigRaw = new Uint8Array(await globalThis.crypto.subtle.sign({ name: 'Ed25519' }, kp.privateKey, signingPayload))
  const sigBlob = concatBytes(encodeSshString('ssh-ed25519'), encodeSshString(sigRaw))

  const versionBytes = new Uint8Array([0, 0, 0, 1])
  const binary = concatBytes(
    new TextEncoder().encode('SSHSIG'),
    versionBytes,
    encodeSshString(pubBlob),
    encodeSshString(namespace),
    encodeSshString(new Uint8Array(0)),
    encodeSshString(hashAlg),
    encodeSshString(sigBlob)
  )
  const armor = `-----BEGIN SSH SIGNATURE-----\n${bytesToBase64(binary)}\n-----END SSH SIGNATURE-----`
  const keyLine = `ssh-ed25519 ${bytesToBase64(pubBlob)} test@codin.gg`
  return { armor, binary, keyLine, pubBlob, rawPub }
}

test('core/sshsig: Ed25519 session identity lifecycle and detached signatures', async () => {
  const id = await createEd25519Identity('~@alice')
  assert.equal(id.nick, 'alice')
  assert.equal(id.alg, 'Ed25519')
  assert.equal(id.fingerprint.length, 4)
  assert.equal(id.fingerprint8.length, 8)
  assert.equal(id.sessionPubkeyHex.length, 64)

  const exported = exportEd25519Identity(id)
  assert.equal(exported.spki, id.pubkey)
  assert.equal(exported.pkcs8, id.pkcs8)
  assert.throws(() => exportEd25519Identity({}), /does not contain exportable/)

  const reimported = await importEd25519DerPair(exported.spki, exported.pkcs8, 'alice')
  assert.equal(reimported.fingerprint, id.fingerprint)
  const fp = await computeKeyFingerprints(base64ToBytes(exported.spki).buffer)
  assert.equal(fp.short, id.fingerprint)

  const sig = await signEd25519Detached(id.privateKey, 'hello-core')
  assert.equal(await verifyEd25519Detached(id.publicKey, 'hello-core', sig), true)
  assert.equal(await verifyEd25519Detached(id.pubkey, new TextEncoder().encode('hello-core'), bytesToBase64(sig)), true)
  assert.equal(await verifyEd25519Detached(hexToBytes(id.sessionPubkeyHex), 'hello-core', sig.buffer), true)
  assert.equal(await verifyEd25519Detached(base64ToBytes(id.pubkey), 'hello-core', sig), true)
  assert.equal(await verifyEd25519Detached('invalid-b64!!', 'hello-core', sig), false)
  assert.equal(await verifyEd25519Detached(id.pubkey, 'tampered', sig), false)
})

test('core/sshsig: encoding helpers, custom app namespaces, and channel-bound cb1 challenges', () => {
  assert.equal(bytesToHex(new Uint8Array([0xde, 0xad]).buffer), 'dead')
  assert.deepEqual(hexToBytes('DEAD'), new Uint8Array([0xde, 0xad]))
  assert.throws(() => hexToBytes('xyz'), /Invalid hex/)
  assert.throws(() => base64ToBytes(123), /Invalid base64/)
  assert.throws(() => base64ToBytes('***'), /Malformed base64/)
  assert.equal(typeof bytesToBase64Url(new Uint8Array([251, 255, 254])), 'string')

  assert.deepEqual(encodeSshMpint(new Uint8Array([0, 0, 0])), new Uint8Array([0, 0, 0, 0]))
  assert.deepEqual(encodeSshMpint(new Uint8Array([0, 0x80])), new Uint8Array([0, 0, 0, 2, 0x00, 0x80]))
  assert.deepEqual(encodeSshMpint(new Uint8Array([0, 0x7f])), new Uint8Array([0, 0, 0, 1, 0x7f]))

  assert.equal(isValidGitHubUsername('octo-cat'), true)
  assert.equal(isValidGitHubUsername('-bad'), false)
  assert.equal(isValidGitHubUsername(null), false)
  assert.equal(normalizeGitHubUsername('Octo-Cat'), 'octo-cat')
  assert.equal(normalizeGitHubUsername('-bad'), null)

  assert.equal(extractEd25519RawFromSpki(new Uint8Array(10)), null)
  assert.equal(extractEd25519RawHexFromSpkiBase64('not-valid***'), null)
  assert.throws(() => wrapEd25519RawToSpki(new Uint8Array(16)), /must be 32 bytes/)

  const pubHex = 'aa'.repeat(32)
  const dropChallenge = buildDelegationChallenge('OctoCat', pubHex, 1900000000, 'drop.codin.gg')
  assert.equal(dropChallenge.startsWith('drop.codin.gg:v1:octocat:'), true)
  assert.equal(parseDelegationChallenge(dropChallenge), null) // default expects chat.codin.gg
  const parsedDrop = parseDelegationChallenge(dropChallenge, 'drop.codin.gg')
  assert.equal(parsedDrop.namespace, 'drop.codin.gg')
  assert.equal(parsedDrop.ghUser, 'octocat')
  assert.equal(parseDelegationChallenge(dropChallenge, '*').namespace, 'drop.codin.gg')

  assert.throws(() => buildDelegationChallenge('octo', pubHex, 1900000000, 'bad space!'), /Invalid SSHSIG namespace/)
  assert.throws(() => buildDelegationChallenge('-bad', pubHex, 1900000000), /Invalid GitHub username/)
  assert.throws(() => buildDelegationChallenge('octo', '1234', 1900000000), /Invalid session/)
  assert.throws(() => buildDelegationChallenge('octo', pubHex, -5), /Invalid expiration/)

  const hostFp = 'sha-256 ' + Array.from({ length: 32 }, (_, i) => i.toString(16).padStart(2, '0')).join(':')
  const clientFp = 'sha-256 ' + Array.from({ length: 32 }, (_, i) => (255 - i).toString(16).padStart(2, '0')).join(':')
  const nonce = 'bb'.repeat(16)
  const cb = buildChannelBoundChallenge({
    namespace: 'tty.codin.gg',
    ghUser: 'OctoCat',
    sessionPubkeyHex: pubHex,
    hostDtlsFp: hostFp,
    clientDtlsFp: clientFp,
    nonceHex: nonce,
    expUnixSec: 1900000000
  })
  const parsedCb = parseChannelBoundChallenge(cb, 'tty.codin.gg')
  assert.equal(parsedCb.ghUser, 'octocat')
  assert.equal(parsedCb.nonceHex, nonce)
  assert.equal(parsedCb.hostDtlsHex.length, 64)
  assert.equal(parsedCb.clientDtlsHex.length, 64)
  assert.equal(parseChannelBoundChallenge(cb, 'drop.codin.gg'), null)
  assert.equal(parseChannelBoundChallenge('invalid'), null)

  assert.throws(() => buildChannelBoundChallenge({
    namespace: 'bad ns',
    ghUser: 'octo',
    sessionPubkeyHex: pubHex,
    hostDtlsFp: hostFp,
    clientDtlsFp: clientFp,
    nonceHex: nonce,
    expUnixSec: 1900000000
  }), /Invalid SSHSIG namespace/)
  assert.throws(() => buildChannelBoundChallenge({
    ghUser: 'octo',
    sessionPubkeyHex: pubHex,
    hostDtlsFp: 'sha-256 bad',
    clientDtlsFp: clientFp,
    nonceHex: nonce,
    expUnixSec: 1900000000
  }), /Invalid DTLS/)
})

test('core/sshsig: custom namespace SSHSIG & GitHub delegation verification + error paths', async () => {
  const id = await createEd25519Identity('dropper')
  const exp = Math.floor(Date.now() / 1000) + 3600
  const challenge = buildDelegationChallenge('octocat', id.sessionPubkeyHex, exp, 'drop.codin.gg')
  const { armor, binary, keyLine, pubBlob } = await makeMockEd25519SshSig(challenge, 'drop.codin.gg', 'sha256')

  assert.equal(parseOpenSshEd25519PublicKeyBlob(pubBlob).keyType, 'ssh-ed25519')
  assert.equal((await computeOpenSshKeyFingerprint(pubBlob)).startsWith('SHA256:'), true)
  assert.equal(parseSshSigArmor(armor).namespace, 'drop.codin.gg')
  assert.equal(parseSshSigBinary(binary).hashAlgorithm, 'sha256')

  // Namespace mismatch when checking against default chat.codin.gg
  const wrongNs = await verifySshSig(armor, challenge, SSHSIG_NAMESPACE)
  assert.equal(wrongNs.valid, false)

  // Valid with drop.codin.gg namespace
  const rightNs = await verifySshSig(armor, challenge, 'drop.codin.gg')
  assert.equal(rightNs.valid, true)

  clearGitHubKeysCache()
  const mockFetch = async (url) => {
    if (url.endsWith('/keys')) {
      return {
        ok: true,
        status: 200,
        json: async () => [{ key: keyLine }, { key: 'ssh-dss AAAAB3NzaC1kc3MAAACB' }]
      }
    }
    return { ok: false, status: 404, json: async () => ({}) }
  }

  const keys = await fetchGitHubSshKeys('octocat', { fetchImpl: mockFetch })
  assert.equal(keys.length, 1)
  // Cached hit
  const cachedKeys = await fetchGitHubSshKeys('octocat', { fetchImpl: () => { throw new Error('should hit cache') } })
  assert.equal(cachedKeys.length, 1)

  const verified = await verifyGitHubDelegation({
    ghUser: 'octocat',
    challenge,
    sshsig: armor,
    expectedSessionPubkeyHex: id.sessionPubkeyHex,
    namespace: 'drop.codin.gg',
    fetchImpl: mockFetch
  })
  assert.equal(verified.valid, true)
  assert.equal(verified.namespace, 'drop.codin.gg')
  assert.equal(verified.ghUser, 'octocat')

  // Expired, wrong user, wrong pubkey, 404 user
  const expired = await verifyGitHubDelegation({
    ghUser: 'octocat',
    challenge,
    sshsig: armor,
    namespace: 'drop.codin.gg',
    nowSec: exp + 10,
    fetchKeys: async () => keys
  })
  assert.equal(expired.valid, false)

  const wrongUser = await verifyGitHubDelegation({
    ghUser: 'otheruser',
    challenge,
    sshsig: armor,
    namespace: 'drop.codin.gg',
    fetchKeys: async () => keys
  })
  assert.equal(wrongUser.valid, false)

  clearGitHubKeysCache('octocat')
  await assert.rejects(
    () => fetchGitHubSshKeys('ghost404', {
      fetchImpl: async () => ({ ok: false, status: 404, json: async () => ({}) })
    }),
    /not found/
  )

  assert.equal(await parseAuthorizedKeyLine('# comment'), null)
  assert.equal(await parseAuthorizedKeyLine('ssh-ed25519'), null)
  assert.throws(() => parseOpenSshPublicKeyBlob(encodeSshString('ssh-unknown')), /Unsupported SSH key type/)
})

test('core/sshsig: RSA & ECDSA-P256 SSHSIG verification and exhaustive parser rejection guards', async () => {
  // 1. ECDSA P-256 SSHSIG roundtrip
  const ecPair = await globalThis.crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' },
    true,
    ['sign', 'verify']
  )
  const ecRawPoint = new Uint8Array(await globalThis.crypto.subtle.exportKey('raw', ecPair.publicKey))
  const ecPubBlob = concatBytes(
    encodeSshString('ecdsa-sha2-nistp256'),
    encodeSshString('nistp256'),
    encodeSshString(ecRawPoint)
  )
  const msgBytes = new Uint8Array([1, 2, 3, 4])
  const ecPayload = await buildSshSigSigningPayload(msgBytes.buffer, 'tty.codin.gg', new Uint8Array(0), 'sha256')
  const ecRawSig = new Uint8Array(
    await globalThis.crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, ecPair.privateKey, ecPayload)
  )
  const ecInnerSig = concatBytes(
    encodeSshMpint(ecRawSig.subarray(0, 32)),
    encodeSshMpint(ecRawSig.subarray(32, 64))
  )
  const ecSigBlob = concatBytes(encodeSshString('ecdsa-sha2-nistp256'), encodeSshString(ecInnerSig))
  const ecBinary = concatBytes(
    new TextEncoder().encode('SSHSIG'),
    new Uint8Array([0, 0, 0, 1]),
    encodeSshString(ecPubBlob),
    encodeSshString('tty.codin.gg'),
    encodeSshString(new Uint8Array(0)),
    encodeSshString('sha256'),
    encodeSshString(ecSigBlob)
  )
  const ecArmor = `-----BEGIN SSH SIGNATURE-----\n${bytesToBase64(ecBinary)}\n-----END SSH SIGNATURE-----`
  const ecCheck = await verifySshSig(ecArmor, msgBytes, 'tty.codin.gg')
  assert.equal(ecCheck.valid, true)
  assert.equal(ecCheck.keyType, 'ecdsa-sha2-nistp256')
  assert.equal((await verifySshSig(ecArmor, 'wrong-msg', 'tty.codin.gg')).valid, false)

  // parseOpenSshEd25519PublicKeyBlob rejects ECDSA blob
  assert.throws(() => parseOpenSshEd25519PublicKeyBlob(ecPubBlob), /Unsupported SSH key type/)

  // 2. RSA 2048 SSHSIG roundtrip (rsa-sha2-256)
  const rsaPair = await globalThis.crypto.subtle.generateKey(
    {
      name: 'RSASSA-PKCS1-v1_5',
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: 'SHA-256'
    },
    true,
    ['sign', 'verify']
  )
  const rsaJwk = await globalThis.crypto.subtle.exportKey('jwk', rsaPair.publicKey)
  const b64UrlToBytes = (u) => {
    const pad = u.replace(/-/g, '+').replace(/_/g, '/')
    return base64ToBytes(pad + '='.repeat((4 - (pad.length % 4)) % 4))
  }
  const rsaPubBlob = concatBytes(
    encodeSshString('ssh-rsa'),
    encodeSshMpint(b64UrlToBytes(rsaJwk.e)),
    encodeSshMpint(b64UrlToBytes(rsaJwk.n))
  )
  const rsaPayload = await buildSshSigSigningPayload('rsa-msg', 'pair.codin.gg', new Uint8Array(0), 'sha512')
  const rsaSigRaw = new Uint8Array(
    await globalThis.crypto.subtle.sign({ name: 'RSASSA-PKCS1-v1_5' }, rsaPair.privateKey, rsaPayload)
  )
  const rsaSigBlob = concatBytes(encodeSshString('rsa-sha2-256'), encodeSshString(rsaSigRaw))
  const rsaBinary = concatBytes(
    new TextEncoder().encode('SSHSIG'),
    new Uint8Array([0, 0, 0, 1]),
    encodeSshString(rsaPubBlob),
    encodeSshString('pair.codin.gg'),
    encodeSshString(new Uint8Array(0)),
    encodeSshString('sha512'),
    encodeSshString(rsaSigBlob)
  )
  const rsaArmor = `-----BEGIN SSH SIGNATURE-----\n${bytesToBase64(rsaBinary)}\n-----END SSH SIGNATURE-----`
  const rsaCheck = await verifySshSig(rsaArmor, 'rsa-msg', 'pair.codin.gg')
  assert.equal(rsaCheck.valid, true)
  assert.equal(rsaCheck.signatureType, 'rsa-sha2-256')

  // Authorized key lines (valid ECDSA, mismatched prefix, malformed base64, non-string)
  assert.equal(await parseAuthorizedKeyLine(null), null)
  assert.equal(await parseAuthorizedKeyLine(`ssh-rsa ${bytesToBase64(ecPubBlob)}`), null)
  assert.equal(await parseAuthorizedKeyLine('ssh-ed25519 $$$bad$$$'), null)
  assert.equal((await parseAuthorizedKeyLine(`ecdsa-sha2-nistp256 ${bytesToBase64(ecPubBlob)}`)).keyType, 'ecdsa-sha2-nistp256')

  // Exhaustive parser error guards
  assert.throws(() => parseOpenSshPublicKeyBlob(new Uint8Array([0, 0])), /Unexpected EOF while reading uint32/)
  assert.throws(() => parseOpenSshPublicKeyBlob(new Uint8Array([0, 0, 0, 99, 1, 2])), /Unexpected EOF while parsing/)
  assert.throws(
    () => parseOpenSshPublicKeyBlob(concatBytes(encodeSshString('ssh-ed25519'), encodeSshString(new Uint8Array(16)))),
    /Invalid ssh-ed25519 key length/
  )
  assert.throws(
    () => parseOpenSshPublicKeyBlob(concatBytes(encodeSshString('ssh-ed25519'), encodeSshString(new Uint8Array(32)), new Uint8Array([1]))),
    /Unexpected trailing data/
  )
  assert.throws(
    () => parseOpenSshPublicKeyBlob(concatBytes(encodeSshString('ssh-rsa'), encodeSshString(new Uint8Array(0)), encodeSshString(new Uint8Array(128)))),
    /Invalid ssh-rsa exponent/
  )
  assert.throws(
    () => parseOpenSshPublicKeyBlob(concatBytes(encodeSshString('ssh-rsa'), encodeSshString(new Uint8Array([0x80])), encodeSshString(new Uint8Array(128)))),
    /Negative RSA mpint/
  )
  assert.throws(
    () => parseOpenSshPublicKeyBlob(concatBytes(encodeSshString('ssh-rsa'), encodeSshString(new Uint8Array([1, 0, 1])), encodeSshString(new Uint8Array(80).fill(1)))),
    /at least 1024 bits/
  )
  assert.throws(
    () => parseOpenSshPublicKeyBlob(concatBytes(encodeSshString('ssh-rsa'), encodeSshString(new Uint8Array([1])), encodeSshString(new Uint8Array(128)), new Uint8Array([9]))),
    /Unexpected trailing data in ssh-rsa/
  )
  assert.throws(
    () => parseOpenSshPublicKeyBlob(concatBytes(encodeSshString('ecdsa-sha2-nistp256'), encodeSshString('nistp384'), encodeSshString(ecRawPoint))),
    /Unsupported ECDSA curve/
  )
  assert.throws(
    () => parseOpenSshPublicKeyBlob(concatBytes(encodeSshString('ecdsa-sha2-nistp256'), encodeSshString('nistp256'), encodeSshString(new Uint8Array(33)))),
    /Unsupported ECDSA P-256 point/
  )
  assert.throws(
    () => parseOpenSshPublicKeyBlob(concatBytes(encodeSshString('ecdsa-sha2-nistp256'), encodeSshString('nistp256'), encodeSshString(ecRawPoint), new Uint8Array([1]))),
    /Unexpected trailing data in ecdsa/
  )

  assert.throws(() => parseSshSigArmor(123), /must be a string/)
  assert.throws(() => parseSshSigArmor('no headers'), /Missing OpenSSH/)
  assert.throws(() => parseSshSigBinary(new TextEncoder().encode('BADMAG0000')), /Invalid SSHSIG magic/)
  assert.throws(
    () => parseSshSigBinary(concatBytes(new TextEncoder().encode('SSHSIG'), new Uint8Array([0, 0, 0, 2]))),
    /Unsupported SSHSIG version/
  )
  assert.throws(
    () => parseSshSigBinary(concatBytes(
      new TextEncoder().encode('SSHSIG'),
      new Uint8Array([0, 0, 0, 1]),
      encodeSshString(ecPubBlob),
      encodeSshString(''),
      encodeSshString(new Uint8Array(0)),
      encodeSshString('sha256'),
      encodeSshString(ecSigBlob)
    )),
    /Empty SSHSIG namespace/
  )
  assert.throws(
    () => parseSshSigBinary(concatBytes(ecBinary, new Uint8Array([0]))),
    /Unexpected trailing bytes in SSHSIG blob/
  )
  // Unsupported hash in verifySshSig & buildSshSigSigningPayload
  await assert.rejects(() => buildSshSigSigningPayload('m', 'ns', null, 'md5'), /Unsupported SSHSIG hash/)
  const md5Binary = concatBytes(
    new TextEncoder().encode('SSHSIG'),
    new Uint8Array([0, 0, 0, 1]),
    encodeSshString(ecPubBlob),
    encodeSshString('tty.codin.gg'),
    encodeSshString(new Uint8Array(0)),
    encodeSshString('md5'),
    encodeSshString(ecSigBlob)
  )
  const md5Armor = `-----BEGIN SSH SIGNATURE-----\n${bytesToBase64(md5Binary)}\n-----END SSH SIGNATURE-----`
  assert.equal((await verifySshSig(md5Armor, 'm', 'tty.codin.gg')).valid, false)
  assert.equal((await verifySshSig('not-armored', 'm')).valid, false)

  // Channel-bound challenge remaining validation errors
  const fp = 'sha-256 ' + Array.from({ length: 32 }, (_, i) => i.toString(16).padStart(2, '0')).join(':')
  assert.throws(() => buildChannelBoundChallenge({
    ghUser: '-bad',
    sessionPubkeyHex: 'aa'.repeat(32),
    hostDtlsFp: fp,
    clientDtlsFp: fp,
    nonceHex: 'bb'.repeat(16),
    expUnixSec: 1900000000
  }), /Invalid GitHub username/)
  assert.throws(() => buildChannelBoundChallenge({
    ghUser: 'octo',
    sessionPubkeyHex: 'short',
    hostDtlsFp: fp,
    clientDtlsFp: fp,
    nonceHex: 'bb'.repeat(16),
    expUnixSec: 1900000000
  }), /Invalid session Ed25519/)
  assert.throws(() => buildChannelBoundChallenge({
    ghUser: 'octo',
    sessionPubkeyHex: 'aa'.repeat(32),
    hostDtlsFp: fp,
    clientDtlsFp: fp,
    nonceHex: 'short',
    expUnixSec: 1900000000
  }), /Invalid channel challenge nonce/)
  assert.throws(() => buildChannelBoundChallenge({
    ghUser: 'octo',
    sessionPubkeyHex: 'aa'.repeat(32),
    hostDtlsFp: fp,
    clientDtlsFp: fp,
    nonceHex: 'bb'.repeat(16),
    expUnixSec: 0
  }), /Invalid expiration/)

  // Delegation verification error branches (empty keys, mismatched key, fetchKeys throw)
  const id = await createEd25519Identity('tester')
  const exp = Math.floor(Date.now() / 1000) + 600
  const chal = buildDelegationChallenge('octocat', id.sessionPubkeyHex, exp, 'pair.codin.gg')
  assert.equal((await verifyGitHubDelegation({
    ghUser: 'octocat',
    challenge: 'bad',
    sshsig: rsaArmor,
    namespace: 'pair.codin.gg'
  })).valid, false)

  const rsaChalPayload = await buildSshSigSigningPayload(chal, 'pair.codin.gg', new Uint8Array(0), 'sha256')
  const rsaChalSig = new Uint8Array(
    await globalThis.crypto.subtle.sign({ name: 'RSASSA-PKCS1-v1_5' }, rsaPair.privateKey, rsaChalPayload)
  )
  const rsaChalBin = concatBytes(
    new TextEncoder().encode('SSHSIG'),
    new Uint8Array([0, 0, 0, 1]),
    encodeSshString(rsaPubBlob),
    encodeSshString('pair.codin.gg'),
    encodeSshString(new Uint8Array(0)),
    encodeSshString('sha256'),
    encodeSshString(concatBytes(encodeSshString('rsa-sha2-256'), encodeSshString(rsaChalSig)))
  )
  const rsaChalArmor = `-----BEGIN SSH SIGNATURE-----\n${bytesToBase64(rsaChalBin)}\n-----END SSH SIGNATURE-----`

  assert.equal((await verifyGitHubDelegation({
    ghUser: 'octocat',
    challenge: chal,
    sshsig: rsaChalArmor,
    expectedSessionPubkeyHex: 'ff'.repeat(32),
    namespace: 'pair.codin.gg',
    fetchKeys: async () => []
  })).valid, false)

  assert.equal((await verifyGitHubDelegation({
    ghUser: 'octocat',
    challenge: chal,
    sshsig: rsaChalArmor,
    namespace: 'pair.codin.gg',
    fetchKeys: async () => []
  })).valid, false)

  assert.equal((await verifyGitHubDelegation({
    ghUser: 'octocat',
    challenge: chal,
    sshsig: rsaChalArmor,
    namespace: 'pair.codin.gg',
    fetchKeys: async () => { throw new Error('network down') }
  })).valid, false)

  const otherKey = await parseAuthorizedKeyLine(`ecdsa-sha2-nistp256 ${bytesToBase64(ecPubBlob)}`)
  assert.equal((await verifyGitHubDelegation({
    ghUser: 'octocat',
    challenge: chal,
    sshsig: rsaChalArmor,
    namespace: 'pair.codin.gg',
    fetchKeys: async () => [null, otherKey]
  })).valid, false)

  await assert.rejects(() => fetchGitHubSshKeys('-invalid'), /Invalid GitHub username/)
  await assert.rejects(
    () => fetchGitHubSshKeys('netfail', {
      bypassCache: true,
      fetchImpl: async () => { throw new Error('offline') }
    }),
    /GitHub API error/
  )

  // Missing global fetch error path & secondary endpoint JSON parse error + cache eviction
  const prevFetch = globalThis.fetch
  delete globalThis.fetch
  try {
    await assert.rejects(() => fetchGitHubSshKeys('nofetch', { bypassCache: true }), /Fetch API is unavailable/)
  } finally {
    globalThis.fetch = prevFetch
  }

  const keyLineEd = (await makeMockEd25519SshSig('x', 'tty.codin.gg')).keyLine
  const noisyKeys = await fetchGitHubSshKeys('noisyuser', {
    bypassCache: true,
    fetchImpl: async (url) => {
      if (url.endsWith('/keys')) {
        return { ok: true, status: 200, json: async () => [{ key: keyLineEd }, null, { bad: 1 }] }
      }
      return { ok: true, status: 200, json: async () => { throw new Error('bad json') } }
    }
  })
  assert.equal(noisyKeys.length, 1)

  for (let i = 0; i < 260; i++) {
    await fetchGitHubSshKeys(`u${i}`, {
      fetchImpl: async () => ({ ok: true, status: 200, json: async () => [] })
    })
  }
  clearGitHubKeysCache()

  // signEd25519Detached with Uint8Array and ArrayBuffer + non-Ed25519 SPKI check
  const rawSig1 = await signEd25519Detached(id.privateKey, new Uint8Array([9, 8, 7]))
  const rawSig2 = await signEd25519Detached(id.privateKey, new Uint8Array([9, 8, 7]).buffer)
  assert.deepEqual(rawSig1, rawSig2)
  assert.equal(extractEd25519RawFromSpki(new Uint8Array(44).fill(0xff)), null)

  // Inner SSHSIG signature blob mismatch / length / trailing byte guards
  const makeSshSigWithInner = (pub, sigBlob, hashAlg = 'sha256') => concatBytes(
    new TextEncoder().encode('SSHSIG'),
    new Uint8Array([0, 0, 0, 1]),
    encodeSshString(pub),
    encodeSshString('tty.codin.gg'),
    encodeSshString(new Uint8Array(0)),
    encodeSshString(hashAlg),
    encodeSshString(sigBlob)
  )
  const edMock = await makeMockEd25519SshSig('m', 'tty.codin.gg')
  assert.throws(
    () => parseSshSigBinary(makeSshSigWithInner(edMock.pubBlob, concatBytes(encodeSshString('ssh-ed25519'), encodeSshString(new Uint8Array(64)), new Uint8Array([1])))),
    /Unexpected trailing bytes in SSHSIG signature blob/
  )
  assert.throws(
    () => parseSshSigBinary(makeSshSigWithInner(ecPubBlob, concatBytes(encodeSshString('ssh-ed25519'), encodeSshString(new Uint8Array(64))))),
    /does not match public key type/
  )
  assert.throws(
    () => parseSshSigBinary(makeSshSigWithInner(edMock.pubBlob, concatBytes(encodeSshString('ssh-ed25519'), encodeSshString(new Uint8Array(32))))),
    /Invalid Ed25519 signature length/
  )
  assert.throws(
    () => parseSshSigBinary(makeSshSigWithInner(edMock.pubBlob, concatBytes(encodeSshString('rsa-sha2-256'), encodeSshString(new Uint8Array(128))))),
    /does not match public key type/
  )
  assert.throws(
    () => parseSshSigBinary(makeSshSigWithInner(rsaPubBlob, concatBytes(encodeSshString('rsa-sha2-512'), encodeSshString(new Uint8Array(16))))),
    /Invalid RSA signature length/
  )
  assert.throws(
    () => parseSshSigBinary(makeSshSigWithInner(edMock.pubBlob, concatBytes(encodeSshString('ecdsa-sha2-nistp256'), encodeSshString(ecInnerSig)))),
    /does not match public key type/
  )
  assert.throws(
    () => parseSshSigBinary(makeSshSigWithInner(ecPubBlob, concatBytes(encodeSshString('ecdsa-sha2-nistp256'), encodeSshString(concatBytes(ecInnerSig, new Uint8Array([1])))))),
    /Unexpected trailing bytes in ECDSA/
  )
  // ECDSA zero mpint (allowed -> 32 zero bytes) & >32 byte coordinate (throws)
  const zeroEcInner = concatBytes(encodeSshString(new Uint8Array([0])), encodeSshString(new Uint8Array([0])))
  assert.equal(
    parseSshSigBinary(makeSshSigWithInner(ecPubBlob, concatBytes(encodeSshString('ecdsa-sha2-nistp256'), encodeSshString(zeroEcInner)))).signatureBytes.byteLength,
    64
  )
  const hugeEcInner = concatBytes(encodeSshString(new Uint8Array(34).fill(1)), encodeSshString(new Uint8Array([1])))
  assert.throws(
    () => parseSshSigBinary(makeSshSigWithInner(ecPubBlob, concatBytes(encodeSshString('ecdsa-sha2-nistp256'), encodeSshString(hugeEcInner)))),
    /exceeds 32 bytes/
  )
  assert.throws(
    () => parseSshSigBinary(makeSshSigWithInner(edMock.pubBlob, concatBytes(encodeSshString('ssh-dss'), encodeSshString(new Uint8Array(40))))),
    /Unsupported SSHSIG signature algorithm/
  )

  // verifyGitHubDelegation with invalid signature & rawHex fallback when wireHex omitted
  assert.equal((await verifyGitHubDelegation({
    challenge: chal,
    sshsig: 'bad-armor',
    namespace: 'pair.codin.gg'
  })).valid, false)

  const rawHexOnlyMatch = await verifyGitHubDelegation({
    challenge: chal,
    sshsig: rsaChalArmor,
    namespace: 'pair.codin.gg',
    fetchKeys: async () => [{ rawHex: bytesToHex(b64UrlToBytes(rsaJwk.n)) }]
  })
  assert.equal(rawHexOnlyMatch.valid, true)

  // Exhaustive parseDelegationChallenge & parseChannelBoundChallenge branch guards + rsa-sha2-512
  const p64 = 'aa'.repeat(32)
  assert.equal(parseDelegationChallenge(null), null)
  assert.equal(parseDelegationChallenge('bad ns:v1:octo:' + p64 + ':exp=1900000000', '*'), null)
  assert.equal(parseDelegationChallenge('drop.codin.gg:v1:onlytwo:parts', '*'), null)
  assert.equal(parseDelegationChallenge('drop.codin.gg:v1:-bad:' + p64 + ':exp=1900000000', '*'), null)
  assert.equal(parseDelegationChallenge('drop.codin.gg:v1:octo:short:exp=1900000000', '*'), null)
  assert.equal(parseDelegationChallenge('drop.codin.gg:v1:octo:' + p64 + ':exp=bad', '*'), null)

  assert.equal(parseChannelBoundChallenge(null), null)
  assert.equal(parseChannelBoundChallenge('bad ns:cb1:a:b:c:d:e:f', '*'), null)
  assert.equal(parseChannelBoundChallenge('tty.codin.gg:cb1:too:few', '*'), null)
  assert.equal(parseChannelBoundChallenge(`tty.codin.gg:cb1:-bad:${p64}:host=${p64}:client=${p64}:nonce=${'bb'.repeat(16)}:exp=1900000000`, '*'), null)
  assert.equal(parseChannelBoundChallenge(`tty.codin.gg:cb1:octo:${p64}:host=bad:client=${p64}:nonce=${'bb'.repeat(16)}:exp=1900000000`, '*'), null)
  assert.equal(parseChannelBoundChallenge(`tty.codin.gg:cb1:octo:${p64}:host=${p64}:client=${p64}:nonce=short:exp=1900000000`, '*'), null)

  // Empty nick fallback + rsa-sha2-512 verify
  const anonId = await createEd25519Identity('~~~')
  assert.equal(anonId.nick, 'peer')
  assert.equal(exportEd25519Identity({ pubkey: anonId.pubkey, pkcs8: anonId.pkcs8, nick: '' }).nick, 'peer')

  const rsa512Pair = await globalThis.crypto.subtle.generateKey(
    { name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-512' },
    true,
    ['sign', 'verify']
  )
  const rsa512Jwk = await globalThis.crypto.subtle.exportKey('jwk', rsa512Pair.publicKey)
  const rsa512Pub = concatBytes(
    encodeSshString('ssh-rsa'),
    encodeSshMpint(b64UrlToBytes(rsa512Jwk.e)),
    encodeSshMpint(b64UrlToBytes(rsa512Jwk.n))
  )
  const rsa512Pay = await buildSshSigSigningPayload('m512', 'tty.codin.gg', null, 'sha512')
  const rsa512Sig = new Uint8Array(await globalThis.crypto.subtle.sign({ name: 'RSASSA-PKCS1-v1_5' }, rsa512Pair.privateKey, rsa512Pay))
  const rsa512Bin = makeSshSigWithInner(rsa512Pub, concatBytes(encodeSshString('rsa-sha2-512'), encodeSshString(rsa512Sig)), 'sha512')
  const rsa512Armor = `-----BEGIN SSH SIGNATURE-----\n${bytesToBase64(rsa512Bin)}\n-----END SSH SIGNATURE-----`
  assert.equal((await verifySshSig(rsa512Armor, 'm512', 'tty.codin.gg')).valid, true)
})
