// SPDX-License-Identifier: 0BSD

import assert from 'node:assert/strict'
import test from 'node:test'

import {
  bytesToHex,
  computeNostrEventId,
  concatBytes,
  finalizeNostrEvent,
  generateSecretKey,
  getPublicKey,
  hexToBytes,
  schnorrSign,
  schnorrVerify,
  serializeNostrEvent,
  sha256,
  taggedHash,
  verifyNostrEvent
} from '../../public/js/core/schnorr.js'

test('core/schnorr: byte, hex, sha256, and taggedHash primitives', () => {
  const buf = new Uint8Array([0x00, 0x0f, 0xa5, 0xff]).buffer
  assert.equal(bytesToHex(buf), '000fa5ff')
  assert.deepEqual(hexToBytes('000FA5ff'), new Uint8Array([0x00, 0x0f, 0xa5, 0xff]))
  assert.throws(() => hexToBytes('abc'), /Invalid hex/)
  assert.throws(() => hexToBytes('zz'), /Invalid hex/)
  assert.throws(() => hexToBytes(123), /Invalid hex/)

  const joined = concatBytes(new Uint8Array([1, 2]), new Uint8Array([3]))
  assert.deepEqual(joined, new Uint8Array([1, 2, 3]))

  // NIST SHA-256 vectors (string, Uint8Array, ArrayBuffer, multi-block >56 bytes)
  assert.equal(
    bytesToHex(sha256('abc')),
    'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'
  )
  assert.equal(
    bytesToHex(sha256(new Uint8Array([0x61, 0x62, 0x63]).buffer)),
    'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'
  )
  const longText = 'abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq'
  assert.equal(
    bytesToHex(sha256(longText)),
    '248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1'
  )

  const h1 = taggedHash('BIP0340/test', new Uint8Array([1, 2, 3]))
  const h2 = taggedHash('BIP0340/test', new Uint8Array([1, 2, 3]))
  assert.deepEqual(h1, h2)
})

test('core/schnorr: BIP-340 vectors, odd-Y secret keys, and rejection paths', () => {
  const sk1 = '0000000000000000000000000000000000000000000000000000000000000003'
  const pk1 = getPublicKey(sk1)
  assert.equal(pk1, 'f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9')

  const msg = '0000000000000000000000000000000000000000000000000000000000000000'
  const aux = '0000000000000000000000000000000000000000000000000000000000000000'
  const sig = schnorrSign(msg, sk1, aux)
  assert.equal(
    sig,
    'e907831f80848d1069a5371b402410364bdf1c5f8307b0084c55f1ce2dca821525f66a4a85ea8b71e482a74f382d2ce5ebeee8fdb2172f477df4900d310536c0'
  )
  assert.equal(schnorrVerify(sig, msg, pk1), true)
  assert.equal(schnorrVerify(hexToBytes(sig), hexToBytes(msg).buffer, hexToBytes(pk1)), true)

  // Random secret key & default auxRand path
  for (let i = 0; i < 4; i++) {
    const sk = generateSecretKey()
    const pk = getPublicKey(sk)
    const digest = sha256(`msg-${i}`)
    const s = schnorrSign(digest, sk)
    assert.equal(schnorrVerify(s, digest, pk), true)
  }

  // Invalid scalars, lengths, non-curve x, out-of-range r/s
  assert.throws(() => getPublicKey('00'.repeat(32)), /Invalid secp256k1 secret key/)
  assert.throws(() => getPublicKey('0011'), /must be 32 bytes/)
  assert.throws(() => schnorrSign(msg, '00'.repeat(32)), /Invalid secp256k1 secret key/)
  assert.equal(schnorrVerify('0011', msg, pk1), false)
  assert.equal(schnorrVerify('ff'.repeat(64), msg, pk1), false)
  assert.equal(schnorrVerify(sig, msg, '00'.repeat(32)), false)
  assert.equal(schnorrVerify('not-hex', msg, pk1), false)
  // Valid x not on secp256k1 curve (x = 5: 5^3 + 7 = 132 is non-residue mod P)
  assert.equal(
    schnorrVerify(sig, msg, '0000000000000000000000000000000000000000000000000000000000000005'),
    false
  )
  // s = 0 edge case and point cancellation (s*G + (-e)*P = INF when s = e and P = G)
  assert.equal(schnorrVerify(sig.slice(0, 64) + '00'.repeat(32), msg, pk1), false)
  const pkG = getPublicKey('0000000000000000000000000000000000000000000000000000000000000001')
  const rBytes = hexToBytes(pkG)
  const eForG = taggedHash('BIP0340/challenge', rBytes, rBytes, hexToBytes(msg))
  assert.equal(schnorrVerify(concatBytes(rBytes, eForG), msg, pkG), false)
})

test('core/schnorr: NIP-01 event serialization, signing, and strict validation', () => {
  const sk = generateSecretKey()
  const ev = finalizeNostrEvent({
    kind: 24242,
    tags: [['t', 'drop.codin.gg:room1']],
    content: 'v1:abc:def',
    created_at: 1735689600
  }, sk)

  assert.equal(typeof serializeNostrEvent(ev), 'string')
  assert.equal(computeNostrEventId(ev), ev.id)
  assert.equal(verifyNostrEvent(ev), true)

  // Defaults when tags/content/created_at omitted
  const minimal = finalizeNostrEvent({ kind: 1 }, sk)
  assert.equal(verifyNostrEvent(minimal), true)

  // Validation rejections
  assert.equal(verifyNostrEvent(null), false)
  assert.equal(verifyNostrEvent({ ...ev, id: 'bad' }), false)
  assert.equal(verifyNostrEvent({ ...ev, pubkey: 'bad' }), false)
  assert.equal(verifyNostrEvent({ ...ev, sig: 'bad' }), false)
  assert.equal(verifyNostrEvent({ ...ev, created_at: -1 }), false)
  assert.equal(verifyNostrEvent({ ...ev, kind: 70000 }), false)
  assert.equal(verifyNostrEvent({ ...ev, tags: 'not-array' }), false)
  assert.equal(verifyNostrEvent({ ...ev, tags: [['t', 123]] }), false)
  assert.equal(verifyNostrEvent({ ...ev, content: 42 }), false)
  assert.equal(verifyNostrEvent({ ...ev, content: 'tampered' }), false)
})
