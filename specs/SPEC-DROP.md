# SPEC-DROP — `drop.codin.gg` Ground-Truth Technical Specification

- **Status:** Ground-Truth Architecture & Implementation Specification (v1.0)
- **Target Domain:** `https://drop.codin.gg`
- **License:** `0BSD`
- **Runtime & Stack:** Pure ES2026 ESM (`"type": "module"`), zero runtime npm dependencies (`"dependencies": {}`), zero TypeScript/bundlers/build steps, `neostandard` code style, `node:test` (`>= 95%` line & branch coverage).

---

## 1. Purpose & Product Scope

`drop.codin.gg` is a zero-server, end-to-end encrypted peer-to-peer file, directory, and clipboard/text stream transfer web application (with an optional headless Node.js `>= 24.0.0` CLI companion `bin/gg-drop.js` powered by [`@dgram/rtc`](https://github.com/codin-gg/dgram)).

Files stream directly from the sender's disk to the receiver's disk over DTLS-authenticated WebRTC SCTP DataChannels without ever being uploaded to, buffered on, or decrypted by an intermediary cloud storage bucket.

### Non-Goals
- No server-side file storage or "upload now, download tomorrow while sender is offline" cloud hosting. Both peers (browser-to-browser, browser-to-CLI, or CLI-to-CLI) must be online concurrently during transfer.
- No multi-hop gossip relay of file chunks through third-party mesh peers (transfers are strictly `1:1` or `1:N` direct sender-to-recipient sessions).
- No external UI frameworks, icon libraries, ZIP libraries, or WebRTC wrapper packages.

---

## 2. Repository Layout & Shared `public/js/core/` Contracts

`drop.codin.gg` consumes `public/js/core/` unmodified (identical byte-for-byte to `chat.codin.gg`, `pair.codin.gg`, and `tty.codin.gg`):

```text
public/
  index.html                  # Static SPA shell (CSP hardened, Swiss brutalist layout)
  style.css                   # Exact codin.gg CSS custom properties & 2px hairline grid
  manifest.json               # PWA manifest + Share Target API
  sw.js                       # Offline app-shell Service Worker
  js/
    core/                     # Shared isomorphic P2P core (zero DOM coupling, 0BSD)
      schnorr.js              # Pure-JS secp256k1 BIP-340 Schnorr + SHA-256 + NIP-01
      sshsig.js               # Ed25519 session keys, OpenSSH SSHSIG v1, GitHub key verifier
      signaling-nostr.js      # HKDF+AES-256-GCM Nostr signaling pool (kinds 24242 / 30242)
      rtc-session.js          # Polite/impolite WebRTC, DTLS proof, ?ttl=300 ICE, TURN caps
    app.js                    # DOM controller, drag/drop, File System Access & QR/link UI
    drop-session.js           # Control/Data channel state machine, backpressure, resume
    storage-sink.js           # FileSystemWritableFileStream, OPFS fallback, & streamed ZIP
    sas.js                    # 4-word / 6-digit Short Authentication String & SVG QR encoder
    worker.js                 # Off-main-thread BIP-340 Nostr + incremental SHA-256 + CRC-32
    worker-client.js          # Promise RPC wrapper over worker.js
bin/
  gg-drop.js                  # Optional headless Node >= 24 send/receive CLI (@dgram/rtc)
test/
  core/                       # Core unit tests (>= 95% line & branch coverage)
  drop-protocol.test.js       # Framing, backpressure, resume, ZIP stream, & TURN cap tests
```

### Exact `public/js/core/` Imports Used by `drop.codin.gg`

1. **`./core/signaling-nostr.js`**
   - `NostrSignalingPool` instantiated with `{ namespace: 'drop.codin.gg', signEventFn, verifyEventFn }`
   - `pool.subscribeRoom(roomId, roomSecret)` / `pool.publishRoomPresence(roomId, localPeerId, payload)` / `pool.publishRoomEphemeral(roomId, payload, targetNostrPubkey)`
   - `deriveRoomAesKey(roomId, 'drop.codin.gg', roomSecret)`
   - `validateCustomRelayUrl(rawUrl)`
2. **`./core/rtc-session.js`**
   - `DEFAULT_ICE_ENDPOINT` (`'https://ice.codin.gg/v1/ice'`)
   - `DEFAULT_SHORT_TURN_TTL_SECONDS` (`300`)
   - `DEFAULT_ANON_TURN_CAP_BYTES` (`67_108_864` = `64 MiB`)
   - `DEFAULT_VERIFIED_TURN_CAP_BYTES` (`268_435_456` = `256 MiB`)
   - `IceServerManager` instantiated with `{ iceEndpoint: DEFAULT_ICE_ENDPOINT, ttlSeconds: DEFAULT_SHORT_TURN_TTL_SECONDS }`
   - `RtcPeerSession` instantiated with two negotiated SCTP DataChannels (`id: 0` control, `id: 1` binary chunks)
   - `inspectActiveCandidatePair(pc)` (also exposed via `session.inspectPath()`)
   - `TurnBudgetTracker`
3. **`./core/sshsig.js`**
   - `createEd25519Identity(nick)`, `importEd25519DerPair(spki, pkcs8, nick)`, `exportEd25519Identity(identity)`
   - `signEd25519Detached(privateKey, bytes)`, `verifyEd25519Detached(pubkey, bytes, sig)`
   - `buildDelegationChallenge(ghUser, sessionPubkeyHex, expUnixSec, 'drop.codin.gg')`
   - `verifyGitHubDelegation({ ghUser, challenge, sshsig, expectedSessionPubkeyHex, namespace: 'drop.codin.gg' })`
   - `bytesToHex`, `hexToBytes`, `bytesToBase64`, `bytesToBase64Url`, `base64ToBytes`

---

## 3. Addressing, URL Fragment Secret & Cryptographic Threat Model

### 3.1 Ephemeral Capability URL Format

When a sender creates a drop session, `drop.codin.gg` generates:
- `roomId`: 128-bit CSPRNG token encoded as 22-char `base64url` (e.g. `r=8fK2mN9pQ4vX7zL1wR5tYb`).
- `roomSecret`: 256-bit CSPRNG key encoded as 43-char `base64url` (e.g. `k=v9J3...`).

Canonical share URL:

```text
https://drop.codin.gg/#r=<roomId>&k=<roomSecret>
```

**Security properties of fragment-only routing:**
1. Browsers never transmit the `#...` fragment in HTTP `GET` requests, `Referer` headers, or Cloudflare/GitHub Pages edge logs.
2. For walk-up LAN / mobile pairing without copying a full URL, `drop.codin.gg` also supports:
   - Offline zero-dependency SVG QR code rendering of the full `#r=...&k=...` URL.
   - Manual 6-word passphrase mode (`k` derived via PBKDF2-HMAC-SHA256, `210_000` iterations, `salt = "drop.codin.gg:phrase:v1"`, `roomId = hex(SHA-256("room:" + k)).slice(0, 24)`).

### 3.2 Three-Layer End-to-End Security

| Layer | Primitive (`public/js/core/`) | Threat Mitigated |
| --- | --- | --- |
| **1. Nostr Signaling Confidentiality** | `deriveRoomAesKey(roomId, 'drop.codin.gg', roomSecret)` -> HKDF-SHA256 (`ikm = drop.codin.gg:room-key:<roomId>:<roomSecret>`, `salt = drop.codin.gg:nostr-signal:v1`, `info = aes-256-gcm`) -> AES-256-GCM `v1:<ivB64>:<ctB64>` | Public Nostr relays (`wss://nostr.codin.gg`, `wss://nos.lol`, `wss://relay.primal.net`) only see an opaque `#t = drop.codin.gg:<roomId>` tag and AES-256-GCM ciphertext. Without `roomSecret`, relays and passive observers cannot read SDP offers, ICE candidate IP addresses, filenames, or byte sizes. |
| **2. DTLS Fingerprint Binding** | `signDtlsProof` / `verifyDtlsProof` (`rtc-session.js`) + `extractAllNormalizedSdpFingerprints` | Every `offer` and `answer` carries an Ed25519 signature over `{ from, to, room, dtlsFingerprint, ts }` binding the peer's session Ed25519 public key to **every** `a=fingerprint:sha-256` line in the SDP (rejecting split-media-section SDP MITM attacks and stale `> 5 min` replays). |
| **3. SAS & `@github` SSHSIG Identity** | `verifyGitHubDelegation(..., namespace: 'drop.codin.gg')` + deterministic 4-word SAS | Peers compute `SAS = SHA-256("drop.codin.gg:sas:v1:" + roomId + ":" + sort(fpA, fpB).join(":"))` rendered as 4 short words + hex (`[4F9A · LIMA-ECHO-WOLF-MINT]`). Optional `@github` SSHSIG verification proves cryptographic ownership of a GitHub account's SSH key and unlocks the higher `256 MiB` TURN relay quota. |

---

## 4. Nostr Signaling & WebRTC DataChannel Wire Protocol

### 4.1 Nostr Signaling Payloads (`kind: 30242` & `kind: 24242`)

Inside the AES-256-GCM `v1:<iv>:<ct>` Nostr event `content`, `drop.codin.gg` exchanges four JSON message types:

1. **`announce`** (`kind: 30242` replaceable `['d', '<peerId>:<roomId>']` + `kind: 24242` immediate wake):
   ```json
   {
     "msgId": "a1b2c3d4e5f60718",
     "type": "announce",
     "role": "sender",
     "room": "8fK2mN9pQ4vX7zL1wR5tYb",
     "peerId": "p_4f9a_9c12e0a4b182",
     "nostrPubkey": "<64-char-hex>",
     "nick": "alice",
     "fingerprint": "4f9a",
     "pubkey": "<base64-spki-ed25519>",
     "claim": null,
     "ts": 1767225600000,
     "sig": "<base64-ed25519-sig>"
   }
   ```
2. **`offer` / `answer`** (`kind: 24242` unicast with `['p', targetNostrPubkey]`):
   Produced and consumed directly by `RtcPeerSession` (`{ msgId, ts, type, room, from, to, pubkey, fingerprint, data: { type, sdp }, dtlsProof }`).
3. **`ice`** (`kind: 24242` unicast with `['p', targetNostrPubkey]`):
   Produced and consumed directly by `RtcPeerSession` (`{ msgId, ts, type: 'ice', room, from, to, data: candidate }`).
4. **`leave`** (`kind: 24242`): Clean room exit notification signed by the peer's session Ed25519 key.

### 4.2 Negotiated SCTP DataChannels (`RtcPeerSession`)

`RtcPeerSession` MUST configure two deterministic pre-negotiated SCTP DataChannels:

| ID | Label | Options | Purpose |
| --- | --- | --- | --- |
| `0` | `'drop-ctrl'` | `{ negotiated: true, id: 0, ordered: true }` | UTF-8 JSON control messages (manifests, accept/reject, resume bitmaps, SHA-256 verification receipts, TURN cap halts). |
| `1` | `'drop-data'` | `{ negotiated: true, id: 1, ordered: true }`, `binaryType = 'arraybuffer'` | Raw binary file chunks with fixed 28-byte big-endian header (`64 KiB` chunk payload). |

`RtcPeerSession` automatically drops any `message` arriving before `this.dtlsStatus === 'verified'`.

### 4.3 Control Channel JSON Schemas (`id: 0`, `'drop-ctrl'`)

All control frames are UTF-8 JSON objects `< 64 KiB`:

1. **`manifest`** (Sender -> Receiver):
   ```json
   {
     "type": "manifest",
     "transferId": "0123456789abcdef0123456789abcdef",
     "chunkSize": 65536,
     "totalBytes": 104857600,
     "archiveName": "project-assets",
     "files": [
       {
         "index": 0,
         "relPath": "docs/architecture.pdf",
         "size": 4194304,
         "mtime": 1767225600000,
         "mime": "application/pdf"
       }
     ],
     "ts": 1767225601000,
     "sig": "<base64-ed25519-sig-over-canonical-manifest>"
   }
   ```
   *Path Traversal Sanitization (Mandatory):* Receiver MUST reject or sanitize any `relPath` containing `\0`, leading `/`, Windows drive prefixes (`C:`), `..` path segments, or > `16` directory depth levels before touching any filesystem sink.
2. **`accept`** (Receiver -> Sender):
   ```json
   {
     "type": "accept",
     "transferId": "0123456789abcdef0123456789abcdef",
     "resumeFrom": {
       "0": 18
     }
   }
   ```
   `resumeFrom` maps `fileIndex` -> `nextChunkIndex` (`0`-based) so an interrupted 5G handoff (`session.restartIce()`) resumes cleanly without re-sending verified chunks.
3. **`reject` / `cancel`** (Either direction):
   `{ "type": "cancel", "transferId": "...", "reason": "user-cancelled" | "turn-cap-exceeded" | "disk-full" }`
4. **`file-hash`** (Sender -> Receiver, sent immediately after the last chunk of `fileIndex`):
   `{ "type": "file-hash", "transferId": "...", "fileIndex": 0, "sha256": "<64-char-hex>" }`
5. **`file-verified`** (Receiver -> Sender, sent after worker finishes final SHA-256 comparison & flushes sink):
   `{ "type": "file-verified", "transferId": "...", "fileIndex": 0, "ok": true, "sha256": "<64-char-hex>" }`
6. **`transfer-complete`** (Receiver -> Sender):
   `{ "type": "transfer-complete", "transferId": "...", "filesVerified": 1, "totalBytes": 104857600 }`

### 4.4 Binary Chunk Framing (`id: 1`, `'drop-data'`)

Every binary SCTP message on `'drop-data'` carries a **28-byte big-endian `DataView` header** followed by `1..65536` payload bytes (total SCTP message `<= 65564` bytes, safely below the `64 KiB` cross-browser Chromium/Firefox/Safari/`@dgram/rtc` userland SCTP fragmentation sweet spot):

```text
Offset  Size   Type       Field
0       16 B   u8[16]     transferId (raw 16 bytes of 32-char hex transferId)
16      4 B    u32be      fileIndex  (0 .. 4_294_967_295)
20      4 B    u32be      chunkIndex (0 .. 4_294_967_295; supports up to 256 TiB @ 64 KiB chunks)
24      4 B    u32be      payloadLen (exact byte length of chunk slice; 0 for 0-byte empty file)
28      N B    u8[N]      raw file bytes (N === payloadLen <= 65536)
```

### 4.5 Event-Driven SCTP Backpressure & Zero-RAM Disk Streaming

1. **Sender Backpressure (Zero Polling):**
   - Set `dataChannel.bufferedAmountLowThreshold = 65536` (`64 KiB`) and `MAX_BUFFERED_AMOUNT = 524288` (`512 KiB`).
   - Read source `File` slices lazily via `file.slice(offset, offset + 65536).arrayBuffer()`. Never read an entire `File` into memory.
   - Whenever `dataChannel.bufferedAmount > MAX_BUFFERED_AMOUNT`, pause reading and `await new Promise(resolve => dataChannel.addEventListener('bufferedamountlow', resolve, { once: true }))` (also racing channel `'close'`).
   - Pipe each chunk buffer to `worker.js` (`hashUpdate(fileIndex, chunkBytes)`) so SHA-256 hashing runs off the main UI thread.
2. **Receiver Zero-RAM Disk Streaming Hierarchy:**
   - **Tier 1 — Native Direct-to-Disk (Chromium Desktop & Android):**
     - Single file: `window.showSaveFilePicker({ suggestedName })` -> `FileSystemWritableFileStream.write(chunkSlice)`.
     - Multi-file / Directory: `window.showDirectoryPicker({ mode: 'readwrite' })` creating sanitized relative subdirectories and writing each file directly to disk; swap `.part` or close handle only after `file-hash` SHA-256 matches!
   - **Tier 2 — Origin Private File System (Safari 17+ / Firefox 111+):**
     - Stream incoming chunks to OPFS (`navigator.storage.getDirectory()`) via `worker.js` `FileSystemSyncAccessHandle` so multi-GB transfers on Safari/Firefox use **zero JS heap RAM**, verify SHA-256 against the OPFS file, and trigger an instant `URL.createObjectURL(await fileHandle.getFile())` save link upon completion (cleaning up the OPFS temporary file on revocation/unload).
   - **Tier 3 — Streamed Uncompressed ZIP (`STORE` Method 0) for Multi-File Fallback:**
     - When `files.length > 1` and `showDirectoryPicker` is unavailable, `storage-sink.js` streams a pure-JS ZIP archive (`compressionMethod = 0`, UTF-8 bit 11 flag `0x0800`, streaming Data Descriptor bit 3 flag `0x0008` with CRC-32 computed in `worker.js`, ZIP64 extensions when `totalBytes >= 0xFFFFFFFF`) into OPFS / writable stream without third-party ZIP dependencies.

---

## 5. Mandatory TURN Relay Detection & Cost Guardrail

Cloudflare Realtime TURN bandwidth is a metered resource shared across `*.codin.gg`. Because `drop.codin.gg` can move gigabytes per minute, **TURN path detection and byte capping are non-negotiable protocol invariants**.

### 5.1 Short-Lived TURN Credentials (`?ttl=300`)

`drop.codin.gg` MUST initialize `IceServerManager` with `ttlSeconds: DEFAULT_SHORT_TURN_TTL_SECONDS` (`300` seconds = 5 minutes):

```js
const iceManager = new IceServerManager({
  iceEndpoint: DEFAULT_ICE_ENDPOINT, // -> GET https://ice.codin.gg/v1/ice?ttl=300
  ttlSeconds: DEFAULT_SHORT_TURN_TTL_SECONDS
})
```

### 5.2 Active Candidate Path Inspection (`inspectActiveCandidatePair`)

Immediately upon `'channel-open'`, after every 5G/Wi-Fi `restartIce()`, and every `5_000 ms` while `'drop-data'` is actively streaming, `drop-session.js` MUST call:

```js
const pathInfo = await session.inspectPath() // calls inspectActiveCandidatePair(session.pc)
```

- **Direct P2P Path (`pathInfo.isRelay === false`, i.e., `candidateType` is `'host'`, `'srflx'`, or `'prflx'`):**
  - **Quota:** `Number.POSITIVE_INFINITY` (unlimited multi-GB file and folder transfers).
  - **HUD Badge:** `DIRECT · HOST`, `DIRECT · SRFLX`, or `DIRECT · PRFLX` rendered in `--accent-verified` (`#43a9a3` dark / `#2b8580` light).
- **TURN Relay Path (`pathInfo.isRelay === true`, i.e., local or remote candidate is `'relay'`):**
  - **Quota (`TurnBudgetTracker` in `public/js/core/rtc-session.js`):**
    - **Anonymous Peer (`~nick#xxxx`):** **`64 MiB` per session** (`DEFAULT_ANON_TURN_CAP_BYTES = 67_108_864` bytes).
    - **GitHub SSHSIG Verified Peer (`@ghUser` verified on either sender or receiver):** **`256 MiB` per session** (`DEFAULT_VERIFIED_TURN_CAP_BYTES = 268_435_456` bytes).
  - **HUD Badge:** `RELAY · TURN CAPPED (64 MiB)` or `RELAY · TURN CAPPED (256 MiB)` rendered with `1px solid var(--accent-alert)` (`#ff335f`).

### 5.3 Pre-Flight & Mid-Stream Enforcement Rules

1. **Pre-Flight Gate (Before Sending Chunks):**
   When `pathInfo.isRelay === true`, both sender (before transmitting `manifest` chunks) and receiver (before returning `accept`) check:
   ```js
   const check = turnBudget.canTransfer(manifest.totalBytes, { isRelay: pathInfo.isRelay, isVerified })
   ```
   If `!check.allowed`, the transfer MUST NOT start over TURN.
2. **Mid-Transfer Network Degradation Gate (e.g., Wi-Fi -> Symmetric 5G Carrier NAT):**
   Every sent and received binary chunk updates `turnBudget.recordBytes(frame.byteLength, { isRelay: pathInfo.isRelay, isVerified })`. If a `restartIce()` handoff switches an in-progress `2 GiB` transfer from `srflx` to `relay` and `recordBytes(...).exceeded === true`:
   - Pause `'drop-data'` immediately, retain the receiver's OPFS/disk partial checkpoint (`resumeFrom`), and send `{ type: 'cancel', transferId, reason: 'turn-cap-exceeded' }`.
3. **Actionable User Feedback (No Cryptic Errors):**
   When blocked or paused by the TURN guardrail, the UI displays an explicit Swiss-grid notice explaining:
   - *Why:* A symmetric NAT, carrier CGNAT, or corporate UDP firewall forced traffic through `ice.codin.gg`'s Cloudflare TURN relay instead of direct peer-to-peer UDP.
   - *Remedies:*
     1. Sign in with `@github` SSHSIG (`ssh-keygen -Y sign -n drop.codin.gg`) to raise the relay budget from `64 MiB` to `256 MiB`.
     2. Join the same Wi-Fi / LAN or disable strict VPN / ”Force TURN Relay” toggle and click **Retry Direct P2P** (`restartIce()`), which resumes from the exact last verified `64 KiB` chunk.
     3. Use `node bin/gg-drop.js` from an unrestricted workstation/server (`srflx` / `host` uncapped).

---

## 6. UI Architecture & Swiss Brutalist Design System

`drop.codin.gg` inherits the exact CSS custom properties, typography, and zero-ornament Swiss grid from `public/style.css`:

- **Theme Tokens (`<html data-theme="dark|light">`):**
  - Dark: `--bg-canvas: #0a0a0a`, `--bg-surface: #111111`, `--bg-elevated: #171717`, `--border: #242424`, `--border-strong: #383838`, `--ink-primary: #f4f4f4`, `--ink-secondary: #a8a8a8`, `--ink-muted: #767676`, `--accent-alert: #ff335f`, `--accent-verified: #43a9a3`.
  - Light: `--bg-canvas: #ffffff`, `--bg-surface: #f7f7f7`, `--bg-elevated: #efefef`, `--border: #dedede`, `--border-strong: #bdbdbd`, `--ink-primary: #0d0d0d`, `--ink-secondary: #4a4a4a`, `--ink-muted: #6e6e6e`, `--accent-alert: #ff335f`, `--accent-verified: #2b8580`.
- **Geometry & Typography:**
  - `border-radius: 2px` everywhere (zero pill badges `9999px`, zero `backdrop-filter: blur()`, zero drop-shadow glow, zero gradients).
  - Grotesque sans (`'Helvetica Neue', 'Nimbus Sans', Helvetica, Arial, sans-serif`) for labels + `.mono` (`font-variant-numeric: tabular-nums`) for byte counters, throughput (`MiB/s`), ETA, SHA-256 digests, DTLS fingerprints, and SAS codes.
- **Viewport Layout (`100dvh` fixed shell, mobile-responsive):**
  1. **Top Hairline Bar (`44px`):** Brand `drop.codin.gg`, active transport badge (`DIRECT · SRFLX` / `RELAY · TURN CAPPED`), SAS match code, `[USER]` modal trigger (`~nick#xxxx` / `@github` SSHSIG), `[WIRE]` inspector drawer toggle, and dark/light theme switch.
  2. **Primary Transfer Stage:**
     - **Sender Mode:** Full-bleed `1px dashed var(--border-strong)` drop target (`Select Files`, `Select Folder`, or `Paste Clipboard / Text`), Share Capability Box (`#r=...&k=...` copy button + inline SVG QR code), queued manifest table with `tabular-nums` sizes, and live per-file progress bar (`2px` height hairline track).
     - **Receiver Mode (booted via `#r=...&k=...`):** Peer identity + SAS verification strip, incoming manifest preview (file count, total size, directory tree), explicit `[ACCEPT & SAVE TO DISK]` / `[REJECT]` actions (never auto-downloading untrusted files without user gesture), and live SHA-256 verification status per file.
  3. **Wire Inspector Drawer (Right Column / Mobile Drawer):** Live Nostr relay health (`wss://nostr.codin.gg` + fallbacks), custom relay config, DTLS `sha-256` fingerprint proof status, ICE candidate pair (`local -> remote`), RTT, SCTP `bufferedAmount`, TURN session budget meter (`used / cap`), and ”Force TURN Relay (`iceTransportPolicy: 'relay'`)” privacy toggle.

---

## 7. Security Hardening Checklist

1. **Strict Content-Security-Policy (`index.html`):**
   `default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data: blob:; worker-src 'self'; connect-src 'self' https://ice.codin.gg https://api.github.com wss: ws://localhost:* ws://127.0.0.1:*; object-src 'none'; base-uri 'none'; frame-ancestors 'none'`
2. **Zero `innerHTML` with Untrusted Strings:** All remote filenames, relative paths, peer nicknames, and text snippets MUST be rendered via `textContent` / `createElement`.
3. **Filename & Zip-Slip Hardening:** Strip ASCII/Unicode control characters (`\p{Cc}`), bidi override characters (`U+202A..U+202E`, `U+2066..U+2069`), reserved Windows device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1..9`, `LPT1..9`), and `..` traversal segments on both manifest validation and ZIP entry creation.
4. **Memory DoS Bounds:** Reject manifests > `64 KiB` JSON or > `10_000` files; reject any binary frame on `'drop-data'` whose `transferId`, `fileIndex`, or `chunkIndex` is out of range for the currently accepted manifest.

---

## 8. `node:test` Verification & Coverage Plan (`>= 95%`)

All tests run via `node --test --experimental-test-coverage` with zero external test libraries:

1. **`test/core/*.test.js`:** Shared cryptographic, Nostr HKDF room-secret signaling, SSHSIG `drop.codin.gg` namespace verification, DTLS MITM proof rejection, `inspectActiveCandidatePair`, and `TurnBudgetTracker` tests (`>= 95%` line & branch coverage).
2. **`test/drop-framing.test.js`:** 28-byte binary chunk codec round-trips, truncated/malformed header rejection, out-of-bounds `fileIndex`/`chunkIndex` rejection, andZip-Slip path sanitizer vectors (`../`, `C:\`, bidi RLO `U+202E` extension spoofing, null bytes).
3. **`test/drop-transfer.test.js`:** End-to-end sender <-> receiver mock SCTP transfer of multi-file manifests with simulated `bufferedAmount` backpressure, simulated 5G mid-file disconnect + `resumeFrom` checkpoint continuation without corrupting final SHA-256, and streamed `STORE` ZIP archive byte-level header/CRC-32 validation.
4. **`test/drop-turn-guardrail.test.js`:** Verifies that `srflx`/`host` sessions allow `> 1 GiB` manifests while `relay` sessions strictly reject `> 64 MiB` anonymous manifests, allow `128 MiB` `@github` SSHSIG-verified manifests, and halt mid-stream if an `iceRestart()` transitions from `srflx` to `relay` past the session budget.
