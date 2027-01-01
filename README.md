# chat.codin.gg

Zero-runtime-dependency peer-to-peer WebRTC DataChannel chat mesh, NIP-01/NIP-11 Nostr signaling relay, OpenSSH `SSHSIG` GitHub identity verifier, and headless Node.js mesh daemon (`@gg-done`) powered by [`@dgram/rtc`](#eating-our-own-dog-food-dgram).

- **Web Client (PWA)**: [`https://chat.codin.gg`](https://chat.codin.gg) — static zero-build ES module web app (`public/`) deployed on GitHub Pages.
- **Nostr Signaling Relay**: `wss://nostr.codin.gg` — NIP-01 / NIP-11 / NIP-16 / NIP-33 WebSocket relay (`lib/nostr.js`, `cloudflare/nostr/`).
- **WebRTC STUN/TURN Broker**: `https://ice.codin.gg/v1/ice` — `*.codin.gg`-scoped Cloudflare Realtime TURN credential worker (`cloudflare/ice/`) for symmetric NAT and Wi-Fi ↔ 5G handoffs.
- **Headless Mesh Peer & Bot**: `@gg-done` (`lib/peer-node.js`, `bin/gg-done.js`) — pure Node.js WebRTC DataChannel peer speaking real UDP / ICE / DTLS 1.2 / SCTP directly to browsers via `@dgram/rtc`.

---

## Why This Exists

Most "P2P" web chats cheat in one of two ways: either chat payloads secretly transit a central WebSocket server, or running a headless Node.js peer/bot requires compiling hundreds of megabytes of C++ (`wrtc` / `libwebrtc` / `libdatachannel` / `node-gyp`) that break on every Node major release and container architecture.

`chat.codin.gg` has **`"dependencies": {}`** in `package.json`:

1. **Zero plaintext on relays**: Nostr relays (`wss://nostr.codin.gg` plus public fallback relays) are used strictly for room discovery (`kind:30242`) and HKDF-SHA256 / AES-256-GCM room-encrypted WebRTC SDP/ICE handshakes (`kind:24242`). Once ICE connects, chat messages, 1-hop gossip history backfills, typing telemetry, and 16 KiB chunked file transfers flow **peer-to-peer over DTLS-encrypted SCTP DataChannels**.
2. **Cryptographic identity without OAuth servers**: Every peer generates a WebCrypto `Ed25519` keypair (`~nick#fp`). Any developer can claim `@github_user` client-side by signing a time-bounded delegation challenge with their local SSH key (`ssh-keygen -Y sign -n chat.codin.gg`); peers verify the armored OpenSSH `SSHSIG` signature directly against `https://api.github.com/users/<user>/ssh_signing_keys` and `/keys`.
3. **DTLS MITM binding**: A compromised signaling relay cannot MITM the WebRTC handshake — every SDP offer/answer carries an `Ed25519` signature (`dtlsProof`) over the peer's live DTLS X.509 certificate `a=fingerprint:sha-256 ...`, verified before DataChannel traffic is trusted.

---

## Eating Our Own Dog Food: `@dgram/*`

We built [**`@dgram/*`**](https://github.com/codin-gg/dgram) specifically for this project so `chat.codin.gg` could run a first-class headless Node.js mesh peer and deterministic bot (`@gg-done`) without `libwebrtc`, `libdatachannel`, C++/Rust native addons, `node-gyp`, or any build step.

`@dgram/*` is a zero-dependency, pure ES2026 Node.js datagram and WebRTC protocol stack (SDP, STUN, TURN, ICE, DTLS 1.2, SRTP, SCTP, and `RTCPeerConnection` / `RTCDataChannel`) built directly on `node:dgram` and `node:crypto` using pure `Uint8Array` + `DataView` wire codecs. In `lib/peer-node.js`, `@dgram/rtc` negotiates SCTP DataChannels (`id: 0` `chat`, `id: 1` `telemetry`), cross-binds real DTLS 1.2 X.509 SHA-256 fingerprints with Chrome, Firefox, and iOS Safari peers, bridges gossip history across NAT partitions, and answers live `!wire` diagnostics on the mesh.

---

## Wire Protocol & Security Model

```text
Browser Peer A (WebRTC)                  wss://nostr.codin.gg                 @gg-done Node Daemon (@dgram/rtc)
       │                                    (NIP-01 Relay)                                   │
       ├─── kind:30242 presence ──────────────────┼─────────────────── kind:30242 presence ──┤
       ├─── kind:24242 AES-256-GCM SDP+dtlsProof ─┴──► decrypt & verify Ed25519 dtlsProof ──►│
       │◄── kind:24242 AES-256-GCM SDP+dtlsProof ────────────────────────────────────────────┤
       │                                                                                     │
       ╞═══════════════ Direct UDP / TURN ──► DTLS 1.2 ──► SCTP DataChannels ════════════════╡
       │   • SCTP id:0 ("chat")      — Ed25519-signed msg/dm/file-meta + 16 KiB binary chunks│
       │   • SCTP id:1 ("telemetry") — RTT ping/pong, typing indicators, sync:have/backfill  │
```

- **Pure-JS BIP-340 Schnorr (`public/js/schnorr.js`)**: Zero-dependency `BigInt` secp256k1 + BIP-340 Schnorr signer/verifier running off-main-thread inside a Web Worker (`public/js/worker.js`) so Nostr event signing never blocks UI frames.
- **Perfect Negotiation (`public/js/mesh.js`, `lib/peer-node.js`)**: Deterministic lexicographic `polite = localPeerId < remotePeerId` glare resolution with automatic ICE restart and STUN → TURN `RTCPeerConnection` upgrade on Wi-Fi ↔ 5G network transitions.
- **Gossip Ring Buffer & Partition Bridging**: Peers exchange `sync:have` / `sync:want` / `sync:backfill` digests on channel open to backfill missed signed room envelopes, while `@gg-done` maintains a bounded 250-message verified ring buffer per room (with optional JSONL disk snapshots).
- **OpenSSH `SSHSIG` v1 Verification (`public/js/sshsig.js`)**: Parses `ssh-ed25519`, `ssh-rsa` (`rsa-sha2-512` / `rsa-sha2-256`), and `ecdsa-sha2-nistp256` signatures entirely through WebCrypto without external libraries.

---

## Repository Layout

```text
.
├── public/                     # Zero-build static PWA (GitHub Pages)
│   ├── index.html              # Responsive flex shell + Wire Inspector + Identity/Relay modals
│   ├── style.css               # Desktop & mobile safe-area / visualViewport UI
│   ├── sw.js                   # Network-first JS/CSS + offline app-shell Service Worker
│   └── js/
│       ├── app.js              # UI state, slash commands, Wire Inspector, virtual keyboard sync
│       ├── mesh.js             # PeerMesh: WebRTC Perfect Negotiation, DTLS proofs, gossip & files
│       ├── signaling-nostr.js  # Multi-relay NIP-01 pool + HKDF/AES-256-GCM kind:24242 crypto
│       ├── schnorr.js          # Pure-JS secp256k1 + BIP-340 Schnorr (NIP-01)
│       ├── sshsig.js           # OpenSSH SSHSIG v1 parser + GitHub SSH key delegation verifier
│       ├── history.js          # IndexedDB signed room history cache
│       ├── worker.js           # Web Worker for BIP-340 Schnorr & SHA-256 file hashing
│       └── worker-client.js    # Promise RPC bridge to worker.js
├── lib/
│   ├── nostr.js                # Runtime-agnostic NIP-01/11/16/33 relay engine (Node + CF Workers)
│   ├── peer-node.js            # Headless WebRTC PeerNode powered by @dgram/rtc
│   └── ws.js                   # Zero-dep RFC 6455 WebSocket server & client framing
├── bin/
│   └── gg-done.js              # Deterministic @gg-done mesh daemon + auto ~/.ssh/id_gg_done signer
├── server.js                   # Local dev static HTTP server + embedded /nostr relay
├── cloudflare/
│   ├── nostr/                  # Cloudflare Worker + SQLite Hibernatable Durable Object (nostr.codin.gg)
│   └── ice/                    # Cloudflare Worker minting *.codin.gg Realtime TURN creds (ice.codin.gg)
└── test/
    ├── nostr.test.js           # BIP-340, NIP-01 relay, CF Durable Object, TURN worker & 5G handoff tests
    ├── gg-done.test.js         # Headless PeerNode, SSHSIG auto-sign & real @dgram/rtc UDP/DTLS/SCTP tests
    └── signaling.test.js       # RFC 6455 framing, SSHSIG key types, DTLS MITM & static server tests
```

---

## Quick Start

### Requirements

- **Node.js `>= 24.0.0`** (required for WebCrypto `Ed25519` and `@dgram/rtc` ES2026 primitives)
- **Plain `npm`** (`0` runtime dependencies)

### 1. Run Local Dev Server (Static PWA + Embedded `/nostr` Relay)

```bash
npm ci
npm run dev
# Listening on http://localhost:3000 (WebSocket NIP-01 relay on ws://localhost:3000/nostr)
```

### 2. Run the Test Suite & Linter

```bash
npm run lint   # Strict neostandard ESLint across browser, Node, and Cloudflare Workers
npm test       # Node built-in test runner — includes live @dgram/rtc UDP/DTLS 1.2/SCTP wire tests
```

### 3. Run the `@gg-done` Headless Bot (`@dgram/rtc`)

If `~/.ssh/id_gg_done` is present (and its public key is uploaded to `github.com/gg-done`), `bin/gg-done.js` automatically generates `./.gg-done-key.json` (`0600`), signs a 1-year `SSHSIG` delegation into `./.gg-done-claim.json` (`0600`), verifies it against GitHub, and joins `#lobby`, `#general`, and `#webrtc` as **`@gg-done`**:

```bash
node bin/gg-done.js --relay wss://nostr.codin.gg
```

Explicit CLI options & environment variables:

```bash
node bin/gg-done.js \
  --relay wss://nostr.codin.gg \
  --room "#lobby" --room "#general" --room "#webrtc" \
  --key ./.gg-done-key.json \
  --sshsig ./.gg-done-claim.json \
  --ssh-key ~/.ssh/id_gg_done \
  --snapshot ./.gg-done-history.jsonl
```

When deploying `@gg-done` to a VPS, Docker container, or ECS task, you can copy just `.gg-done-key.json` and `.gg-done-claim.json` (`0600`) without ever placing your `~/.ssh/id_gg_done` private SSH key on the server.

---

## Interactive Commands

### Web Client Slash Commands

| Command | Description |
| :--- | :--- |
| `/claim <github_user>` | Open the `ssh-keygen -Y sign -n chat.codin.gg` flow to verify `@github_user` via OpenSSH `SSHSIG`. |
| `/unclaim` | Drop your active `@github_user` delegation and revert to `~nick#fp`. |
| `/nick <name>` | Change your display nickname while keeping your `Ed25519` key fingerprint. |
| `/join <#channel>` / `/part` | Join or leave an encrypted signaling + P2P DataChannel room. |
| `/dm <@user \| ~nick#fp> <msg>` | Send a direct signed P2P DataChannel message to a connected peer. |
| `/whois [peer]` | Inspect a peer's `Ed25519` fingerprint, GitHub `SSHSIG` key fingerprint, DTLS status, ICE candidate type, and RTT. |
| `/gg <cmd>` | Alias to query the `@gg-done` mesh daemon in the active channel (e.g. `/gg wire`). |
| `/notify` | Toggle desktop notifications for `@mentions` and direct messages. |
| `/clear` | Clear local rendered + IndexedDB history for the current channel. |

### `@gg-done` Deterministic Mesh Bot Commands

Trigger directly with `!<cmd>` or `@gg-done <cmd>` (or `/gg <cmd>` from the web client):

- `!help` — List deterministic daemon commands.
- `!ping` / `!echo <text>` — Measure verified DataChannel byte payload, caller `Ed25519`/`SSHSIG` status, and clock delta.
- `!wire` (alias `!ice`) — Dump the live `@dgram/rtc` `RTCPeerConnection` state with your browser (`polite`/`impolite` role, verified DTLS SHA-256 fingerprint, ICE candidate type, SCTP `ch0:chat` & `ch1:telemetry` states, RX/TX bytes, and RTT).
- `!backlog` — Show bounded ring-buffer message counts and open peer links per room.
- `!seen <@handle | ~nick#fp>` — Query the last verified message timestamp for a peer in the ring buffer.
- `!uptime` — Report Node.js runtime version, RSS memory footprint, uptime, and verified bot handle.

---

## Cloudflare Workers & GitHub Actions CI/CD

| Workflow | Trigger | Target |
| :--- | :--- | :--- |
| `.github/workflows/ci.yml` | Push & PR | Runs `npm ci`, `npm run lint`, and `npm test` across `ubuntu-latest`. |
| `.github/workflows/cd.yml` | Push to `main` (`public/**`) | Publishes the static zero-build `public/` PWA directly to GitHub Pages (`chat.codin.gg`). |
| `.github/workflows/cf.yml` | Push to `main` (`cloudflare/**`, `lib/nostr.js`, `public/js/schnorr.js`) | Selectively deploys `cloudflare/nostr` (`nostr.codin.gg`) and/or `cloudflare/ice` (`ice.codin.gg`). |

### Required GitHub Secrets for `.github/workflows/cf.yml`

- `CLOUDFLARE_ACCOUNT_ID` — Cloudflare Account ID.
- `CLOUDFLARE_API_TOKEN` — Cloudflare Wrangler API token (Workers Scripts + Durable Objects + Routes).
- `CLOUDFLARE_TURN_TOKEN_ID` — Cloudflare Realtime TURN Key / Token ID for `ice.codin.gg`.
- `CLOUDFLARE_TURN_API_KEY` — Cloudflare Realtime TURN API token (scoped strictly to `rtc.live.cloudflare.com`).
