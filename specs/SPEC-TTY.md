# SPEC-TTY — `tty.codin.gg` & `bin/gg-tty.js` Ground-Truth Technical Specification

- **Status:** Ground-Truth Architecture & Implementation Specification (v1.0)
- **Target Domain & CLI:** `https://tty.codin.gg` + headless Node.js `>= 24.0.0` daemon `bin/gg-tty.js`
- **License:** `0BSD`
- **Runtime & Stack:** Pure ES2026 ESM (`"type": "module"`), zero runtime npm dependencies in browser (`"dependencies": {}`), [`@dgram/rtc`](https://github.com/codin-gg/dgram) zero-native-addon pure-JS WebRTC stack on Node `>= 24.0.0` (matching `lib/peer-node.js` & `bin/gg-done.js`), `neostandard` code style, `node:test` (`>= 95%` line & branch coverage).

---

## 1. Purpose & Product Scope

`tty.codin.gg` pairs a zero-dependency browser terminal client (`https://tty.codin.gg`) with a zero-addon headless Node.js `>= 24.0.0` host daemon (`bin/gg-tty.js`) to provide **end-to-end encrypted, SSHSIG-authenticated peer-to-peer terminal access, pair-debugging spectator sessions, and whitelisted localhost TCP port forwarding**—with zerobastion SSH servers, zero open inbound router ports, and zero C++ `node-gyp` / `libwebrtc` / `node-pty` binaries.

Because `bin/gg-tty.js` grants access to a local POSIX shell or whitelisted localhost port, **cryptographic channel-bound authentication BEFORE any PTY or TCP socket allocation is the foundational architectural invariant of this specification**.

---

## 2. Repository Layout & Shared `public/js/core/` Contracts

`tty.codin.gg` and `bin/gg-tty.js` share the exact same isomorphic `public/js/core/` modules:

```text
public/
  index.html                  # Static SPA shell (strict CSP, full-viewport terminal HUD)
  style.css                   # Exact codin.gg CSS tokens & 2px hairline Swiss grid
  manifest.json               # PWA manifest
  sw.js                       # Offline app-shell Service Worker
  js/
    core/                     # Shared isomorphic P2P core (browser + Node >= 24, 0BSD)
      schnorr.js              # Pure-JS secp256k1 BIP-340 Schnorr + SHA-256 + NIP-01
      sshsig.js               # Ed25519 keys, OpenSSH SSHSIG v1, cb1 channel-bound challenges
      signaling-nostr.js      # HKDF+AES-256-GCM Nostr signaling pool (kinds 24242 / 30242)
      rtc-session.js          # Polite/impolite WebRTC, DTLS proof, ?ttl=300 ICE, TURN caps
    app.js                    # Terminal session HUD, SSHSIG challenge modal, touch keybar
    tty-client.js             # Browser RtcPeerSession + cb1 auth + binary stream demuxer
    tty-frame.js              # Isomorphic 5-byte binary frame codec ([u8 type, u32be streamId])
    vt-parser.js              # Pure-JS VT100/xterm ANSI escape parser & typed cell screen buffer
    vt-canvas.js              # 60fps DPI-scaled <canvas> monospace renderer + selection/copy
    worker.js                 # Off-main-thread BIP-340 Nostr signing/verification worker
    worker-client.js          # Promise RPC wrapper over worker.js
lib/
  ws.js                       # Zero-dependency RFC 6455 Node WebSocket client (from chat.codin.gg)
  tty-host.js                 # Headless host session manager, default-deny ACL, cb1 verifier
  pty-bridge.js               # Zero-addon POSIX PTY spawner (python3 pty / BSD-Linux script / pipe)
  tcp-forward.js              # Whitelisted 127.0.0.1:<port> multiplexed stream bridge
bin/
  gg-tty.js                   # CLI entrypoint (0o600 keyfile, ACL flags, QR/URL output, graceful exit)
test/
  core/                       # Core unit tests (>= 95% line & branch coverage)
  tty-security-acl.test.js    # Default-deny, cb1 MITM/replay rejection, pre-auth zero-PTY tests
  tty-frame-forward.test.js   # Binary framing, resize clamping, & 127.0.0.1 port-forward backpressure
  vt-parser.test.js           # CSI, SGR 16/256/TrueColor, UTF-8, alt-screen, & scrollback ring tests
```

### Exact `public/js/core/` Imports Used by `tty.codin.gg` & `bin/gg-tty.js`

1. **`./core/sshsig.js`**
   - `createEd25519Identity`, `importEd25519DerPair`, `exportEd25519Identity` (`{ spki, pkcs8, nick }` `0o600` JSON keyfile pattern matching `bin/gg-done.js`)
   - `buildChannelBoundChallenge({ namespace: 'tty.codin.gg', ghUser, sessionPubkeyHex, hostDtlsFp, clientDtlsFp, nonceHex, expUnixSec })`
   - `parseChannelBoundChallenge(challenge, 'tty.codin.gg')`
   - `parseAuthorizedKeyLine(line)`, `verifySshSig(armoredSig, challenge, 'tty.codin.gg')`, `fetchGitHubSshKeys(ghUser)`
   - `signEd25519Detached`, `verifyEd25519Detached`
2. **`./core/signaling-nostr.js`**
   - `NostrSignalingPool` (`namespace: 'tty.codin.gg'`, `wsFactory: connectWebSocketClient` on Node)
   - `deriveRoomAesKey(roomId, 'tty.codin.gg', roomSecret)`
3. **`./core/rtc-session.js`**
   - `DEFAULT_ICE_ENDPOINT` (`'https://ice.codin.gg/v1/ice'`), `DEFAULT_SHORT_TURN_TTL_SECONDS` (`300`)
   - `IceServerManager` (`authToken: process.env.ICE_AUTH_TOKEN` on Node CLI)
   - `RtcPeerSession` (`rtcFactory` dynamically resolved from `process.env.DGRAM_RTC_MODULE || '@dgram/rtc'` on Node, matching `resolveDefaultRtcFactory()` in `lib/peer-node.js`)
   - `inspectActiveCandidatePair(pc)`, `TurnBudgetTracker`

---

## 3. Threat Model & Non-Negotiable Pre-PTY Security Invariants

### 3.1 Default-Deny CLI Startup Policy (`bin/gg-tty.js`)

`bin/gg-tty.js` MUST refuse to start (exiting with status code `2` and a clear usage error) unless at least one explicit authorization flag is supplied:

```text
Usage:
  gg-tty --allow @<githubuser> [--allow @<other>] [options]
  gg-tty --authorized-keys <path-to-authorized_keys> [options]
  gg-tty --read-only --allow-spectators [options]

Options:
  --allow @<ghuser>         Authorize GitHub user's published SSH keys (repeatable)
  --authorized-keys <file>  Authorize local OpenSSH public keys (ed25519, rsa, ecdsa-p256)
  --read-only               Disable all remote stdin (0x01) and TCP port forwarding (0x03)
  --allow-spectators        Allow #k=<secret> link holders to watch in --read-only mode
  --cmd <executable>        Run specific command instead of user's login $SHELL
  --forward <port>          Allow multiplexed forwarding ONLY to 127.0.0.1:<port> (repeatable)
  --max-peers <n>           Max concurrent authenticated peers (default: 4, max: 16)
  --key <file>              Host Ed25519 keyfile (default: ~/.config/codin-gg/tty-host-key.json, mode 0600)
  --relay <wss://...>       Override Nostr signaling relay (default: wss://nostr.codin.gg)
  --ice-url <https://...>   ICE broker URL (default: https://ice.codin.gg/v1/ice)
  --ice-token <token>       Bearer ICE_AUTH_TOKEN for headless TURN credential resolution
  --no-turn                 Disable TURN relay candidates (strict direct LAN/SRFLX P2P only)
```

- At startup, for every `--allow @<ghuser>`, `bin/gg-tty.js` fetches and parses `fetchGitHubSshKeys(ghUser)` **once** (pinning the authorized public key wire blobs in memory for the daemon's lifetime and printing each accepted `SHA256:...` SSH key fingerprint to `stderr` so the operator can audit them immediately).
- For `--authorized-keys <file>`, `bin/gg-tty.js` parses every non-comment line via `parseAuthorizedKeyLine(line)` (`ssh-ed25519`, `ssh-rsa`, `ecdsa-sha2-nistp256`), enabling 100% offline/air-gapped operation with zero GitHub API calls.

### 3.2 Two-Layer Channel-Bound Authentication (`cb1`) BEFORE PTY Allocation

**CRITICAL SECURITY RULE:** `lib/tty-host.js` MUST NOT spawn a shell, allocate a PTY, attach stdin/stdout listeners to an existing PTY, or open any `127.0.0.1` TCP socket until **both Layer 1 and Layer 2 succeed**. Unauthenticated WebRTC sessions sit in a sandboxed `AWAITING_CB1_AUTH` state with a hard **60-second handshake deadline** (to allow human `ssh-keygen -Y sign` paste when needed) and a strict `16 KiB` control-frame cap.

1. **Layer 1 — Ephemeral Capability URL + DTLS SDP Proof:**
   - Host generates a fresh `128-bit` `roomId`, `256-bit` `roomSecret` (`k`), and prints the capability URL containing the host's pinned Ed25519 public key fingerprint (`h=<hostSessionPubkeyHex>`):
     ```text
     https://tty.codin.gg/#r=<roomId>&k=<roomSecret>&h=<hostPubkeyHex>
     ```
   - Client verifies during `RtcPeerSession` SDP negotiation that `remotePubkey` matches `h=<hostPubkeyHex>` (preventing an attacker who somehow learned `r` and `k` from impersonating the host daemon!).
   - Both sides verify `signDtlsProof` / `verifyDtlsProof` binding session Ed25519 keys to the active DTLS `a=fingerprint:sha-256` certificates.

2. **Layer 2 — Mutual DTLS-Bound `cb1` SSHSIG Handshake on SCTP `id: 0` (`'tty-ctrl'`):**
   - Upon `'tty-ctrl'` opening, Host generates a fresh single-use 128-bit CSPRNG `nonceHex` (`32` hex chars) and sends:
     ```json
     {
       "type": "auth-challenge",
       "nonceHex": "9f8e7d6c5b4a39281706f5e4d3c2b1a0",
       "hostDtlsFp": "sha-256 01:02:...:20",
       "clientDtlsFp": "sha-256 fe:fd:...:df",
       "readOnly": false,
       "allowedForwards": [3000, 5432],
       "expUnixSec": 1767225900
     }
     ```
   - **Host Verification of `hostDtlsFp` & `clientDtlsFp`:** Client independently extracts its own local SDP `a=fingerprint:sha-256` (`clientDtlsFp`) and verified remote SDP `a=fingerprint:sha-256` (`hostDtlsFp`). If either differs from `auth-challenge`, Client aborts immediately with a MITM alert.
   - **Client `cb1` Proof Construction (`buildChannelBoundChallenge` in `public/js/core/sshsig.js`):**
     The canonical challenge string binds **both** ends of the live DTLS tunnel, the fresh host `nonceHex`, the client's session Ed25519 key, and expiration under the `'tty.codin.gg'` SSHSIG namespace:
     ```text
     tty.codin.gg:cb1:<ghUserOrKeyId>:<clientSessionPubkeyHex>:host=<hostDtls64Hex>:client=<clientDtls64Hex>:nonce=<nonceHex>:exp=<expUnixSec>
     ```
     `tty.codin.gg` supports two cryptographic presentation modes for `auth-response`:
     - **Mode A — Direct Per-Tunnel SSHSIG (Highest Assurance, zero cached credentials):**
       Browser displays the exact one-liner:
       ```sh
       printf '%s' 'tty.codin.gg:cb1:...' | ssh-keygen -Y sign -f ~/.ssh/id_ed25519 -n tty.codin.gg
       ```
       User pastes the `-----BEGIN SSH SIGNATURE-----` armor; Client sends `{ type: 'auth-response', mode: 'direct-sshsig', ghUser, challenge: cb1String, sshsig, sessionSig }`.
     - **Mode B — Pre-Delegated Session Key + Live `cb1` Ed25519 Signature (1-Click Reconnects):**
       User signs a 24-hour `tty.codin.gg:v1:<ghUser>:<clientSessionPubkeyHex>:exp=<exp>` delegation once (`buildDelegationChallenge(..., 'tty.codin.gg')`) stored in browser `sessionStorage` (never `localStorage`), and on each tunnel connect signs the live `cb1` string with the delegated `privateKey` (`signEd25519Detached(identity.privateKey, cb1String)`). Host verifies:
       1. `verifySshSig(delegation.sshsig, delegation.challenge, 'tty.codin.gg')` matches a pinned key in `--allow @<ghUser>` or `--authorized-keys` and `nowSec <= delegation.exp`.
       2. `delegation.sessionPubkeyHex === clientIdentity.sessionPubkeyHex`.
       3. `verifyEd25519Detached(clientPubkey, cb1String, sessionSig)` is valid over the exact `hostDtlsFp`, `clientDtlsFp`, and single-use `nonceHex`.
   - **Result:** Even if a signalling relay is compromised, replay across another DTLS session is mathematically impossible because `hostDtlsHex`, `clientDtlsHex`, and single-use `nonceHex` are bound inside the signed `cb1` transcript.
   - Only after verification succeeds does Host transition the peer to `AUTHENTICATED`, send `{ type: 'auth-ok', principal, readOnly, cols, rows }`, and spawn/attach the PTY.

---

## 4. Zero-Dependency Node >= 24 PTY & Process Isolation (`lib/pty-bridge.js`)

To uphold **zero C++/Rust native addons and zero `node-gyp`** across Linux and macOS on Node.js `>= 24.0.0`, `lib/pty-bridge.js` uses a deterministic 3-tier POSIX bridge over `node:child_process.spawn`:

1. **Tier 1 — Python 3 Standard Library `pty` Bridge (Preferred on Linux & macOS):**
    virtually every developer Linux/macOS host ships `/usr/bin/python3`. `pty-bridge.js` spawns `python3 -c <inline_pty_helper>` with `stdio: ['pipe', 'pipe', 'pipe', 'pipe']` where:
   - `fd 0` / `fd 1`: Raw binary PTY master read/write streams (zero line-buffering, full job control `Ctrl+C` / `Ctrl+Z`, `vim`, `htop`, `tmux`, `ssh` support).
   - `fd 3`: Dedicated 4-byte `[u16be cols, u16be rows]` control pipe that invokes `fcntl.ioctl(master_fd, termios.TIOCSWINSZ, struct.pack('HHHH', rows, cols, 0, 0))` and delivers `SIGWINCH` cleanly to the foreground process group!
2. **Tier 2 — POSIX `script(1)` Utility Fallback (When `python3` is absent):**
   - Linux (`util-linux`): `script -qefc "$SHELL" /dev/null`
   - macOS / BSD: `script -q /dev/null "$SHELL"`
3. **Tier 3 — Explicit Pipe Mode (`--no-pty` or non-interactive `--cmd` fallback):**
   - Spawns command directly with `stdio: ['pipe', 'pipe', 'pipe']`, setting `TERM=dumb` and notifying the browser HUD (`[PIPE MODE · NO TTY IOCTL]`).

**Process Group Cleanup:** The child shell is spawned in its own session (`setsid` inside Tier 1 or `detached: true`), and when the daemon exits or `--once` session closes, `pty-bridge.js` sends `SIGHUP` then `SIGTERM` to `-child.pid`, closing master fds to guarantee zero orphaned background shells.

---

## 5. Multiplexed SCTP DataChannels & 5-Byte Binary Framing

### 5.1 Negotiated SCTP DataChannels (`RtcPeerSession`)

| ID | Label | Options | Purpose |
| --- | --- | --- | --- |
| `0` | `'tty-ctrl'` | `{ negotiated: true, id: 0, ordered: true }` | UTF-8 JSON control plane: `auth-challenge`, `auth-response`, `auth-ok`, `auth-error`, `fwd-open`, `fwd-ack`, `fwd-close`, `session-info`, `turn-cap-halt`. |
| `1` | `'tty-stream'` | `{ negotiated: true, id: 1, ordered: true }`, `binaryType = 'arraybuffer'` | Low-overhead 5-byte binary framing for PTY byte streams, window resizes, localhost TCP port-forwarding streams, and RTT keepalives. |

**Gate:** Any frame received on `'tty-stream'` before `peer.state === 'AUTHENTICATED'` MUST immediately terminate the peer connection.

### 5.2 Binary Frame Format (`public/js/tty-frame.js`)

Every message on `'tty-stream'` has a **5-byte big-endian header** (`max message size = 65536 bytes`, max payload `65531` bytes):

```text
Offset  Size   Type       Field
0       1 B    u8         frameType
1       4 B    u32be      streamId  (0 for PTY & RTT; 1..0xFFFFFFFF for TCP port-forward streams)
5       N B    u8[N]      payload   (0 <= N <= 65531)
```

| `frameType` | Constant | `streamId` | Direction | Payload Schema |
| --- | --- | --- | --- | --- |
| `0x01` | `FRAME_PTY_DATA` | `0` | Bidirectional | Raw PTY bytes (UTF-8 / ANSI escape sequences). Host silently drops `client -> host` `0x01` frames when session is `--read-only` or spectator. |
| `0x02` | `FRAME_PTY_RESIZE` | `0` | Client -> Host | 4 bytes: `[u16be cols, u16be rows]`. Host clamps `cols` to `[20, 500]` and `rows` to `[5, 200]`; ignored for spectators. |
| `0x03` | `FRAME_TCP_DATA` | `1..N` | Bidirectional | Raw TCP bytes for an authorized `--forward <port>` localhost stream. |
| `0x04` | `FRAME_PING` | `0` | Client -> Host | 8 bytes: `f64be` `performance.now()` timestamp. |
| `0x05` | `FRAME_PONG` | `0` | Host -> Client | 8 bytes: echoed `f64be` timestamp for sub-millisecond HUD RTT telemetry. |

### 5.3 Whitelisted Localhost TCP Port Forwarding (`--forward <port>`)

To allow developers to inspect a remote dev server (e.g. `gg-tty --allow @alice --forward 3000`) or tunnel via a companion local CLI client (`gg-tty connect <url> -L 8080:3000`):
1. **Strict SSRF Lockdown:** `lib/tcp-forward.js` connects **exclusively** to IPv4 `127.0.0.1` (or `::1` fallback) and **exclusively** to integer ports explicitly passed via `--forward <port>` on the host CLI. Any `fwd-open` request for an unwhitelisted port or external hostname is rejected with `fwd-close` (`reason: 'port-not-allowed'`).
2. **Bidirectional Backpressure:**
   - When `ttyStreamChannel.bufferedAmount > 262144` (`256 KiB`), `tcp-forward.js` calls `tcpSocket.pause()` and resumes on `'bufferedamountlow'` (`bufferedAmountLowThreshold = 65536`).
   - Conversely, when `tcpSocket.write(chunk)` returns `false`, incoming stream frames buffer up to `512 KiB` per `streamId` until `'drain'` (tearing down that `streamId` if exceeded so a stalled TCP port never blocks PTY typing on `streamId = 0`).

---

## 6. Mandatory TURN Relay Detection & Cost Guardrail

1. Both `tty.codin.gg` and `bin/gg-tty.js` configure `IceServerManager` with `ttlSeconds: DEFAULT_SHORT_TURN_TTL_SECONDS` (`300` seconds -> `https://ice.codin.gg/v1/ice?ttl=300`).
2. After DTLS + `cb1` authentication and after every 5G `restartIce()`, both endpoints call `await session.inspectPath()` (`inspectActiveCandidatePair(pc)`):
   - **Direct P2P (`host` | `srflx` | `prflx`, `isRelay === false`):** Uncapped interactive PTY & `--forward` TCP throughput; HUD shows `DIRECT · SRFLX · 9ms`.
   - **TURN Relay (`candidateType === 'relay'`, `isRelay === true`):**
     - HUD renders `RELAY · TURN CAPPED`.
     - `TurnBudgetTracker` enforces **`64 MiB`** for `--allow-spectators` anonymous spectators and **`256 MiB`** for SSHSIG-authenticated principals (`DEFAULT_VERIFIED_TURN_CAP_BYTES = 268_435_456` bytes — equivalent to ~100,000 full screens of dense terminal output, while protecting Cloudflare TURN from multi-GB `cat /dev/urandom` or heavy video/asset traffic over `--forward`).
     - Operators who want zero relay traffic can pass `--no-turn` on `bin/gg-tty.js`.

---

## 7. Pure-JS VT100/xterm Parser & 60fps Canvas Terminal (`public/js/vt-*.js`)

`tty.codin.gg` renders a crisp, zero-dependency hardware-accelerated terminal without bundling `xterm.js`:

1. **`public/js/vt-parser.js` (Deterministic ANSI State Machine):**
   - Streaming UTF-8 decoder (`new TextDecoder('utf-8')` with `{ stream: true }`) so multibyte UTF-8 sequences split across `64 KiB` SCTP chunks never produce `U+FFFD` replacement corruption.
   - Escape sequence coverage:
     - C0 controls (`\r`, `\n`, `\b`, `\t`, `\x07` visual bell flash).
     - CSI cursor & erase (`A/B/C/D/E/F/G/H/f`, `J` 0/1/2/3, `K` 0/1/2, `L/M` insert/delete line, `@/P/X` insert/delete/erase char, `S/T` scroll, `r` `DECSTBM` top/bottom scroll margins, `s/u` save/restore cursor).
     - DEC private modes (`?25h/?25l` cursor visibility, `?1h/?1l` `DECCKM` application cursor keys, `?1049h/?1049l` alternate screen buffer for `vim`/`htop`/`tmux`, `?2004h/?2004l` bracketed paste).
     - SGR attributes (`0` reset, `1` bold, `2` dim, `3` italic, `4` underline, `7` inverse, `30..37`/`90..97` ANSI 16 fg, `40..47`/`100..107` ANSI 16 bg, `38;5;n`/`48;5;n` 256-color palette, `38;2;r;g;b`/`48;2;r;g;b` 24-bit TrueColor).
     - OSC sequences (`OSC 0` / `OSC 2` window title displayed in top HUD bar, strictly sanitized as plain text; **OSC 52 remote clipboard write is disabled by default** behind an explicit opt-in toggle to prevent silent clipboard hijacking).
   - Memory-bounded typed cell grid + `5_000`-line ring-buffered scrollback.
2. **`public/js/vt-canvas.js` & Swiss Brutalist Shell (`public/style.css`):**
   - Exact `public/style.css` tokens (`#0a0a0a` dark / `#ffffff` light canvas, `2px` border radius, `1px` `#242424` / `#dedede` borders, `#43a9a3` / `#2b8580` verified teal, `#ff335f` alert, zero pill badges, zero blur).
   - `requestAnimationFrame` dirty-row `<canvas>` renderer scaled by `window.devicePixelRatio`, hidden offscreen `<textarea>` for IME / mobile soft-keyboard / paste capture, mouse drag cell selection -> `navigator.clipboard.writeText()`, and a `36px` mobile touch modifier bar (`[ESC] [TAB] [CTRL] [ALT] [↑] [↓] [←] [→] [PASTE]`).

---

## 8. `node:test` Verification & Coverage Plan (`>= 95%`)

All tests run via `node --test --experimental-test-coverage`:

1. **`test/core/*.test.js`:** Shared core crypto, Nostr HKDF room signaling, `buildChannelBoundChallenge` / `parseChannelBoundChallenge` (`cb1`), OpenSSH `ssh-ed25519` / `ssh-rsa` / `ecdsa-sha2-nistp256` verification, DTLS proof binding, and TURN path/cap tracking (`>= 95%` line & branch coverage).
2. **`test/tty-security-acl.test.js`:**
   - Asserts `bin/gg-tty.js` CLI parser rejects startup when no `--allow`, `--authorized-keys`, or `--read-only --allow-spectators` flag is given.
   - Asserts **zero PTY spawn calls** occur when an attacker sends raw `0x01` frames pre-auth, replays a valid `cb1` signature from a different DTLS fingerprint pair (`hostDtlsFp` / `clientDtlsFp` mismatch), reuses a consumed `nonceHex`, presents an expired `cb1` challenge, or signs with an SSH key not in `--allow` / `--authorized-keys`.
   - Asserts `--read-only` drops `0x01` stdin and `0x03` TCP port-forward frames while delivering host stdout.
3. **`test/tty-frame-forward.test.js`:**
   - 5-byte binary framing codec round-trips, resize clamping `[20..500] x [5..200]`, local mock TCP server `127.0.0.1` port-forward round-trip over `0x03`, rejection of non-whitelisted ports, and SCTP `bufferedAmount` socket pause/resume backpressure.
4. **`test/vt-parser.test.js`:**
   - Split multi-byte UTF-8 boundary chunks, CSI cursor motion & `DECSTBM` scroll regions, alternate screen `?1049h`/`?1049l` restore, 256-color & 24-bit TrueColor SGR cells, bracketed paste wrapping, and `5_000`-line scrollback ring eviction.
