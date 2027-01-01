# SPEC-PAIR — `pair.codin.gg` Ground-Truth Technical Specification

- **Status:** Ground-Truth Architecture & Implementation Specification (v1.0)
- **Target Domain:** `https://pair.codin.gg`
- **License:** `0BSD`
- **Runtime & Stack:** Pure ES2026 ESM (`"type": "module"`), zero runtime npm dependencies (`"dependencies": {}`), zero TypeScript/bundlers/build steps, `neostandard` code style, `node:test` (`>= 95%` line & branch coverage).

---

## 1. Purpose & Product Scope

`pair.codin.gg` is a zero-server, real-time collaborative P2P Scratchpad, Markdown technical document editor, and strictly sandboxed HTML/CSS/JS live preview workspace built directly on `public/js/core/`.

Peers join an encrypted room via an ephemeral capability fragment (`https://pair.codin.gg/#r=<roomId>&k=<roomSecret>`), establish a full-mesh of DTLS-verified WebRTC DataChannels, and converge deterministically using a pure-JavaScript run-length compressed sequence CRDT—with zero central Operational Transform server, zero database backend, and zero third-party editor or CRDT dependencies.

### Non-Goals
- No cloud database or hosted document persistence (documents persist locally in each participant's browser `IndexedDB` and sync peer-to-peer whenever peers overlap online, or via an optional headless `bin/gg-pair.js` room pin daemon).
- No heavy third-party bundles (no Monaco, no CodeMirror, no Yjs, no Automerge, no DOMPurify).
- No execution of untrusted HTML/JS in the parent `pair.codin.gg` origin.

---

## 2. Repository Layout & Shared `public/js/core/` Contracts

`pair.codin.gg` imports `public/js/core/` unmodified:

```text
public/
  index.html                  # Static SPA shell (strict CSP, split editor + preview grid)
  style.css                   # Exact codin.gg CSS tokens & 2px hairline Swiss grid
  manifest.json               # PWA manifest
  sw.js                       # Offline-first app-shell Service Worker
  js/
    core/                     # Shared isomorphic P2P core (zero DOM coupling, 0BSD)
      schnorr.js              # Pure-JS secp256k1 BIP-340 Schnorr + SHA-256 + NIP-01
      sshsig.js               # Ed25519 session keys, OpenSSH SSHSIG v1, GitHub key verifier
      signaling-nostr.js      # HKDF+AES-256-GCM Nostr signaling pool (kinds 24242 / 30242)
      rtc-session.js          # Polite/impolite WebRTC, DTLS proof, ?ttl=300 ICE, TURN caps
    app.js                    # Editor shell, split-pane controller, keybindings, export
    crdt.js                   # Pure-JS run-length compressed Fugue/RGA sequence CRDT
    pair-mesh.js              # Multi-peer session mesh, anti-entropy sync, writer ACLs
    cursor-overlay.js         # CRDT-anchored remote carets, selections, & gutter line numbers
    preview-markdown.js       # Safe AST -> DOM Markdown & syntax token renderer
    preview-sandbox.js        # Opaque-origin <iframe sandbox="allow-scripts" srcdoc> runner
    store-idb.js              # Local IndexedDB op-log & snapshot persistence
    worker.js                 # Off-main-thread BIP-340 Nostr + SHA-256 state hash worker
    worker-client.js          # Promise RPC wrapper over worker.js
test/
  core/                       # Core unit tests (>= 95% line & branch coverage)
  crdt-convergence.test.js    # 5-peer randomized fuzzing, partition/heal, & RLE split tests
  pair-mesh-acl.test.js       # Ed25519 op signing, writer allowlist, & sandbox CSP tests
```

### Exact `public/js/core/` Imports Used by `pair.codin.gg`

1. **`./core/signaling-nostr.js`**
   - `NostrSignalingPool` with `{ namespace: 'pair.codin.gg', signEventFn, verifyEventFn }`
   - `deriveRoomAesKey(roomId, 'pair.codin.gg', roomSecret)` (`#r=<roomId>&k=<roomSecret>` URL fragment secret)
2. **`./core/rtc-session.js`**
   - `IceServerManager` (`iceEndpoint: 'https://ice.codin.gg/v1/ice'`, `ttlSeconds: 300`)
   - `RtcPeerSession` configured with two negotiated SCTP DataChannels (`id: 0` reliable ordered CRDT sync; `id: 1` unreliable unordered 30 Hz cursor telemetry)
   - `inspectActiveCandidatePair(pc)` & `TurnBudgetTracker`
3. **`./core/sshsig.js`**
   - `createEd25519Identity`, `importEd25519DerPair`, `exportEd25519Identity`
   - `signEd25519Detached`, `verifyEd25519Detached` (for authenticating every CRDT operation batch and writer ACL policy)
   - `buildDelegationChallenge(..., 'pair.codin.gg')`, `verifyGitHubDelegation({ ..., namespace: 'pair.codin.gg' })`

---

## 3. Pure-JS Sequence CRDT Architecture (`public/js/crdt.js`)

### 3.1 Data Model & Run-Length Block Compression

To keep memory overhead tiny (`< 4 MiB` for a `100_000`-character technical document) while preserving exact character-level concurrency without external dependencies, `crdt.js` implements a **run-length compressed Fugue/RGA sequence CRDT** indexed in UTF-16 code units (matching native JavaScript `String.prototype.length` and `<textarea>` `selectionStart`/`selectionEnd`):

```js
/**
 * Unique Lamport/replica identifier for the first UTF-16 code unit of a run.
 * An ItemRun of length L implicitly owns contiguous sequence numbers [seq .. seq + L - 1].
 * @typedef {{ replica: string, seq: number }} ItemId
 *
 * @typedef {object} ItemRun
 * @property {string} replica              // Deterministic peer replica ID (16-char hex of Ed25519 SPKI SHA-256)
 * @property {number} seq                  // Starting 0-based per-replica UTF-16 sequence offset
 * @property {number} length               // Number of UTF-16 code units in this contiguous run (>= 1)
 * @property {ItemId | null} originLeft    // Immediate visible/tombstone neighbor to the left at insertion time
 * @property {ItemId | null} originRight   // First item to the right at insertion time (Fugue non-interleaving anchor)
 * @property {string} text                 // Empty string '' when deleted === true (tombstone payload elision)
 * @property {boolean} deleted             // Tombstone flag
 */
```

- **Run Coalescing:** Sequential typing by replica `R` (`seq = k`, `originLeft = (R, k-1)`, same `originRight`, `deleted = false`) appends directly onto the active `ItemRun` in `O(1)` without allocating new objects.
- **Run Splitting:** If a remote concurrent insertion or a deletion range targets interior offset `d` (`0 < d < run.length`), `splitRun(run, d)` splits the run into `[seq .. seq + d - 1]` and `[seq + d .. seq + length - 1]` where the right half's implicit `originLeft` is `(run.replica, run.seq + d - 1)` and `originRight` is `(run.replica, run.seq + d)` (or original `originRight` at tail).
- **UTF-16 Surrogate Pair Safety:** Local editor diffing never splits a high/low surrogate pair (`0xD800..0xDBFF` / `0xDC00..0xDFFF`) across transaction boundaries unless the raw buffer itself contains an unpaired code unit.

### 3.2 Deterministic Concurrent Ordering (Strong Eventual Consistency)

When two or more peers concurrently insert runs after the same `originLeft`:
1. Locate `originLeft` in the linearized sequence (start of document if `originLeft === null`).
2. Scan rightward across sibling items whose effective left ancestor is at or to the right of `originLeft`, stopping before `originRight` (Fugue right-origin barrier, which prevents backward-interleaving of concurrent words!).
3. Among direct concurrent siblings sharing identical `(originLeft, originRight)` bounds, break ties deterministically by lexicographic `replica` comparison (`a.replica < b.replica` places `a` before `b`).

Because integration is commutative, associative, and idempotent (via the per-replica `stateVector: Map<replica, nextExpectedSeq>` and out-of-order causal pending buffer), **any subset of peers applying operations in any network order converges to the exact same UTF-16 string and `SHA-256` document digest**.

### 3.3 Relative Cursor & Selection Anchors

Remote cursors and selections MUST NOT send raw integer indices (which shift whenever another peer types above the cursor). Instead:
- Local `{ selectionStart, selectionEnd }` are converted via `doc.indexToAnchor(index)` -> `{ item: ItemId | null, assoc: 'after' | 'before' }`.
- Remote peers resolve `{ item, assoc }` back to local screen coordinates via `doc.anchorToIndex(anchor)` after every local or remote CRDT mutation, keeping selections pinned to the exact logical tokens.

### 3.4 Causal Anti-Entropy Sync & Tombstone Compaction

1. **State Vector (`sv`):** `{ [replicaHex]: maxContiguousCodeUnitSeq }`.
2. **Two-Step Anti-Entropy Handshake (on `'channel-open'` and periodic `15s` digest check):**
   - **`sync-step1`:** `{ type: 'sync-step1', sv: { "4f9a12c0...": 1420 }, DeleteDigest: "<sha256-16hex>", docHash: "<sha256-hex>" }`
   - **`sync-step2`:** Peer computes all `ItemRun` slices with `seq + length > (remoteSv[replica] ?? 0)` plus compact tombstone range map `{ [replica]: [[startSeq, len], ...] }` and transmits them in `<= 32 KiB` signed chunks.
3. **Document Cap & Compaction:**
   - Maximum live document text size: **`2 MiB`** (`2_097_152` UTF-8 bytes) to keep browser interactivity instant and prevent memory exhaustion.
   - Users can trigger **Compact History / Fork Clean Room**, which mints a fresh epoch (`epoch + 1`) containing a single baseline `ItemRun` with `0` tombstones signed by the room's writer key.

---

## 4. Dual SCTP DataChannels, Signing & Writer ACLs

### 4.1 Negotiated SCTP DataChannels (`RtcPeerSession`)

| ID | Label | Options | Purpose |
| --- | --- | --- | --- |
| `0` | `'pair-crdt'` | `{ negotiated: true, id: 0, ordered: true }` | Reliable ordered JSON channel for `acl-policy`, `sync-step1`, `sync-step2`, `crdt-ops`, `doc-meta` (`mode`: `'plain'` \| `'markdown'` \| `'html-sandbox'`, `title`), and inline margin comments. |
| `1` | `'pair-ephem'` | `{ negotiated: true, id: 1, ordered: false, maxRetransmits: 0 }` | Unreliable unordered UDP-like channel for `30 Hz` (`10 Hz` over TURN) cursor carets, selection anchors, active editing status, and viewport scroll sync. Zero head-of-line blocking. |

### 4.2 Cryptographic Operation Signing & Writer Allowlist ACL

Every mutating packet on `'pair-crdt'` (`crdt-ops`, `sync-step2`, `doc-meta`, `acl-policy`) is signed with the author's session Ed25519 key (`signEd25519Detached` / `verifyEd25519Detached` from `public/js/core/sshsig.js`):

```json
{
  "type": "crdt-ops",
  "room": "pair_7xQ9mL2vP4nK8wR1",
  "epoch": 0,
  "authorPubkey": "<base64-spki-ed25519>",
  "ops": [
    {
      "op": "ins",
      "replica": "4f9a12c088be31d4",
      "seq": 128,
      "originLeft": { "replica": "4f9a12c088be31d4", "seq": 127 },
      "originRight": null,
      "text": "export function "
    },
    {
      "op": "del",
      "targets": [{ "replica": "9b01aa44cc221100", "seq": 10, "len": 4 }]
    }
  ],
  "ts": 1767225600000,
  "sig": "<base64-ed25519-sig>"
}
```

**Room Access Modes:**
1. **Open Capability Mode (Default):** Anyone holding the `#r=<roomId>&k=<roomSecret>` capability link can read and write; every op's `replica` MUST equal `SHA-256(spkiDer).slice(0, 16)` of `authorPubkey` verified by `sig` (preventing one peer from forging insertions under another peer's `replica` namespace, while deletions carry the deleter's signed envelope).
2. **Locked Writer ACL Mode (`acl-policy`):** When a room creator initializes the room with `?owner=<replicaHex>` (or `@github` handle verified via `verifyGitHubDelegation`), the owner can publish a monotonically versioned, Ed25519-signed `acl-policy`:
   ```json
   {
     "type": "acl-policy",
     "room": "pair_7xQ9mL2vP4nK8wR1",
     "version": 2,
     "ownerPubkey": "<base64-spki>",
     "writers": ["<base64-spki-1>", "@octocat"],
     "ts": 1767225605000,
     "sig": "<base64-ed25519-sig>"
   }
   ```
   All connected peers reject `crdt-ops` from any `authorPubkey` not in `writers` (rendering non-writers as **Read-Only Spectators** whose cursor telemetry can optionally still appear without document write capability).

---

## 5. TURN Relay Detection & Bandwidth Guardrail

`pair.codin.gg` enforces the suite-wide Cloudflare TURN cost guardrail using `public/js/core/rtc-session.js`:

1. `IceServerManager` fetches credentials from `https://ice.codin.gg/v1/ice?ttl=300` (`DEFAULT_SHORT_TURN_TTL_SECONDS = 300`).
2. On `'channel-open'` and after every 5G `restartIce()`, `pair-mesh.js` calls `await session.inspectPath()` (`inspectActiveCandidatePair(pc)`).
3. When `pathInfo.isRelay === true`:
   - Wire Inspector & top status bar display `RELAY · TURN CAPPED`.
   - Cursor & scroll telemetry on `'pair-ephem'` (`id: 1`) automatically throttles from `30 Hz` (`33ms`) down to `10 Hz` (`100ms`) and suppresses idle keepalive cursor frames.
   - `TurnBudgetTracker` enforces the `64 MiB` anonymous / `256 MiB` `@github`-verified session byte cap across `'pair-crdt'` + `'pair-ephem'`, disconnecting abusive flooders while surfacing an actionable banner if the session cap is approached.

---

## 6. Strict Sandboxed Preview & XSS Security Architecture

`pair.codin.gg` supports three workspace modes (`PLAIN`, `MARKDOWN`, `HTML/JS SANDBOX`):

### 6.1 `MARKDOWN` Mode (Zero Raw HTML Injection)
- `preview-markdown.js` tokenizes headings, fenced code blocks, tables, task lists, inline code, bold/italic, and links into an AST and builds DOM nodes exclusively via `document.createElement` and `node.textContent`.
- Raw HTML tags in Markdown source are rendered literally as escaped text—never passed to `innerHTML` or `DOMParser`.
- Hyperlinks (`[label](url)`) whitelist ONLY `https://`, `http://`, and `mailto:` schemes (blocking `javascript:`, `vbscript:`, `data:`, and `blob:`), and always set `rel="noopener noreferrer"` + `target="_blank"`.

### 6.2 `HTML/JS SANDBOX` Mode (Opaque `null` Origin + Offline CSP)
- **Opt-In Execution Gate:** Opening a shared `#r=...&k=...` room in `HTML/JS SANDBOX` mode starts with live code execution **PAUSED** (`[RUN SANDBOX]` explicit user click required before mounting the `<iframe>`), preventing drive-by CPU/phishing execution on link click.
- **Strict `<iframe sandbox>` Attribute:**
  ```html
  <iframe
    id="sandbox-frame"
    sandbox="allow-scripts"
    referrerpolicy="no-referrer"
    title="Isolated Sandbox Preview"
  ></iframe>
  ```
  **CRITICAL INVARIANT:** `allow-same-origin` MUST NEVER appear in `sandbox`. Without `allow-same-origin`, the browser assigns the iframe a unique opaque `null` origin: scripts inside `srcdoc` cannot read `window.parent.document`, cannot access `pair.codin.gg`'s `localStorage`, `sessionStorage`, `IndexedDB`, or WebCrypto keys, and cannot make credentialed requests.
- **Injected `srcdoc` Content-Security-Policy:**
  `preview-sandbox.js` prepends an immutable `<meta http-equiv="Content-Security-Policy">` header at the top of every `srcdoc` payload:
  ```html
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data: blob:; font-src data:; connect-src 'none'; form-action 'none';">
  ```
  Setting `connect-src 'none'` inside the sandbox blocks collaborative code snippets from silently exfiltrating room text or beacon-pinging external servers while editing, with an explicit `[ALLOW FETCH IN SANDBOX]` local-only developer toggle if a user intentionally tests an API call.
- **Console Capture Bridge:** A lightweight 15-line `console.log/warn/error` + `window.onerror` shim inside `srcdoc` posts structured JSON strings via `parent.postMessage({ source: 'pair-sandbox', level, args }, '*')`; the parent validates `event.source === iframe.contentWindow`, enforces a `200`-entry ring buffer (`max 2 KiB/line`), and renders logs with `textContent` in a collapsible bottom console pane.

---

## 7. Swiss Brutalist UI Layout & Local Persistence

- **Exact CSS Tokens (`public/style.css`):**
  - Dark (`#0a0a0a` canvas, `#111111` surface, `#242424` hairline border, `#f4f4f4` primary ink, `#43a9a3` verified teal, `#ff335f` alert) and Light (`#ffffff` canvas, `#f7f7f7` surface, `#dedede` border, `#0d0d0d` primary ink, `#2b8580` verified teal) themes.
  - Zero pill badges (`border-radius: 2px`), zero blur, `1px` crisp pane dividers, `.mono` (`ui-monospace, 'SFMono-Regular', 'JetBrains Mono', ...`, `tabular-nums`) editor surface.
- **Three-Pane Responsive Workbench (`100dvh`):**
  1. **Top Command Bar (`44px`):** `pair.codin.gg`, document slug/title, mode switch (`[PLAIN] [MARKDOWN] [SANDBOX]`), peer presence roster (`@octocat`, `~bob#91c2` with deterministic 4-color high-contrast cursor swatches), transport badge (`DIRECT` / `RELAY`), `[SHARE]`, `[EXPORT]`, `[USER]`, `[WIRE]`.
  2. **Left Editor Pane:** Virtualized / overlayed monospace editor (`Tab` -> 2 spaces, rectangular hairline remote carets with sharp `2px` top handle tags `~bob#91c2` / `@octocat`, active line highlight, line numbers gutter, instant UTF-16 diff -> `crdt.js` local transaction).
  3. **Right Preview & Console Pane (Collapsible on Mobile via `[EDIT | PREVIEW]` tab bar):** Live Markdown document or isolated `sandbox="allow-scripts"` preview + collapsible `140px` Sandbox Console output.
- **Local `IndexedDB` Persistence (`store-idb.js`):**
  - Database `pair.codin.gg`, object store `documents` keyed by `roomId`.
  - Debounced (`250ms`) persistence of `{ roomId, title, mode, epoch, runs, stateVector, aclPolicy, updatedAt }` so reloading offline or switching from Wi-Fi to 5G preserves 100% of offline edits and merges seamlessly when peers reconnect.

---

## 8. `node:test` Verification & Coverage Plan (`>= 95%`)

All tests run via `node --test --experimental-test-coverage`:

1. **`test/core/*.test.js`:** Shared core crypto, Nostr HKDF room encryption, SSHSIG `pair.codin.gg` namespace verification, DTLS proof binding, and TURN path/cap tracking (`>= 95%` line & branch coverage).
2. **`test/crdt-convergence.test.js`:**
   - Deterministic 5-peer randomized fuzz test (`1_000+` concurrent single-char, multi-line paste, emoji surrogate-pair, and overlapping range-delete operations across simulated network partitions, out-of-order delivery, and duplicate deliveries) asserting identical final string AND identical `stateVector` across all 5 replicas.
   - Run-length coalescing & interior `splitRun` invariants + `indexToAnchor` / `anchorToIndex` cursor stability under concurrent edits above/below/inside a selection.
3. **`test/pair-mesh-acl.test.js`:**
   - Ed25519 signature verification on `crdt-ops` (forged `replica` ID or tampered `text` rejected).
   - Locked `acl-policy` enforcement (unlisted peer's `crdt-ops` dropped; `@github` SSHSIG-verified writer accepted).
   - Markdown XSS vector suite (`<img onerror=...>`, `[click](javascript:alert(1))`, `<svg onload=...>`) + Sandbox `srcdoc` CSP & `sandbox="allow-scripts"` (asserting absence of `allow-same-origin`).
