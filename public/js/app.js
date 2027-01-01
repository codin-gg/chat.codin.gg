import {
  PeerMesh,
  SAFE_INLINE_MIMES,
  loadOrCreateIdentity,
  rotateIdentity,
  sanitizeFileMime
} from './mesh.js'
import {
  SSHSIG_NAMESPACE,
  buildDelegationChallenge,
  normalizeGitHubUsername
} from './sshsig.js'

const THEME_STORAGE_KEY = 'chat.codin.gg:theme:v1'
const NOTIFY_STORAGE_KEY = 'chat.codin.gg:notify:v1'
const DEFAULT_CHANNELS = ['#lobby', '#general', '#webrtc']
const DELEGATION_TTL_SECONDS = 7 * 24 * 60 * 60
const INSPECTOR_OVERLAY_MAX_WIDTH = 1120
const SIDEBAR_DRAWER_MAX_WIDTH = 960
const MAX_ROOM_RENDER_ENTRIES = 400

const els = {
  app: document.getElementById('app'),
  sidebar: document.getElementById('sidebar'),
  sidebarBackdrop: document.getElementById('sidebar-backdrop'),
  mobileMenuBtn: document.getElementById('mobile-menu-btn'),
  wsIndicator: document.getElementById('ws-indicator'),
  wsLabel: document.getElementById('ws-label'),
  localIdentityTag: document.getElementById('local-identity-tag'),
  localIdentityAlg: document.getElementById('local-identity-alg'),
  claimOpenBtn: document.getElementById('claim-open-btn'),
  identityEditBtn: document.getElementById('identity-edit-btn'),
  channelCount: document.getElementById('channel-count'),
  channelList: document.getElementById('channel-list'),
  joinChannelForm: document.getElementById('join-channel-form'),
  joinChannelInput: document.getElementById('join-channel-input'),
  peerCountBadge: document.getElementById('peer-count-badge'),
  peerList: document.getElementById('peer-list'),
  peerEmpty: document.getElementById('peer-empty'),
  copyInviteBtn: document.getElementById('copy-invite-btn'),
  activeChannelTitle: document.getElementById('active-channel-title'),
  activeChannelMeta: document.getElementById('active-channel-meta'),
  pwaInstallBtn: document.getElementById('pwa-install-btn'),
  notifyToggleBtn: document.getElementById('notify-toggle-btn'),
  notifyLabelFull: document.getElementById('notify-label-full'),
  notifyLabelCompact: document.getElementById('notify-label-compact'),
  themeToggleBtn: document.getElementById('theme-toggle-btn'),
  inspectorToggleBtn: document.getElementById('inspector-toggle-btn'),
  closeInspectorBtn: document.getElementById('close-inspector-btn'),
  clearWireBtn: document.getElementById('clear-wire-btn'),
  inspectorRelayCount: document.getElementById('inspector-relay-count'),
  relayList: document.getElementById('relay-list'),
  addRelayForm: document.getElementById('add-relay-form'),
  addRelayInput: document.getElementById('add-relay-input'),
  dropZone: document.getElementById('drop-zone'),
  dropOverlay: document.getElementById('drop-overlay'),
  messageStream: document.getElementById('message-stream'),
  typingBar: document.getElementById('typing-bar'),
  composerForm: document.getElementById('composer-form'),
  composerInput: document.getElementById('composer-input'),
  attachFileBtn: document.getElementById('attach-file-btn'),
  fileInput: document.getElementById('file-input'),
  statChatTx: document.getElementById('stat-chat-tx'),
  statChatRx: document.getElementById('stat-chat-rx'),
  statTelTx: document.getElementById('stat-tel-tx'),
  statTelRx: document.getElementById('stat-tel-rx'),
  inspectorPeerCount: document.getElementById('inspector-peer-count'),
  fingerprintList: document.getElementById('fingerprint-list'),
  wireFilters: document.getElementById('wire-filters'),
  wireLog: document.getElementById('wire-log'),
  identityModal: document.getElementById('identity-modal'),
  identityModalClose: document.getElementById('identity-modal-close'),
  nickForm: document.getElementById('nick-form'),
  nickInput: document.getElementById('nick-input'),
  modalClaimField: document.getElementById('modal-claim-field'),
  modalClaimHandle: document.getElementById('modal-claim-handle'),
  modalClaimSshfp: document.getElementById('modal-claim-sshfp'),
  unclaimBtn: document.getElementById('unclaim-btn'),
  modalKeyAlg: document.getElementById('modal-key-alg'),
  modalFullFp: document.getElementById('modal-full-fp'),
  modalPeerId: document.getElementById('modal-peer-id'),
  copyFpBtn: document.getElementById('copy-fp-btn'),
  rotateKeyBtn: document.getElementById('rotate-key-btn'),
  claimModal: document.getElementById('claim-modal'),
  claimModalClose: document.getElementById('claim-modal-close'),
  claimGhInput: document.getElementById('claim-gh-input'),
  claimRefreshBtn: document.getElementById('claim-refresh-btn'),
  claimKeypathGroup: document.getElementById('claim-keypath-group'),
  claimCopyCmdBtn: document.getElementById('claim-copy-cmd-btn'),
  claimCmdBox: document.getElementById('claim-cmd-box'),
  claimChallengeMeta: document.getElementById('claim-challenge-meta'),
  claimVerifyForm: document.getElementById('claim-verify-form'),
  claimSigInput: document.getElementById('claim-sig-input'),
  claimStatus: document.getElementById('claim-status'),
  claimCancelBtn: document.getElementById('claim-cancel-btn'),
  claimSubmitBtn: document.getElementById('claim-submit-btn'),
  iosInstallModal: document.getElementById('ios-install-modal'),
  iosInstallClose: document.getElementById('ios-install-close'),
  iosInstallDone: document.getElementById('ios-install-done')
}

const state = {
  mesh: null,
  activeRoom: '#lobby',
  /** @type {Map<string, Array<object>>} */
  messagesByRoom: new Map(),
  /** @type {Map<string, Set<string>>} */
  entryIdsByRoom: new Map(),
  /** @type {Set<string>} */
  loadedCacheRooms: new Set(),
  /** @type {Map<string, number>} */
  unreadByRoom: new Map(),
  /** @type {Map<string, Map<string, { label: string, timer: number }>>} */
  typingByRoom: new Map(),
  /** @type {Map<string, { el: HTMLElement, fill: HTMLElement, status: HTMLElement, foot: HTMLElement }>} */
  fileTransferCards: new Map(),
  /** @type {Set<string>} */
  activeObjectUrls: new Set(),
  isStreamPinnedToBottom: true,
  lastViewportHeight: 0,
  wireFilter: 'ALL',
  typingActive: false,
  typingIdleTimer: null,
  claimKeyPath: '~/.ssh/id_ed25519',
  notifyEnabled: false,
  badgeCount: 0,
  audioCtx: null,
  deferredInstallPrompt: null,
  isStandalone: false,
  isIosDevice: false,
  pendingClaim: {
    ghUser: '',
    challenge: '',
    exp: 0,
    command: ''
  }
}

function formatTime (ts) {
  const d = new Date(ts)
  const hh = String(d.getHours()).padStart(2, '0')
  const mm = String(d.getMinutes()).padStart(2, '0')
  const ss = String(d.getSeconds()).padStart(2, '0')
  return `${hh}:${mm}:${ss}`
}

function formatBytes (bytes) {
  if (!bytes || bytes < 1024) return `${bytes || 0} B`
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KiB`
  return `${(bytes / (1024 * 1024)).toFixed(2)} MiB`
}

function formatHandle (ghUser, nick, fingerprint) {
  if (ghUser) return `@${ghUser}`
  return `~${nick}#${fingerprint}`
}

function normalizeRoomInput (raw) {
  if (typeof raw !== 'string') return null
  const trimmed = raw.trim().toLowerCase()
  if (!trimmed) return null
  const room = trimmed.startsWith('#') ? trimmed : `#${trimmed}`
  if (!/^#[a-z0-9][a-z0-9._-]{0,31}$/.test(room)) return null
  return room
}

function ensureRoomHistory (room) {
  if (!state.messagesByRoom.has(room)) {
    state.messagesByRoom.set(room, [])
  }
  if (!state.entryIdsByRoom.has(room)) {
    state.entryIdsByRoom.set(room, new Set())
  }
  return state.messagesByRoom.get(room)
}

function cleanupRoomEntryResources (entry) {
  if (!entry || entry.kind !== 'file' || !entry.file) return
  if (entry.file.transferId) {
    state.fileTransferCards.delete(entry.file.transferId)
  }
  if (entry.file.objectUrl) {
    const url = entry.file.objectUrl
    entry.file.objectUrl = null
    state.activeObjectUrls.delete(url)
    try {
      URL.revokeObjectURL(url)
    } catch {
      // Ignore revoke errors
    }
  }
}

function cleanupRoomHistoryResources (room) {
  const prevHistory = state.messagesByRoom.get(room)
  if (!prevHistory) return
  for (const item of prevHistory) {
    cleanupRoomEntryResources(item)
  }
}

function isMessageStreamNearBottom () {
  const el = els.messageStream
  if (!el) return true
  return (el.scrollHeight - el.scrollTop - el.clientHeight) <= 48
}

function appendRoomEntry (room, entry) {
  const history = ensureRoomHistory(room)
  const idSet = state.entryIdsByRoom.get(room)
  if (entry.id && idSet.has(entry.id)) {
    return false
  }
  if (entry.id) {
    idSet.add(entry.id)
  }
  history.push(entry)
  while (history.length > MAX_ROOM_RENDER_ENTRIES) {
    const evicted = history.shift()
    if (evicted?.id) idSet.delete(evicted.id)
    cleanupRoomEntryResources(evicted)
  }

  if (room === state.activeRoom) {
    const shouldPin = state.isStreamPinnedToBottom || Boolean(entry.isSelf)
    const node = buildMessageNode(entry)
    els.messageStream.appendChild(node)
    while (els.messageStream.childElementCount > MAX_ROOM_RENDER_ENTRIES) {
      els.messageStream.firstElementChild?.remove()
    }
    if (shouldPin) {
      els.messageStream.scrollTop = els.messageStream.scrollHeight
      state.isStreamPinnedToBottom = true
    }
  } else if (entry.kind === 'msg' || entry.kind === 'me' || entry.kind === 'dm' || entry.kind === 'file') {
    const prev = state.unreadByRoom.get(room) || 0
    state.unreadByRoom.set(room, prev + 1)
    renderChannelList()
  }
  return true
}

function insertRoomEntrySorted (room, entry) {
  const history = ensureRoomHistory(room)
  const idSet = state.entryIdsByRoom.get(room)
  if (entry.id && idSet.has(entry.id)) {
    return false
  }
  if (entry.id) {
    idSet.add(entry.id)
  }
  history.push(entry)
  history.sort((a, b) => (a.ts || 0) - (b.ts || 0))
  while (history.length > MAX_ROOM_RENDER_ENTRIES) {
    const evicted = history.shift()
    if (evicted?.id) idSet.delete(evicted.id)
    cleanupRoomEntryResources(evicted)
  }

  if (room === state.activeRoom) {
    renderActiveStream()
  } else if (!entry.isSelf && (entry.kind === 'msg' || entry.kind === 'me')) {
    const prev = state.unreadByRoom.get(room) || 0
    state.unreadByRoom.set(room, prev + 1)
    renderChannelList()
  }
  return true
}

function pushSystemNotice (room, text, alert = false) {
  appendRoomEntry(room, {
    id: `sys-${Date.now()}-${Math.random().toString(16).slice(2, 6)}`,
    kind: alert ? 'alert' : 'system',
    ts: Date.now(),
    body: text
  })
}

function renderInlineFormattedText (container, text) {
  const tokenRegex = /(`[^`\n]+`|\*\*[^*\n]+\*\*|https?:\/\/[^\s<>()]+)/g
  let lastIdx = 0
  let match

  while ((match = tokenRegex.exec(text)) !== null) {
    if (match.index > lastIdx) {
      container.appendChild(document.createTextNode(text.slice(lastIdx, match.index)))
    }

    const token = match[0]
    if (token.startsWith('`') && token.endsWith('`')) {
      const code = document.createElement('code')
      code.className = 'inline-code mono'
      code.textContent = token.slice(1, -1)
      container.appendChild(code)
    } else if (token.startsWith('**') && token.endsWith('**')) {
      const strong = document.createElement('strong')
      strong.textContent = token.slice(2, -2)
      container.appendChild(strong)
    } else if (token.startsWith('http://') || token.startsWith('https://')) {
      let safeHref = null
      try {
        const parsed = new URL(token)
        if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
          safeHref = parsed.href
        }
      } catch {
        safeHref = null
      }
      if (safeHref) {
        const link = document.createElement('a')
        link.href = safeHref
        link.target = '_blank'
        link.rel = 'noopener noreferrer'
        link.textContent = token
        container.appendChild(link)
      } else {
        container.appendChild(document.createTextNode(token))
      }
    }

    lastIdx = match.index + token.length
  }

  if (lastIdx < text.length) {
    container.appendChild(document.createTextNode(text.slice(lastIdx)))
  }
}

function renderMarkdownBody (container, bodyText) {
  const fenceRegex = /```([a-zA-Z0-9_+-]*)\n?([\s\S]*?)```/g
  let lastIdx = 0
  let match

  while ((match = fenceRegex.exec(bodyText)) !== null) {
    if (match.index > lastIdx) {
      const before = bodyText.slice(lastIdx, match.index)
      renderInlineFormattedText(container, before)
    }

    const lang = match[1] || 'plain'
    const codeText = match[2].replace(/\n$/, '')

    const block = document.createElement('div')
    block.className = 'code-block'

    const head = document.createElement('div')
    head.className = 'code-block-head mono'

    const langLabel = document.createElement('span')
    langLabel.textContent = lang

    const copyBtn = document.createElement('button')
    copyBtn.type = 'button'
    copyBtn.className = 'btn-ghost btn-sm'
    copyBtn.textContent = 'Copy'
    copyBtn.addEventListener('click', async () => {
      try {
        await navigator.clipboard.writeText(codeText)
        copyBtn.textContent = 'Copied'
        setTimeout(() => { copyBtn.textContent = 'Copy' }, 1400)
      } catch {
        copyBtn.textContent = 'Failed'
      }
    })

    head.append(langLabel, copyBtn)

    const pre = document.createElement('pre')
    pre.className = 'mono'
    const codeEl = document.createElement('code')
    codeEl.textContent = codeText
    pre.appendChild(codeEl)

    block.append(head, pre)
    container.appendChild(block)

    lastIdx = match.index + match[0].length
  }

  if (lastIdx < bodyText.length) {
    renderInlineFormattedText(container, bodyText.slice(lastIdx))
  }
}

function buildWhoisTable (info) {
  const table = document.createElement('table')
  table.className = 'whois-table mono'

  const handle = formatHandle(info.ghUser, info.nick, info.fingerprint)
  const rows = [
    ['Handle', info.ghUser ? `${handle} (GitHub SSH verified)` : `${handle} (unclaimed ~)`],
    ['Session Nick', `~${info.nick}#${info.fingerprint}`],
    ['Peer ID', info.peerId],
    ['Nostr Pubkey', info.nostrPubkey ? `${info.nostrPubkey.slice(0, 16)}…${info.nostrPubkey.slice(-8)}` : 'local'],
    ['Key / Sig', `${info.alg || 'Ed25519'} · ${info.verified ? 'verified' : 'local'}`],
    ['Session FP', info.fullFingerprint || info.fingerprint]
  ]

  if (info.ghUser) {
    rows.push(['GitHub SSH Key', info.sshKeyFingerprint || 'verified'])
    if (info.delegationExp) {
      rows.push(['Delegation Exp', new Date(info.delegationExp * 1000).toISOString()])
    }
  }

  rows.push(
    ['DTLS Proof', info.dtlsStatus ? String(info.dtlsStatus).toUpperCase() : 'local'],
    ['ICE / SCTP', `${info.iceState || 'n/a'} / ${info.sctpState || 'n/a'}`],
    ['Candidate', info.selectedCandidateType || 'pending'],
    ['RTT', info.rttMs != null ? `${info.rttMs} ms` : 'pending'],
    ['Channels', Array.isArray(info.rooms) && info.rooms.length ? info.rooms.join(', ') : state.activeRoom]
  )

  for (const [label, value] of rows) {
    const tr = document.createElement('tr')
    const th = document.createElement('th')
    th.textContent = label
    const td = document.createElement('td')
    td.textContent = String(value)
    tr.append(th, td)
    table.appendChild(tr)
  }

  return table
}

function buildFileCard (entry) {
  const card = document.createElement('div')
  card.className = 'file-card'

  const top = document.createElement('div')
  top.className = 'file-card-top'

  const name = document.createElement('span')
  name.className = 'file-name mono'
  name.textContent = entry.file.name

  const size = document.createElement('span')
  size.className = 'file-size mono'
  size.textContent = formatBytes(entry.file.size)

  top.append(name, size)

  const track = document.createElement('div')
  track.className = 'file-progress-track'

  const fill = document.createElement('div')
  fill.className = 'file-progress-fill'
  const pct = entry.file.size > 0
    ? Math.min(100, Math.round((entry.file.transferred / entry.file.size) * 100))
    : 0
  fill.style.width = `${pct}%`
  track.appendChild(fill)

  const foot = document.createElement('div')
  foot.className = 'file-card-foot mono'

  const status = document.createElement('span')
  if (entry.file.complete) {
    const shaSuffix = entry.file.sha256 ? ` · sha256:${entry.file.sha256.slice(0, 10)}` : ''
    status.textContent = entry.file.direction === 'tx'
      ? `Sent P2P · 16 KiB SCTP${shaSuffix}`
      : `Received P2P · 16 KiB SCTP${shaSuffix}`
  } else {
    status.textContent = `${entry.file.direction === 'tx' ? 'Sending' : 'Receiving'} ${pct}%`
  }
  foot.appendChild(status)

  if (entry.file.complete && entry.file.objectUrl) {
    const link = document.createElement('a')
    link.className = 'file-download-link'
    link.href = entry.file.objectUrl
    link.download = entry.file.name || 'download.bin'
    link.rel = 'noopener'
    link.textContent = 'Download'
    foot.appendChild(link)
  }

  card.append(top, track, foot)

  const safeMime = sanitizeFileMime(entry.file.mime)
  if (entry.file.complete && entry.file.objectUrl && SAFE_INLINE_MIMES.includes(safeMime)) {
    const img = document.createElement('img')
    img.className = 'file-preview-img'
    img.src = entry.file.objectUrl
    img.alt = entry.file.name
    card.appendChild(img)
  }

  state.fileTransferCards.set(entry.file.transferId, { el: card, fill, status, foot })
  return card
}

function buildMessageNode (entry) {
  const row = document.createElement('article')
  row.className = 'msg-row'
  if (entry.kind === 'me') row.classList.add('is-action')
  if (entry.kind === 'dm') row.classList.add('is-dm')
  if (entry.kind === 'system' || entry.kind === 'whois') row.classList.add('is-system')
  if (entry.kind === 'alert') row.classList.add('is-alert')

  const timeEl = document.createElement('time')
  timeEl.className = 'msg-time mono'
  timeEl.textContent = formatTime(entry.ts)

  const contentEl = document.createElement('div')
  contentEl.className = 'msg-content'

  if (entry.kind === 'msg' || entry.kind === 'dm' || entry.kind === 'file') {
    const header = document.createElement('div')
    header.className = 'msg-header'

    if (entry.kind === 'dm') {
      const dmBadge = document.createElement('span')
      dmBadge.className = 'dm-badge mono'
      dmBadge.textContent = entry.isSelf && entry.targetHandle ? `DM -> ${entry.targetHandle}` : 'DM'
      header.appendChild(dmBadge)
    }

    const author = document.createElement('span')
    const isClaimed = Boolean(entry.ghUser)
    author.className = `msg-author mono${isClaimed ? ' is-verified' : entry.isSelf ? ' is-self' : ''}`
    author.textContent = formatHandle(entry.ghUser, entry.nick, entry.fingerprint)

    const badge = document.createElement('span')
    badge.className = `handle-badge mono${isClaimed ? ' is-verified' : ''}`
    badge.textContent = isClaimed ? 'SSH ✓' : '~'

    const sig = document.createElement('span')
    sig.className = `msg-sig mono${entry.verified ? '' : ' is-unverified'}`
    sig.textContent = entry.verified ? 'Ed25519 ✓' : 'unverified !'

    header.append(author, badge, sig)

    if (entry.backfilled) {
      const syncEl = document.createElement('span')
      syncEl.className = 'gossip-badge mono'
      syncEl.textContent = entry.fromCache ? '· cached' : '· P2P gossip'
      header.appendChild(syncEl)
    } else if (entry.isSelf && typeof entry.delivered === 'number') {
      const del = document.createElement('span')
      del.className = 'msg-delivery mono'
      del.textContent = entry.delivered === 0
        ? '· local only (0 peers)'
        : `· ${entry.delivered} peer${entry.delivered === 1 ? '' : 's'}`
      header.appendChild(del)
    }

    contentEl.appendChild(header)
  }

  if (entry.kind === 'file') {
    contentEl.appendChild(buildFileCard(entry))
  } else if (entry.kind === 'whois') {
    const title = document.createElement('div')
    title.className = 'msg-body mono'
    title.textContent = `WHOIS ${formatHandle(entry.whois.ghUser, entry.whois.nick, entry.whois.fingerprint)}`
    contentEl.append(title, buildWhoisTable(entry.whois))
  } else {
    const body = document.createElement('div')
    body.className = 'msg-body'
    if (entry.kind === 'me') {
      const prefix = document.createElement('span')
      prefix.className = `mono${entry.ghUser ? ' verified-text' : ''}`
      prefix.textContent = `* ${formatHandle(entry.ghUser, entry.nick, entry.fingerprint)} `
      body.appendChild(prefix)
      renderInlineFormattedText(body, entry.body)
    } else if (entry.kind === 'msg' || entry.kind === 'dm') {
      renderMarkdownBody(body, entry.body)
    } else {
      body.textContent = entry.body
    }
    contentEl.appendChild(body)
  }

  row.append(timeEl, contentEl)
  return row
}

function renderActiveStream () {
  state.fileTransferCards.clear()
  els.messageStream.replaceChildren()
  const history = ensureRoomHistory(state.activeRoom)
  for (const entry of history) {
    els.messageStream.appendChild(buildMessageNode(entry))
  }
  els.messageStream.scrollTop = els.messageStream.scrollHeight
  state.isStreamPinnedToBottom = true
}

function renderChannelList () {
  const mesh = state.mesh
  if (!mesh) return

  const byRoom = new Map()
  for (const def of DEFAULT_CHANNELS) {
    byRoom.set(def, { room: def, count: 0, joined: mesh.joinedRooms.has(def) })
  }
  for (const item of mesh.availableRooms) {
    byRoom.set(item.room, {
      room: item.room,
      count: item.count,
      joined: mesh.joinedRooms.has(item.room)
    })
  }
  for (const joined of mesh.joinedRooms) {
    if (!byRoom.has(joined)) {
      const peers = mesh.roomPeers.get(joined)?.size || 0
      byRoom.set(joined, { room: joined, count: peers, joined: true })
    }
  }

  const rooms = [...byRoom.values()].sort((a, b) => {
    const aDef = DEFAULT_CHANNELS.indexOf(a.room)
    const bDef = DEFAULT_CHANNELS.indexOf(b.room)
    if (aDef !== -1 || bDef !== -1) {
      if (aDef === -1) return 1
      if (bDef === -1) return -1
      return aDef - bDef
    }
    return a.room.localeCompare(b.room)
  })

  els.channelCount.textContent = String(rooms.length)
  els.channelList.replaceChildren()

  for (const item of rooms) {
    const li = document.createElement('li')
    const btn = document.createElement('button')
    btn.type = 'button'
    btn.className = `channel-item-btn mono${item.room === state.activeRoom ? ' is-active' : ''}`

    const nameSpan = document.createElement('span')
    nameSpan.className = 'channel-name'
    nameSpan.textContent = item.room

    const metaSpan = document.createElement('span')
    metaSpan.className = 'channel-meta'

    const unread = state.unreadByRoom.get(item.room) || 0
    if (unread > 0) {
      const unreadEl = document.createElement('span')
      unreadEl.className = 'unread-count'
      unreadEl.textContent = `+${unread}`
      metaSpan.appendChild(unreadEl)
    }

    const countEl = document.createElement('span')
    countEl.className = 'muted-meta'
    countEl.textContent = String(item.count)
    metaSpan.appendChild(countEl)

    btn.append(nameSpan, metaSpan)
    btn.addEventListener('click', () => {
      switchRoom(item.room)
      closeMobileSidebar()
    })

    li.appendChild(btn)
    els.channelList.appendChild(li)
  }
}

function renderPeerList () {
  const mesh = state.mesh
  if (!mesh) return

  const peers = mesh.getPeersInRoom(state.activeRoom)
  const openCount = peers.filter((p) => p.sctpState === 'open').length

  els.peerCountBadge.textContent = String(peers.length)
  els.activeChannelTitle.textContent = state.activeRoom
  els.activeChannelMeta.textContent = `${peers.length} peer${peers.length === 1 ? '' : 's'} · ${openCount} SCTP open`

  els.peerList.replaceChildren()
  els.peerEmpty.hidden = peers.length > 0

  for (const peer of peers) {
    const li = document.createElement('li')
    const btn = document.createElement('button')
    btn.type = 'button'
    btn.className = 'peer-row'
    btn.title = `Inspect ${peer.displayHandle} (/whois)`

    const top = document.createElement('div')
    top.className = 'peer-row-top'

    const tag = document.createElement('span')
    tag.className = `peer-tag mono${peer.verifiedClaim ? ' is-verified' : ''}`
    tag.textContent = peer.displayHandle

    const rtt = document.createElement('span')
    rtt.className = `peer-rtt mono${peer.rttMs == null ? ' is-pending' : ''}`
    rtt.textContent = peer.rttMs != null ? `${peer.rttMs} ms` : '—'

    top.append(tag, rtt)

    const bottom = document.createElement('div')
    bottom.className = 'peer-row-bottom mono'

    const stateEl = document.createElement('span')
    stateEl.className = 'peer-state'
    const isFailed = peer.dtlsStatus === 'mismatch' || peer.iceState === 'failed' || peer.iceState === 'disconnected' || peer.sctpState === 'closed'
    const isOpen = peer.sctpState === 'open' && peer.dtlsStatus === 'verified'
    stateEl.dataset.state = isFailed ? 'failed' : isOpen ? 'open' : 'pending'

    const dot = document.createElement('span')
    dot.className = 'state-dot'
    const label = document.createElement('span')
    if (peer.dtlsStatus === 'mismatch') {
      label.textContent = 'DTLS MITM ALERT'
    } else {
      label.textContent = `ICE:${peer.iceState} / SCTP:${peer.sctpState}`
    }
    stateEl.append(dot, label)

    const badge = document.createElement('span')
    badge.className = `handle-badge${peer.verifiedClaim ? ' is-verified' : ''}`
    badge.textContent = peer.verifiedClaim ? 'SSH ✓' : '~'

    bottom.append(stateEl, badge)
    btn.append(top, bottom)

    btn.addEventListener('click', () => {
      runWhois(peer.displayHandle)
      closeMobileSidebar()
    })

    li.appendChild(btn)
    els.peerList.appendChild(li)
  }
}

function renderInspectorPeers () {
  const mesh = state.mesh
  if (!mesh) return

  const snapshots = mesh.getAllPeerSnapshots()
  els.inspectorPeerCount.textContent = `${snapshots.length} link${snapshots.length === 1 ? '' : 's'}`
  els.fingerprintList.replaceChildren()

  if (snapshots.length === 0) {
    const empty = document.createElement('p')
    empty.className = 'inspector-empty'
    empty.textContent = 'No active RTCPeerConnection sessions.'
    els.fingerprintList.appendChild(empty)
    return
  }

  for (const peer of snapshots) {
    const card = document.createElement('div')
    card.className = 'fp-card mono'

    const head = document.createElement('div')
    head.className = 'fp-card-head'

    const name = document.createElement('span')
    name.className = `fp-card-peer${peer.verifiedClaim ? ' verified-text' : ''}`
    name.textContent = `${peer.displayHandle} (${peer.polite ? 'polite' : 'impolite'})`

    const st = document.createElement('span')
    const isAlert = peer.dtlsStatus === 'mismatch' || peer.iceState === 'failed' || peer.sctpState === 'closed'
    st.className = `fp-card-state${isAlert ? ' is-alert' : ''}`
    if (peer.dtlsStatus === 'mismatch') {
      st.textContent = 'MITM MISMATCH'
    } else if (peer.dtlsStatus === 'verified' && peer.sctpState === 'open') {
      st.textContent = 'DTLS VERIFIED'
    } else if (peer.dtlsStatus === 'verified') {
      st.textContent = `DTLS ✓ · ${peer.iceState.toUpperCase()}`
    } else {
      st.textContent = 'DTLS UNVERIFIED'
    }

    head.append(name, st)
    card.appendChild(head)

    const dtlsLine = document.createElement('div')
    dtlsLine.className = `fp-line dtls-line${peer.dtlsStatus === 'verified' ? ' is-verified' : peer.dtlsStatus === 'mismatch' ? ' is-alert' : ''}`
    const dStrong = document.createElement('strong')
    dStrong.textContent = 'BIND: '
    const dtlsDesc = peer.dtlsStatus === 'verified'
      ? 'Ed25519 signature matched remote SDP sha-256'
      : peer.dtlsStatus === 'mismatch'
        ? (peer.dtlsError || 'Signed DTLS proof mismatch')
        : 'Awaiting signed remote SDP proof'
    dtlsLine.append(dStrong, document.createTextNode(dtlsDesc))

    const localFp = document.createElement('div')
    localFp.className = 'fp-line'
    const lStrong = document.createElement('strong')
    lStrong.textContent = 'L-SDP: '
    localFp.append(lStrong, document.createTextNode(peer.localFingerprints[0] || 'negotiating...'))

    const remoteFp = document.createElement('div')
    remoteFp.className = 'fp-line'
    const rStrong = document.createElement('strong')
    rStrong.textContent = 'R-SDP: '
    remoteFp.append(rStrong, document.createTextNode(peer.remoteFingerprints[0] || 'awaiting answer...'))

    const iceLine = document.createElement('div')
    iceLine.className = 'fp-line'
    const iStrong = document.createElement('strong')
    iStrong.textContent = 'PATH: '
    const bytesSummary = `tx ${formatBytes(peer.chatTxBytes + peer.telemetryTxBytes)} / rx ${formatBytes(peer.chatRxBytes + peer.telemetryRxBytes)}`
    iceLine.append(iStrong, document.createTextNode(`${peer.selectedCandidateType || 'gathering'} · ${bytesSummary}`))

    card.append(dtlsLine, localFp, remoteFp, iceLine)
    els.fingerprintList.appendChild(card)
  }
}

function renderCounters () {
  const mesh = state.mesh
  if (!mesh) return
  els.statChatTx.textContent = formatBytes(mesh.totals.chatTxBytes)
  els.statChatRx.textContent = formatBytes(mesh.totals.chatRxBytes)
  els.statTelTx.textContent = formatBytes(mesh.totals.telemetryTxBytes)
  els.statTelRx.textContent = formatBytes(mesh.totals.telemetryRxBytes)
}

function buildWireRow (entry) {
  const row = document.createElement('div')
  row.className = 'wire-entry'

  const ts = document.createElement('span')
  ts.className = 'wire-ts'
  ts.textContent = formatTime(entry.ts)

  const cat = document.createElement('span')
  cat.className = 'wire-cat'
  cat.dataset.cat = entry.category
  cat.textContent = entry.category

  const text = document.createElement('span')
  text.className = 'wire-text'
  text.textContent = entry.summary

  row.append(ts, cat, text)
  return row
}

function renderWireLog () {
  const mesh = state.mesh
  if (!mesh) return
  els.wireLog.replaceChildren()
  const filtered = state.wireFilter === 'ALL'
    ? mesh.wireLog
    : mesh.wireLog.filter((item) => item.category === state.wireFilter)
  for (const item of filtered) {
    els.wireLog.appendChild(buildWireRow(item))
  }
  els.wireLog.scrollTop = els.wireLog.scrollHeight
}

function renderTypingBar () {
  const map = state.typingByRoom.get(state.activeRoom)
  if (!map || map.size === 0) {
    els.typingBar.textContent = ''
    return
  }
  const names = [...map.values()].map((t) => t.label)
  els.typingBar.textContent = names.length === 1
    ? `${names[0]} is typing...`
    : `${names.join(', ')} are typing...`
}

function renderInspectorRelays () {
  const mesh = state.mesh
  if (!mesh || !els.relayList) return

  const relays = mesh.getRelaySnapshots()
  const connectedCount = relays.filter((r) => r.state === 'connected').length
  els.inspectorRelayCount.textContent = `${connectedCount}/${relays.length} online`
  els.relayList.replaceChildren()

  for (const relay of relays) {
    const li = document.createElement('li')
    li.className = 'relay-item'
    li.dataset.state = relay.state

    const row = document.createElement('div')
    row.className = 'relay-row'

    const urlWrap = document.createElement('span')
    urlWrap.className = 'relay-url-wrap'

    const dot = document.createElement('span')
    dot.className = 'state-dot'

    const urlText = document.createElement('span')
    urlText.className = 'relay-url'
    urlText.textContent = relay.url
    urlText.title = relay.url

    urlWrap.append(dot, urlText)

    const toggleBtn = document.createElement('button')
    toggleBtn.type = 'button'
    toggleBtn.className = `relay-toggle-btn mono${relay.enabled ? ' is-on' : ''}`
    toggleBtn.textContent = relay.enabled ? 'ON' : 'OFF'
    toggleBtn.setAttribute('aria-pressed', String(relay.enabled))
    toggleBtn.addEventListener('click', () => {
      mesh.setRelayEnabled(relay.url, !relay.enabled)
    })

    row.append(urlWrap, toggleBtn)

    const meta = document.createElement('div')
    meta.className = 'relay-meta'
    const roleLabel = relay.isEmbedded
      ? 'dev embedded NIP-01'
      : relay.url === 'wss://nostr.codin.gg' || relay.isPrimary
        ? 'primary NIP-01'
        : relay.isCustom
          ? 'custom'
          : 'fallback'
    const statusSpan = document.createElement('span')
    statusSpan.textContent = `${roleLabel} · ${relay.state}`
    const countsSpan = document.createElement('span')
    countsSpan.textContent = `tx:${relay.txEvents} rx:${relay.rxEvents}`
    meta.append(statusSpan, countsSpan)

    li.append(row, meta)
    els.relayList.appendChild(li)
  }
}

function renderIdentity () {
  const { identity, delegation, localPeerId, signaling } = state.mesh
  const isVerified = Boolean(delegation && delegation.ghUser)

  els.localIdentityTag.textContent = state.mesh.getLocalDisplayHandle()
  els.localIdentityTag.classList.toggle('is-verified', isVerified)
  els.localIdentityAlg.textContent = isVerified
    ? `GitHub SSH ✓ · ~${identity.nick}#${identity.fingerprint}`
    : `${identity.alg} · unclaimed ~`
  els.claimOpenBtn.textContent = isVerified ? 'Re-claim' : 'Claim @gh'

  els.nickInput.value = identity.nick
  els.modalKeyAlg.textContent = `${identity.alg} (WebCrypto) + BIP-340 Schnorr`
  els.modalFullFp.textContent = identity.fullFingerprint
  const shortNostr = signaling?.pubkey ? `${signaling.pubkey.slice(0, 12)}…${signaling.pubkey.slice(-8)}` : 'n/a'
  els.modalPeerId.textContent = `${localPeerId} · nostr:${shortNostr}`

  if (isVerified) {
    els.modalClaimField.hidden = false
    els.modalClaimHandle.textContent = `@${delegation.ghUser}`
    els.modalClaimSshfp.textContent = `${delegation.sshKeyFingerprint} · exp ${new Date(delegation.exp * 1000).toLocaleDateString()}`
  } else {
    els.modalClaimField.hidden = true
  }
}

function updateClaimCommand (rawUsername) {
  const normalized = normalizeGitHubUsername(rawUsername.trim().replace(/^@/, ''))
  const pubHex = state.mesh.identity.sessionPubkeyHex

  if (!pubHex) {
    state.pendingClaim = { ghUser: '', challenge: '', exp: 0, command: '' }
    els.claimCmdBox.textContent = 'WebCrypto Ed25519 is required for GitHub SSH session delegation.'
    els.claimStatus.className = 'claim-status mono is-error'
    els.claimStatus.textContent = 'Your browser does not support WebCrypto Ed25519.'
    return
  }

  if (!normalized) {
    state.pendingClaim = { ghUser: '', challenge: '', exp: 0, command: '' }
    els.claimCmdBox.textContent = 'Enter your GitHub username above to generate the ssh-keygen signing command.'
    els.claimChallengeMeta.textContent = `Namespace: ${SSHSIG_NAMESPACE} · Valid 7 days · Verified P2P against GitHub /keys & /ssh_signing_keys`
    return
  }

  const exp = state.pendingClaim.ghUser === normalized && state.pendingClaim.exp > 0
    ? state.pendingClaim.exp
    : Math.floor(Date.now() / 1000) + DELEGATION_TTL_SECONDS
  const challenge = buildDelegationChallenge(normalized, pubHex, exp)
  const keyPath = state.claimKeyPath || '~/.ssh/id_ed25519'
  const command = `printf "${challenge}" | ssh-keygen -Y sign -f ${keyPath} -n ${SSHSIG_NAMESPACE}`

  state.pendingClaim = {
    ghUser: normalized,
    challenge,
    exp,
    command
  }

  els.claimCmdBox.textContent = command
  els.claimChallengeMeta.textContent = `Namespace: ${SSHSIG_NAMESPACE} · Key: ${keyPath} · Expires: ${new Date(exp * 1000).toISOString()}`
}

function openClaimModal (prefillUser = '') {
  els.claimStatus.className = 'claim-status mono'
  els.claimStatus.textContent = ''
  els.claimSigInput.value = ''
  const initial = prefillUser.trim().replace(/^@/, '') || state.mesh.delegation?.ghUser || ''
  els.claimGhInput.value = initial
  state.pendingClaim.exp = 0
  updateClaimCommand(initial)
  els.claimModal.hidden = false
  if (initial) {
    els.claimSigInput.focus()
  } else {
    els.claimGhInput.focus()
  }
}

async function hydrateRoomFromCache (room) {
  if (state.loadedCacheRooms.has(room) || !state.mesh) return
  state.loadedCacheRooms.add(room)
  try {
    const cached = await state.mesh.loadCachedRoomHistory(room)
    for (const item of cached) {
      insertRoomEntrySorted(room, {
        ...item,
        backfilled: true,
        fromCache: true
      })
    }
  } catch {
    // Ignore IndexedDB unavailability
  }
}

function switchRoom (rawRoom) {
  const room = normalizeRoomInput(rawRoom)
  if (!room) {
    pushSystemNotice(state.activeRoom, 'Invalid channel name. Use #letters-numbers-dash.', true)
    return
  }

  const isNewJoin = !state.mesh.joinedRooms.has(room)
  if (isNewJoin) {
    state.mesh.joinRoom(room)
  }

  state.activeRoom = room
  state.unreadByRoom.set(room, 0)
  els.composerInput.placeholder = `Message ${room} or /help`
  resizeComposer()

  if (window.location.hash !== room) {
    window.history.replaceState(null, '', room)
  }

  const history = ensureRoomHistory(room)
  if (history.length === 0) {
    pushSystemNotice(
      room,
      `Joined ${room}. Signaling runs over encrypted NIP-01 Nostr events (kind:24242); chat, gossip history & files flow directly over DTLS-bound WebRTC DataChannels.`
    )
  }

  hydrateRoomFromCache(room)
  closeMobileSidebar()

  renderChannelList()
  renderPeerList()
  renderActiveStream()
  renderTypingBar()
}

function renderNotifyButton () {
  if (!els.notifyToggleBtn) return
  if (els.notifyLabelFull && els.notifyLabelCompact) {
    els.notifyLabelFull.textContent = state.notifyEnabled ? 'Notify ON' : 'Notify'
    els.notifyLabelCompact.textContent = state.notifyEnabled ? 'Notify ✓' : 'Notify'
  } else {
    els.notifyToggleBtn.textContent = state.notifyEnabled ? 'Notify ON' : 'Notify'
  }
  els.notifyToggleBtn.classList.toggle('is-active-verified', state.notifyEnabled)
  els.notifyToggleBtn.setAttribute('aria-pressed', String(state.notifyEnabled))
}

async function toggleNotifications (announceInStream = true) {
  if (state.notifyEnabled) {
    state.notifyEnabled = false
    try { localStorage.setItem(NOTIFY_STORAGE_KEY, 'off') } catch {}
    renderNotifyButton()
    if (announceInStream) {
      pushSystemNotice(state.activeRoom, 'Notifications disabled for @mentions and direct messages.')
    }
    return
  }

  if (typeof Notification !== 'undefined' && Notification.permission === 'default') {
    try {
      await Notification.requestPermission()
    } catch {
      // Ignore permission prompt failure inside sandboxed iframe
    }
  }

  if (typeof Notification !== 'undefined' && Notification.permission === 'denied') {
    state.notifyEnabled = true
    try { localStorage.setItem(NOTIFY_STORAGE_KEY, 'on') } catch {}
    renderNotifyButton()
    if (announceInStream) {
      pushSystemNotice(
        state.activeRoom,
        'Audio & badge alerts enabled (browser desktop Notification permission is blocked).'
      )
    }
    return
  }

  state.notifyEnabled = true
  try { localStorage.setItem(NOTIFY_STORAGE_KEY, 'on') } catch {}
  renderNotifyButton()
  playBlip5ms()
  if (announceInStream) {
    pushSystemNotice(state.activeRoom, 'Notifications enabled for background @mentions and /dm messages.')
  }
}

function playBlip5ms () {
  try {
    const AudioCtx = window.AudioContext || window.webkitAudioContext
    if (!AudioCtx) return
    if (!state.audioCtx) {
      state.audioCtx = new AudioCtx()
    }
    const ctx = state.audioCtx
    if (ctx.state === 'suspended') {
      ctx.resume().catch(() => {})
    }
    const now = ctx.currentTime
    const osc = ctx.createOscillator()
    const gain = ctx.createGain()
    osc.type = 'sine'
    osc.frequency.setValueAtTime(880, now)
    gain.gain.setValueAtTime(0.06, now)
    gain.gain.exponentialRampToValueAtTime(0.0008, now + 0.005)
    osc.connect(gain)
    gain.connect(ctx.destination)
    osc.start(now)
    osc.stop(now + 0.006)
  } catch {
    // Ignore WebAudio restrictions
  }
}

function isLocalMention (bodyText) {
  if (typeof bodyText !== 'string' || !bodyText || !state.mesh) return false
  const lower = bodyText.toLowerCase()
  const nick = state.mesh.identity.nick.toLowerCase()
  const fp = state.mesh.identity.fingerprint.toLowerCase()
  const ghUser = state.mesh.delegation?.ghUser?.toLowerCase() || ''

  if (ghUser && lower.includes(`@${ghUser}`)) return true
  if (lower.includes(`@${nick}`) || lower.includes(`~${nick}#${fp}`) || lower.includes(`${nick}#${fp}`)) {
    return true
  }
  return false
}

function maybeNotifyBackgroundEvent ({ title, body, room }) {
  if (!state.notifyEnabled) return
  if (!document.hidden) return

  state.badgeCount += 1
  if (typeof navigator !== 'undefined' && typeof navigator.setAppBadge === 'function') {
    navigator.setAppBadge(state.badgeCount).catch(() => {})
  }

  playBlip5ms()

  if (typeof Notification !== 'undefined' && Notification.permission === 'granted') {
    try {
      const n = new Notification(title, {
        body: body.slice(0, 160),
        tag: `chat-codin-gg-${room || 'dm'}`,
        icon: './icons/pwa-192x192.png'
      })
      n.addEventListener('click', () => {
        window.focus()
        if (room && state.mesh?.joinedRooms.has(room)) {
          switchRoom(room)
        }
        n.close()
      })
    } catch {
      // Ignore Notification constructor errors
    }
  }
}

function clearAppAttentionBadge () {
  if (state.badgeCount === 0) return
  state.badgeCount = 0
  if (typeof navigator !== 'undefined' && typeof navigator.clearAppBadge === 'function') {
    navigator.clearAppBadge().catch(() => {})
  }
}

function updatePwaInstallUi () {
  if (!els.pwaInstallBtn) return
  if (state.isStandalone) {
    els.pwaInstallBtn.hidden = true
    return
  }
  if (state.deferredInstallPrompt || state.isIosDevice) {
    els.pwaInstallBtn.hidden = false
  } else {
    els.pwaInstallBtn.hidden = true
  }
}

async function runWhois (targetQuery) {
  const q = targetQuery.trim()
  if (!q) {
    const id = state.mesh.identity
    const del = state.mesh.delegation
    appendRoomEntry(state.activeRoom, {
      id: `whois-${Date.now()}`,
      kind: 'whois',
      ts: Date.now(),
      whois: {
        nick: id.nick,
        fingerprint: id.fingerprint,
        ghUser: del?.ghUser || null,
        sshKeyFingerprint: del?.sshKeyFingerprint || null,
        delegationExp: del?.exp || null,
        fullFingerprint: id.fullFingerprint,
        alg: id.alg,
        peerId: state.mesh.localPeerId,
        nostrPubkey: state.mesh.signaling?.pubkey || '',
        dtlsStatus: 'local',
        iceState: 'local',
        sctpState: 'local',
        selectedCandidateType: 'self',
        rttMs: 0,
        rooms: [...state.mesh.joinedRooms],
        verified: true
      }
    })
    return
  }

  const matches = await state.mesh.sendWhois(state.activeRoom, q)
  if (matches.length === 0) {
    pushSystemNotice(state.activeRoom, `WHOIS: no connected peer matched "${q}".`, true)
    return
  }
  for (const m of matches) {
    appendRoomEntry(state.activeRoom, {
      id: `whois-local-${Date.now()}-${m.peerId}`,
      kind: 'whois',
      ts: Date.now(),
      whois: { ...m, alg: 'Ed25519', fullFingerprint: 'querying remote peer...', verified: false }
    })
  }
}

async function handleSlashCommand (raw) {
  const parts = raw.trim().split(/\s+/)
  const cmd = parts[0].toLowerCase()
  const arg = raw.trim().slice(cmd.length).trim()

  switch (cmd) {
    case '/claim': {
      const candidate = arg.split(/\s+/)[0] || ''
      if (candidate && !normalizeGitHubUsername(candidate.replace(/^@/, ''))) {
        pushSystemNotice(state.activeRoom, 'Usage: /claim <github_username> (alphanumeric and hyphens only).', true)
        return
      }
      openClaimModal(candidate)
      break
    }

    case '/unclaim': {
      if (!state.mesh.delegation) {
        pushSystemNotice(state.activeRoom, 'No active GitHub SSH handle claimed in this session.')
        return
      }
      const prev = state.mesh.delegation.ghUser
      await state.mesh.unclaimGitHubHandle()
      renderIdentity()
      pushSystemNotice(state.activeRoom, `Released @${prev}; reverted to ~${state.mesh.identity.nick}#${state.mesh.identity.fingerprint}.`)
      break
    }

    case '/notify': {
      await toggleNotifications(true)
      break
    }

    case '/dm':
    case '/msg': {
      const spaceIdx = arg.search(/\s/)
      if (spaceIdx === -1) {
        pushSystemNotice(state.activeRoom, 'Usage: /dm <@gh_user|~nick#xxxx> <message>', true)
        return
      }
      const targetQuery = arg.slice(0, spaceIdx).trim()
      const dmBody = arg.slice(spaceIdx + 1).trim()
      if (!targetQuery || !dmBody) {
        pushSystemNotice(state.activeRoom, 'Usage: /dm <@gh_user|~nick#xxxx> <message>', true)
        return
      }
      const res = await state.mesh.sendDirectMessage(state.activeRoom, targetQuery, dmBody)
      if (!res.targetHandle) {
        pushSystemNotice(state.activeRoom, `DM failed: no connected peer matched "${targetQuery}".`, true)
        return
      }
      appendRoomEntry(state.activeRoom, {
        id: res.envelope.id,
        kind: 'dm',
        ts: res.envelope.ts,
        nick: res.envelope.nick,
        fingerprint: res.envelope.fingerprint,
        ghUser: res.ghUser,
        targetHandle: res.targetHandle,
        body: dmBody,
        verified: true,
        isSelf: true,
        delivered: res.delivered
      })
      break
    }

    case '/nick': {
      const next = arg.replace(/\p{Cc}/gu, '').replace(/^[@~]+/, '').trim().slice(0, 24)
      if (!next) {
        pushSystemNotice(state.activeRoom, 'Usage: /nick <new_name>', true)
        return
      }
      const prev = state.mesh.identity.nick
      await state.mesh.updateNick(next)
      renderIdentity()
      pushSystemNotice(state.activeRoom, `Nickname changed from ~${prev} to ~${next}#${state.mesh.identity.fingerprint}.`)
      break
    }

    case '/join': {
      if (!arg) {
        pushSystemNotice(state.activeRoom, 'Usage: /join #channel', true)
        return
      }
      switchRoom(arg)
      break
    }

    case '/part':
    case '/leave': {
      if (state.mesh.joinedRooms.size <= 1) {
        pushSystemNotice(state.activeRoom, 'Cannot leave your only joined channel.', true)
        return
      }
      const leaving = state.activeRoom
      state.mesh.leaveRoom(leaving)
      cleanupRoomHistoryResources(leaving)
      state.messagesByRoom.delete(leaving)
      state.entryIdsByRoom.delete(leaving)
      state.loadedCacheRooms.delete(leaving)
      state.unreadByRoom.delete(leaving)
      const nextRoom = [...state.mesh.joinedRooms][0] || '#lobby'
      switchRoom(nextRoom)
      pushSystemNotice(nextRoom, `Left ${leaving}.`)
      break
    }

    case '/me': {
      if (!arg) {
        pushSystemNotice(state.activeRoom, 'Usage: /me <action>', true)
        return
      }
      const { envelope, ghUser, delivered } = await state.mesh.sendRoomMessage(state.activeRoom, arg, 'me')
      appendRoomEntry(state.activeRoom, {
        id: envelope.id,
        kind: 'me',
        ts: envelope.ts,
        nick: envelope.nick,
        fingerprint: envelope.fingerprint,
        ghUser,
        body: arg,
        verified: true,
        isSelf: true,
        delivered
      })
      break
    }

    case '/clear': {
      cleanupRoomHistoryResources(state.activeRoom)
      state.messagesByRoom.set(state.activeRoom, [])
      state.entryIdsByRoom.set(state.activeRoom, new Set())
      await state.mesh.clearCachedRoomHistory(state.activeRoom)
      renderActiveStream()
      pushSystemNotice(state.activeRoom, `Cleared local stream and IndexedDB gossip ring-buffer for ${state.activeRoom}.`)
      break
    }

    case '/whois': {
      await runWhois(arg)
      break
    }

    case '/gg': {
      const botCmd = arg || 'help'
      const botBody = `@gg-done ${botCmd}`
      const { envelope, ghUser, delivered } = await state.mesh.sendRoomMessage(
        state.activeRoom,
        botBody,
        'msg'
      )
      appendRoomEntry(state.activeRoom, {
        id: envelope.id,
        kind: 'msg',
        ts: envelope.ts,
        nick: envelope.nick,
        fingerprint: envelope.fingerprint,
        ghUser,
        body: botBody,
        verified: true,
        isSelf: true,
        delivered
      })
      break
    }

    case '/help': {
      pushSystemNotice(
        state.activeRoom,
        'Commands: /gg <cmd> (@gg-done bot) · /claim <github_username> · /unclaim · /dm <peer> <msg> · /notify · /nick <name> · /join <#room> · /part · /me <action> · /whois [peer] · /clear · Markdown ```code``` blocks and drag-and-drop P2P file transfers are supported.'
      )
      break
    }

    default: {
      pushSystemNotice(state.activeRoom, `Unknown command "${cmd}". Run /help for available commands.`, true)
      break
    }
  }
}

async function handleSendMessage () {
  const raw = els.composerInput.value
  const trimmed = raw.trim()
  if (!trimmed) return

  els.composerInput.value = ''
  resizeComposer()
  stopTypingSignal()

  if (trimmed.startsWith('/')) {
    await handleSlashCommand(trimmed)
    return
  }

  const { envelope, ghUser, delivered } = await state.mesh.sendRoomMessage(
    state.activeRoom,
    raw.replace(/\s+$/, ''),
    'msg'
  )
  appendRoomEntry(state.activeRoom, {
    id: envelope.id,
    kind: 'msg',
    ts: envelope.ts,
    nick: envelope.nick,
    fingerprint: envelope.fingerprint,
    ghUser,
    body: envelope.body,
    verified: true,
    isSelf: true,
    delivered
  })
}

async function handleFileUpload (file) {
  if (!file) return
  try {
    const res = await state.mesh.sendFileToRoom(state.activeRoom, file)
    if (res.deliveredPeers === 0) {
      pushSystemNotice(state.activeRoom, `File "${file.name}" queued locally (0 open SCTP peers in ${state.activeRoom}).`, true)
    }
  } catch (err) {
    pushSystemNotice(state.activeRoom, `File transfer error: ${err.message}`, true)
  }
}

function resizeComposer () {
  const input = els.composerInput
  if (!input) return
  if (!input.value) {
    input.style.height = ''
    input.style.overflowY = 'hidden'
    return
  }
  input.style.height = '0px'
  const minHeight = parseFloat(window.getComputedStyle(input).minHeight) || 38
  const nextHeight = Math.max(minHeight, Math.min(input.scrollHeight, 132))
  input.style.height = `${nextHeight}px`
  input.style.overflowY = input.scrollHeight > 132 ? 'auto' : 'hidden'
}

function triggerTypingSignal () {
  if (!state.mesh) return
  if (!state.typingActive) {
    state.typingActive = true
    state.mesh.sendTyping(state.activeRoom, true)
  }
  clearTimeout(state.typingIdleTimer)
  state.typingIdleTimer = setTimeout(() => {
    stopTypingSignal()
  }, 2400)
}

function stopTypingSignal () {
  clearTimeout(state.typingIdleTimer)
  if (state.typingActive && state.mesh) {
    state.typingActive = false
    state.mesh.sendTyping(state.activeRoom, false)
  }
}

function applyTheme (theme) {
  const resolved = theme === 'light' ? 'light' : 'dark'
  document.documentElement.dataset.theme = resolved
  els.themeToggleBtn.textContent = resolved === 'dark' ? 'Light' : 'Dark'
  try {
    localStorage.setItem(THEME_STORAGE_KEY, resolved)
  } catch {
    // Ignore
  }
}

function isInspectorOverlayViewport () {
  return window.innerWidth <= INSPECTOR_OVERLAY_MAX_WIDTH
}

function isSidebarDrawerViewport () {
  return window.innerWidth <= SIDEBAR_DRAWER_MAX_WIDTH
}

function syncDrawerBackdrop () {
  const sidebarOverlayOpen = isSidebarDrawerViewport() && els.sidebar.classList.contains('is-open')
  const inspectorOverlayOpen = isInspectorOverlayViewport() && els.app.dataset.inspector === 'open'
  els.sidebarBackdrop.hidden = !(sidebarOverlayOpen || inspectorOverlayOpen)
}

function setInspectorOpen (open) {
  if (open && isInspectorOverlayViewport()) {
    els.sidebar.classList.remove('is-open')
    els.mobileMenuBtn?.setAttribute('aria-expanded', 'false')
  }
  els.app.dataset.inspector = open ? 'open' : 'closed'
  els.inspectorToggleBtn.setAttribute('aria-expanded', String(open))
  syncDrawerBackdrop()
}

function openMobileSidebar () {
  if (isInspectorOverlayViewport() && els.app.dataset.inspector === 'open') {
    els.app.dataset.inspector = 'closed'
    els.inspectorToggleBtn.setAttribute('aria-expanded', 'false')
  }
  els.sidebar.classList.add('is-open')
  els.mobileMenuBtn?.setAttribute('aria-expanded', 'true')
  syncDrawerBackdrop()
}

function closeMobileSidebar () {
  els.sidebar.classList.remove('is-open')
  els.mobileMenuBtn?.setAttribute('aria-expanded', 'false')
  syncDrawerBackdrop()
}

function closeOverlayDrawers () {
  if (els.sidebar.classList.contains('is-open')) {
    els.sidebar.classList.remove('is-open')
    els.mobileMenuBtn?.setAttribute('aria-expanded', 'false')
  }
  if (isInspectorOverlayViewport() && els.app.dataset.inspector === 'open') {
    els.app.dataset.inspector = 'closed'
    els.inspectorToggleBtn.setAttribute('aria-expanded', 'false')
  }
  syncDrawerBackdrop()
}

function syncVisualViewport () {
  const vv = window.visualViewport
  const layoutHeight = window.innerHeight || document.documentElement.clientHeight || 0
  const height = vv ? Math.round(vv.height) : layoutHeight
  const offsetTop = vv ? Math.max(0, Math.round(vv.offsetTop)) : 0
  const keyboardOpen = Boolean(vv && layoutHeight > 0 && (layoutHeight - vv.height > 110))
  document.documentElement.dataset.keyboard = keyboardOpen ? 'open' : 'closed'

  if (!keyboardOpen && (window.scrollY !== 0 || window.scrollX !== 0)) {
    window.scrollTo(0, 0)
  }

  const heightChanged = height > 0 && height !== state.lastViewportHeight
  if (height > 0) {
    state.lastViewportHeight = height
    document.documentElement.style.setProperty('--app-height', `${height}px`)
  }
  document.documentElement.style.setProperty('--app-offset-top', `${keyboardOpen ? offsetTop : 0}px`)
  if (!isSidebarDrawerViewport() && els.sidebar.classList.contains('is-open')) {
    els.sidebar.classList.remove('is-open')
    els.mobileMenuBtn?.setAttribute('aria-expanded', 'false')
  }
  syncDrawerBackdrop()
  if (heightChanged && state.isStreamPinnedToBottom && els.messageStream) {
    els.messageStream.scrollTop = els.messageStream.scrollHeight
  }
}

function bindMeshEvents (mesh) {
  mesh.addEventListener('ws-state', ({ detail }) => {
    els.wsIndicator.dataset.state = detail.state
    els.wsLabel.textContent = detail.state === 'connected'
      ? 'NOSTR'
      : detail.state === 'connecting'
        ? 'SYNC'
        : 'OFFLINE'
    renderInspectorRelays()
  })

  mesh.addEventListener('relays-changed', () => {
    renderInspectorRelays()
  })

  mesh.addEventListener('identity-changed', () => {
    renderIdentity()
  })

  mesh.addEventListener('rooms-changed', () => {
    renderChannelList()
  })

  mesh.addEventListener('peers-changed', () => {
    renderChannelList()
    renderPeerList()
    renderInspectorPeers()
  })

  mesh.addEventListener('room-presence', ({ detail }) => {
    const verb = detail.action === 'join' ? 'joined' : 'left'
    const label = detail.peer.claim?.ghUser
      ? `@${detail.peer.claim.ghUser}`
      : `~${detail.peer.nick}#${detail.peer.fingerprint}`
    pushSystemNotice(detail.room, `${label} ${verb} ${detail.room}.`)
  })

  mesh.addEventListener('peer-nick', ({ detail }) => {
    pushSystemNotice(state.activeRoom, `~${detail.prevNick}#${detail.fingerprint} is now known as ~${detail.nextNick}#${detail.fingerprint}.`)
  })

  mesh.addEventListener('peer-claimed', ({ detail }) => {
    pushSystemNotice(
      state.activeRoom,
      `~${detail.nick}#${detail.fingerprint} verified GitHub SSH identity -> @${detail.ghUser} (${detail.sshKeyFingerprint}).`
    )
  })

  mesh.addEventListener('dtls-mitm-alert', ({ detail }) => {
    const room = detail.room && mesh.joinedRooms.has(detail.room) ? detail.room : state.activeRoom
    pushSystemNotice(
      room,
      `DTLS MITM WARNING for ${detail.handle}: ${detail.error}`,
      true
    )
  })

  mesh.addEventListener('signal-error', ({ detail }) => {
    if (detail.message) {
      pushSystemNotice(state.activeRoom, `Signaling: ${detail.message}`, true)
    }
  })

  mesh.addEventListener('chat-message', ({ detail }) => {
    const targetRoom = detail.room && mesh.joinedRooms.has(detail.room) ? detail.room : state.activeRoom
    const inserted = appendRoomEntry(targetRoom, {
      id: detail.id,
      kind: detail.kind,
      ts: detail.ts,
      nick: detail.nick,
      fingerprint: detail.fingerprint,
      ghUser: detail.ghUser || null,
      body: detail.body,
      verified: detail.verified,
      isSelf: false
    })
    if (inserted && isLocalMention(detail.body)) {
      const sender = formatHandle(detail.ghUser, detail.nick, detail.fingerprint)
      maybeNotifyBackgroundEvent({
        title: `${sender} mentioned you in ${targetRoom}`,
        body: detail.body,
        room: targetRoom
      })
    }
  })

  mesh.addEventListener('gossip-message', ({ detail }) => {
    const targetRoom = detail.room && mesh.joinedRooms.has(detail.room) ? detail.room : state.activeRoom
    insertRoomEntrySorted(targetRoom, {
      id: detail.id,
      kind: detail.kind,
      ts: detail.ts,
      nick: detail.nick,
      fingerprint: detail.fingerprint,
      ghUser: detail.ghUser || null,
      body: detail.body,
      verified: detail.verified,
      isSelf: Boolean(detail.isSelf),
      backfilled: true,
      fromCache: false
    })
  })

  mesh.addEventListener('direct-message', ({ detail }) => {
    const targetRoom = detail.room && mesh.joinedRooms.has(detail.room) ? detail.room : state.activeRoom
    const inserted = appendRoomEntry(targetRoom, {
      id: detail.id,
      kind: 'dm',
      ts: detail.ts,
      nick: detail.nick,
      fingerprint: detail.fingerprint,
      ghUser: detail.ghUser || null,
      body: detail.body,
      verified: detail.verified,
      isSelf: false
    })
    if (inserted) {
      const sender = formatHandle(detail.ghUser, detail.nick, detail.fingerprint)
      maybeNotifyBackgroundEvent({
        title: `Direct message from ${sender}`,
        body: detail.body,
        room: targetRoom
      })
    }
  })

  mesh.addEventListener('whois-result', ({ detail }) => {
    const targetRoom = detail.room && mesh.joinedRooms.has(detail.room) ? detail.room : state.activeRoom
    appendRoomEntry(targetRoom, {
      id: `whois-res-${Date.now()}-${detail.peerId}`,
      kind: 'whois',
      ts: Date.now(),
      whois: detail
    })
  })

  mesh.addEventListener('peer-typing', ({ detail }) => {
    const room = detail.room
    if (!state.typingByRoom.has(room)) {
      state.typingByRoom.set(room, new Map())
    }
    const map = state.typingByRoom.get(room)
    const existing = map.get(detail.peerId)
    if (existing) clearTimeout(existing.timer)

    if (detail.active) {
      const timer = setTimeout(() => {
        map.delete(detail.peerId)
        if (room === state.activeRoom) renderTypingBar()
      }, 3200)
      map.set(detail.peerId, {
        label: formatHandle(detail.ghUser, detail.nick, detail.fingerprint),
        timer
      })
    } else {
      map.delete(detail.peerId)
    }

    if (room === state.activeRoom) {
      renderTypingBar()
    }
  })

  mesh.addEventListener('file-progress', ({ detail }) => {
    const room = detail.room || state.activeRoom
    const history = ensureRoomHistory(room)
    let entry = history.find((item) => item.kind === 'file' && item.file.transferId === detail.transferId)

    if (!entry) {
      entry = {
        id: `file-${detail.transferId}`,
        kind: 'file',
        ts: Date.now(),
        nick: detail.nick,
        fingerprint: detail.fingerprint,
        ghUser: detail.ghUser || null,
        verified: detail.verified,
        isSelf: detail.direction === 'tx',
        file: {
          transferId: detail.transferId,
          direction: detail.direction,
          name: detail.name,
          size: detail.size,
          mime: 'application/octet-stream',
          transferred: detail.transferred,
          complete: false,
          objectUrl: null
        }
      }
      appendRoomEntry(room, entry)
    } else {
      entry.file.transferred = detail.transferred
      const cardRef = state.fileTransferCards.get(detail.transferId)
      if (cardRef && detail.size > 0) {
        const pct = Math.min(100, Math.round((detail.transferred / detail.size) * 100))
        cardRef.fill.style.width = `${pct}%`
        cardRef.status.textContent = `${detail.direction === 'tx' ? 'Sending' : 'Receiving'} ${pct}%`
      }
    }
  })

  mesh.addEventListener('file-complete', ({ detail }) => {
    const room = detail.room || state.activeRoom
    const objectUrl = URL.createObjectURL(detail.blob)
    state.activeObjectUrls.add(objectUrl)

    const history = ensureRoomHistory(room)
    let entry = history.find((item) => item.kind === 'file' && item.file.transferId === detail.transferId)
    if (!entry) {
      entry = {
        id: `file-${detail.transferId}`,
        kind: 'file',
        ts: detail.ts || Date.now(),
        nick: detail.nick,
        fingerprint: detail.fingerprint,
        ghUser: detail.ghUser || null,
        verified: detail.verified,
        isSelf: detail.direction === 'tx',
        file: {
          transferId: detail.transferId,
          direction: detail.direction,
          name: detail.name,
          size: detail.size,
          mime: detail.mime,
          sha256: detail.sha256 || null,
          transferred: detail.size,
          complete: true,
          objectUrl
        }
      }
      appendRoomEntry(room, entry)
    } else {
      if (entry.file.objectUrl && entry.file.objectUrl !== objectUrl) {
        state.activeObjectUrls.delete(entry.file.objectUrl)
        try { URL.revokeObjectURL(entry.file.objectUrl) } catch {}
      }
      entry.file.transferred = detail.size
      entry.file.mime = detail.mime
      entry.file.sha256 = detail.sha256 || null
      entry.file.complete = true
      entry.file.objectUrl = objectUrl
      entry.verified = detail.verified
      if (room === state.activeRoom) {
        renderActiveStream()
      }
    }
  })

  mesh.addEventListener('counters-updated', () => {
    renderCounters()
    renderInspectorPeers()
  })

  mesh.addEventListener('wire-event', ({ detail }) => {
    if (state.wireFilter === 'ALL' || detail.category === state.wireFilter) {
      els.wireLog.appendChild(buildWireRow(detail))
      if (els.wireLog.childElementCount > 250) {
        els.wireLog.firstElementChild?.remove()
      }
      els.wireLog.scrollTop = els.wireLog.scrollHeight
    }
  })
}

function bindDomEvents () {
  els.messageStream.addEventListener('scroll', () => {
    state.isStreamPinnedToBottom = isMessageStreamNearBottom()
  }, { passive: true })

  els.composerForm.addEventListener('submit', (event) => {
    event.preventDefault()
    handleSendMessage()
  })

  els.composerInput.addEventListener('input', () => {
    resizeComposer()
    if (els.composerInput.value.trim() && !els.composerInput.value.startsWith('/')) {
      triggerTypingSignal()
    } else {
      stopTypingSignal()
    }
  })

  els.composerInput.addEventListener('keydown', (event) => {
    if (event.key === 'Enter' && !event.shiftKey) {
      event.preventDefault()
      handleSendMessage()
    }
  })

  els.composerInput.addEventListener('focus', () => {
    setTimeout(syncVisualViewport, 80)
    setTimeout(syncVisualViewport, 260)
  })

  els.composerInput.addEventListener('blur', () => {
    setTimeout(() => {
      if (window.scrollY !== 0 || window.scrollX !== 0) {
        window.scrollTo(0, 0)
      }
      syncVisualViewport()
    }, 120)
  })

  els.joinChannelForm.addEventListener('submit', (event) => {
    event.preventDefault()
    const raw = els.joinChannelInput.value
    els.joinChannelInput.value = ''
    if (raw.trim()) {
      switchRoom(raw)
      closeMobileSidebar()
    }
  })

  els.attachFileBtn.addEventListener('click', () => {
    els.fileInput.click()
  })

  els.fileInput.addEventListener('change', () => {
    const file = els.fileInput.files?.[0]
    els.fileInput.value = ''
    if (file) handleFileUpload(file)
  })

  let dragDepth = 0
  els.dropZone.addEventListener('dragenter', (event) => {
    event.preventDefault()
    dragDepth += 1
    els.dropOverlay.hidden = false
  })

  els.dropZone.addEventListener('dragover', (event) => {
    event.preventDefault()
  })

  els.dropZone.addEventListener('dragleave', () => {
    dragDepth = Math.max(0, dragDepth - 1)
    if (dragDepth === 0) {
      els.dropOverlay.hidden = true
    }
  })

  els.dropZone.addEventListener('drop', (event) => {
    event.preventDefault()
    dragDepth = 0
    els.dropOverlay.hidden = true
    const file = event.dataTransfer?.files?.[0]
    if (file) handleFileUpload(file)
  })

  els.notifyToggleBtn.addEventListener('click', () => {
    toggleNotifications(true)
  })

  els.pwaInstallBtn.addEventListener('click', async () => {
    if (state.deferredInstallPrompt) {
      const promptEvent = state.deferredInstallPrompt
      await promptEvent.prompt()
      try {
        const choice = await promptEvent.userChoice
        if (choice && choice.outcome === 'accepted') {
          state.isStandalone = true
          state.deferredInstallPrompt = null
          updatePwaInstallUi()
        }
      } catch {
        // Ignore userChoice error
      }
      return
    }
    if (state.isIosDevice) {
      els.iosInstallModal.hidden = false
    }
  })

  els.iosInstallClose.addEventListener('click', () => {
    els.iosInstallModal.hidden = true
  })

  els.iosInstallDone.addEventListener('click', () => {
    els.iosInstallModal.hidden = true
  })

  els.iosInstallModal.addEventListener('click', (event) => {
    if (event.target === els.iosInstallModal) {
      els.iosInstallModal.hidden = true
    }
  })

  els.addRelayForm.addEventListener('submit', (event) => {
    event.preventDefault()
    const raw = els.addRelayInput.value.trim()
    if (!raw) return
    try {
      const added = state.mesh.addCustomRelay(raw)
      els.addRelayInput.value = ''
      renderInspectorRelays()
      if (added) {
        pushSystemNotice(state.activeRoom, `Added Nostr signaling relay ${added}.`)
      }
    } catch (err) {
      pushSystemNotice(state.activeRoom, `Relay error: ${err.message}`, true)
    }
  })

  els.themeToggleBtn.addEventListener('click', () => {
    const current = document.documentElement.dataset.theme || 'dark'
    applyTheme(current === 'dark' ? 'light' : 'dark')
  })

  els.inspectorToggleBtn.addEventListener('click', () => {
    const isOpen = els.app.dataset.inspector === 'open'
    setInspectorOpen(!isOpen)
  })

  els.closeInspectorBtn.addEventListener('click', () => {
    setInspectorOpen(false)
  })

  els.clearWireBtn.addEventListener('click', () => {
    state.mesh.wireLog.length = 0
    renderWireLog()
  })

  els.wireFilters.addEventListener('click', (event) => {
    const btn = event.target.closest('button[data-filter]')
    if (!btn) return
    state.wireFilter = btn.dataset.filter
    for (const tab of els.wireFilters.querySelectorAll('.filter-tab')) {
      const active = tab === btn
      tab.classList.toggle('is-active', active)
      tab.setAttribute('aria-selected', String(active))
    }
    renderWireLog()
  })

  els.copyInviteBtn.addEventListener('click', async () => {
    const baseUrl = window.location.href.split('#')[0]
    const shareUrl = `${baseUrl}${state.activeRoom}`
    try {
      await navigator.clipboard.writeText(shareUrl)
      els.copyInviteBtn.textContent = 'Copied link'
      setTimeout(() => { els.copyInviteBtn.textContent = 'Copy channel link' }, 1600)
    } catch {
      pushSystemNotice(state.activeRoom, `Share this URL to connect a peer: ${shareUrl}`)
    }
  })

  els.mobileMenuBtn.addEventListener('click', () => {
    if (els.sidebar.classList.contains('is-open')) {
      closeMobileSidebar()
    } else {
      openMobileSidebar()
    }
  })

  els.sidebarBackdrop.addEventListener('click', () => {
    closeOverlayDrawers()
  })

  els.claimOpenBtn.addEventListener('click', () => {
    closeMobileSidebar()
    openClaimModal()
  })

  els.identityEditBtn.addEventListener('click', () => {
    closeMobileSidebar()
    renderIdentity()
    els.identityModal.hidden = false
    els.nickInput.focus()
  })

  els.identityModalClose.addEventListener('click', () => {
    els.identityModal.hidden = true
  })

  els.identityModal.addEventListener('click', (event) => {
    if (event.target === els.identityModal) {
      els.identityModal.hidden = true
    }
  })

  els.unclaimBtn.addEventListener('click', async () => {
    const prev = state.mesh.delegation?.ghUser
    await state.mesh.unclaimGitHubHandle()
    renderIdentity()
    if (prev) {
      pushSystemNotice(state.activeRoom, `Released @${prev}; reverted to ~${state.mesh.identity.nick}#${state.mesh.identity.fingerprint}.`)
    }
  })

  els.nickForm.addEventListener('submit', async (event) => {
    event.preventDefault()
    const next = els.nickInput.value.replace(/\p{Cc}/gu, '').replace(/^[@~]+/, '').trim().slice(0, 24)
    if (!next) return
    await state.mesh.updateNick(next)
    renderIdentity()
    els.identityModal.hidden = true
    pushSystemNotice(state.activeRoom, `Nickname updated to ~${next}#${state.mesh.identity.fingerprint}.`)
  })

  els.copyFpBtn.addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(state.mesh.identity.fullFingerprint)
      els.copyFpBtn.textContent = 'Copied'
      setTimeout(() => { els.copyFpBtn.textContent = 'Copy Fingerprint' }, 1400)
    } catch {
      els.copyFpBtn.textContent = 'Failed'
    }
  })

  els.rotateKeyBtn.addEventListener('click', async () => {
    const rotated = await rotateIdentity(state.mesh.identity.nick)
    await state.mesh.replaceIdentity(rotated)
    renderIdentity()
    els.identityModal.hidden = true
    pushSystemNotice(state.activeRoom, `Rotated ephemeral ${rotated.alg} keypair -> ~${rotated.nick}#${rotated.fingerprint}.`)
  })

  // Claim Modal Handlers
  els.claimModalClose.addEventListener('click', () => {
    els.claimModal.hidden = true
  })

  els.claimCancelBtn.addEventListener('click', () => {
    els.claimModal.hidden = true
  })

  els.claimModal.addEventListener('click', (event) => {
    if (event.target === els.claimModal) {
      els.claimModal.hidden = true
    }
  })

  els.claimGhInput.addEventListener('input', () => {
    updateClaimCommand(els.claimGhInput.value)
  })

  els.claimRefreshBtn.addEventListener('click', () => {
    state.pendingClaim.exp = 0
    updateClaimCommand(els.claimGhInput.value)
  })

  els.claimKeypathGroup.addEventListener('click', (event) => {
    const btn = event.target.closest('button[data-keypath]')
    if (!btn) return
    state.claimKeyPath = btn.dataset.keypath
    for (const item of els.claimKeypathGroup.querySelectorAll('.seg-btn')) {
      item.classList.toggle('is-active', item === btn)
    }
    updateClaimCommand(els.claimGhInput.value)
  })

  els.claimCopyCmdBtn.addEventListener('click', async () => {
    if (!state.pendingClaim.command) return
    try {
      await navigator.clipboard.writeText(state.pendingClaim.command)
      els.claimCopyCmdBtn.textContent = 'Copied'
      setTimeout(() => { els.claimCopyCmdBtn.textContent = 'Copy Command' }, 1400)
    } catch {
      els.claimCopyCmdBtn.textContent = 'Failed'
    }
  })

  els.claimVerifyForm.addEventListener('submit', async (event) => {
    event.preventDefault()
    if (!state.pendingClaim.ghUser || !state.pendingClaim.challenge) {
      els.claimStatus.className = 'claim-status mono is-error'
      els.claimStatus.textContent = 'Enter a valid GitHub username first.'
      return
    }
    const sshsig = els.claimSigInput.value.trim()
    if (!sshsig) {
      els.claimStatus.className = 'claim-status mono is-error'
      els.claimStatus.textContent = 'Paste the OpenSSH -----BEGIN SSH SIGNATURE----- block.'
      return
    }

    els.claimSubmitBtn.disabled = true
    els.claimStatus.className = 'claim-status mono'
    els.claimStatus.textContent = `Fetching GitHub /keys + /ssh_signing_keys for @${state.pendingClaim.ghUser} and verifying SSHSIG...`

    try {
      const delegation = await state.mesh.claimGitHubHandle({
        ghUser: state.pendingClaim.ghUser,
        challenge: state.pendingClaim.challenge,
        sshsig
      })
      els.claimStatus.className = 'claim-status mono is-ok'
      els.claimStatus.textContent = `Verified @${delegation.ghUser} (${delegation.sshKeyFingerprint})`
      renderIdentity()
      pushSystemNotice(
        state.activeRoom,
        `Verified GitHub SSH identity -> @${delegation.ghUser} (${delegation.sshKeyFingerprint}). Broadcasted to connected peers.`
      )
      setTimeout(() => {
        els.claimModal.hidden = true
      }, 450)
    } catch (err) {
      els.claimStatus.className = 'claim-status mono is-error'
      els.claimStatus.textContent = err.message
    } finally {
      els.claimSubmitBtn.disabled = false
    }
  })

  document.addEventListener('visibilitychange', () => {
    if (!document.hidden) {
      clearAppAttentionBadge()
    }
  })

  window.addEventListener('focus', () => {
    clearAppAttentionBadge()
  })

  window.addEventListener('beforeinstallprompt', (event) => {
    event.preventDefault()
    state.deferredInstallPrompt = event
    updatePwaInstallUi()
  })

  window.addEventListener('appinstalled', () => {
    state.isStandalone = true
    state.deferredInstallPrompt = null
    updatePwaInstallUi()
  })

  window.addEventListener('keydown', (event) => {
    if (event.key === 'Escape') {
      let closedModal = false
      if (!els.identityModal.hidden) {
        els.identityModal.hidden = true
        closedModal = true
      }
      if (!els.claimModal.hidden) {
        els.claimModal.hidden = true
        closedModal = true
      }
      if (!els.iosInstallModal.hidden) {
        els.iosInstallModal.hidden = true
        closedModal = true
      }
      if (!closedModal) {
        closeOverlayDrawers()
      }
    }
  })

  window.addEventListener('resize', syncVisualViewport)
  if (window.visualViewport) {
    window.visualViewport.addEventListener('resize', syncVisualViewport)
    window.visualViewport.addEventListener('scroll', syncVisualViewport)
  }

  window.addEventListener('pagehide', () => {
    for (const url of state.activeObjectUrls) {
      try { URL.revokeObjectURL(url) } catch {}
    }
    state.activeObjectUrls.clear()
    state.fileTransferCards.clear()
  })
}

function initPwaAndNotifications () {
  state.isStandalone = Boolean(
    window.matchMedia?.('(display-mode: standalone)').matches ||
    window.navigator?.standalone === true
  )
  const ua = (window.navigator?.userAgent || '').toLowerCase()
  state.isIosDevice = /iphone|ipad|ipod/.test(ua)
  updatePwaInstallUi()

  try {
    const savedNotify = localStorage.getItem(NOTIFY_STORAGE_KEY)
    if (savedNotify === 'on') {
      state.notifyEnabled = true
    }
  } catch {
    // Ignore
  }
  renderNotifyButton()

  if ('serviceWorker' in navigator) {
    navigator.serviceWorker.register('./sw.js').catch(() => {})
  }
}

async function init () {
  const savedTheme = (() => {
    try { return localStorage.getItem(THEME_STORAGE_KEY) } catch { return null }
  })()
  applyTheme(savedTheme || 'dark')
  syncVisualViewport()
  setInspectorOpen(window.innerWidth > INSPECTOR_OVERLAY_MAX_WIDTH)
  initPwaAndNotifications()

  const identity = await loadOrCreateIdentity()
  const mesh = new PeerMesh(identity)
  state.mesh = mesh

  bindDomEvents()
  bindMeshEvents(mesh)
  renderIdentity()
  renderInspectorRelays()

  const initialRoom = normalizeRoomInput(window.location.hash) || '#lobby'
  await Promise.race([
    mesh.refreshIceServers({ reason: 'boot' }).catch(() => {}),
    new Promise((resolve) => setTimeout(resolve, 1500))
  ])
  mesh.connect()
  switchRoom(initialRoom)
}

init()
