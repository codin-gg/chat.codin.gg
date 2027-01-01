import {
  ALLOWED_REACTION_EMOJIS,
  PeerMesh,
  SAFE_INLINE_MIMES,
  buildDmRoomId,
  exportEncryptedIdentityBackup,
  importEncryptedIdentityBackup,
  isDmRoom,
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
const DM_THREADS_STORAGE_KEY = 'chat.codin.gg:dm-threads:v1'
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
  dmSection: document.getElementById('dm-section'),
  dmCount: document.getElementById('dm-count'),
  dmList: document.getElementById('dm-list'),
  peerCountBadge: document.getElementById('peer-count-badge'),
  peerList: document.getElementById('peer-list'),
  peerEmpty: document.getElementById('peer-empty'),
  copyInviteBtn: document.getElementById('copy-invite-btn'),
  activeChannelTitle: document.getElementById('active-channel-title'),
  activeChannelMeta: document.getElementById('active-channel-meta'),
  channelInviteBtn: document.getElementById('channel-invite-btn'),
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
  replyBar: document.getElementById('reply-bar'),
  replyBarAuthor: document.getElementById('reply-bar-author'),
  replyBarPreview: document.getElementById('reply-bar-preview'),
  replyCancelBtn: document.getElementById('reply-cancel-btn'),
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
  iceRelayStatus: document.getElementById('ice-relay-status'),
  iceRelayToggleBtn: document.getElementById('ice-relay-toggle-btn'),
  backupPassphraseInput: document.getElementById('backup-passphrase-input'),
  exportBackupBtn: document.getElementById('export-backup-btn'),
  importBackupBtn: document.getElementById('import-backup-btn'),
  importBackupFile: document.getElementById('import-backup-file'),
  backupStatus: document.getElementById('backup-status'),
  blockedPeersField: document.getElementById('blocked-peers-field'),
  blockedPeersList: document.getElementById('blocked-peers-list'),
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
  iosInstallDone: document.getElementById('ios-install-done'),
  inviteModal: document.getElementById('invite-modal'),
  inviteModalClose: document.getElementById('invite-modal-close'),
  inviteForm: document.getElementById('invite-form'),
  inviteInput: document.getElementById('invite-input'),
  invitePeerSuggestions: document.getElementById('invite-peer-suggestions'),
  inviteStatus: document.getElementById('invite-status')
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
  /** @type {Map<string, { dmRoom: string, fingerprint: string, peerHandle: string, peerId: string, updatedAt: number }>} */
  dmThreads: new Map(),
  /** @type {Map<string, Map<string, Map<string, { handle: string, isSelf: boolean }>>>} */
  reactionsByMsgId: new Map(),
  /** @type {Map<string, number>} */
  ackCountByMsgId: new Map(),
  /** @type {{ id: string, author: string, body: string } | null} */
  replyTarget: null,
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
  if (isDmRoom(trimmed)) return trimmed
  const room = trimmed.startsWith('#') ? trimmed : `#${trimmed}`
  if (!/^#[a-z0-9][a-z0-9._-]{0,39}$/.test(room)) return null
  return room
}

function loadSavedDmThreads () {
  try {
    const raw = localStorage.getItem(DM_THREADS_STORAGE_KEY)
    if (!raw) return
    const list = JSON.parse(raw)
    if (!Array.isArray(list)) return
    for (const item of list) {
      if (item && isDmRoom(item.dmRoom) && typeof item.peerHandle === 'string') {
        state.dmThreads.set(item.dmRoom, {
          dmRoom: item.dmRoom,
          fingerprint: String(item.fingerprint || '').toLowerCase(),
          peerHandle: item.peerHandle,
          peerId: item.peerId || '',
          updatedAt: Number(item.updatedAt) || Date.now()
        })
      }
    }
  } catch {
    // Ignore storage errors
  }
}

function persistDmThreads () {
  try {
    const list = [...state.dmThreads.values()]
      .sort((a, b) => (b.updatedAt || 0) - (a.updatedAt || 0))
      .slice(0, 64)
    localStorage.setItem(DM_THREADS_STORAGE_KEY, JSON.stringify(list))
  } catch {
    // Ignore storage errors
  }
}

function ensureDmThread ({ dmRoom, fingerprint = '', peerHandle = '', peerId = '', bump = false }) {
  if (!isDmRoom(dmRoom)) return null
  const existing = state.dmThreads.get(dmRoom)
  const cleanFp = String(fingerprint || existing?.fingerprint || '').toLowerCase()
  const resolvedHandle = peerHandle || existing?.peerHandle || (cleanFp ? `~peer#${cleanFp}` : dmRoom)
  const next = {
    dmRoom,
    fingerprint: cleanFp,
    peerHandle: resolvedHandle,
    peerId: peerId || existing?.peerId || '',
    updatedAt: bump || !existing ? Date.now() : (existing.updatedAt || Date.now())
  }
  state.dmThreads.set(dmRoom, next)
  persistDmThreads()
  return next
}

function setReplyTarget (entry) {
  if (!entry || !entry.id) return
  const author = formatHandle(entry.ghUser, entry.nick, entry.fingerprint)
  const cleanBody = String(entry.body || '').replace(/\s+/g, ' ').trim().slice(0, 140)
  state.replyTarget = {
    id: entry.id,
    author,
    body: cleanBody
  }
  if (els.replyBar) {
    els.replyBarAuthor.textContent = author
    els.replyBarPreview.textContent = cleanBody
    els.replyBar.hidden = false
  }
  els.composerInput?.focus()
}

function clearReplyTarget () {
  state.replyTarget = null
  if (els.replyBar) {
    els.replyBar.hidden = true
    els.replyBarAuthor.textContent = ''
    els.replyBarPreview.textContent = ''
  }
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
    renderDmList()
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
  } else if (!entry.isSelf && (entry.kind === 'msg' || entry.kind === 'me' || entry.kind === 'dm')) {
    const prev = state.unreadByRoom.get(room) || 0
    state.unreadByRoom.set(room, prev + 1)
    renderChannelList()
    renderDmList()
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

function recordReaction ({ targetId, emoji, actorKey, handle, isSelf = false }) {
  if (!targetId || !ALLOWED_REACTION_EMOJIS.includes(emoji) || !actorKey) return false
  let byEmoji = state.reactionsByMsgId.get(targetId)
  if (!byEmoji) {
    byEmoji = new Map()
    state.reactionsByMsgId.set(targetId, byEmoji)
  }
  let actors = byEmoji.get(emoji)
  if (!actors) {
    actors = new Map()
    byEmoji.set(emoji, actors)
  }
  const prev = actors.get(actorKey)
  actors.set(actorKey, {
    handle: handle || prev?.handle || 'peer',
    isSelf: Boolean(isSelf || prev?.isSelf)
  })
  return !prev
}

function renderReactionsIntoContainer (container, msgId, room) {
  container.replaceChildren()
  const byEmoji = state.reactionsByMsgId.get(msgId)
  if (!byEmoji || byEmoji.size === 0) {
    container.hidden = true
    return
  }
  container.hidden = false
  for (const [emoji, actors] of byEmoji.entries()) {
    if (actors.size === 0) continue
    const btn = document.createElement('button')
    btn.type = 'button'
    const hasSelf = [...actors.values()].some((a) => a.isSelf)
    btn.className = `reaction-btn mono${hasSelf ? ' is-self' : ''}`
    const handles = [...actors.values()].map((a) => a.handle).join(', ')
    btn.title = handles
    btn.textContent = `${emoji} ${actors.size}`
    btn.addEventListener('click', () => {
      triggerMessageReaction(room, msgId, emoji)
    })
    container.appendChild(btn)
  }
}

function updateMessageReactionsDom (msgId, room) {
  if (!els.messageStream || room !== state.activeRoom) return
  for (const row of els.messageStream.querySelectorAll('article.msg-row[data-msg-id]')) {
    if (row.dataset.msgId === msgId) {
      const box = row.querySelector('.msg-reactions')
      if (box) {
        renderReactionsIntoContainer(box, msgId, room)
      }
    }
  }
}

function formatDeliveryLabel (delivered, ackCount) {
  if (ackCount > 0) {
    return `· ✓ ${ackCount}`
  }
  if (typeof delivered === 'number') {
    return delivered === 0
      ? '· saved locally'
      : `· sent (${delivered})`
  }
  return ''
}

function updateMessageAckDom (msgId, ackCount) {
  if (!els.messageStream) return
  for (const row of els.messageStream.querySelectorAll('article.msg-row[data-msg-id]')) {
    if (row.dataset.msgId === msgId) {
      let del = row.querySelector('.msg-delivery')
      if (!del) {
        const header = row.querySelector('.msg-header')
        if (header) {
          del = document.createElement('span')
          del.className = 'msg-delivery mono'
          header.appendChild(del)
        }
      }
      if (del) {
        del.textContent = formatDeliveryLabel(1, ackCount)
        del.classList.add('is-acked')
      }
    }
  }
}

async function triggerMessageReaction (room, targetId, emoji) {
  if (!state.mesh || !targetId) return
  try {
    await state.mesh.sendReaction(room, targetId, emoji)
    const localKey = state.mesh.identity.pubkey || state.mesh.identity.fingerprint
    recordReaction({
      targetId,
      emoji,
      actorKey: localKey,
      handle: state.mesh.getLocalDisplayHandle(),
      isSelf: true
    })
    updateMessageReactionsDom(targetId, room)
  } catch (err) {
    pushSystemNotice(state.activeRoom, `Reaction failed: ${err.message}`, true)
  }
}

function buildHelpGuideNode () {
  const wrap = document.createElement('div')
  wrap.className = 'help-guide'

  const intro = document.createElement('p')
  intro.className = 'help-intro'
  intro.textContent = 'Quick guide — messages and files go directly peer-to-peer between participants with no central chat database.'
  wrap.appendChild(intro)

  const sections = [
    {
      title: '01. Everyday Chat & Direct Messages',
      items: [
        ['Click a person', 'Select anyone under Direct Peers to open a private 1-on-1 chat in Direct Messages.'],
        ['Reply & React', 'Hover or tap any message to quote-reply or add an emoji reaction.'],
        ['Share Files', 'Click File (or drag & drop) to send photos or files directly. Recipients choose Accept or Decline first.'],
        ['/nick <name>', 'Change your display name (or click the User button in the top-left).'],
        ['/join #topic', 'Switch to or create a public channel. Use /leave to exit a channel.']
      ]
    },
    {
      title: '02. Private Group Channels (No Passwords)',
      items: [
        ['/channel @u1 @u2', 'Create a private invite-only group room on the fly. Uninvited users are ignored automatically.'],
        ['/invite @u3', 'Add more people to your private group anytime (or click + Invite in the top bar).']
      ]
    },
    {
      title: '03. Identity, Privacy & Safety',
      items: [
        ['User button', 'Export/restore an encrypted identity backup file, hide your IP via TURN, or unblock users.'],
        ['/claim <github>', 'Link your verified @github username using your local SSH key (/unclaim to remove).'],
        ['/privacy', 'Toggle Hide IP (TURN relay-only mode) so peers never see your direct network address.'],
        ['/block <user>', 'Mute and disconnect a user locally (/unblock <user> or /blocked to manage).'],
        ['/notify · /clear', 'Toggle background mention/DM alerts (/notify) or clear local chat history (/clear).'],
        ['/whois · /gg help', 'Inspect connection & key details (/whois [user]) or ask the @gg-done helper bot (/gg help).']
      ]
    }
  ]

  for (const sec of sections) {
    const block = document.createElement('div')
    block.className = 'help-section'

    const heading = document.createElement('h3')
    heading.className = 'help-heading'
    heading.textContent = sec.title
    block.appendChild(heading)

    const dl = document.createElement('dl')
    dl.className = 'help-list'
    for (const [cmdLabel, desc] of sec.items) {
      const row = document.createElement('div')
      row.className = 'help-row'
      const dt = document.createElement('dt')
      dt.className = 'help-cmd mono'
      dt.textContent = cmdLabel
      const dd = document.createElement('dd')
      dd.className = 'help-desc'
      dd.textContent = desc
      row.append(dt, dd)
      dl.appendChild(row)
    }
    block.appendChild(dl)
    wrap.appendChild(block)
  }

  return wrap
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
  if (entry.file.declined) {
    status.textContent = entry.file.declineReason || 'Transfer declined'
  } else if (entry.file.awaitingConsent) {
    const shaHint = entry.file.sha256 ? ` · sha256:${entry.file.sha256.slice(0, 10)}` : ''
    status.textContent = `Incoming file${shaHint} — accept to receive`
  } else if (entry.file.complete) {
    const shaSuffix = entry.file.sha256 ? ` · sha256:${entry.file.sha256.slice(0, 10)}` : ''
    status.textContent = entry.file.direction === 'tx'
      ? `Sent P2P${shaSuffix}`
      : `Received P2P${shaSuffix}`
  } else if (entry.file.awaitingAccept) {
    status.textContent = 'Waiting for recipient to accept…'
  } else {
    status.textContent = `${entry.file.direction === 'tx' ? 'Sending' : 'Receiving'} ${pct}%`
  }
  foot.appendChild(status)

  if (entry.file.awaitingConsent && !entry.file.declined && !entry.file.complete) {
    const actions = document.createElement('div')
    actions.className = 'file-offer-actions'

    const acceptBtn = document.createElement('button')
    acceptBtn.type = 'button'
    acceptBtn.className = 'btn-primary btn-sm'
    acceptBtn.textContent = 'Accept'
    acceptBtn.addEventListener('click', async () => {
      acceptBtn.disabled = true
      declineBtn.disabled = true
      const ok = await state.mesh.acceptFileTransfer(entry.file.transferId)
      if (ok) {
        entry.file.awaitingConsent = false
        actions.remove()
        status.textContent = 'Accepted · starting P2P transfer…'
      } else {
        entry.file.awaitingConsent = false
        entry.file.declined = true
        entry.file.declineReason = 'Sender disconnected before transfer started'
        actions.remove()
        status.textContent = entry.file.declineReason
      }
    })

    const declineBtn = document.createElement('button')
    declineBtn.type = 'button'
    declineBtn.className = 'btn-ghost btn-sm'
    declineBtn.textContent = 'Decline'
    declineBtn.addEventListener('click', async () => {
      acceptBtn.disabled = true
      declineBtn.disabled = true
      await state.mesh.declineFileTransfer(entry.file.transferId)
      entry.file.awaitingConsent = false
      entry.file.declined = true
      entry.file.declineReason = 'Declined'
      actions.remove()
      status.textContent = 'Declined'
    })

    actions.append(acceptBtn, declineBtn)
    foot.appendChild(actions)
  } else if (entry.file.complete && entry.file.objectUrl) {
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
  if (entry.id) {
    row.dataset.msgId = entry.id
  }
  if (entry.kind === 'me') row.classList.add('is-action')
  if (entry.kind === 'dm') row.classList.add('is-dm')
  if (entry.kind === 'system' || entry.kind === 'whois' || entry.kind === 'help') row.classList.add('is-system')
  if (entry.kind === 'alert') row.classList.add('is-alert')

  const timeEl = document.createElement('time')
  timeEl.className = 'msg-time mono'
  timeEl.textContent = formatTime(entry.ts)

  const contentEl = document.createElement('div')
  contentEl.className = 'msg-content'

  const isInteractiveMsg = entry.kind === 'msg' || entry.kind === 'me' || entry.kind === 'dm'

  if (entry.kind === 'msg' || entry.kind === 'dm' || entry.kind === 'file') {
    const header = document.createElement('div')
    header.className = 'msg-header'

    if (entry.kind === 'dm' && !isDmRoom(state.activeRoom)) {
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

    const ackCount = entry.id ? (state.ackCountByMsgId.get(entry.id) || entry.ackCount || 0) : 0
    if (entry.backfilled) {
      const syncEl = document.createElement('span')
      syncEl.className = 'gossip-badge mono'
      syncEl.textContent = entry.fromCache ? '· cached' : '· synced'
      header.appendChild(syncEl)
      if (entry.isSelf && ackCount > 0) {
        const del = document.createElement('span')
        del.className = 'msg-delivery mono is-acked'
        del.textContent = formatDeliveryLabel(1, ackCount)
        header.appendChild(del)
      }
    } else if (entry.isSelf && (typeof entry.delivered === 'number' || ackCount > 0)) {
      const del = document.createElement('span')
      del.className = `msg-delivery mono${ackCount > 0 ? ' is-acked' : ''}`
      del.textContent = formatDeliveryLabel(entry.delivered, ackCount)
      header.appendChild(del)
    }

    contentEl.appendChild(header)
  }

  const replyMeta = entry.meta?.replyTo
  if (isInteractiveMsg && replyMeta && typeof replyMeta.id === 'string') {
    const replyQuote = document.createElement('button')
    replyQuote.type = 'button'
    replyQuote.className = 'msg-reply-quote'
    const rPrefix = document.createElement('span')
    rPrefix.className = 'msg-reply-author mono'
    rPrefix.textContent = `↪ ${replyMeta.author || 'message'}`
    const rSnippet = document.createElement('span')
    rSnippet.className = 'msg-reply-snippet'
    rSnippet.textContent = replyMeta.body || ''
    replyQuote.append(rPrefix, rSnippet)
    replyQuote.addEventListener('click', () => {
      for (const targetRow of els.messageStream.querySelectorAll('article.msg-row[data-msg-id]')) {
        if (targetRow.dataset.msgId === replyMeta.id) {
          targetRow.scrollIntoView({ behavior: 'smooth', block: 'center' })
          targetRow.classList.add('is-highlighted')
          setTimeout(() => targetRow.classList.remove('is-highlighted'), 1200)
          break
        }
      }
    })
    contentEl.appendChild(replyQuote)
  }

  if (entry.kind === 'file') {
    contentEl.appendChild(buildFileCard(entry))
  } else if (entry.kind === 'whois') {
    const title = document.createElement('div')
    title.className = 'msg-body mono'
    title.textContent = `WHOIS ${formatHandle(entry.whois.ghUser, entry.whois.nick, entry.whois.fingerprint)}`
    contentEl.append(title, buildWhoisTable(entry.whois))
  } else if (entry.kind === 'help') {
    contentEl.appendChild(buildHelpGuideNode())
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

  if (isInteractiveMsg && entry.id) {
    const reactionsBox = document.createElement('div')
    reactionsBox.className = 'msg-reactions'
    renderReactionsIntoContainer(reactionsBox, entry.id, state.activeRoom)
    contentEl.appendChild(reactionsBox)

    const actionsBar = document.createElement('div')
    actionsBar.className = 'msg-actions'

    const replyBtn = document.createElement('button')
    replyBtn.type = 'button'
    replyBtn.className = 'msg-action-btn mono'
    replyBtn.textContent = 'Reply'
    replyBtn.addEventListener('click', () => {
      setReplyTarget(entry)
    })
    actionsBar.appendChild(replyBtn)

    for (const emoji of ALLOWED_REACTION_EMOJIS) {
      const emojiBtn = document.createElement('button')
      emojiBtn.type = 'button'
      emojiBtn.className = 'msg-action-btn msg-emoji-btn'
      emojiBtn.textContent = emoji
      emojiBtn.setAttribute('aria-label', `React ${emoji}`)
      emojiBtn.addEventListener('click', () => {
        triggerMessageReaction(state.activeRoom, entry.id, emoji)
      })
      actionsBar.appendChild(emojiBtn)
    }

    row.appendChild(actionsBar)
  }

  row.insertBefore(contentEl, row.firstChild)
  row.insertBefore(timeEl, contentEl)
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
    if (isDmRoom(item.room)) continue
    byRoom.set(item.room, {
      room: item.room,
      count: item.count,
      joined: mesh.joinedRooms.has(item.room)
    })
  }
  for (const joined of mesh.joinedRooms) {
    if (isDmRoom(joined)) continue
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
    const isPriv = mesh.isPrivateRoom(item.room)
    btn.className = `channel-item-btn mono${item.room === state.activeRoom ? ' is-active' : ''}${isPriv ? ' is-private' : ''}`

    const nameSpan = document.createElement('span')
    nameSpan.className = 'channel-name'
    const privInfo = isPriv ? mesh.getPrivateRoomInfo(item.room) : null
    if (isPriv && privInfo?.memberHandles?.length) {
      const others = privInfo.memberHandles.filter((h) => h !== mesh.getLocalDisplayHandle())
      nameSpan.textContent = others.length > 0
        ? `${item.room} · ${others.join(', ')}`
        : `${item.room} · private`
      btn.title = `Private channel (${privInfo.memberHandles.join(', ')})`
    } else {
      nameSpan.textContent = item.room
    }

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
    countEl.textContent = isPriv ? `priv · ${item.count}` : String(item.count)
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

function renderDmList () {
  if (!els.dmSection || !els.dmList || !state.mesh) return
  const threads = [...state.dmThreads.values()].sort((a, b) => (b.updatedAt || 0) - (a.updatedAt || 0))
  if (threads.length === 0) {
    els.dmSection.hidden = true
    els.dmCount.textContent = '0'
    els.dmList.replaceChildren()
    return
  }

  els.dmSection.hidden = false
  els.dmCount.textContent = String(threads.length)
  els.dmList.replaceChildren()

  const liveSnapshots = state.mesh.getAllPeerSnapshots()

  for (const thread of threads) {
    const livePeer = liveSnapshots.find((p) =>
      (thread.fingerprint && p.fingerprint.toLowerCase() === thread.fingerprint) ||
      (thread.peerId && p.peerId === thread.peerId)
    )
    if (livePeer && livePeer.displayHandle !== thread.peerHandle) {
      thread.peerHandle = livePeer.displayHandle
    }
    const isOnline = Boolean(livePeer && livePeer.sctpState === 'open' && livePeer.dtlsStatus === 'verified')

    const li = document.createElement('li')
    const btn = document.createElement('button')
    btn.type = 'button'
    btn.className = `channel-item-btn mono${thread.dmRoom === state.activeRoom ? ' is-active' : ''}`

    const nameSpan = document.createElement('span')
    nameSpan.className = `channel-name${thread.peerHandle.startsWith('@') ? ' verified-text' : ''}`
    nameSpan.textContent = thread.peerHandle

    const metaSpan = document.createElement('span')
    metaSpan.className = 'channel-meta'

    const unread = state.unreadByRoom.get(thread.dmRoom) || 0
    if (unread > 0) {
      const unreadEl = document.createElement('span')
      unreadEl.className = 'unread-count'
      unreadEl.textContent = `+${unread}`
      metaSpan.appendChild(unreadEl)
    }

    const statusEl = document.createElement('span')
    statusEl.className = `muted-meta${isOnline ? ' dm-online' : ''}`
    statusEl.textContent = isOnline ? 'live' : 'idle'
    metaSpan.appendChild(statusEl)

    btn.append(nameSpan, metaSpan)
    btn.addEventListener('click', () => {
      switchRoom(thread.dmRoom)
      closeMobileSidebar()
    })

    li.appendChild(btn)
    els.dmList.appendChild(li)
  }
}

function openDmWithPeer (peer) {
  if (!state.mesh || !peer) return
  const dmRoom = buildDmRoomId(state.mesh.identity.fingerprint, peer.fingerprint)
  ensureDmThread({
    dmRoom,
    fingerprint: peer.fingerprint,
    peerHandle: peer.displayHandle,
    peerId: peer.peerId,
    bump: true
  })
  renderDmList()
  switchRoom(dmRoom)
}

function updateTopbarRoomHeader () {
  const mesh = state.mesh
  if (!mesh) return
  const room = state.activeRoom

  if (isDmRoom(room)) {
    const thread = state.dmThreads.get(room)
    const label = thread?.peerHandle || room
    const livePeer = mesh.getAllPeerSnapshots().find((p) =>
      (thread?.fingerprint && p.fingerprint.toLowerCase() === thread.fingerprint) ||
      (thread?.peerId && p.peerId === thread.peerId)
    )
    const isOnline = Boolean(livePeer && livePeer.sctpState === 'open' && livePeer.dtlsStatus === 'verified')
    els.activeChannelTitle.textContent = label
    els.activeChannelMeta.textContent = isOnline
      ? 'Direct Message · Live P2P link'
      : 'Direct Message · Peer offline'
    if (els.channelInviteBtn) els.channelInviteBtn.hidden = true
    els.composerInput.placeholder = `Message ${label} or /help`
    return
  }

  const peers = mesh.getPeersInRoom(room)
  const openCount = peers.filter((p) => p.sctpState === 'open').length
  els.activeChannelTitle.textContent = room

  if (mesh.isPrivateRoom(room)) {
    const info = mesh.getPrivateRoomInfo(room)
    const membersText = info?.memberHandles?.length
      ? info.memberHandles.join(', ')
      : 'invite-only'
    els.activeChannelMeta.textContent = `Private · ${membersText} · ${openCount} live`
    if (els.channelInviteBtn) {
      els.channelInviteBtn.hidden = !info?.isCreator
    }
    els.composerInput.placeholder = `Message ${room} (private) or /help`
  } else {
    els.activeChannelMeta.textContent = `${peers.length} peer${peers.length === 1 ? '' : 's'} · ${openCount} SCTP open`
    if (els.channelInviteBtn) {
      els.channelInviteBtn.hidden = true
    }
    els.composerInput.placeholder = `Message ${room} or /help`
  }
}

function renderPeerList () {
  const mesh = state.mesh
  if (!mesh) return

  const peers = isDmRoom(state.activeRoom)
    ? mesh.getAllPeerSnapshots()
    : mesh.getPeersInRoom(state.activeRoom)

  els.peerCountBadge.textContent = String(peers.length)
  updateTopbarRoomHeader()

  els.peerList.replaceChildren()
  els.peerEmpty.hidden = peers.length > 0

  for (const peer of peers) {
    const li = document.createElement('li')
    li.className = 'peer-list-item'

    const btn = document.createElement('button')
    btn.type = 'button'
    btn.className = 'peer-row'
    btn.title = `Message ${peer.displayHandle} directly`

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
      openDmWithPeer(peer)
      closeMobileSidebar()
    })

    const infoBtn = document.createElement('button')
    infoBtn.type = 'button'
    infoBtn.className = 'peer-whois-btn mono'
    infoBtn.title = `Inspect ${peer.displayHandle} connection details (/whois)`
    infoBtn.setAttribute('aria-label', `Inspect ${peer.displayHandle}`)
    infoBtn.textContent = 'Info'
    infoBtn.addEventListener('click', (event) => {
      event.stopPropagation()
      runWhois(peer.displayHandle)
      closeMobileSidebar()
    })

    li.append(btn, infoBtn)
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

function renderPrivacyControls () {
  if (!state.mesh || !els.iceRelayStatus || !els.iceRelayToggleBtn) return
  const policy = state.mesh.getIceTransportPolicy()
  const isRelayOnly = policy === 'relay'
  const hasTurn = state.mesh.hasTurnRelayConfigured()
  if (isRelayOnly) {
    els.iceRelayStatus.textContent = hasTurn
      ? 'TURN relay only (IP hidden)'
      : 'TURN relay only (awaiting TURN server)'
  } else {
    els.iceRelayStatus.textContent = 'Direct P2P + TURN fallback'
  }
  els.iceRelayToggleBtn.textContent = isRelayOnly ? 'IP Hidden ✓' : 'Hide IP (TURN)'
  els.iceRelayToggleBtn.setAttribute('aria-pressed', String(isRelayOnly))
  els.iceRelayToggleBtn.classList.toggle('is-active-verified', isRelayOnly)
}

function renderBlockedPeersModal () {
  if (!state.mesh || !els.blockedPeersField || !els.blockedPeersList) return
  const blocked = state.mesh.getBlockedPeers()
  els.blockedPeersList.replaceChildren()
  if (blocked.length === 0) {
    els.blockedPeersField.hidden = true
    return
  }
  els.blockedPeersField.hidden = false
  for (const item of blocked) {
    const li = document.createElement('li')
    li.className = 'blocked-peer-item'

    const label = document.createElement('span')
    label.className = 'blocked-peer-handle'
    label.textContent = item.handle || item.fingerprint || item.key

    const btn = document.createElement('button')
    btn.type = 'button'
    btn.className = 'btn-ghost btn-sm'
    btn.textContent = 'Unblock'
    btn.addEventListener('click', () => {
      const target = item.handle || item.fingerprint || item.key
      if (state.mesh.unblockPeer(target)) {
        renderBlockedPeersModal()
        pushSystemNotice(state.activeRoom, `Unblocked ${target}.`)
      }
    })

    li.append(label, btn)
    els.blockedPeersList.appendChild(li)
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
  els.modalKeyAlg.textContent = `${identity.alg} (WebCrypto non-extractable) + BIP-340 Schnorr`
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

  renderPrivacyControls()
  renderBlockedPeersModal()
}

function openInviteModal () {
  if (!state.mesh || !els.inviteModal) return
  const room = state.activeRoom
  if (!state.mesh.isPrivateRoom(room)) {
    pushSystemNotice(room, 'Create a private group channel first with /channel @user1 @user2.', true)
    return
  }
  const info = state.mesh.getPrivateRoomInfo(room)
  if (!info?.isCreator) {
    pushSystemNotice(room, 'Only the creator of this private channel can invite additional members.', true)
    return
  }

  els.inviteInput.value = ''
  els.inviteStatus.textContent = `Adding members to ${room} (${info.memberHandles.join(', ')})`
  els.invitePeerSuggestions.replaceChildren()

  const existingHandles = new Set(info.memberHandles.map((h) => h.toLowerCase()))
  const candidates = new Map()
  for (const peer of state.mesh.getAllPeerSnapshots()) {
    if (!existingHandles.has(peer.displayHandle.toLowerCase())) {
      candidates.set(peer.displayHandle, peer.displayHandle)
    }
  }
  for (const members of state.mesh.roomPeers.values()) {
    for (const [peerId, meta] of members.entries()) {
      if (peerId === state.mesh.localPeerId) continue
      const handle = meta.claim?.ghUser ? `@${meta.claim.ghUser}` : `~${meta.nick}#${meta.fingerprint}`
      if (!existingHandles.has(handle.toLowerCase())) {
        candidates.set(handle, handle)
      }
    }
  }

  for (const handle of candidates.values()) {
    const chipBtn = document.createElement('button')
    chipBtn.type = 'button'
    chipBtn.className = 'btn-ghost btn-sm mono'
    chipBtn.textContent = `+ ${handle}`
    chipBtn.addEventListener('click', () => {
      const current = els.inviteInput.value.trim()
      const tokens = current ? current.split(/\s+/) : []
      if (!tokens.includes(handle)) {
        tokens.push(handle)
        els.inviteInput.value = tokens.join(' ')
      }
      els.inviteInput.focus()
    })
    els.invitePeerSuggestions.appendChild(chipBtn)
  }

  els.inviteModal.hidden = false
  els.inviteInput.focus()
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
    let reactionsUpdated = false
    for (const item of cached) {
      if (item.ackCount > 0) {
        state.ackCountByMsgId.set(item.id, item.ackCount)
      }
      if (item.kind === 'react') {
        const targetId = item.meta?.targetId
        const emoji = typeof item.body === 'string' ? item.body.trim() : ''
        if (targetId && ALLOWED_REACTION_EMOJIS.includes(emoji)) {
          recordReaction({
            targetId,
            emoji,
            actorKey: item.pubkey || item.fingerprint || item.from,
            handle: formatHandle(item.ghUser, item.nick, item.fingerprint),
            isSelf: Boolean(item.isSelf)
          })
          reactionsUpdated = true
        }
        continue
      }
      insertRoomEntrySorted(room, {
        ...item,
        backfilled: true,
        fromCache: true
      })
    }
    if (reactionsUpdated && room === state.activeRoom) {
      renderActiveStream()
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

  if (isDmRoom(room)) {
    ensureDmThread({ dmRoom: room })
  } else {
    const isNewJoin = !state.mesh.joinedRooms.has(room)
    if (isNewJoin) {
      try {
        state.mesh.joinRoom(room)
      } catch (err) {
        pushSystemNotice(state.activeRoom, `${err.message}. Ask the creator to /invite you first.`, true)
        return
      }
    }
  }

  clearReplyTarget()
  state.activeRoom = room
  state.unreadByRoom.set(room, 0)
  updateTopbarRoomHeader()
  resizeComposer()

  if (!isDmRoom(room) && window.location.hash !== room) {
    window.history.replaceState(null, '', room)
  }

  const history = ensureRoomHistory(room)
  if (history.length === 0) {
    if (isDmRoom(room)) {
      const thread = state.dmThreads.get(room)
      pushSystemNotice(
        room,
        `Direct chat with ${thread?.peerHandle || 'peer'}. Messages and files here are sent straight between the two of you.`
      )
    } else if (state.mesh.isPrivateRoom(room)) {
      const info = state.mesh.getPrivateRoomInfo(room)
      const members = info?.memberHandles?.length ? info.memberHandles.join(', ') : 'invited members'
      const inviteTip = info?.isCreator ? ' Click + Invite or type /invite @user anytime to add more people.' : ''
      pushSystemNotice(
        room,
        `Private channel ${room} (${members}). Only invited members can connect or sync messages here.${inviteTip}`
      )
    } else {
      pushSystemNotice(
        room,
        `Welcome to ${room}. Messages and files go directly peer-to-peer—click anyone in Direct Peers to message them privately, or type /help for everyday commands.`
      )
    }
  }

  hydrateRoomFromCache(room)
  closeMobileSidebar()

  renderChannelList()
  renderDmList()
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
        if (room && (isDmRoom(room) || state.mesh?.joinedRooms.has(room))) {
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
      if (!arg) {
        pushSystemNotice(state.activeRoom, 'Usage: /dm <@user|~nick#xxxx> [message] — or click anyone under Direct Peers.', true)
        return
      }
      const spaceIdx = arg.search(/\s/)
      if (spaceIdx === -1) {
        const targetQuery = arg.trim()
        const needle = targetQuery.toLowerCase().replace(/^[@~]/, '')
        const peers = state.mesh.getPeersInRoom(state.activeRoom)
        const allPeers = peers.length > 0 ? peers : state.mesh.getAllPeers()
        const match = allPeers.find((p) => {
          const gh = (p.ghUser || '').toLowerCase()
          const nick = (p.nick || '').toLowerCase()
          const fp = (p.fingerprint || '').toLowerCase()
          const full = `${nick}#${fp}`
          return (gh && gh === needle) || full === needle || fp === needle || nick === needle
        })
        if (!match) {
          pushSystemNotice(state.activeRoom, `No online peer matched "${targetQuery}".`, true)
          return
        }
        openDmWithPeer(match)
        return
      }
      const targetQuery = arg.slice(0, spaceIdx).trim()
      const dmBody = arg.slice(spaceIdx + 1).trim()
      if (!targetQuery || !dmBody) {
        pushSystemNotice(state.activeRoom, 'Usage: /dm <@user|~nick#xxxx> [message]', true)
        return
      }
      const replyTo = state.replyTarget
      clearReplyTarget()
      const res = await state.mesh.sendDirectMessage(state.activeRoom, targetQuery, dmBody, { replyTo })
      if (!res.targetHandle) {
        pushSystemNotice(state.activeRoom, `Direct message could not be sent: "${targetQuery}" is not currently connected.`, true)
        return
      }
      const dmRoom = res.dmRoom || buildDmRoomId(state.mesh.identity.fingerprint, res.targetFingerprint)
      ensureDmThread({
        dmRoom,
        fingerprint: res.targetFingerprint,
        peerHandle: res.targetHandle,
        bump: true
      })
      renderDmList()
      await hydrateRoomFromCache(dmRoom)
      appendRoomEntry(dmRoom, {
        id: res.envelope.id,
        kind: 'dm',
        ts: res.envelope.ts,
        nick: res.envelope.nick,
        fingerprint: res.envelope.fingerprint,
        pubkey: res.envelope.pubkey,
        ghUser: res.ghUser,
        targetHandle: res.targetHandle,
        body: dmBody,
        meta: res.envelope.meta || null,
        verified: true,
        isSelf: true,
        delivered: res.delivered
      })
      switchRoom(dmRoom)
      break
    }

    case '/channel':
    case '/group': {
      const targets = arg.split(/[\s,]+/).map((s) => s.trim()).filter(Boolean)
      try {
        const res = await state.mesh.createPrivateChannel(targets)
        switchRoom(res.room)
        const invitedList = res.invited.length > 0 ? ` Invited: ${res.invited.join(', ')}.` : ''
        const unresolvedNote = res.unresolved.length > 0
          ? ` Not currently online (${res.unresolved.join(', ')}) — click "+ Invite" or use /invite once they are online in a shared room.`
          : ''
        pushSystemNotice(
          res.room,
          `Created invite-only private group ${res.room}.${invitedList}${unresolvedNote} Anyone not on the invite list is automatically ignored.`
        )
      } catch (err) {
        pushSystemNotice(state.activeRoom, `Could not create private group: ${err.message}`, true)
      }
      break
    }

    case '/invite': {
      if (!state.mesh.isPrivateRoom(state.activeRoom)) {
        pushSystemNotice(
          state.activeRoom,
          'This channel is public — share its URL to invite anyone, or use /channel @user1 @user2 to create an invite-only private group.',
          true
        )
        return
      }
      const targets = arg.split(/[\s,]+/).map((s) => s.trim()).filter(Boolean)
      if (targets.length === 0) {
        openInviteModal()
        return
      }
      try {
        const res = await state.mesh.inviteToPrivateChannel(state.activeRoom, targets)
        renderChannelList()
        updateTopbarRoomHeader()
        const partsMsg = []
        if (res.added.length > 0) {
          partsMsg.push(`Added ${res.added.join(', ')} to ${state.activeRoom}.`)
        } else {
          partsMsg.push('Those members are already on the invite list.')
        }
        if (res.unresolved.length > 0) {
          partsMsg.push(`Could not find online peer for: ${res.unresolved.join(', ')}.`)
        }
        pushSystemNotice(state.activeRoom, partsMsg.join(' '), res.added.length === 0 && res.unresolved.length > 0)
      } catch (err) {
        pushSystemNotice(state.activeRoom, `Invite error: ${err.message}`, true)
      }
      break
    }

    case '/block': {
      if (!arg) {
        pushSystemNotice(state.activeRoom, 'Usage: /block <@user|~nick#xxxx>', true)
        return
      }
      try {
        const entry = state.mesh.blockPeer(arg)
        pushSystemNotice(state.activeRoom, `Blocked ${entry.handle}. Messages and file transfers from them are now hidden. Use /unblock ${entry.handle} to undo.`)
      } catch (err) {
        pushSystemNotice(state.activeRoom, err.message, true)
      }
      break
    }

    case '/unblock': {
      if (!arg) {
        pushSystemNotice(state.activeRoom, 'Usage: /unblock <@user|~nick#xxxx>', true)
        return
      }
      const removed = state.mesh.unblockPeer(arg)
      if (removed) {
        pushSystemNotice(state.activeRoom, `Unblocked ${arg}.`)
      } else {
        pushSystemNotice(state.activeRoom, `No blocked user matched "${arg}". Run /blocked to review your block list.`, true)
      }
      break
    }

    case '/blocked': {
      const list = state.mesh.getBlockedPeers()
      if (list.length === 0) {
        pushSystemNotice(state.activeRoom, 'You have no blocked users.')
      } else {
        pushSystemNotice(
          state.activeRoom,
          `Blocked users (${list.length}): ${list.map((item) => item.handle).join(', ')}`
        )
      }
      break
    }

    case '/privacy': {
      const modeArg = arg.toLowerCase()
      const current = state.mesh.getIceTransportPolicy()
      let next = current === 'relay' ? 'all' : 'relay'
      if (modeArg === 'on' || modeArg === 'relay') next = 'relay'
      if (modeArg === 'off' || modeArg === 'all' || modeArg === 'direct') next = 'all'
      state.mesh.setIceTransportPolicy(next)
      renderPrivacyControls()
      if (next === 'relay') {
        const turnWarn = state.mesh.hasTurnRelayConfigured()
          ? 'All peer connections now route through TURN relays so peers do not see your home IP address.'
          : 'TURN relay mode enabled, though no TURN server is currently reachable — peer connections may wait until TURN credentials refresh.'
        pushSystemNotice(state.activeRoom, `Hide IP (TURN relay) ON. ${turnWarn}`)
      } else {
        pushSystemNotice(state.activeRoom, 'Hide IP (TURN relay) OFF. Direct peer-to-peer connections enabled for lowest latency.')
      }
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
      if (isDmRoom(state.activeRoom)) {
        const closingDm = state.activeRoom
        state.dmThreads.delete(closingDm)
        persistDmThreads()
        state.unreadByRoom.delete(closingDm)
        renderDmList()
        const nextRoom = [...state.mesh.joinedRooms][0] || '#lobby'
        switchRoom(nextRoom)
        pushSystemNotice(nextRoom, 'Closed direct message conversation.')
        return
      }
      if (state.mesh.joinedRooms.size <= 1) {
        pushSystemNotice(state.activeRoom, 'Cannot leave your only open channel.', true)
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
      const replyTo = state.replyTarget
      clearReplyTarget()
      const { envelope, ghUser, delivered } = await state.mesh.sendRoomMessage(
        state.activeRoom,
        arg,
        'me',
        { replyTo }
      )
      appendRoomEntry(state.activeRoom, {
        id: envelope.id,
        kind: 'me',
        ts: envelope.ts,
        nick: envelope.nick,
        fingerprint: envelope.fingerprint,
        pubkey: envelope.pubkey,
        ghUser,
        body: arg,
        meta: envelope.meta || null,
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
      const roomLabel = isDmRoom(state.activeRoom)
        ? (state.dmThreads.get(state.activeRoom)?.peerHandle || 'this direct chat')
        : state.activeRoom
      pushSystemNotice(state.activeRoom, `Cleared local message history for ${roomLabel}.`)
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
        pubkey: envelope.pubkey,
        ghUser,
        body: botBody,
        verified: true,
        isSelf: true,
        delivered
      })
      break
    }

    case '/help': {
      appendRoomEntry(state.activeRoom, {
        id: `help-${Date.now()}-${Math.random().toString(16).slice(2, 6)}`,
        kind: 'help',
        ts: Date.now(),
        body: ''
      })
      break
    }

    default: {
      pushSystemNotice(state.activeRoom, `Unknown command "${cmd}". Type /help to see friendly tips and commands.`, true)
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

  const replyTo = state.replyTarget
  clearReplyTarget()

  const res = await state.mesh.sendRoomMessage(
    state.activeRoom,
    raw.replace(/\s+$/, ''),
    'msg',
    { replyTo }
  )
  if (isDmRoom(state.activeRoom)) {
    ensureDmThread({
      dmRoom: state.activeRoom,
      peerHandle: res.targetHandle || null,
      bump: true
    })
    renderDmList()
  }
  appendRoomEntry(state.activeRoom, {
    id: res.envelope.id,
    kind: isDmRoom(state.activeRoom) ? 'dm' : 'msg',
    ts: res.envelope.ts,
    nick: res.envelope.nick,
    fingerprint: res.envelope.fingerprint,
    pubkey: res.envelope.pubkey,
    ghUser: res.ghUser,
    targetHandle: res.targetHandle || null,
    body: res.envelope.body,
    meta: res.envelope.meta || null,
    verified: true,
    isSelf: true,
    delivered: res.delivered
  })
}

async function handleFileUpload (file) {
  if (!file) return
  try {
    const res = await state.mesh.sendFileToRoom(state.activeRoom, file)
    if (res.deliveredPeers === 0) {
      pushSystemNotice(state.activeRoom, `File "${file.name}" could not be sent because nobody else is directly connected right now.`, true)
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
    renderDmList()
    renderPeerList()
    renderInspectorPeers()
    updateTopbarRoomHeader()
  })

  mesh.addEventListener('blocked-peers-changed', () => {
    renderBlockedPeersModal()
    renderPeerList()
    renderDmList()
    renderInspectorPeers()
  })

  mesh.addEventListener('ice-policy-changed', () => {
    renderPrivacyControls()
  })

  mesh.addEventListener('private-channel-invited', ({ detail }) => {
    hydrateRoomFromCache(detail.room).then(() => {
      const members = Array.isArray(detail.memberHandles) && detail.memberHandles.length > 0
        ? ` (${detail.memberHandles.join(', ')})`
        : ''
      pushSystemNotice(
        detail.room,
        `${detail.inviterHandle} invited you to private group ${detail.room}${members}.`
      )
      if (state.activeRoom !== detail.room) {
        pushSystemNotice(
          state.activeRoom,
          `${detail.inviterHandle} invited you to private group ${detail.room} — click it under Channels to join the conversation.`
        )
      }
      renderChannelList()
      maybeNotifyBackgroundEvent({
        title: `Private channel invite from ${detail.inviterHandle}`,
        body: `Invited to ${detail.room}`,
        room: detail.room
      })
    }).catch(() => {})
  })

  mesh.addEventListener('private-room-updated', ({ detail }) => {
    renderChannelList()
    if (detail.room === state.activeRoom) {
      updateTopbarRoomHeader()
    }
  })

  mesh.addEventListener('room-presence', ({ detail }) => {
    const verb = detail.action === 'join' ? 'joined' : 'left'
    const label = detail.peer.claim?.ghUser
      ? `@${detail.peer.claim.ghUser}`
      : `~${detail.peer.nick}#${detail.peer.fingerprint}`
    pushSystemNotice(detail.room, `${label} ${verb} ${detail.room}.`)
  })

  mesh.addEventListener('peer-nick', ({ detail }) => {
    renderDmList()
    pushSystemNotice(state.activeRoom, `~${detail.prevNick}#${detail.fingerprint} is now known as ~${detail.nextNick}#${detail.fingerprint}.`)
  })

  mesh.addEventListener('peer-claimed', ({ detail }) => {
    renderDmList()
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
      pubkey: detail.pubkey || '',
      ghUser: detail.ghUser || null,
      body: detail.body,
      meta: detail.meta || null,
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
      pubkey: detail.pubkey || '',
      ghUser: detail.ghUser || null,
      body: detail.body,
      meta: detail.meta || null,
      verified: detail.verified,
      isSelf: Boolean(detail.isSelf),
      backfilled: true,
      fromCache: false
    })
  })

  mesh.addEventListener('direct-message', ({ detail }) => {
    const dmRoom = detail.dmRoom || buildDmRoomId(mesh.identity.fingerprint, detail.fingerprint)
    const sender = formatHandle(detail.ghUser, detail.nick, detail.fingerprint)
    ensureDmThread({
      dmRoom,
      fingerprint: detail.fingerprint,
      peerHandle: sender,
      peerId: detail.from || null,
      bump: true
    })
    renderDmList()
    hydrateRoomFromCache(dmRoom).then(() => {
      const inserted = appendRoomEntry(dmRoom, {
        id: detail.id,
        kind: 'dm',
        ts: detail.ts,
        nick: detail.nick,
        fingerprint: detail.fingerprint,
        pubkey: detail.pubkey || '',
        ghUser: detail.ghUser || null,
        body: detail.body,
        meta: detail.meta || null,
        verified: detail.verified,
        isSelf: false
      })
      if (inserted) {
        maybeNotifyBackgroundEvent({
          title: `Direct message from ${sender}`,
          body: detail.body,
          room: dmRoom
        })
      }
    }).catch(() => {})
  })

  mesh.addEventListener('chat-reaction', ({ detail }) => {
    recordReaction({
      targetId: detail.targetId,
      emoji: detail.emoji,
      actorKey: detail.pubkey || detail.fingerprint || detail.from,
      handle: formatHandle(detail.ghUser, detail.nick, detail.fingerprint),
      isSelf: Boolean(detail.isSelf)
    })
    updateMessageReactionsDom(detail.targetId, detail.room)
  })

  mesh.addEventListener('message-ack', ({ detail }) => {
    state.ackCountByMsgId.set(detail.id, detail.ackCount)
    updateMessageAckDom(detail.id, detail.ackCount)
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

  mesh.addEventListener('file-offer', ({ detail }) => {
    const targetRoom = detail.room && (isDmRoom(detail.room) || mesh.joinedRooms.has(detail.room))
      ? detail.room
      : state.activeRoom
    if (isDmRoom(targetRoom)) {
      const sender = formatHandle(detail.ghUser, detail.nick, detail.fingerprint)
      ensureDmThread({
        dmRoom: targetRoom,
        fingerprint: detail.fingerprint,
        peerHandle: sender,
        peerId: detail.peerId || null,
        bump: true
      })
      renderDmList()
    }
    const history = ensureRoomHistory(targetRoom)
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
        isSelf: false,
        file: {
          transferId: detail.transferId,
          direction: 'rx',
          name: detail.name,
          size: detail.size,
          mime: detail.mime || 'application/octet-stream',
          sha256: detail.sha256 || null,
          transferred: 0,
          awaitingConsent: true,
          complete: false,
          objectUrl: null
        }
      }
      appendRoomEntry(targetRoom, entry)
      const sender = formatHandle(detail.ghUser, detail.nick, detail.fingerprint)
      maybeNotifyBackgroundEvent({
        title: `${sender} wants to send a file`,
        body: `${detail.name} (${formatBytes(detail.size)})`,
        room: targetRoom
      })
    }
  })

  mesh.addEventListener('file-declined', ({ detail }) => {
    for (const [room, history] of state.messagesByRoom.entries()) {
      const entry = history.find((item) => item.kind === 'file' && item.file.transferId === detail.transferId)
      if (!entry) continue
      entry.file.declined = true
      entry.file.awaitingConsent = false
      entry.file.awaitingAccept = false
      entry.file.declineReason = detail.direction === 'tx'
        ? `Declined by ${detail.peerHandle || 'recipient'}`
        : 'Transfer declined'
      if (room === state.activeRoom) {
        renderActiveStream()
      }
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
          awaitingAccept: Boolean(detail.awaitingAccept),
          complete: false,
          objectUrl: null
        }
      }
      appendRoomEntry(room, entry)
    } else {
      entry.file.transferred = detail.transferred
      entry.file.awaitingConsent = false
      entry.file.awaitingAccept = Boolean(detail.awaitingAccept)
      const cardRef = state.fileTransferCards.get(detail.transferId)
      if (cardRef) {
        if (detail.awaitingAccept) {
          cardRef.status.textContent = 'Waiting for recipient to accept...'
        } else if (detail.size > 0) {
          const pct = Math.min(100, Math.round((detail.transferred / detail.size) * 100))
          cardRef.fill.style.width = `${pct}%`
          cardRef.status.textContent = `${detail.direction === 'tx' ? 'Sending' : 'Receiving'} ${pct}%`
        }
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
      entry.file.awaitingConsent = false
      entry.file.awaitingAccept = false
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

  els.replyCancelBtn?.addEventListener('click', () => {
    clearReplyTarget()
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

  els.iceRelayToggleBtn?.addEventListener('click', () => {
    const next = state.mesh.getIceTransportPolicy() === 'relay' ? 'all' : 'relay'
    state.mesh.setIceTransportPolicy(next)
    renderPrivacyControls()
    pushSystemNotice(
      state.activeRoom,
      next === 'relay'
        ? 'Hide IP (TURN relay) enabled — peer connections now route strictly via TURN.'
        : 'Hide IP (TURN relay) disabled — direct peer-to-peer connections allowed.'
    )
  })

  els.channelInviteBtn?.addEventListener('click', () => {
    openInviteModal()
  })

  els.inviteModalClose?.addEventListener('click', () => {
    els.inviteModal.hidden = true
  })

  els.inviteModal?.addEventListener('click', (event) => {
    if (event.target === els.inviteModal) {
      els.inviteModal.hidden = true
    }
  })

  els.inviteForm?.addEventListener('submit', async (event) => {
    event.preventDefault()
    const raw = els.inviteInput.value.trim()
    const targets = raw.split(/[\s,]+/).map((s) => s.trim()).filter(Boolean)
    if (targets.length === 0) {
      els.inviteStatus.className = 'claim-status mono is-error'
      els.inviteStatus.textContent = 'Enter at least one @username or ~nick#xxxx.'
      return
    }
    try {
      const res = await state.mesh.inviteToPrivateChannel(state.activeRoom, targets)
      els.inviteInput.value = ''
      renderChannelList()
      updateTopbarRoomHeader()
      if (res.added.length > 0) {
        els.inviteStatus.className = 'claim-status mono is-ok'
        els.inviteStatus.textContent = `Invited ${res.added.join(', ')}`
        pushSystemNotice(state.activeRoom, `Added ${res.added.join(', ')} to ${state.activeRoom}.`)
        setTimeout(() => {
          if (els.inviteModal) els.inviteModal.hidden = true
        }, 550)
      } else if (res.unresolved.length > 0) {
        els.inviteStatus.className = 'claim-status mono is-error'
        els.inviteStatus.textContent = `Not found online: ${res.unresolved.join(', ')}`
      } else {
        els.inviteStatus.className = 'claim-status mono'
        els.inviteStatus.textContent = 'Already invited to this channel.'
      }
    } catch (err) {
      els.inviteStatus.className = 'claim-status mono is-error'
      els.inviteStatus.textContent = err.message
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
    if (els.backupStatus) els.backupStatus.textContent = ''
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

  els.exportBackupBtn?.addEventListener('click', async () => {
    const passphrase = els.backupPassphraseInput?.value || ''
    if (passphrase.length < 8) {
      els.backupStatus.className = 'claim-status mono is-error'
      els.backupStatus.textContent = 'Enter a passphrase of at least 8 characters first.'
      els.backupPassphraseInput?.focus()
      return
    }
    try {
      const payload = await exportEncryptedIdentityBackup(state.mesh.identity, passphrase)
      const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' })
      const url = URL.createObjectURL(blob)
      const a = document.createElement('a')
      a.href = url
      a.download = `chat-codin-gg-identity-${state.mesh.identity.fingerprint}.json`
      document.body.appendChild(a)
      a.click()
      a.remove()
      setTimeout(() => {
        try { URL.revokeObjectURL(url) } catch {}
      }, 1500)
      els.backupStatus.className = 'claim-status mono is-ok'
      els.backupStatus.textContent = `Exported encrypted backup (~${state.mesh.identity.nick}#${state.mesh.identity.fingerprint}).`
    } catch (err) {
      els.backupStatus.className = 'claim-status mono is-error'
      els.backupStatus.textContent = err.message
    }
  })

  els.importBackupBtn?.addEventListener('click', () => {
    const passphrase = els.backupPassphraseInput?.value || ''
    if (passphrase.length < 8) {
      els.backupStatus.className = 'claim-status mono is-error'
      els.backupStatus.textContent = 'Enter your backup passphrase (>= 8 chars) before choosing the backup file.'
      els.backupPassphraseInput?.focus()
      return
    }
    els.importBackupFile?.click()
  })

  els.importBackupFile?.addEventListener('change', async () => {
    const file = els.importBackupFile.files?.[0]
    els.importBackupFile.value = ''
    if (!file) return
    const passphrase = els.backupPassphraseInput?.value || ''
    try {
      const text = await file.text()
      const imported = await importEncryptedIdentityBackup(text, passphrase)
      await state.mesh.replaceIdentity(imported)
      renderIdentity()
      els.backupPassphraseInput.value = ''
      els.backupStatus.className = 'claim-status mono is-ok'
      els.backupStatus.textContent = `Restored ~${imported.nick}#${imported.fingerprint}.`
      pushSystemNotice(
        state.activeRoom,
        `Restored encrypted identity ~${imported.nick}#${imported.fingerprint}${state.mesh.delegation ? ` (@${state.mesh.delegation.ghUser})` : ''}.`
      )
    } catch (err) {
      els.backupStatus.className = 'claim-status mono is-error'
      els.backupStatus.textContent = `Restore failed: ${err.message}`
    }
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
      if (els.inviteModal && !els.inviteModal.hidden) {
        els.inviteModal.hidden = true
        closedModal = true
      }
      if (!els.iosInstallModal.hidden) {
        els.iosInstallModal.hidden = true
        closedModal = true
      }
      if (!closedModal && state.replyTarget) {
        clearReplyTarget()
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
  loadSavedDmThreads()

  const identity = await loadOrCreateIdentity()
  const mesh = new PeerMesh(identity)
  state.mesh = mesh

  bindDomEvents()
  bindMeshEvents(mesh)
  renderIdentity()
  renderDmList()
  renderInspectorRelays()

  const initialRoom = normalizeRoomInput(window.location.hash) || '#lobby'
  await Promise.race([
    mesh.refreshIceServers({ reason: 'boot' }).catch(() => {}),
    new Promise((resolve) => setTimeout(resolve, 1500))
  ])
  renderPrivacyControls()
  mesh.connect()
  switchRoom(initialRoom)
}

init()
