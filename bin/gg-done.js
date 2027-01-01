#!/usr/bin/env node
import path from 'node:path'
import { fileURLToPath } from 'node:url'

import { DEFAULT_ICE_ENDPOINT, DEFAULT_NODE_ROOMS, createPeerNode } from '../lib/peer-node.js'

export const SUPPORTED_BOT_COMMANDS = Object.freeze([
  'help',
  'ping',
  'echo',
  'wire',
  'ice',
  'backlog',
  'seen',
  'uptime'
])

const SUPPORTED_SET = new Set(SUPPORTED_BOT_COMMANDS)
const DEFAULT_MAX_COMMANDS = 3
const DEFAULT_WINDOW_MS = 5000
const MAX_ECHO_CHARS = 512
const MAX_RATE_TRACKED_PEERS = 1024

const textEncoder = new TextEncoder()

function sanitizeInline (value, maxChars = MAX_ECHO_CHARS) {
  return String(value ?? '')
    .replace(/\p{Cc}+/gu, ' ')
    .trim()
    .slice(0, maxChars)
}

function formatDuration (ms) {
  const totalSec = Math.max(0, Math.floor(ms / 1000))
  const hours = Math.floor(totalSec / 3600)
  const mins = Math.floor((totalSec % 3600) / 60)
  const secs = totalSec % 60
  return `${hours}h ${String(mins).padStart(2, '0')}m ${String(secs).padStart(2, '0')}s`
}

export function parseGgDoneCommand (rawBody, options = {}) {
  if (typeof rawBody !== 'string') return null
  const trimmed = rawBody.trim()
  if (!trimmed) return null

  // 1. Direct !cmd [arg] trigger (strictly whitelisted commands so code snippets like !flag are ignored)
  if (trimmed.startsWith('!')) {
    const bangMatch = trimmed.match(/^!([a-zA-Z0-9_-]+)(?:\s+([\s\S]*))?$/)
    if (!bangMatch) return null
    const cmd = bangMatch[1].toLowerCase()
    if (!SUPPORTED_SET.has(cmd)) return null
    return {
      trigger: 'bang',
      cmd,
      arg: (bangMatch[2] || '').trim()
    }
  }

  // 2. Mention trigger: @gg-done <cmd> [arg] or ~gg-done#xxxx <cmd> [arg]
  const customNick = String(options.botNick || 'gg-done').replace(/^[@~]+/, '').toLowerCase()
  const escapedNick = customNick.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
  const mentionRe = new RegExp(
    `^(?:@gg-done|~gg-done(?:#[0-9a-f]{4,16})?|@${escapedNick}|~${escapedNick}(?:#[0-9a-f]{4,16})?)[\\s,:]+!?([a-zA-Z0-9_-]+)(?:\\s+([\\s\\S]*))?$`,
    'i'
  )
  const mentionMatch = trimmed.match(mentionRe)
  if (!mentionMatch) return null

  const cmd = mentionMatch[1].toLowerCase()
  const arg = (mentionMatch[2] || '').trim()
  if (!SUPPORTED_SET.has(cmd)) {
    return {
      trigger: 'mention',
      cmd: 'unknown',
      unknownCmd: cmd,
      arg
    }
  }

  return {
    trigger: 'mention',
    cmd,
    arg
  }
}

function formatCallerStatus (msg) {
  if (msg.ghUser) {
    return {
      handle: `@${msg.ghUser}`,
      status: 'Ed25519+SSHSIG verified'
    }
  }
  const nick = msg.nick || 'anon'
  const fp = msg.fingerprint || '0000'
  return {
    handle: `~${nick}#${fp}`,
    status: 'Ed25519 verified (unclaimed ~)'
  }
}

function buildDeterministicReply (parsed, msg, peerNode, nowMs) {
  switch (parsed.cmd) {
    case 'help': {
      return '[gg-done] deterministic mesh daemon — !help | !ping | !echo <text> | !wire (!ice) | !backlog | !seen <handle> | !uptime (alias: @gg-done <cmd> or /gg <cmd>)'
    }

    case 'ping':
    case 'echo': {
      const cleanPayload = sanitizeInline(parsed.arg)
      const byteLen = textEncoder.encode(cleanPayload).byteLength
      const sentTs = typeof msg.ts === 'number' ? msg.ts : nowMs
      const deltaMs = nowMs - sentTs
      const deltaLabel = deltaMs >= 0 ? `+${deltaMs}ms` : `${deltaMs}ms`
      const caller = formatCallerStatus(msg)

      if (parsed.cmd === 'ping' && !cleanPayload) {
        return `[pong] caller=${caller.handle} (${caller.status}) | bytes=0 B | delta=${deltaLabel}`
      }
      const tag = parsed.cmd === 'ping' ? 'pong' : 'echo'
      return `[${tag}] caller=${caller.handle} (${caller.status}) | bytes=${byteLen} B | delta=${deltaLabel} | text="${cleanPayload}"`
    }

    case 'wire':
    case 'ice': {
      const session = peerNode.getPeerSession(msg.from) || peerNode.getPeerSession(msg.viaPeerId)
      if (!session) {
        return `[wire] no direct RTCPeerConnection for ${msg.ghUser ? `@${msg.ghUser}` : `~${msg.nick}#${msg.fingerprint}`}`
      }
      const callerRole = session.callerPolite ? 'polite' : 'impolite'
      const daemonRole = session.polite ? 'polite' : 'impolite'
      const remoteFp = session.remoteFingerprints[0]
        ? ` (${session.remoteFingerprints[0].slice(0, 31)}...)`
        : ''
      const rxTotal = session.chatRxBytes + session.telemetryRxBytes
      const txTotal = session.chatTxBytes + session.telemetryTxBytes
      const rttPart = session.rttMs != null ? ` | rtt=${session.rttMs}ms` : ''

      return [
        `[wire] peer=${session.displayHandle}`,
        `role=${callerRole} (daemon=${daemonRole})`,
        `dtls=${session.dtlsStatus}${remoteFp}`,
        `cand=${session.candidateType || 'host'} (ice=${session.iceState})`,
        `sctp=[ch0:chat=${session.chatState}, ch1:telemetry=${session.telemetryState}]`,
        `rx=${rxTotal} B tx=${txTotal} B`
      ].join(' | ') + rttPart
    }

    case 'backlog': {
      const rooms = peerNode.getBacklogStats()
      if (rooms.length === 0) {
        return '[backlog] no joined channels'
      }
      const summary = rooms
        .map((r) => `${r.room}: ${r.messageCount}/${r.maxMessages} msgs, ${r.openPeers} peer(s)`)
        .join(' | ')
      return `[backlog] ${summary}`
    }

    case 'seen': {
      const query = sanitizeInline(parsed.arg, 64)
      if (!query) {
        return '[seen] usage: !seen <@handle | ~nick#xxxx>'
      }
      const hit = peerNode.findLastSeen(query)
      if (!hit) {
        return `[seen] no verified message in ring buffer for "${query}"`
      }
      const iso = new Date(hit.ts).toISOString()
      const agoSec = Math.max(0, Math.floor((nowMs - hit.ts) / 1000))
      return `[seen] ${hit.displayHandle} last verified in ${hit.room} at ${iso} (${agoSec}s ago)`
    }

    case 'uptime': {
      const u = peerNode.getUptimeStats(nowMs)
      const rssMib = (u.rssBytes / (1024 * 1024)).toFixed(1)
      return `[uptime] node=${u.nodeVersion} | rss=${rssMib} MiB (${u.rssBytes} B) | uptime=${formatDuration(u.uptimeMs)} (${u.uptimeMs}ms) | handle=${u.handle}`
    }

    case 'unknown': {
      const safeUnknown = sanitizeInline(parsed.unknownCmd, 32)
      return `[gg-done] unknown command "${safeUnknown}" — run !help for deterministic commands`
    }

    default:
      return null
  }
}

export function attachGgDoneBot (peerNode, options = {}) {
  const maxCommands = options.maxCommands ?? DEFAULT_MAX_COMMANDS
  const windowMs = options.windowMs ?? DEFAULT_WINDOW_MS
  const nowFn = options.nowFn || (() => Date.now())

  /** @type {Map<string, Array<number>>} */
  const rateWindowsByPeer = new Map()

  const stats = {
    processed: 0,
    replied: 0,
    ignoredSelfOrBot: 0,
    rateLimited: 0
  }

  function pruneStaleRateWindows (cutoff) {
    for (const [key, timestamps] of rateWindowsByPeer.entries()) {
      const live = timestamps.filter((ts) => ts > cutoff)
      if (live.length === 0) {
        rateWindowsByPeer.delete(key)
      } else if (live.length !== timestamps.length) {
        rateWindowsByPeer.set(key, live)
      }
    }
    while (rateWindowsByPeer.size > MAX_RATE_TRACKED_PEERS) {
      const oldestKey = rateWindowsByPeer.keys().next().value
      if (!oldestKey) break
      rateWindowsByPeer.delete(oldestKey)
    }
  }

  function consumePeerQuota (peerKey, nowMs) {
    const cutoff = nowMs - windowMs
    pruneStaleRateWindows(cutoff)
    const active = rateWindowsByPeer.get(peerKey) || []
    if (active.length >= maxCommands) {
      return false
    }
    active.push(nowMs)
    rateWindowsByPeer.delete(peerKey)
    rateWindowsByPeer.set(peerKey, active)
    return true
  }

  async function onChatMessage (msg) {
    if (!msg || typeof msg !== 'object') return
    if (msg.backfilled || !msg.verified) return

    const selfPubkey = peerNode.identity?.pubkey || ''
    const isSelf = Boolean(
      msg.isSelf ||
      msg.from === peerNode.localPeerId ||
      (selfPubkey && msg.pubkey === selfPubkey)
    )
    const isOtherBot = Boolean(
      msg.meta?.bot === true ||
      String(msg.ghUser || '').toLowerCase() === 'gg-done' ||
      String(msg.nick || '').toLowerCase() === 'gg-done'
    )

    if (isSelf || isOtherBot) {
      stats.ignoredSelfOrBot += 1
      return
    }

    const parsed = parseGgDoneCommand(msg.body, {
      botNick: peerNode.identity?.nick || 'gg-done'
    })
    if (!parsed) return

    stats.processed += 1
    const nowMs = nowFn()
    const rateKey = msg.pubkey || msg.from || 'unknown'

    if (!consumePeerQuota(rateKey, nowMs)) {
      stats.rateLimited += 1
      return
    }

    const reply = buildDeterministicReply(parsed, msg, peerNode, nowMs)
    if (!reply) return

    await peerNode.sendRoomMessage(msg.room, reply, {
      meta: { bot: true }
    })
    stats.replied += 1
  }

  const unsubscribe = peerNode.on('chat-message', (msg) => {
    onChatMessage(msg).catch(() => {})
  })

  return {
    stats,
    getTrackedRatePeers () {
      pruneStaleRateWindows(nowFn() - windowMs)
      return rateWindowsByPeer.size
    },
    detach () {
      unsubscribe()
      rateWindowsByPeer.clear()
    }
  }
}

function parseCliArgs (argv) {
  const env = process.env
  const relays = []
  const rooms = []
  let keyFile = env['GG_DONE_KEY_FILE'] || undefined
  let sshsigFile = env['GG_DONE_SSHSIG_FILE'] || undefined
  let snapshotFile = env['GG_DONE_SNAPSHOT_FILE'] || undefined
  let iceEndpoint = env['ICE_ENDPOINT'] || undefined
  let disableIceEndpoint = false
  let nick = 'gg-done'

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]
    if (arg === '--relay' && argv[i + 1]) {
      relays.push(argv[++i])
    } else if (arg === '--room' && argv[i + 1]) {
      rooms.push(argv[++i])
    } else if (arg === '--key' && argv[i + 1]) {
      keyFile = argv[++i]
    } else if (arg === '--sshsig' && argv[i + 1]) {
      sshsigFile = argv[++i]
    } else if (arg === '--snapshot' && argv[i + 1]) {
      snapshotFile = argv[++i]
    } else if (arg === '--ice-url' && argv[i + 1]) {
      iceEndpoint = argv[++i]
    } else if (arg === '--no-ice-url') {
      disableIceEndpoint = true
    } else if (arg === '--nick' && argv[i + 1]) {
      nick = argv[++i]
    }
  }

  const rawEnvRelays = env['NOSTR_RELAYS']
  const fallbackRelays = rawEnvRelays
    ? rawEnvRelays.split(',').map((s) => s.trim()).filter(Boolean)
    : undefined
  const resolvedRelays = relays.length > 0 ? relays : fallbackRelays
  const usesRemoteWss = Array.isArray(resolvedRelays) && resolvedRelays.some((r) => /^wss:\/\//i.test(r))

  if (disableIceEndpoint) {
    iceEndpoint = null
  } else if (iceEndpoint === undefined && usesRemoteWss) {
    iceEndpoint = DEFAULT_ICE_ENDPOINT
  }

  return {
    nick,
    relays: resolvedRelays,
    rooms: rooms.length > 0 ? rooms : [...DEFAULT_NODE_ROOMS],
    keyFile,
    sshsigFile,
    snapshotFile,
    iceEndpoint
  }
}

async function runCli () {
  const cliOpts = parseCliArgs(process.argv.slice(2))
  const node = createPeerNode(cliOpts)
  const bot = attachGgDoneBot(node)

  await node.start()
  process.stdout.write(
    `[gg-done] started as ${node.getDisplayHandle()} (${node.localPeerId}) | rooms=${[...node.joinedRooms].join(',')} | relays=${node.relayUrls.join(',')}\n`
  )

  let shuttingDown = false
  const shutdown = async (signal) => {
    if (shuttingDown) return
    shuttingDown = true
    process.stdout.write(`[gg-done] received ${signal}, shutting down...\n`)
    bot.detach()
    await node.stop()
    process.exit(0)
  }

  process.on('SIGINT', () => { shutdown('SIGINT') })
  process.on('SIGTERM', () => { shutdown('SIGTERM') })
}

const isDirectRun = Boolean(
  process.argv[1] &&
  path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url))
)

if (isDirectRun) {
  runCli().catch((err) => {
    process.stderr.write(`[gg-done] fatal error: ${err.message}\n`)
    process.exit(1)
  })
}
