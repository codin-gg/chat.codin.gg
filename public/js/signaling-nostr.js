// SPDX-License-Identifier: 0BSD

import {
  NostrSignalingPool as CoreNostrSignalingPool
} from './core/signaling-nostr.js'
import {
  signNostrEventAsync,
  verifyNostrEventAsync
} from './worker-client.js'

export {
  DEFAULT_SIGNAL_NAMESPACE,
  FALLBACK_RELAYS,
  NOSTR_PRESENCE_KIND,
  NOSTR_SIGNAL_KIND,
  PRIMARY_PROD_RELAY,
  computeReconnectBackoffMs,
  decryptRoomSignal,
  deriveRoomAesKey,
  encryptRoomSignal,
  getOrCreateSessionNostrKeys,
  getRoomTopicTag,
  isBlockedCustomRelayHost,
  isDevEmbeddedRelayHost,
  isLoopbackRelayHost,
  isPrivateOrLoopbackRelayHost,
  isStaticRelaylessHost,
  resolveDefaultRelayList,
  validateCustomRelayUrl
} from './core/signaling-nostr.js'

export class NostrSignalingPool extends CoreNostrSignalingPool {
  constructor (options = {}) {
    super({
      signEventFn: signNostrEventAsync,
      verifyEventFn: verifyNostrEventAsync,
      ...options
    })
  }
}
