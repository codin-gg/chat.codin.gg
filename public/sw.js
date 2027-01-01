const CACHE_NAME = 'chat-codin-gg-v13'
const PRECACHE_ASSETS = [
  './',
  './index.html',
  './style.css',
  './favicon.svg',
  './favicon-32x32.png',
  './manifest.webmanifest',
  './apple-touch-icon.png',
  './icons/icon-maskable.svg',
  './icons/pwa-192x192.png',
  './icons/pwa-512x512.png',
  './icons/pwa-maskable-512x512.png',
  './js/core/schnorr.js',
  './js/core/sshsig.js',
  './js/core/signaling-nostr.js',
  './js/core/rtc-session.js',
  './js/app.js',
  './js/mesh.js',
  './js/signaling-nostr.js',
  './js/schnorr.js',
  './js/sshsig.js',
  './js/history.js',
  './js/worker.js',
  './js/worker-client.js'
]

self.addEventListener('install', (event) => {
  event.waitUntil(
    caches.open(CACHE_NAME)
      .then((cache) => cache.addAll(PRECACHE_ASSETS))
      .then(() => self.skipWaiting())
  )
})

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches.keys()
      .then((names) =>
        Promise.all(
          names
            .filter((name) => name !== CACHE_NAME)
            .map((name) => caches.delete(name))
        )
      )
      .then(() => self.clients.claim())
  )
})

self.addEventListener('fetch', (event) => {
  const { request } = event
  if (request.method !== 'GET') return

  const url = new URL(request.url)
  if (url.origin !== self.location.origin) return
  if (
    url.pathname.includes('/api/') ||
    url.pathname.endsWith('/nostr') ||
    url.pathname.endsWith('/ws')
  ) {
    return
  }
  if ((request.headers.get('accept') || '').includes('application/nostr+json')) {
    return
  }

  const scopePath = new URL('./', self.location.href).pathname
  const relPath = url.pathname.startsWith(scopePath)
    ? url.pathname.slice(scopePath.length)
    : url.pathname.replace(/^\/+/, '')

  // Network-first for HTML navigations so fresh deploys arrive immediately with offline fallback
  if (request.mode === 'navigate' || (request.headers.get('accept') || '').includes('text/html')) {
    event.respondWith(
      fetch(request, { cache: 'no-cache' })
        .then((response) => {
          if (response && response.ok) {
            const clone = response.clone()
            event.waitUntil(
              caches.open(CACHE_NAME).then((cache) => cache.put(request, clone))
            )
          }
          return response
        })
        .catch(async () => {
          const cached = await caches.match(request)
          return cached || (await caches.match('./index.html')) || caches.match('./')
        })
    )
    return
  }

  // Network-first for ./style.css and ./js/* so new HTML never executes against stale cached JS/CSS
  if (relPath === 'style.css' || relPath.startsWith('js/')) {
    event.respondWith(
      fetch(request, { cache: 'no-cache' })
        .then((response) => {
          if (response && response.ok) {
            const clone = response.clone()
            event.waitUntil(
              caches.open(CACHE_NAME).then((cache) => cache.put(request, clone))
            )
          }
          return response
        })
        .catch(async () => {
          const cached = await caches.match(request)
          if (cached) return cached
          throw new Error(`Offline and uncached: ${request.url}`)
        })
    )
    return
  }

  // Stale-while-revalidate for static icons, SVGs, PNGs, and manifest assets
  event.respondWith(
    caches.open(CACHE_NAME).then(async (cache) => {
      const cached = await cache.match(request)
      const networkFetch = fetch(request)
        .then((response) => {
          if (response && response.ok) {
            const clone = response.clone()
            event.waitUntil(cache.put(request, clone))
          }
          return response
        })
        .catch(() => cached)

      if (cached) {
        event.waitUntil(networkFetch)
        return cached
      }
      return networkFetch
    })
  )
})
