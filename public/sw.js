const CACHE_NAME = 'raja-game-shell-v1';
const APP_URL = new URL('/', self.location.origin).href;

self.addEventListener('install', event => {
  event.waitUntil(self.skipWaiting());
});

self.addEventListener('activate', event => {
  event.waitUntil((async () => {
    const names = await caches.keys();
    await Promise.all(names.filter(name => name.startsWith('raja-game-shell-') && name !== CACHE_NAME).map(name => caches.delete(name)));
    await self.clients.claim();
  })());
});

self.addEventListener('fetch', event => {
  const request = event.request;
  const url = new URL(request.url);

  // Cache only the app's HTML entry point. Never cache API responses,
  // login/session data, points, deposits, withdrawals, or game results.
  if (request.method !== 'GET' || request.mode !== 'navigate' ||
      url.origin !== self.location.origin || url.pathname !== '/') return;

  event.respondWith((async () => {
    const cache = await caches.open(CACHE_NAME);
    const cached = await cache.match(APP_URL);

    // Refresh the shell in the background. If Render is waking up,
    // show the last saved app screen after a short wait instead.
    const network = fetch(request).then(response => {
      if (response && response.ok) cache.put(APP_URL, response.clone());
      return response;
    });

    if (!cached) return network;

    let timeoutId;
    const timeout = new Promise(resolve => {
      timeoutId = setTimeout(() => resolve(cached), 1800);
    });
    const result = await Promise.race([network, timeout]);
    clearTimeout(timeoutId);
    network.catch(() => {});
    return result;
  })());
});
