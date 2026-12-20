const BASE_PATH = '__BASE_PATH__';
const CACHE_VERSION = '__CACHE_VERSION__';
const CACHE_PREFIX = 'casspeed-cache-';
const CACHE_NAME = `${CACHE_PREFIX}${CACHE_VERSION}`;
const STRINGS_CACHE = 'casspeed-offline-strings';
const NAV_TIMEOUT_MS = 8000;
const MAX_VARIANT_CLIENTS = 256;
const MAX_OFFLINE_PAGES = 200;
const MAX_OFFLINE_CACHE_BYTES = 50 * 1024 * 1024;
const activeVariants = new Map();
const PRECACHE_ASSETS = [
  `${BASE_PATH}/static/css/common.css?v=${CACHE_VERSION}`,
  `${BASE_PATH}/static/css/components.css?v=${CACHE_VERSION}`,
  `${BASE_PATH}/static/css/public.css?v=${CACHE_VERSION}`,
  `${BASE_PATH}/static/css/admin.css?v=${CACHE_VERSION}`,
  `${BASE_PATH}/static/js/app.js?v=${CACHE_VERSION}`,
  `${BASE_PATH}/static/img/pwa-icon.svg?v=${CACHE_VERSION}`,
  `${BASE_PATH}/static/icons/icon-192.png?v=${CACHE_VERSION}`,
  `${BASE_PATH}/static/icons/icon-512.png?v=${CACHE_VERSION}`,
  `${BASE_PATH}/static/icons/icon-maskable-192.png?v=${CACHE_VERSION}`,
  `${BASE_PATH}/static/icons/icon-maskable-512.png?v=${CACHE_VERSION}`
];

self.addEventListener('install', event => {
  event.waitUntil(caches.open(CACHE_NAME).then(cache => cache.addAll(PRECACHE_ASSETS)));
});

self.addEventListener('activate', event => {
  event.waitUntil(caches.keys().then(keys => Promise.all(
    keys.filter(key => key.startsWith(CACHE_PREFIX) && key !== CACHE_NAME).map(key => caches.delete(key))
  )).then(() => self.clients.claim()));
});

self.addEventListener('message', event => {
  if (event.data && event.data.type === 'SKIP_WAITING') self.skipWaiting();
  if (event.data && event.data.type === 'CLEAR_OFFLINE_VARIANT' && event.source && event.source.id) {
    activeVariants.delete(event.source.id);
  }
  if (event.data && event.data.type === 'OFFLINE_VARIANT' && /^[a-f0-9]{24}$/.test(event.data.variant || '') && event.source && event.source.id) {
    rememberVariant(event.source.id, event.data.variant);
  }
});

function rememberVariant(clientId, variant) {
  activeVariants.delete(clientId);
  activeVariants.set(clientId, variant);
  while (activeVariants.size > MAX_VARIANT_CLIENTS) activeVariants.delete(activeVariants.keys().next().value);
}

function withTimeout(promise, ms) {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('navigation timeout')), ms);
    promise.then(value => { clearTimeout(timer); resolve(value); }, error => { clearTimeout(timer); reject(error); });
  });
}

async function fetchNavigation(request) {
  try {
    return await withTimeout(fetch(request), NAV_TIMEOUT_MS);
  } catch (_) {
    return withTimeout(fetch(request), NAV_TIMEOUT_MS);
  }
}

function escapeHtml(value) {
  return String(value).replace(/[&<>\"]/g, character => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '\"': '&quot;' }[character]));
}

function isAPIPath(pathname) {
  return pathname.startsWith(`${BASE_PATH}/api/`) || pathname === `${BASE_PATH}/api`;
}

function offlineCacheKey(variant, pageURL) {
  return new URL(`${BASE_PATH}/__offline/${variant}${pageURL.pathname}${pageURL.search}`, self.location.origin);
}

async function deleteOfflineCopies(cache, pageURL) {
  const marker = `${BASE_PATH}/__offline/`;
  const keys = await cache.keys();
  await Promise.all(keys.filter(key => {
    const stored = new URL(key.url);
    if (!stored.pathname.startsWith(marker)) return false;
    const suffix = stored.pathname.slice(marker.length);
    const separator = suffix.indexOf('/');
    return separator >= 0 && suffix.slice(separator) === pageURL.pathname && stored.search === pageURL.search;
  }).map(key => cache.delete(key)));
}

async function cacheOfflinePage(cache, key, response) {
  // The synthetic key carries every rendering variant, so Cache API Vary matching is unnecessary.
  let body;
  try {
    body = await response.clone().arrayBuffer();
  } catch (_) {
    return false;
  }
  if (body.byteLength > MAX_OFFLINE_CACHE_BYTES) return false;
  const keys = await cache.keys();
  let cachedBytes = 0;
  for (const oldKey of keys) {
    if (oldKey.url === key.url || !new URL(oldKey.url).pathname.startsWith(`${BASE_PATH}/__offline/`)) continue;
    const oldResponse = await cache.match(oldKey);
    cachedBytes += Number(oldResponse && oldResponse.headers.get('X-Offline-Size')) || 0;
  }
  if (cachedBytes + body.byteLength > MAX_OFFLINE_CACHE_BYTES) return false;
  if (self.navigator && self.navigator.storage && typeof self.navigator.storage.estimate === 'function') {
    try {
      const estimate = await self.navigator.storage.estimate();
      const free = Number(estimate.quota) - Number(estimate.usage);
      if (Number.isFinite(free) && free < body.byteLength) return false;
    } catch (_) {}
  }
  const headers = new Headers(response.headers);
  headers.delete('Vary');
  headers.set('X-Offline-Size', String(body.byteLength));
  await cache.put(key, new Response(body, {
    status: response.status,
    statusText: response.statusText,
    headers
  }));
  const pages = (await cache.keys()).filter(request => new URL(request.url).pathname.startsWith(`${BASE_PATH}/__offline/`));
  for (const oldPage of pages.slice(0, Math.max(0, pages.length - MAX_OFFLINE_PAGES))) await cache.delete(oldPage);
  return true;
}

async function offlineFallbackResponse(requestURL) {
  const fallback = {
    lang: 'en', dir: 'ltr', title: 'Offline', heading: 'You are offline',
    message: 'This page could not be loaded and no cached copy is available. Check your connection and try again.',
    unavailable_title: 'Unavailable', unavailable_heading: 'This page could not be loaded',
    unavailable_message: 'The site did not respond. It may be restarting; this page tries again automatically.',
    reload: 'Reload'
  };
  try {
    const response = await (await caches.open(STRINGS_CACHE)).match('/offline-strings.json');
    if (response) Object.assign(fallback, await response.json());
  } catch (_) {}
  const offline = self.navigator.onLine === false;
  const title = offline ? fallback.title : fallback.unavailable_title;
  const heading = offline ? fallback.heading : fallback.unavailable_heading;
  const message = offline ? fallback.message : fallback.unavailable_message;
  let target = '/';
  try {
    const url = new URL(requestURL, self.location.origin);
    if (url.origin === self.location.origin) target = url.pathname + url.search;
  } catch (_) {}
  return new Response('<!doctype html><html lang="' + escapeHtml(fallback.lang) + '" dir="' + escapeHtml(fallback.dir)
    + '"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
    + '<meta name="color-scheme" content="dark light"><meta http-equiv="refresh" content="10"><title>'
    + escapeHtml(title) + '</title></head><body><main><h1>' + escapeHtml(heading) + '</h1><p>'
    + escapeHtml(message) + '</p><a href="' + escapeHtml(target) + '">' + escapeHtml(fallback.reload)
    + '</a></main></body></html>', {
    status: 503,
    statusText: 'Service Unavailable',
    headers: { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' }
  });
}

self.addEventListener('fetch', event => {
  const request = event.request;
  const url = new URL(request.url);
  if (request.method !== 'GET' || url.origin !== self.location.origin || isAPIPath(url.pathname) || request.headers.has('Upgrade')) return;
  if (url.pathname.startsWith(`${BASE_PATH}/__offline/`)) {
    event.respondWith(Promise.resolve(new Response('', { status: 404, statusText: 'Not Found' })));
    return;
  }

  if (request.mode === 'navigate') {
    event.respondWith(fetchNavigation(request).then(async response => {
      try {
        const cache = await caches.open(CACHE_NAME);
        const variant = response.headers.get('X-Offline-Variant') || '';
        if (response.ok && !response.redirected && response.headers.get('X-Offline-Cache') === 'public' && /^[a-f0-9]{24}$/.test(variant)) {
          const stored = await cacheOfflinePage(cache, offlineCacheKey(variant, url), response);
          if (stored && event.clientId) rememberVariant(event.clientId, variant);
          if (!stored) {
            await deleteOfflineCopies(cache, url);
            if (event.clientId) activeVariants.delete(event.clientId);
          }
        } else {
          await deleteOfflineCopies(cache, url);
          if (event.clientId) activeVariants.delete(event.clientId);
        }
      } catch (_) {}
      return response;
    }).catch(async () => {
      try {
        const variant = activeVariants.get(event.clientId);
        if (!variant || !/^[a-f0-9]{24}$/.test(variant)) return offlineFallbackResponse(url.href);
        const cached = await (await caches.open(CACHE_NAME)).match(offlineCacheKey(variant, url));
        if (cached) return cached;
      } catch (_) {}
      return offlineFallbackResponse(url.href);
    }).catch(() => offlineFallbackResponse(request.url)));
    return;
  }

  if (url.pathname.startsWith(BASE_PATH + '/static/')) {
    if (url.pathname === BASE_PATH + '/static/css/runtime.css') {
      event.respondWith(fetch(request).then(async response => {
        if (response.ok && !response.redirected) {
          try {
            await (await caches.open(CACHE_NAME)).put(request, response.clone());
          } catch (_) {}
        }
        return response;
      }).catch(async () => {
        try {
          const cached = await (await caches.open(CACHE_NAME)).match(request);
          if (cached) return cached;
        } catch (_) {}
        return new Response('', { status: 504, statusText: 'Gateway Timeout' });
      }));
      return;
    }
    event.respondWith(caches.open(CACHE_NAME).then(cache => cache.match(request)).then(cached => {
      if (cached) return cached;
      return fetch(request).then(async response => {
        if (response.ok && !response.redirected) {
          try {
            await (await caches.open(CACHE_NAME)).put(request, response.clone());
          } catch (_) {}
        }
        return response;
      });
    }).catch(() => new Response('', { status: 504, statusText: 'Gateway Timeout' })));
    return;
  }

  event.respondWith(fetch(request).catch(async () => {
    try {
      const cached = await (await caches.open(CACHE_NAME)).match(request);
      if (cached) return cached;
    } catch (_) {}
    return new Response('', { status: 504, statusText: 'Gateway Timeout' });
  }).catch(() => new Response('', { status: 504, statusText: 'Gateway Timeout' })));
});
