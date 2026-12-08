// Home Security service worker: app shell (network-first) + push notifications.
const SHELL = 'hs-shell-v15';
const SHELL_FILES = ['./', 'index.html', 'styles.css', 'app.js', 'config.js', 'manifest.webmanifest', 'icons/icon.svg', 'icons/icon-192.png', 'icons/badge.png'];

self.addEventListener('install', (e) => {
  e.waitUntil(caches.open(SHELL).then((c) => c.addAll(SHELL_FILES)).then(() => self.skipWaiting()));
});
self.addEventListener('activate', (e) => {
  e.waitUntil(caches.keys().then((ks) => Promise.all(ks.filter((k) => k !== SHELL).map((k) => caches.delete(k)))).then(() => self.clients.claim()));
});
self.addEventListener('fetch', (e) => {
  const u = new URL(e.request.url);
  if (e.request.method !== 'GET' || u.origin !== location.origin) return;
  e.respondWith(fetch(e.request, { cache: 'no-cache' }).then((r) => {
    if (r.ok) { const cp = r.clone(); caches.open(SHELL).then((c) => c.put(e.request, cp)); }
    return r;
  }).catch(() => caches.match(e.request, { ignoreSearch: true }).then((m) => m || caches.match('index.html'))));
});

self.addEventListener('push', (e) => {
  let p = {};
  try { p = e.data ? e.data.json() : {}; } catch { p = { title: 'Home Security', body: e.data?.text() || '' }; }
  const isAlert = p.t === 'alert';
  const opts = {
    body: p.body || '',
    icon: 'icons/icon-192.png',
    badge: 'icons/badge.png',
    tag: isAlert ? 'hs-alert' : p.t === 'mode' ? 'hs-mode' : p.t === 'login' || p.t === 'login-ok' ? 'hs-login' : 'hs-info',
    renotify: true,
    requireInteraction: isAlert || p.t === 'login',
    vibrate: isAlert ? [800, 200, 800, 200, 800, 200, 800, 200, 1500] : p.t === 'login' ? [400, 200, 400] : [100],
    timestamp: p.at ? Date.parse(p.at) : Date.now(),
    data: { id: p.id || null, t: p.t || '' },
    actions: isAlert ? [{ action: 'ack', title: 'Stop siren' }, { action: 'open', title: 'View' }] : [],
  };
  if (p.image) opts.image = p.image;
  e.waitUntil(Promise.all([
    self.registration.showNotification(p.title || 'Home Security', opts),
    self.clients.matchAll({ type: 'window', includeUncontrolled: true }).then((cs) => cs.forEach((c) => c.postMessage({ t: p.t || 'info', id: p.id || null }))),
  ]));
});

self.addEventListener('notificationclick', (e) => {
  e.notification.close();
  const d = e.notification.data || {};
  const hash = e.action === 'ack' ? '#/do/ack' : d.id ? `#/alert/${d.id}` : '#/';
  const target = new URL(`./${hash}`, self.registration.scope).href;
  e.waitUntil(self.clients.matchAll({ type: 'window', includeUncontrolled: true }).then(async (cs) => {
    const c = cs.find((x) => x.url.startsWith(self.registration.scope));
    if (c) { await c.focus(); c.postMessage({ t: 'nav', hash }); return; }
    return self.clients.openWindow(target);
  }));
});
