/* متابعة العمل — كاش كامل للعمل أوفلاين، ومسح النسخ القديمة عند أي تحديث */
const VER = 'mt-v1.0.3';
const ASSETS = [
  './',
  './index.html',
  './shell.css',
  './lock-config.js',
  './boot.js',
  './app.js',
  './manifest.json',
  './icons/logo.png',
  './icons/icon-192.png',
  './icons/icon-512.png',
  './icons/icon-maskable-192.png',
  './icons/icon-maskable-512.png',
  './icons/apple-touch-icon.png',
  './fonts/plex-arabic-400.woff2',
  './fonts/plex-arabic-700.woff2',
  './fonts/plex-latin-400.woff2',
  './fonts/plex-latin-700.woff2'
];

self.addEventListener('install', (e) => {
  e.waitUntil(
    caches.open(VER)
      .then((c) => c.addAll(ASSETS))
      .then(() => self.skipWaiting())
  );
});

self.addEventListener('activate', (e) => {
  e.waitUntil(
    caches.keys()
      .then((ks) => Promise.all(ks.filter((k) => k !== VER).map((k) => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});

self.addEventListener('message', (e) => {
  if (e.data === 'skip-waiting') self.skipWaiting();
});

self.addEventListener('fetch', (e) => {
  const req = e.request;
  if (req.method !== 'GET') return;
  const url = new URL(req.url);
  if (url.origin !== self.location.origin) return;

  // صفحات: من الشبكة الأول (عشان مفيش نسخة قديمة)، ولو مفيش نت من الكاش
  if (req.mode === 'navigate') {
    e.respondWith(
      fetch(req)
        .then((r) => {
          const cp = r.clone();
          caches.open(VER).then((c) => c.put('./index.html', cp)).catch(() => {});
          return r;
        })
        .catch(() => caches.match('./index.html').then((r) => r || caches.match('./')))
    );
    return;
  }

  // ملفات: من الكاش الأول، وبنحدّثه في الخلفية
  e.respondWith(
    caches.match(req).then((hit) => {
      if (hit) {
        fetch(req).then((r) => {
          if (r && r.ok) caches.open(VER).then((c) => c.put(req, r.clone())).catch(() => {});
        }).catch(() => {});
        return hit;
      }
      return fetch(req).then((r) => {
        if (r && r.ok) {
          const cp = r.clone();
          caches.open(VER).then((c) => c.put(req, cp)).catch(() => {});
        }
        return r;
      });
    })
  );
});
