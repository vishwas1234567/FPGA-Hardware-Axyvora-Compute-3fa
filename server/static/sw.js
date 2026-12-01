/* ShrikeFi service worker: the app shell works offline (the vault needs no server).
 * API calls are never cached. Bump VERSION when static files change. */
const VERSION = "shrikefi-v3";
const SHELL = ["/", "/vault", "/style.css", "/app.js", "/vault.js", "/shrike-key.js", "/otpauth.js",
               "/webauthn-client.js", "/vendor/qrcode.min.js", "/icon.svg", "/manifest.webmanifest"];

self.addEventListener("install", (e) => {
  e.waitUntil(caches.open(VERSION).then((c) => c.addAll(SHELL)).then(() => self.skipWaiting()));
});

self.addEventListener("activate", (e) => {
  e.waitUntil(caches.keys().then((keys) => Promise.all(keys.filter((k) => k !== VERSION).map((k) => caches.delete(k))))
    .then(() => self.clients.claim()));
});

self.addEventListener("fetch", (e) => {
  const url = new URL(e.request.url);
  if (e.request.method !== "GET" || url.origin !== location.origin || url.pathname.startsWith("/api/") || url.pathname === "/healthz") return;
  // network first (always fresh when online), cache as the offline fallback
  e.respondWith(fetch(e.request).then((r) => {
    if (r.ok) { const copy = r.clone(); caches.open(VERSION).then((c) => c.put(e.request, copy)); }
    return r;
  }).catch(() => caches.match(e.request).then((m) => m || caches.match("/vault"))));
});
