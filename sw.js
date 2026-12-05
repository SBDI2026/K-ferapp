// Offline-Speicher der App-Dateien. Bei jeder neuen App-Version CACHE hochzaehlen.
// Kundendaten liegen NICHT hier, sondern verschluesselt in der Datenbank des Browsers (IndexedDB).
const CACHE = "bk-kunden-h1.0.0";
const FILES = ["./", "./index.html", "./app.js", "./manifest.webmanifest", "./icon-192.png", "./icon-512.png"];

self.addEventListener("install", (e) => {
  e.waitUntil(caches.open(CACHE).then((c) => c.addAll(FILES)).then(() => self.skipWaiting()));
});

self.addEventListener("activate", (e) => {
  e.waitUntil(caches.keys().then((keys) => Promise.all(keys.filter((k) => k !== CACHE).map((k) => caches.delete(k))))
    .then(() => self.clients.claim()));
});

// Erst Netz (damit Updates ankommen) – aber hoechstens 3 Sekunden warten (schwaches Netz im Wald),
// danach bzw. ohne Netz aus dem Speicher.
function ausSpeicher(req) {
  return caches.match(req, { ignoreSearch: true }).then((r) => r || caches.match("./index.html"));
}

self.addEventListener("fetch", (e) => {
  if (e.request.method !== "GET" || new URL(e.request.url).origin !== self.location.origin) return;
  e.respondWith(new Promise((resolve) => {
    let fertig = false;
    const timer = setTimeout(() => {
      ausSpeicher(e.request).then((r) => { if (r && !fertig) { fertig = true; resolve(r); } });
    }, 3000);
    fetch(e.request).then((r) => {
      if (r.ok) {
        const copy = r.clone();
        caches.open(CACHE).then((c) => c.put(e.request, copy));
      }
      clearTimeout(timer);
      if (!fertig) { fertig = true; resolve(r); }
    }).catch(() => {
      clearTimeout(timer);
      ausSpeicher(e.request).then((r) => { if (!fertig) { fertig = true; resolve(r || Response.error()); } });
    });
  }));
});
