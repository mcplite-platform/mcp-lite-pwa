/* MCP Lite service worker: offline app shell with versioned, integrity-checked cache.
 * BUILD_ID and ASSETS are filled in by tools/build.py (this template is not served as-is).
 * Safe update rules:
 *  1. Every asset of the new version is downloaded with cache:'reload' and its SHA-256 is
 *     compared with the build manifest. One mismatch or network error => install fails,
 *     the half-written cache is deleted and the OLD version keeps serving (interrupted update).
 *  2. A completion marker is written last; a cache without it is never used.
 *  3. Old caches are deleted only in activate, i.e. after the new cache is complete.
 *  4. The new version waits until the user presses "update" (SKIP_WAITING) so an open
 *     page never mixes files of two versions.
 * The worker only handles same-origin GET requests. It never caches anything else. */
const BUILD_ID = "0.1.0-45ba2f6e6dfe";
const ASSETS = [
 {
  "url": "build-info.json",
  "sha256": "8ed8585f1a7cdcef35ecc6a98b5ae9e9082f861e26f87eaed1b3026aee073fc1"
 },
 {
  "url": "core/adapter.js",
  "sha256": "8d6bd4275dd90435563999ea14cfe0f58e226babfd01a6b393a521c749cfe914"
 },
 {
  "url": "core/audit.js",
  "sha256": "d105eb257853336f1db961ab571c38d6fd5af2e0cf5181f1ce71b413105ef338"
 },
 {
  "url": "core/backup.js",
  "sha256": "2685679fc8494f7a8044325bc9f7045fe9cd43a216382d8bd8a5e13365e1ae8f"
 },
 {
  "url": "core/checks.js",
  "sha256": "525788fbc7b1ff1d6bc83ee5c39d90b313d4909615ebf499c4dbcc00575c95c1"
 },
 {
  "url": "core/device.js",
  "sha256": "6ad2ac7a14b345da92e0cad7d4ebad51a07a33696e8548fc2b1e598b4163a4e8"
 },
 {
  "url": "core/ledger.js",
  "sha256": "307a08aa67d195b9e4e8f8a9d23a82ffe962e6e7912d4e0a85c100812a0abdc6"
 },
 {
  "url": "core/library.js",
  "sha256": "10db37b6400cc61a77cdfcc9f82113769e294bd35f353c40092b125f01f63aa9"
 },
 {
  "url": "core/merge.js",
  "sha256": "949a3bd7c3e14165abeb2421b95e64c01eab4edf17d0f660d957815379ddf213"
 },
 {
  "url": "core/policy.js",
  "sha256": "29daccb2fcea31e266844ea81ebcb79ed7343325bc150b663ebd38ea6452110c"
 },
 {
  "url": "core/ports.js",
  "sha256": "113dbaa0c618240d901a67579a48ddcce38287ee78ada9766469fc1e100a99c9"
 },
 {
  "url": "core/receivers.js",
  "sha256": "5066cfcf9b2c1b96b74a2f5edf10fd60291137cfa9f47d8a81919cc85d06c9a7"
 },
 {
  "url": "core/resources.js",
  "sha256": "0391381f767572a4eca0dfbbbf912494bac655e8ff03f379344f709afac1d078"
 },
 {
  "url": "core/store.js",
  "sha256": "1fa2855e1be306d03466dad5f8930df073c34e3b8c2fd689044a4da768831f12"
 },
 {
  "url": "core/sync.js",
  "sha256": "1864bc9bb3db67e69f4e0709cf2c36a91bab331e43a2bba2bf544a64cb6b713e"
 },
 {
  "url": "core/util.js",
  "sha256": "b12386e419264f0aa128ed0cf126be29826a7c16b588521f4ae9e4aa52b2be12"
 },
 {
  "url": "css/app.css",
  "sha256": "870be4dfde4bd74bd07b2de7a492c11cff4d5b263bc03825055586939dcbb5ca"
 },
 {
  "url": "icons/icon-192.png",
  "sha256": "589f6d815e571dbf6c6345687aa2de3b014cf468c13eb8d999e29eb2988d3f0c"
 },
 {
  "url": "icons/icon-512.png",
  "sha256": "1c8f96e9945bf5e907084ef6b94807bb6d372cc00c935bf0a9ed22179f8ed28a"
 },
 {
  "url": "icons/icon-maskable-512.png",
  "sha256": "fd0f7efb83de47c5689e400a4b1ef65d576ce9adac5e05ba2049541093e81b98"
 },
 {
  "url": "icons/icon.svg",
  "sha256": "8bd28707fb33063e8de00c7494e574159f8a0654d5f526a573a34f9af8f206a8"
 },
 {
  "url": "index.html",
  "sha256": "30036354055f21b4713472dd4b9be5490279c12617a75d8544709a7bf21b9bdc"
 },
 {
  "url": "js/app.js",
  "sha256": "1ca32c90c9a572f04b7707509da1b67027544825ff6aaa3298e7cef3c61f05c6"
 },
 {
  "url": "manifest.webmanifest",
  "sha256": "59144a49394b310967b29ce0c2872fb065c664748367517e5005be0c260d1a7c"
 }
];
const PREFIX = 'mcplite-shell-';
const CACHE = PREFIX + BUILD_ID;
const MARKER = '__complete__';

const scopeUrl = (p) => new URL(p, self.registration.scope).href;

async function sha256Hex(buf) {
  const d = await crypto.subtle.digest('SHA-256', buf);
  return [...new Uint8Array(d)].map((x) => x.toString(16).padStart(2, '0')).join('');
}

async function precache() {
  await caches.delete(CACHE);                      // leftovers of an earlier interrupted attempt
  const cache = await caches.open(CACHE);
  try {
    for (const a of ASSETS) {
      const res = await fetch(scopeUrl(a.url), { cache: 'reload', credentials: 'same-origin' });
      if (!res.ok) throw new Error('HTTP_' + res.status + ' ' + a.url);
      const buf = await res.clone().arrayBuffer();
      const got = await sha256Hex(buf);
      if (got !== a.sha256) throw new Error('INTEGRITY_MISMATCH ' + a.url);
      await cache.put(scopeUrl(a.url), new Response(buf, { status: 200, headers: { 'Content-Type': res.headers.get('Content-Type') || 'application/octet-stream' } }));
    }
    await cache.put(scopeUrl(MARKER), new Response(BUILD_ID));
  } catch (e) {
    await caches.delete(CACHE);
    throw e;
  }
}

self.addEventListener('install', (event) => { event.waitUntil(precache()); });

self.addEventListener('activate', (event) => {
  event.waitUntil((async () => {
    for (const k of await caches.keys()) if (k.startsWith(PREFIX) && k !== CACHE) await caches.delete(k);
    await self.clients.claim();
  })());
});

self.addEventListener('message', (event) => {
  if (event.data && event.data.type === 'SKIP_WAITING') self.skipWaiting();
});

async function fromShell(request, isNav) {
  const cache = await caches.open(CACHE);
  if (!(await cache.match(scopeUrl(MARKER)))) return fetch(request);
  const hit = await cache.match(isNav ? scopeUrl('index.html') : request, { ignoreSearch: true });
  if (hit) return hit;
  try { return await fetch(request); } catch {
    return new Response('ออฟไลน์: ไม่มีไฟล์นี้ในเครื่อง', { status: 504, headers: { 'Content-Type': 'text/plain; charset=utf-8' } });
  }
}

self.addEventListener('fetch', (event) => {
  const req = event.request;
  if (req.method !== 'GET') return;
  const url = new URL(req.url);
  if (url.origin !== self.location.origin) return;
  if (url.pathname.endsWith('/sw.js')) return;
  // Connectivity probe from the page: must reach the real server, never the cache.
  if (url.searchParams.has('__probe')) return;
  event.respondWith(fromShell(req, req.mode === 'navigate'));
});
