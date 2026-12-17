// Decrypts the site in the browser. Every real file is stored encrypted (AES-GCM) in x/;
// the key is derived from the owner's password on the lock page and kept in IndexedDB.
// Without that key this worker passes requests through, so only the lock page shows.
const DB = "p5lock", STORE = "keys";
let key = null, manifest = null;

const idb = (mode, fn) => new Promise((resolve, reject) => {
  const open = indexedDB.open(DB, 1);
  open.onupgradeneeded = () => open.result.createObjectStore(STORE);
  open.onerror = () => reject(open.error);
  open.onsuccess = () => {
    const tx = open.result.transaction(STORE, mode);
    const req = fn(tx.objectStore(STORE));
    tx.oncomplete = () => { open.result.close(); resolve(req && req.result); };
    tx.onerror = () => { open.result.close(); reject(tx.error); };
  };
});
const loadKey = async () => { try { key = (await idb("readonly", (s) => s.get("k"))) || null; } catch (e) { key = null; } return key; };

const base = () => new URL(self.registration.scope);
const decrypt = async (bytes, id) => {
  const iv = bytes.slice(0, 12);
  return crypto.subtle.decrypt({ name: "AES-GCM", iv, additionalData: new TextEncoder().encode(id) }, key, bytes.slice(12));
};
const getManifest = async () => {
  if (manifest) return manifest;
  const res = await fetch(new URL("m.bin", base()), { cache: "no-cache" });
  const plain = await decrypt(new Uint8Array(await res.arrayBuffer()), "m.bin");
  manifest = JSON.parse(new TextDecoder().decode(plain));
  return manifest;
};

self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", (e) => e.waitUntil(self.clients.claim()));
self.addEventListener("message", (e) => {
  if (e.data === "lock") { key = null; manifest = null; }
});

const PUBLIC = new Set(["sw.js", "lock.json", "m.bin", "robots.txt"]);

self.addEventListener("fetch", (event) => {
  const req = event.request;
  const url = new URL(req.url);
  const scope = base();
  if (req.method !== "GET" || url.origin !== scope.origin || !url.pathname.startsWith(scope.pathname)) return;
  let path = decodeURIComponent(url.pathname.slice(scope.pathname.length));
  if (path === "" || path.endsWith("/")) path += "index.html";
  if (PUBLIC.has(path) || path.startsWith("x/")) return;
  event.respondWith(serve(req, path));
});

async function serve(req, path) {
  if (req.mode === "navigate" || !key) await loadKey(); // a lock elsewhere takes effect on the next page load
  if (!key) return fetch(req);
  let m;
  try { m = await getManifest(); } catch (e) { key = null; manifest = null; return fetch(req); }
  const item = m[path];
  if (!item) return new Response("Not found", { status: 404, headers: { "content-type": "text/plain" } });
  const res = await fetch(new URL(item.f, base()));
  if (!res.ok) return new Response("Not found", { status: 404 });
  const body = new Uint8Array(await decrypt(new Uint8Array(await res.arrayBuffer()), item.f));
  const headers = { "content-type": item.t, "cache-control": "no-store", "accept-ranges": "bytes" };
  // audio and video ask for byte ranges; Safari needs a 206 for them
  const range = /^bytes=(\d*)-(\d*)$/.exec(req.headers.get("range") || "");
  if (range) {
    const size = body.length;
    let start = range[1] === "" ? Math.max(0, size - Number(range[2])) : Number(range[1]);
    let end = range[1] !== "" && range[2] !== "" ? Math.min(Number(range[2]), size - 1) : size - 1;
    if (start >= size || start > end) return new Response(null, { status: 416, headers: { "content-range": `bytes */${size}` } });
    const part = body.slice(start, end + 1);
    return new Response(part, { status: 206, headers: { ...headers, "content-range": `bytes ${start}-${end}/${size}`, "content-length": String(part.length) } });
  }
  return new Response(body, { status: 200, headers: { ...headers, "content-length": String(body.length) } });
}
