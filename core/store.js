// Local database: ONE IndexedDB database per origin (no duplicate databases).
// Every multi-record change goes through tx(), which is all-or-nothing:
// if the callback throws, the IndexedDB transaction is aborted and nothing is written.
// Inside a callback only store operations may be awaited (no fetch/crypto.subtle),
// otherwise the browser auto-commits early. MemoryStore mirrors the API for Node tests.

import { SCHEMA_VERSION } from './policy.js';

export const STORES = {
  meta: 'k',
  tasks: 'task_id',
  dedupe: 'key',
  nonces: 'nonce',
  audit: 'seq',
  research: 'id',
  skills: 'id',
  devices: 'device_id',
  ports: 'id',
  keys: 'id',
  snapshots: 'id',
};
export const DB_NAME = 'mcplite';

function req(r) {
  return new Promise((resolve, reject) => {
    r.onsuccess = () => resolve(r.result);
    r.onerror = () => reject(r.error);
  });
}

export class IDBStore {
  static async open(name = DB_NAME) {
    const db = await new Promise((resolve, reject) => {
      const r = indexedDB.open(name, SCHEMA_VERSION);
      r.onupgradeneeded = (ev) => {
        const d = r.result;
        // Migration table: version -> steps. v1 creates every store.
        if (ev.oldVersion < 1) {
          for (const [s, key] of Object.entries(STORES)) {
            const os = d.createObjectStore(s, { keyPath: key });
            if (s === 'tasks') os.createIndex('state', 'state');
          }
        }
      };
      r.onsuccess = () => resolve(r.result);
      r.onerror = () => reject(r.error);
      r.onblocked = () => reject(new Error('DB_BLOCKED_BY_OTHER_TAB'));
    });
    db.onversionchange = () => db.close();
    return new IDBStore(db);
  }
  constructor(db) { this.db = db; this.kind = 'indexeddb'; }
  tx(names, mode, fn) {
    return new Promise((resolve, reject) => {
      const t = this.db.transaction(names, mode, { durability: 'strict' });
      let result, failed = null;
      const api = {
        get: (s, k) => req(t.objectStore(s).get(k)),
        put: (s, v) => req(t.objectStore(s).put(v)),
        del: (s, k) => req(t.objectStore(s).delete(k)),
        all: (s) => req(t.objectStore(s).getAll()),
        clear: (s) => req(t.objectStore(s).clear()),
        count: (s) => req(t.objectStore(s).count()),
      };
      t.oncomplete = () => (failed ? reject(failed) : resolve(result));
      t.onabort = () => reject(failed || t.error || new Error('TX_ABORTED'));
      t.onerror = () => {};
      Promise.resolve()
        .then(() => fn(api))
        .then((r) => { result = r; })
        .catch((e) => { failed = e; try { t.abort(); } catch { /* already finished */ } });
    });
  }
  close() { this.db.close(); }
}

// In-memory twin used by Node unit tests: copy-on-write so a throwing callback leaves no trace.
export class MemoryStore {
  constructor() { this.kind = 'memory'; this.data = {}; for (const s of Object.keys(STORES)) this.data[s] = new Map(); }
  async tx(names, mode, fn) {
    const work = {};
    for (const s of names) work[s] = new Map([...this.data[s]].map(([k, v]) => [k, clone(v)]));
    const api = {
      get: async (s, k) => (work[s].has(k) ? clone(work[s].get(k)) : undefined),
      put: async (s, v) => { if (mode !== 'readwrite') throw new Error('READONLY_TX'); work[s].set(v[STORES[s]], clone(v)); },
      del: async (s, k) => { work[s].delete(k); },
      all: async (s) => [...work[s].values()].map((v) => clone(v)).sort(cmpKey(s)),
      clear: async (s) => { work[s].clear(); },
      count: async (s) => work[s].size,
    };
    const r = await fn(api);
    if (mode === 'readwrite') for (const s of names) this.data[s] = work[s];
    return r;
  }
  close() {}
}
// CryptoKey objects are kept by reference in memory (IndexedDB clones them natively).
const clone = (v) => { try { return structuredClone(v); } catch { return v; } };
const cmpKey = (s) => (a, b) => (a[STORES[s]] < b[STORES[s]] ? -1 : a[STORES[s]] > b[STORES[s]] ? 1 : 0);
