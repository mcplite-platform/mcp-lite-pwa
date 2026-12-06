// Backup / restore with verification.
// A backup is a JSON file: every user store, row counts, a SHA-256 per store and one
// manifest hash over all of them. Restore verifies EVERYTHING first (format, schema,
// counts, hashes, audit chain), saves an automatic pre-restore snapshot, then replaces the
// data in ONE transaction: either the whole backup is in, or nothing changed.
// Not included: the device private key (non-extractable by design) and old snapshots.
// A restored backup keeps this device's own identity.
import { canonical, hashObj, sha256Text, nowIso, uuid } from './util.js';
import { verifyChain, appendAudit } from './audit.js';
import { SCHEMA_VERSION } from './policy.js';

export const BACKUP_FORMAT = 'mcplite-backup/1';
export const DATA_STORES = ['tasks', 'dedupe', 'nonces', 'audit', 'research', 'skills', 'devices', 'ports'];
const META_KEYS = ['audit_head', 'lamport', 'settings', 'last_verified'];
const KEEP_SNAPSHOTS = 3;

export async function collect(store) {
  return store.tx([...DATA_STORES, 'meta'], 'readonly', async (t) => {
    const stores = {};
    for (const s of DATA_STORES) stores[s] = await t.all(s);
    const meta = [];
    for (const k of META_KEYS) { const v = await t.get('meta', k); if (v) meta.push(v); }
    const device = await t.get('meta', 'device');
    return { stores, meta, device };
  });
}

export function buildBackup({ stores, meta, device }, appVersion) {
  const counts = {}, hashes = {};
  for (const s of DATA_STORES) { counts[s] = stores[s].length; hashes[s] = hashObj(stores[s]); }
  hashes.meta = hashObj(meta);
  const header = {
    format: BACKUP_FORMAT, schema_version: SCHEMA_VERSION, app_version: appVersion,
    created_at: nowIso(), source_device: device ? device.device_id : null, counts, hashes,
  };
  return { header, manifest_hash: hashObj(header), stores, meta };
}

export async function createBackup(store, appVersion) {
  return buildBackup(await collect(store), appVersion);
}

export function verifyBackup(b) {
  const errors = [];
  if (!b || typeof b !== 'object' || !b.header) return { ok: false, errors: ['NOT_A_BACKUP'] };
  const h = b.header;
  if (h.format !== BACKUP_FORMAT) errors.push('WRONG_FORMAT');
  if (h.schema_version > SCHEMA_VERSION) errors.push('NEWER_SCHEMA_' + h.schema_version);
  if (hashObj(h) !== b.manifest_hash) errors.push('MANIFEST_HASH_MISMATCH');
  for (const s of DATA_STORES) {
    const rows = b.stores?.[s];
    if (!Array.isArray(rows)) { errors.push('MISSING_STORE_' + s); continue; }
    if (rows.length !== h.counts?.[s]) errors.push('COUNT_MISMATCH_' + s);
    if (hashObj(rows) !== h.hashes?.[s]) errors.push('HASH_MISMATCH_' + s);
  }
  if (!Array.isArray(b.meta) || hashObj(b.meta) !== h.hashes?.meta) errors.push('HASH_MISMATCH_meta');
  if (!errors.length) {
    const head = b.meta.find((m) => m.k === 'audit_head');
    const chain = verifyChain(b.stores.audit, head);
    if (!chain.ok) errors.push('AUDIT_CHAIN_' + chain.reason);
    for (const tk of b.stores.tasks) {
      if (hashObj({ kind: tk.kind, title: tk.title, payload: tk.payload }) !== tk.payload_hash) { errors.push('TASK_PAYLOAD_HASH_' + tk.task_id); break; }
    }
  }
  return { ok: errors.length === 0, errors, counts: h.counts };
}

export async function restoreBackup(store, b, appVersion) {
  const v = verifyBackup(b);
  if (!v.ok) return { ok: false, errors: v.errors };
  const pre = await createBackup(store, appVersion);          // automatic pre-restore snapshot
  const snapId = 'pre-restore-' + nowIso() + '-' + uuid().slice(0, 8);
  await store.tx([...DATA_STORES, 'meta', 'snapshots'], 'readwrite', async (t) => {
    const snaps = (await t.all('snapshots')).sort((a, c) => (a.created_at < c.created_at ? -1 : 1));
    while (snaps.length >= KEEP_SNAPSHOTS) await t.del('snapshots', snaps.shift().id);
    await t.put('snapshots', { id: snapId, created_at: nowIso(), backup: pre });
    for (const s of DATA_STORES) {
      await t.clear(s);
      for (const row of b.stores[s]) {
        // never import a foreign SELF identity: the restoring device stays itself
        if (s === 'devices' && row.trust === 'SELF') continue;
        await t.put(s, row);
      }
    }
    const self = await t.get('meta', 'device');
    if (self) await t.put('devices', { device_id: self.device_id, name: self.name, public_jwk: self.public_jwk, trust: 'SELF', added_at: self.created_at });
    for (const k of META_KEYS) await t.del('meta', k);
    for (const m of b.meta) await t.put('meta', m);
    await appendAudit(t, 'BACKUP_RESTORED', { source_device: b.header.source_device, created_at: b.header.created_at, snapshot: snapId });
  });
  return { ok: true, snapshot: snapId, counts: v.counts };
}

export async function listSnapshots(store) {
  const all = await store.tx(['snapshots'], 'readonly', (t) => t.all('snapshots'));
  return all.map((s) => ({ id: s.id, created_at: s.created_at, counts: s.backup.header.counts }));
}
export async function getSnapshot(store, id) {
  const s = await store.tx(['snapshots'], 'readonly', (t) => t.get('snapshots', id));
  return s && s.backup;
}

export const backupFileText = (b) => JSON.stringify(b);
export const backupDigest = (text) => sha256Text(text);
export { canonical };
