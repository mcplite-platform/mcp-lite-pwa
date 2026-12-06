// Device-to-device sync without any server: a signed bundle file is exported on one
// device and imported on another (share sheet, USB, e-mail to yourself, ...).
// Import checks, in order, and fails closed:
//   format -> signature -> device_id bound to key -> sender trusted by the owner ->
//   not our own bundle -> freshness window -> every record well-formed and hash-correct ->
//   bundle_id never seen before (persistent replay protection) -> set-based merge.
// The nonce and the merge are written in ONE transaction (atomic).
import { hashObj, nowIso, uuid } from './util.js';
import { signObj, verifyObj, deviceIdFor } from './device.js';
import { mergeIncomingTx } from './ledger.js';
import { appendAudit } from './audit.js';
import { RANK } from './merge.js';

export const SYNC_FORMAT = 'mcplite-sync/1';
const MAX_AGE_MS = 365 * 24 * 3600 * 1000;
const MAX_SKEW_MS = 10 * 60 * 1000;

const SYNC_FIELDS = ['task_id', 'kind', 'title', 'payload', 'payload_hash', 'idempotency_key', 'origin_device',
  'lamport', 'fence_gen', 'state', 'candidates', 'created_at', 'updated_at', 'result'];

export async function exportBundle(store, device) {
  const tasks = await store.tx(['tasks'], 'readonly', (t) => t.all('tasks'));
  const body = {
    format: SYNC_FORMAT, bundle_id: uuid(), origin_device: device.device_id, origin_name: device.name,
    origin_public_jwk: device.public_jwk, created_at: nowIso(),
    tasks: tasks.map((x) => Object.fromEntries(SYNC_FIELDS.filter((f) => x[f] !== undefined).map((f) => [f, x[f]]))),
  };
  return { body, sig: await signObj(store, body) };
}

function checkRecord(r) {
  if (typeof r.task_id !== 'string' || typeof r.state !== 'string') return 'BAD_RECORD';
  if (r.state !== 'CONFLICT' && !(r.state in RANK)) return 'UNKNOWN_STATE';
  if (!Number.isInteger(r.fence_gen) || r.fence_gen < 0) return 'BAD_FENCE';
  if (hashObj({ kind: r.kind, title: r.title, payload: r.payload }) !== r.payload_hash) return 'PAYLOAD_HASH_MISMATCH';
  return null;
}

export async function importBundle(store, selfDevice, bundle, now = Date.now()) {
  const reject = async (reason, extra = {}) => {
    await store.tx(['audit', 'meta'], 'readwrite', (t) => appendAudit(t, 'SYNC_REJECTED', { reason, ...extra }));
    return { status: 'REJECTED', reason, ...extra };
  };
  const body = bundle && bundle.body;
  if (!body || body.format !== SYNC_FORMAT || typeof bundle.sig !== 'string') return reject('BAD_FORMAT');
  if (!(await verifyObj(body.origin_public_jwk, body, bundle.sig))) return reject('BAD_SIGNATURE');
  if (deviceIdFor(body.origin_public_jwk) !== body.origin_device) return reject('DEVICE_ID_KEY_MISMATCH');
  if (body.origin_device === selfDevice.device_id) return reject('OWN_BUNDLE');
  const known = await store.tx(['devices'], 'readonly', (t) => t.get('devices', body.origin_device));
  if (!known || known.trust !== 'TRUSTED') {
    // Not an error the owner caused: they decide whether to pair this device.
    return { status: 'UNTRUSTED_DEVICE', device_id: body.origin_device, name: body.origin_name,
      public_jwk: body.origin_public_jwk, revoked: !!known && known.trust === 'REVOKED' };
  }
  const t0 = Date.parse(body.created_at);
  if (!Number.isFinite(t0) || t0 - now > MAX_SKEW_MS) return reject('BUNDLE_FROM_FUTURE');
  if (now - t0 > MAX_AGE_MS) return reject('BUNDLE_TOO_OLD');
  for (const r of body.tasks || []) {
    const bad = checkRecord(r);
    if (bad) return reject(bad, { task_id: r.task_id });
  }
  return store.tx(['nonces', 'tasks', 'dedupe', 'audit', 'meta'], 'readwrite', async (t) => {
    if (await t.get('nonces', body.bundle_id)) {
      await appendAudit(t, 'SYNC_REPLAY_REJECTED', { bundle_id: body.bundle_id, origin: body.origin_device });
      return { status: 'REJECTED', reason: 'REPLAY' };
    }
    await t.put('nonces', { nonce: body.bundle_id, origin: body.origin_device, seen_at: nowIso(), created_at: body.created_at });
    const stats = await mergeIncomingTx(t, body.tasks || []);
    return { status: 'MERGED', ...stats };
  });
}
