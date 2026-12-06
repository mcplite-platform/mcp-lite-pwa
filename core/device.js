// Device identity: an ECDSA P-256 key pair made by WebCrypto on first launch.
// The private key is NON-extractable and lives only in this browser's IndexedDB; it is
// never exported, never in a backup and never in the static files. device_id is derived
// from the public key, so an identity cannot be claimed without the matching key.
import { canonical, sha256Text, nowIso, b64, unb64, utf8 } from './util.js';
import { appendAudit } from './audit.js';

const ALG = { name: 'ECDSA', namedCurve: 'P-256' };
const SIG = { name: 'ECDSA', hash: 'SHA-256' };

export function publicJwkCore(jwk) {
  return { crv: jwk.crv, kty: jwk.kty, x: jwk.x, y: jwk.y };
}
export const fingerprint = (jwk) => sha256Text(canonical(publicJwkCore(jwk))).slice(0, 24);
export const deviceIdFor = (jwk) => 'dev-' + fingerprint(jwk);

export async function ensureDevice(store, name = 'อุปกรณ์นี้') {
  const existing = await store.tx(['meta'], 'readonly', (t) => t.get('meta', 'device'));
  if (existing) return existing;
  const kp = await crypto.subtle.generateKey(ALG, false, ['sign', 'verify']);
  const jwk = publicJwkCore(await crypto.subtle.exportKey('jwk', kp.publicKey));
  const device = { k: 'device', device_id: deviceIdFor(jwk), name, public_jwk: jwk, created_at: nowIso() };
  return store.tx(['meta', 'keys', 'devices', 'audit'], 'readwrite', async (t) => {
    const again = await t.get('meta', 'device');          // another tab may have won the race
    if (again) return again;
    await t.put('keys', { id: 'device', privateKey: kp.privateKey, publicKey: kp.publicKey });
    await t.put('meta', device);
    await t.put('devices', { device_id: device.device_id, name, public_jwk: jwk, trust: 'SELF', added_at: device.created_at });
    await appendAudit(t, 'DEVICE_IDENTITY_CREATED', { device_id: device.device_id });
    return device;
  });
}

export async function signObj(store, obj) {
  const keys = await store.tx(['keys'], 'readonly', (t) => t.get('keys', 'device'));
  if (!keys) throw new Error('NO_DEVICE_KEY');
  const sig = await crypto.subtle.sign(SIG, keys.privateKey, utf8(canonical(obj)));
  return b64(sig);
}

export async function verifyObj(publicJwk, obj, sigB64) {
  try {
    const key = await crypto.subtle.importKey('jwk', { ...publicJwkCore(publicJwk), ext: true }, ALG, false, ['verify']);
    return await crypto.subtle.verify(SIG, key, unb64(sigB64), utf8(canonical(obj)));
  } catch {
    return false;
  }
}

export async function trustDevice(store, { device_id, name, public_jwk }) {
  if (deviceIdFor(public_jwk) !== device_id) throw new Error('DEVICE_ID_KEY_MISMATCH');
  return store.tx(['devices', 'audit', 'meta'], 'readwrite', async (t) => {
    const cur = await t.get('devices', device_id);
    if (cur && cur.trust === 'SELF') throw new Error('CANNOT_RETRUST_SELF');
    await t.put('devices', { device_id, name: String(name || device_id).slice(0, 80), public_jwk: publicJwkCore(public_jwk), trust: 'TRUSTED', added_at: nowIso() });
    await appendAudit(t, 'DEVICE_TRUSTED_BY_OWNER', { device_id });
    return true;
  });
}

export async function revokeDevice(store, device_id) {
  return store.tx(['devices', 'audit', 'meta'], 'readwrite', async (t) => {
    const cur = await t.get('devices', device_id);
    if (!cur || cur.trust === 'SELF') return false;
    cur.trust = 'REVOKED';
    cur.revoked_at = nowIso();
    await t.put('devices', cur);
    await appendAudit(t, 'DEVICE_REVOKED', { device_id });
    return true;
  });
}
