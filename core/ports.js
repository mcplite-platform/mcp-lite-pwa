// Port registry with graph-based conflict detection.
// A browser cannot open or probe ports, so this is a REGISTRY of declared port claims per
// device (what each host is supposed to use). Two claims conflict when they are on the same
// device and protocol and their port ranges overlap. Conflicts are found as connected
// components of the overlap graph (union-find), so chains A~B~C are reported together.
import { nowIso, uuid } from './util.js';
import { appendAudit } from './audit.js';

export function validateClaim(c) {
  const lo = Number(c.port_from), hi = Number(c.port_to ?? c.port_from);
  if (!Number.isInteger(lo) || !Number.isInteger(hi) || lo < 1 || hi > 65535 || lo > hi) return 'BAD_PORT_RANGE';
  if (!['tcp', 'udp'].includes(c.protocol)) return 'BAD_PROTOCOL';
  if (!c.device || !String(c.device).trim()) return 'DEVICE_REQUIRED';
  return null;
}

export function findConflicts(claims) {
  const parent = claims.map((_, i) => i);
  const find = (i) => (parent[i] === i ? i : (parent[i] = find(parent[i])));
  const edges = [];
  for (let i = 0; i < claims.length; i++) for (let j = i + 1; j < claims.length; j++) {
    const a = claims[i], b = claims[j];
    if (a.device === b.device && a.protocol === b.protocol && a.port_from <= b.port_to && b.port_from <= a.port_to) {
      edges.push([a.id, b.id]);
      parent[find(i)] = find(j);
    }
  }
  const groups = new Map();
  claims.forEach((c, i) => { const r = find(i); if (!groups.has(r)) groups.set(r, []); groups.get(r).push(c.id); });
  return { edges, groups: [...groups.values()].filter((g) => g.length > 1) };
}

export async function addClaim(store, c) {
  const claim = { id: uuid(), device: String(c.device).trim().slice(0, 60), protocol: c.protocol,
    port_from: Number(c.port_from), port_to: Number(c.port_to || c.port_from), purpose: String(c.purpose || '').slice(0, 120),
    verified: 'NOT_VERIFIED_FROM_BROWSER', created_at: nowIso() };
  const bad = validateClaim(claim);
  if (bad) return { ok: false, reason: bad };
  await store.tx(['ports', 'audit', 'meta'], 'readwrite', async (t) => {
    await t.put('ports', claim);
    await appendAudit(t, 'PORT_CLAIM_ADDED', { id: claim.id, device: claim.device, protocol: claim.protocol, from: claim.port_from, to: claim.port_to });
  });
  return { ok: true, claim };
}

export async function removeClaim(store, id) {
  await store.tx(['ports', 'audit', 'meta'], 'readwrite', async (t) => {
    await t.del('ports', id);
    await appendAudit(t, 'PORT_CLAIM_REMOVED', { id });
  });
}
