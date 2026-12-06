// Hash-chained audit log. Each entry commits to the previous entry's hash, so a deleted,
// reordered or edited entry breaks verification. Written in the SAME transaction as the
// change it describes (atomic commit). Detects tampering; it is not an anti-rollback anchor:
// restoring an older but intact backup produces an older but valid chain.
import { hashObj, nowIso } from './util.js';

export const GENESIS = '0'.repeat(64);

export async function appendAudit(t, type, detail = {}) {
  const head = (await t.get('meta', 'audit_head')) || { k: 'audit_head', seq: 0, hash: GENESIS };
  const body = { seq: head.seq + 1, at: nowIso(), type, detail, prev: head.hash };
  const entry = { ...body, hash: hashObj(body) };
  await t.put('audit', entry);
  await t.put('meta', { k: 'audit_head', seq: entry.seq, hash: entry.hash });
  return entry;
}

export function verifyChain(entries, head) {
  let prev = GENESIS;
  let seq = 0;
  for (const e of [...entries].sort((a, b) => a.seq - b.seq)) {
    const { hash, ...body } = e;
    if (e.seq !== seq + 1) return { ok: false, reason: 'SEQ_GAP', at: e.seq };
    if (e.prev !== prev) return { ok: false, reason: 'PREV_MISMATCH', at: e.seq };
    if (hashObj(body) !== hash) return { ok: false, reason: 'HASH_MISMATCH', at: e.seq };
    prev = hash; seq = e.seq;
  }
  if (head && (head.seq !== seq || head.hash !== prev)) return { ok: false, reason: 'HEAD_MISMATCH', at: seq };
  return { ok: true, count: seq, head: prev };
}
