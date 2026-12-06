// Set-based reconnect merge: browser port of run29 fence_integration/sync_merge.py.
// The result per task_id is a function of the SET of records all devices hold, so it is
// commutative, associative and idempotent (an earlier pairwise merge in run29 was not, and
// was replaced). Equal-rank disagreement becomes CONFLICT for the owner: no silent
// last-write-wins. Sync never dispatches anything.
import { canonical } from './util.js';

export const RANK = {
  PENDING_INTENT: 0, QUEUED: 0, REFUSED: 0, RETRY_ELIGIBLE: 1, RUNNING_LOCAL: 2, RUNNING: 2,
  EXECUTION_UNKNOWN: 3, SUCCEEDED: 4, FAILED: 4, BLOCKED: 4, CANCELLED: 4,
};

const gen = (r) => r.fence_gen || 0;

export function resolve(records) {
  const flat = [];
  for (const r of records) {
    if (r.state === 'CONFLICT') for (const s of r.candidates) flat.push({ ...r, state: s });
    else flat.push(r);
  }
  for (const r of flat) if (!(r.state in RANK)) throw new Error('UNKNOWN_STATE:' + r.state);
  const top = Math.max(...flat.map(gen));
  const current = flat.filter((r) => gen(r) === top);
  const best = Math.max(...current.map((r) => RANK[r.state]));
  const states = [...new Set(current.filter((r) => RANK[r.state] === best).map((r) => r.state))].sort();
  const pick = current
    .filter((r) => r.state === states[0])
    .map((r) => { const { candidates, ...rest } = r; return rest; })
    .sort((a, b) => (canonical(a) < canonical(b) ? -1 : canonical(a) > canonical(b) ? 1 : 0))[0];
  if (states.length === 1) return { ...pick, state: states[0] };
  return { ...pick, state: 'CONFLICT', candidates: states };
}

export function merge(...ledgers) {
  const grouped = new Map();
  for (const l of ledgers) for (const [tid, rec] of Object.entries(l)) {
    if (!grouped.has(tid)) grouped.set(tid, []);
    grouped.get(tid).push(rec);
  }
  const out = {};
  for (const [tid, recs] of grouped) out[tid] = resolve(recs);
  return out;
}
