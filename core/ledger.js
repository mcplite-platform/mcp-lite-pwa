// Task registry + offline queue: browser port of run28 task_ledger.py and run29 fenced_ledger.py.
// Identities kept apart (run28): idempotency_key (durable dedupe, per origin device),
// task_id (durable unit of work), origin_device, lamport (ordering), fence_gen (attempt fence).
// Invariants (tested):
//  S1 a task is SUCCEEDED at most once and never started again after a terminal state
//  S2 every start has fence_gen strictly greater than any earlier start of the same task
//  S3 a result carrying a stale fence_gen is rejected (no double-apply)
//  S4 remote work is only a Local Pending Intent; dispatch needs the full gate every time
//  S5 same idempotency key + same payload = the same task; + different payload = rejected
import { hashObj, nowIso, uuid } from './util.js';
import { appendAudit } from './audit.js';
import { isLocalKind, isRemoteKind } from './policy.js';
import { resolve } from './merge.js';

const TERMINAL = new Set(['SUCCEEDED', 'FAILED', 'CANCELLED']);
const W = ['tasks', 'dedupe', 'audit', 'meta'];

async function tick(t, seen = 0) {
  const c = (await t.get('meta', 'lamport')) || { k: 'lamport', v: 0 };
  c.v = Math.max(c.v, seen) + 1;
  await t.put('meta', c);
  return c.v;
}

export function newIdempotencyKey() { return uuid(); }

export async function createTask(store, deviceId, { kind, title, payload = {}, idempotency_key }) {
  if (!idempotency_key) throw new Error('IDEMPOTENCY_KEY_REQUIRED');
  if (!isLocalKind(kind) && !isRemoteKind(kind)) throw new Error('UNKNOWN_KIND');
  const clean = String(title || '').trim().slice(0, 200);
  if (!clean) throw new Error('TITLE_REQUIRED');
  const payload_hash = hashObj({ kind, title: clean, payload });
  const key = `${deviceId}|${idempotency_key}`;
  return store.tx(W, 'readwrite', async (t) => {
    const d = await t.get('dedupe', key);
    if (d) {
      if (d.payload_hash === payload_hash) {
        await appendAudit(t, 'DUPLICATE_REQUEST_IGNORED', { task_id: d.task_id });
        return { status: 'DUPLICATE', task: await t.get('tasks', d.task_id) };
      }
      await appendAudit(t, 'IDEMPOTENCY_CONFLICT_REJECTED', { task_id: d.task_id });
      return { status: 'REJECTED_IDEMPOTENCY_CONFLICT', task: null };
    }
    const lamport = await tick(t);
    const at = nowIso();
    const task = {
      task_id: uuid(), kind, title: clean, payload, payload_hash, idempotency_key,
      origin_device: deviceId, lamport, fence_gen: 0,
      state: isRemoteKind(kind) ? 'PENDING_INTENT' : 'QUEUED',
      created_at: at, updated_at: at, history: [['CREATED', at]], result: null,
    };
    await t.put('tasks', task);
    await t.put('dedupe', { key, task_id: task.task_id, payload_hash, at });
    await appendAudit(t, 'TASK_CREATED', { task_id: task.task_id, kind, state: task.state });
    return { status: 'CREATED', task };
  });
}

export async function startLocal(store, task_id, sessionId) {
  return store.tx(W, 'readwrite', async (t) => {
    const task = await t.get('tasks', task_id);
    if (!task) throw new Error('NO_TASK');
    if (!isLocalKind(task.kind)) return { ok: false, reason: 'REMOTE_TASK_NEEDS_GATE', task };
    if (!['QUEUED', 'RETRY_ELIGIBLE'].includes(task.state)) return { ok: false, reason: 'STATE_' + task.state, task };
    task.fence_gen += 1;                                   // S2
    task.state = 'RUNNING_LOCAL';
    task.run_session = sessionId;
    task.lamport = await tick(t);
    task.updated_at = nowIso();
    task.history.push(['RUNNING_LOCAL', task.fence_gen, task.updated_at]);
    await t.put('tasks', task);
    await appendAudit(t, 'TASK_STARTED_LOCAL', { task_id, fence_gen: task.fence_gen });
    return { ok: true, fence_gen: task.fence_gen, task };
  });
}

export async function finishLocal(store, task_id, fence_gen, outcome, result = null) {
  return store.tx(W, 'readwrite', async (t) => {
    const task = await t.get('tasks', task_id);
    if (!task) throw new Error('NO_TASK');
    if (fence_gen !== task.fence_gen || task.state !== 'RUNNING_LOCAL') {   // S3
      await appendAudit(t, 'STALE_RESULT_REJECTED', { task_id, fence_gen, current: task.fence_gen, state: task.state });
      return { ok: false, reason: 'STALE_FENCE_OR_STATE', task };
    }
    task.state = { ok: 'SUCCEEDED', failed: 'FAILED' }[outcome] || 'EXECUTION_UNKNOWN';
    task.result = result;
    task.lamport = await tick(t);
    task.updated_at = nowIso();
    task.history.push([task.state, fence_gen, task.updated_at]);
    await t.put('tasks', task);
    await appendAudit(t, 'TASK_FINISHED', { task_id, state: task.state, fence_gen });
    return { ok: true, task };
  });
}

// Crash recovery: anything RUNNING_LOCAL that belongs to an earlier app session was
// interrupted. Its outcome is unknown; it is NOT re-run automatically.
export async function recoverInterrupted(store, sessionId) {
  return store.tx(W, 'readwrite', async (t) => {
    const moved = [];
    for (const task of await t.all('tasks')) {
      if (task.state === 'RUNNING_LOCAL' && task.run_session !== sessionId) {
        task.state = 'EXECUTION_UNKNOWN';
        task.updated_at = nowIso();
        task.history.push(['EXECUTION_UNKNOWN', 'INTERRUPTED', task.updated_at]);
        await t.put('tasks', task);
        moved.push(task.task_id);
      }
    }
    if (moved.length) await appendAudit(t, 'RECOVERY_INTERRUPTED_TASKS', { tasks: moved });
    return moved;
  });
}

export async function reconcile(store, task_id, evidence) {
  return store.tx(W, 'readwrite', async (t) => {
    const task = await t.get('tasks', task_id);
    if (task.state !== 'EXECUTION_UNKNOWN') return task;
    task.state = { done: 'SUCCEEDED', not_done: 'RETRY_ELIGIBLE' }[evidence] || 'EXECUTION_UNKNOWN';
    task.updated_at = nowIso();
    task.history.push(['RECONCILED', evidence, task.updated_at]);
    await t.put('tasks', task);
    await appendAudit(t, 'TASK_RECONCILED', { task_id, evidence, state: task.state });
    return task;
  });
}

export async function cancelTask(store, task_id) {
  return store.tx(W, 'readwrite', async (t) => {
    const task = await t.get('tasks', task_id);
    if (!task || TERMINAL.has(task.state) || task.state === 'RUNNING_LOCAL') return { ok: false, task };
    task.state = 'CANCELLED';
    task.fence_gen += 1;   // a cancel outranks any queued copy elsewhere at the old fence
    task.updated_at = nowIso();
    task.history.push(['CANCELLED', task.updated_at]);
    await t.put('tasks', task);
    await appendAudit(t, 'TASK_CANCELLED', { task_id });
    return { ok: true, task };
  });
}

// Remote dispatch: S4. The gate result is computed outside (adapter.js); here it is only
// recorded. With the current holds every gate is closed, so this records the refusal.
export async function recordDispatchAttempt(store, task_id, gate) {
  return store.tx(W, 'readwrite', async (t) => {
    const task = await t.get('tasks', task_id);
    if (!task || task.state !== 'PENDING_INTENT') return { ok: false, reason: 'NOT_PENDING', task };
    task.history.push(['DISPATCH_REFUSED', gate.reasons, nowIso()]);
    task.last_gate = { at: nowIso(), ok: gate.ok, reasons: gate.reasons };
    await t.put('tasks', task);
    await appendAudit(t, gate.ok ? 'DISPATCH_GATE_OPEN_NOT_SENT' : 'DISPATCH_REFUSED', { task_id, reasons: gate.reasons });
    return { ok: false, reason: 'GATE_CLOSED', task };
  });
}

// Merge records received from another device (sync). Uses the set-based resolve.
export async function mergeIncoming(store, incoming) {
  return store.tx(W, 'readwrite', (t) => mergeIncomingTx(t, incoming));
}

export async function mergeIncomingTx(t, incoming) {
  {
    const stats = { added: 0, updated: 0, unchanged: 0, conflicts: 0 };
    for (const rec of incoming) {
      const local = await t.get('tasks', rec.task_id);
      const merged = local ? resolve([local, rec]) : resolve([rec]);
      // keep the union of history for the owner to read
      merged.history = [...((local && local.history) || []), ['MERGED_FROM', rec.origin_device, nowIso()]];
      if (!local) stats.added++;
      else if (merged.state === local.state && merged.fence_gen === local.fence_gen) stats.unchanged++;
      else stats.updated++;
      if (merged.state === 'CONFLICT') stats.conflicts++;
      await t.put('tasks', merged);
      const key = `${merged.origin_device}|${merged.idempotency_key}`;
      if (!(await t.get('dedupe', key))) await t.put('dedupe', { key, task_id: merged.task_id, payload_hash: merged.payload_hash, at: nowIso() });
    }
    await appendAudit(t, 'SYNC_MERGED', stats);
    return stats;
  }
}

export async function resolveConflict(store, task_id, chosen) {
  return store.tx(W, 'readwrite', async (t) => {
    const task = await t.get('tasks', task_id);
    if (task.state !== 'CONFLICT' || !task.candidates.includes(chosen)) return { ok: false, task };
    task.state = chosen;
    delete task.candidates;
    task.fence_gen += 1;    // the owner's decision supersedes every copy at the old fence
    task.updated_at = nowIso();
    task.history.push(['CONFLICT_RESOLVED_BY_OWNER', chosen, task.updated_at]);
    await t.put('tasks', task);
    await appendAudit(t, 'CONFLICT_RESOLVED', { task_id, chosen });
    return { ok: true, task };
  });
}
