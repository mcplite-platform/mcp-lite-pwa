// Check & repair. Each check returns PASS / WARN / FAIL with a plain reason code.
// Repairs only touch derived data (dedupe index) or move stuck tasks to EXECUTION_UNKNOWN;
// they never delete user tasks and never re-run anything.
import { verifyChain, appendAudit } from './audit.js';
import { hashObj, nowIso } from './util.js';
import { SCHEMA_VERSION } from './policy.js';

export async function runChecks(store, sessionId) {
  const out = [];
  const add = (id, status, detail) => out.push({ id, status, detail });
  const snap = await store.tx(['tasks', 'dedupe', 'audit', 'meta'], 'readonly', async (t) => ({
    tasks: await t.all('tasks'), dedupe: await t.all('dedupe'), audit: await t.all('audit'),
    head: await t.get('meta', 'audit_head'), device: await t.get('meta', 'device'),
  }));
  add('database_open', 'PASS', store.kind + ' schema v' + SCHEMA_VERSION);
  add('device_identity', snap.device ? 'PASS' : 'FAIL', snap.device ? snap.device.device_id : 'NO_DEVICE');
  const chain = verifyChain(snap.audit, snap.head);
  add('audit_chain', chain.ok ? 'PASS' : 'FAIL', chain.ok ? `${chain.count} entries` : chain.reason + '@' + chain.at);
  const ids = new Set(snap.tasks.map((t) => t.task_id));
  const orphan = snap.dedupe.filter((d) => !ids.has(d.task_id)).length;
  const missing = snap.tasks.filter((t) => !snap.dedupe.some((d) => d.key === `${t.origin_device}|${t.idempotency_key}`)).length;
  add('dedupe_index', orphan || missing ? 'WARN' : 'PASS', `orphan=${orphan} missing=${missing}`);
  const badHash = snap.tasks.filter((t) => hashObj({ kind: t.kind, title: t.title, payload: t.payload }) !== t.payload_hash).length;
  add('task_payload_hash', badHash ? 'FAIL' : 'PASS', `bad=${badHash}/${snap.tasks.length}`);
  const stuck = snap.tasks.filter((t) => t.state === 'RUNNING_LOCAL' && t.run_session !== sessionId).length;
  add('interrupted_tasks', stuck ? 'WARN' : 'PASS', `stuck=${stuck}`);
  const unknown = snap.tasks.filter((t) => t.state === 'EXECUTION_UNKNOWN').length;
  const conflicts = snap.tasks.filter((t) => t.state === 'CONFLICT').length;
  add('needs_owner', unknown || conflicts ? 'WARN' : 'PASS', `unknown=${unknown} conflict=${conflicts}`);
  return out;
}

export async function rebuildDedupe(store) {
  return store.tx(['tasks', 'dedupe', 'audit', 'meta'], 'readwrite', async (t) => {
    const tasks = await t.all('tasks');
    await t.clear('dedupe');
    for (const k of tasks) await t.put('dedupe', { key: `${k.origin_device}|${k.idempotency_key}`, task_id: k.task_id, payload_hash: k.payload_hash, at: nowIso() });
    await appendAudit(t, 'REPAIR_DEDUPE_REBUILT', { count: tasks.length });
    return tasks.length;
  });
}

export async function markVerified(store, summary) {
  return store.tx(['meta', 'audit'], 'readwrite', async (t) => {
    await t.put('meta', { k: 'last_verified', at: nowIso(), summary });
    await appendAudit(t, 'CHECKS_RUN', summary);
  });
}
