// Receiver status snapshot (run38, P1): a READ-ONLY observation of the existing DC Lite
// receivers, written on the Windows machine by pwa/tools/receiver_snapshot.py from the
// existing MCP Lite runtime (stdio, read-only tools) and the existing GitHub queue records.
// The file is carried to this device by hand (like a sync file). It grants NOTHING:
// it cannot authorize a dispatch, it only lets the gate show the real reason it refuses.
import { HEARTBEAT_MAX_AGE_MS } from './adapter.js';

export const RECEIVER_STATUS_SCHEMA = 'mcplite.receiver_status/1';
const ID_RE = /^receiver-[0-9a-f]{6,64}$/;
const MAX_RECEIVERS = 32;
export const CLOCK_SKEW_MS = 5 * 60_000;

function isoMs(v) {
  // Validate the Gregorian fields before Date.parse can normalize impossible dates.
  if (typeof v !== 'string' || v.length > 40) return null;
  const m = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.\d{1,9})?(Z|[+-]\d{2}:\d{2})$/.exec(v);
  if (!m) return null;
  const [year, month, day, hour, minute, second] = m.slice(1, 7).map(Number);
  const leap = year % 4 === 0 && (year % 100 !== 0 || year % 400 === 0);
  const days = [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
  if (year < 1 || month < 1 || month > 12 || day < 1 || day > days[month-1] ||
      hour > 23 || minute > 59 || second > 59) return null;
  const ms = Date.parse(v);
  return Number.isFinite(ms) ? ms : null;
}

// Returns { ok, errors, snapshot } — snapshot is a normalized copy with only known fields.
export function parseReceiverStatus(text, now = Date.now()) {
  let d;
  try { d = typeof text === 'string' ? JSON.parse(text) : text; } catch { return { ok: false, errors: ['NOT_JSON'] }; }
  const errors = [];
  if (!d || typeof d !== 'object') return { ok: false, errors: ['BAD_FORMAT'] };
  if (d.schema !== RECEIVER_STATUS_SCHEMA) errors.push('WRONG_SCHEMA');
  if (d.observation_only !== true) errors.push('NOT_OBSERVATION_ONLY');
  if (d.dispatch_authorized !== false) errors.push('CLAIMS_DISPATCH_AUTHORIZATION');
  const gen = isoMs(d.generated_at);
  if (gen === null) errors.push('NO_GENERATED_AT');
  else if (gen - now > 5 * 60_000) errors.push('FROM_FUTURE');
  if (!Array.isArray(d.receivers) || d.receivers.length > MAX_RECEIVERS) errors.push('BAD_RECEIVERS');
  if (errors.length) return { ok: false, errors };
  const receivers = [];
  const seenIds = new Set();
  for (const r of d.receivers) {
    if (!r || typeof r.receiver_id !== 'string' || !ID_RE.test(r.receiver_id)) return { ok: false, errors: ['BAD_RECEIVER_ID'] };
    if (seenIds.has(r.receiver_id)) return { ok: false, errors: ['DUPLICATE_RECEIVER_ID'] };
    seenIds.add(r.receiver_id);
    const seen = isoMs(r.last_seen_at);
    if (seen !== null && seen - gen > CLOCK_SKEW_MS) return { ok: false, errors: ['HEARTBEAT_AFTER_SNAPSHOT'] };
    // A bad runtime time only blanks this receiver's display field: it never rejects the
    // snapshot, so a display-only value cannot change what the gate receives.
    const rt = isoMs(r.runtime_observed_at);
    const runtimeOk = rt !== null && rt - gen <= CLOCK_SKEW_MS
      && typeof r.runtime_observed_at === 'string' && r.runtime_observed_at.length <= 40;
    receivers.push({
      receiver_id: r.receiver_id,
      label: typeof r.label === 'string' ? r.label.slice(0, 64) : '',
      last_seen_at: isoMs(r.last_seen_at) === null ? null : r.last_seen_at,
      agent_version: typeof r.agent_version === 'string' ? r.agent_version.slice(0, 32) : '',
      approval: typeof r.approval === 'string' ? r.approval.slice(0, 32) : 'unknown',
      capabilities: Array.isArray(r.capabilities) ? r.capabilities.filter((c) => typeof c === 'string').slice(0, 32) : [],
      note: typeof r.note === 'string' ? r.note.slice(0, 200) : '',
      // run42/43 HB04: runtime liveness (receiver-runtime proof) is DISPLAY ONLY. It is kept apart
      // from last_seen_at, which is the only time the eligibility verdict and the gate read.
      runtime_seen_at: runtimeOk ? r.runtime_observed_at : null,
      // run47: the receiver's own execution gate from its newest probe report. DISPLAY ONLY.
      execution_gate: parseGateObservation(r.execution_gate, gen),
      // run49: runtime build (from the runtime proof fingerprint) and the newest command report. DISPLAY ONLY.
      runtime_version: typeof r.runtime_version === 'string' ? r.runtime_version.slice(0, 32) : '',
      build: parseBuild(r.build),
      last_report: parseLastReport(r.last_report, gen),
    });
  }
  // run49: facts the snapshot's own machine read locally (its gate file, runner gate, hold).
  // They describe that one receiver only, at generated_at. DISPLAY ONLY.
  const lo = d.local && typeof d.local === 'object' ? d.local : null;
  const local = lo && ID_RE.test(lo.receiver_id || '') ? {
    receiver_id: lo.receiver_id,
    gate_mode: GATE_MODES.includes(lo.gate_mode) ? lo.gate_mode : 'unknown',
    runner_gate: lo.runner_gate === true ? 'closed' : lo.runner_gate === false ? 'open' : 'unknown',
    watchdog_hold: lo.watchdog_hold === true ? 'present' : lo.watchdog_hold === false ? 'absent' : 'unknown',
    installed_build: lo.installed_build ? parseBuild(lo.installed_build) : null,
  } : null;
  const c = d.connection && typeof d.connection === 'object' ? d.connection : null;
  const connection = c ? {
    queue_reachable: c.queue_reachable === true,
    checked_at: isoMs(c.checked_at) !== null && typeof c.checked_at === 'string' && c.checked_at.length <= 40 ? c.checked_at : null,
  } : null;
  const host = d.host && typeof d.host === 'object' ? {
    tray_state: String(d.host.tray_state ?? ''), watchdog_hold: String(d.host.watchdog_hold ?? ''),
    receiver_execution_authorized: d.host.receiver_execution_authorized === true,
  } : null;
  return { ok: true, errors: [], snapshot: { schema: RECEIVER_STATUS_SCHEMA, generated_at: d.generated_at, source: String(d.source ?? '').slice(0, 120), host, connection, local, receivers } };
}

const GATE_MODES = ['deny_all', 'single_probe', 'read_only_window', 'none'];
const REPORT_STATUS = ['passed', 'failed', 'completed', 'error', 'refused'];
function parseBuild(b) {
  if (!b || typeof b !== 'object') return { label: '', gate_capable: null };
  return {
    label: typeof b.label === 'string' ? b.label.slice(0, 80) : '',
    gate_capable: b.gate_capable === true ? true : b.gate_capable === false ? false : null,
  };
}
function parseLastReport(x, gen) {
  if (!x || typeof x !== 'object') return null;
  const at = isoMs(x.ended_at);
  return {
    id: typeof x.id === 'string' ? x.id.slice(0, 80) : '',
    task: typeof x.task === 'string' ? x.task.slice(0, 40) : '',
    status: REPORT_STATUS.includes(x.status) ? x.status : 'unknown',
    ended_at: at !== null && (gen === null || at - gen <= CLOCK_SKEW_MS) && typeof x.ended_at === 'string' && x.ended_at.length <= 40 ? x.ended_at : null,
  };
}

// run49: is this receiver the machine that made the snapshot (so its local facts apply)?
export function isLocalReceiver(snapshot, r) {
  return !!snapshot?.local && snapshot.local.receiver_id === r.receiver_id;
}
// run49: Hold and Gate as evidence says, with where the answer comes from. DISPLAY ONLY.
//  local  = read from this machine's own files when the snapshot was made (current as of generated_at)
//  build  = the runtime fingerprint is a build that has no execution gate at all
//  report = what the receiver said in its newest probe report (as of that report)
//  none   = no evidence: unknown
export function controlEvidence(snapshot, r) {
  if (isLocalReceiver(snapshot, r)) {
    const l = snapshot.local;
    return { source: 'local', as_of: snapshot.generated_at, gate_mode: l.gate_mode, runner_gate: l.runner_gate, watchdog_hold: l.watchdog_hold };
  }
  const runtimeAt = isoMs(r.runtime_seen_at);
  const generatedAt = isoMs(snapshot?.generated_at);
  if (r.build?.gate_capable === false && runtimeAt !== null && generatedAt !== null && runtimeAt <= generatedAt) {
    return { source: 'build', as_of: r.runtime_seen_at, gate_mode: 'none', runner_gate: 'unknown', watchdog_hold: 'unknown' };
  }
  if (r.execution_gate) {
    return { source: 'report', as_of: r.execution_gate.observed_at, gate_mode: r.execution_gate.mode, runner_gate: 'unknown', watchdog_hold: 'unknown' };
  }
  return { source: 'none', as_of: null, gate_mode: 'unknown', runner_gate: 'unknown', watchdog_hold: 'unknown' };
}
function parseGateObservation(g, gen) {
  if (!g || typeof g !== 'object') return null;
  const at = isoMs(g.observed_at);
  const dated = at !== null && gen !== null && at <= gen;
  return {
    mode: dated && GATE_MODES.includes(g.mode) ? g.mode : 'unknown',
    observed_at: dated ? g.observed_at : null,
  };
}

// run47: three separate answers, none of which feeds receiverVerdict(), observationFor() or gate().
// 1. Connection: could the snapshot's machine read the queue when the snapshot was made.
export function connectionStatus(snapshot) {
  const c = snapshot?.connection;
  if (!c) return { state: 'unknown', checked_at: null };
  return { state: c.queue_reachable ? 'reachable' : 'unreachable', checked_at: c.checked_at };
}
// 3. Execution authorization: owner approval AND the receiver's own gate. Display only; it
// never authorizes anything here. 'general' would need approval with no gate at all.
// run49: with the snapshot, the best evidence wins (local file > build without a gate > newest report).
export function executionAuthorization(r, snapshot = null) {
  const approved = r.approval === 'approved';
  const ev = snapshot ? controlEvidence(snapshot, r) : null;
  const mode = ev ? ev.gate_mode : (r.execution_gate?.mode ?? 'unknown');
  let state;
  if (!approved) state = 'not_approved';
  else if (mode === 'deny_all') state = 'denied_by_gate';
  else if (mode === 'single_probe') state = 'single_probe_only';
  else if (mode === 'read_only_window') state = 'read_only_window';
  else if (mode === 'none') state = 'general';
  else state = 'unknown';
  return { state, approved, gate_mode: mode, source: ev ? ev.source : (r.execution_gate ? 'report' : 'none'),
    observed_at: ev ? ev.as_of : (r.execution_gate?.observed_at ?? null), dispatch_authorized: false };
}

// Per-receiver verdict at time `now`. A receiver is only "fresh" when its last heartbeat is
// within HEARTBEAT_MAX_AGE_MS of now — a snapshot file can never make a receiver fresh later.
export function receiverVerdict(r, now = Date.now()) {
  const seen = isoMs(r.last_seen_at);
  const age = seen === null ? null : now - seen;
  const reasons = [];
  if (age === null) reasons.push('HOST_NOT_SEEN');
  else if (age < 0) reasons.push('HEARTBEAT_IN_FUTURE');   // independent QA F1: a future time is never fresh
  else if (age > HEARTBEAT_MAX_AGE_MS) reasons.push('HEARTBEAT_STALE');
  if (r.approval !== 'approved') reasons.push('RECEIVER_NOT_APPROVED');
  return { receiver_id: r.receiver_id, age_ms: age, fresh: age !== null && age >= 0 && age <= HEARTBEAT_MAX_AGE_MS, verified: reasons.length === 0, reasons };
}

// Runtime liveness for display: never feeds receiverVerdict(), observationFor() or gate().
export function runtimeLiveness(r, now = Date.now()) {
  const seen = isoMs(r.runtime_seen_at);
  const age = seen === null ? null : now - seen;
  const fresh = age !== null && age >= 0 && age <= HEARTBEAT_MAX_AGE_MS;
  return { age_ms: age, fresh, execution_authorized: false };
}

// Observation for gate(): only for the receiver the owner said to expect.
export function observationFor(snapshot, expectedReceiver) {
  const r = snapshot?.receivers?.find((x) => x.receiver_id === expectedReceiver);
  if (!r) return null;
  const seen = isoMs(r.last_seen_at);
  return { receiver_id: r.receiver_id, heartbeat_at: seen, capabilities: r.capabilities, approval: r.approval };
}
