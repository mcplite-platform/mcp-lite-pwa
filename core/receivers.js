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
  if (typeof v !== 'string') return null;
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
  for (const r of d.receivers) {
    if (!r || !ID_RE.test(r.receiver_id || '')) return { ok: false, errors: ['BAD_RECEIVER_ID'] };
    const seen = isoMs(r.last_seen_at);
    if (seen !== null && seen - gen > CLOCK_SKEW_MS) return { ok: false, errors: ['HEARTBEAT_AFTER_SNAPSHOT'] };
    receivers.push({
      receiver_id: r.receiver_id,
      label: typeof r.label === 'string' ? r.label.slice(0, 64) : '',
      last_seen_at: isoMs(r.last_seen_at) === null ? null : r.last_seen_at,
      agent_version: typeof r.agent_version === 'string' ? r.agent_version.slice(0, 32) : '',
      approval: typeof r.approval === 'string' ? r.approval.slice(0, 32) : 'unknown',
      capabilities: Array.isArray(r.capabilities) ? r.capabilities.filter((c) => typeof c === 'string').slice(0, 32) : [],
      note: typeof r.note === 'string' ? r.note.slice(0, 200) : '',
    });
  }
  const host = d.host && typeof d.host === 'object' ? {
    tray_state: String(d.host.tray_state ?? ''), watchdog_hold: String(d.host.watchdog_hold ?? ''),
    receiver_execution_authorized: d.host.receiver_execution_authorized === true,
  } : null;
  return { ok: true, errors: [], snapshot: { schema: RECEIVER_STATUS_SCHEMA, generated_at: d.generated_at, source: String(d.source ?? '').slice(0, 120), host, receivers } };
}

// Per-receiver verdict at time `now`. A receiver is only "fresh" when its last heartbeat is
// within HEARTBEAT_MAX_AGE_MS of now — a snapshot file can never make a receiver fresh later.
export function receiverVerdict(r, now = Date.now()) {
  const seen = isoMs(r.last_seen_at);
  const age = seen === null ? null : now - seen;
  const reasons = [];
  if (age === null) reasons.push('HOST_NOT_SEEN');
  else if (age < -CLOCK_SKEW_MS) reasons.push('HEARTBEAT_IN_FUTURE');   // independent QA F1: a future time is never fresh
  else if (age > HEARTBEAT_MAX_AGE_MS) reasons.push('HEARTBEAT_STALE');
  if (r.approval !== 'approved') reasons.push('RECEIVER_NOT_APPROVED');
  return { receiver_id: r.receiver_id, age_ms: age, fresh: age !== null && age >= -CLOCK_SKEW_MS && age <= HEARTBEAT_MAX_AGE_MS, verified: reasons.length === 0, reasons };
}

// Observation for gate(): only for the receiver the owner said to expect.
export function observationFor(snapshot, expectedReceiver) {
  const r = snapshot?.receivers?.find((x) => x.receiver_id === expectedReceiver);
  if (!r) return null;
  const seen = isoMs(r.last_seen_at);
  return { receiver_id: r.receiver_id, heartbeat_at: seen, capabilities: r.capabilities, approval: r.approval };
}
