// Optional DC Lite / MCP Lite adapter (Windows). This PWA does NOT contain an executor, an
// MCP server or any Windows module; it can only ever ask the EXISTING runtime for a
// read-only capability (contract mcp-lite.readonly/1). Before any request the gate below
// must pass every check. Today it cannot pass: MCP_RUNTIME_MIGRATION=HOLD, the DC Lite
// /readonly/v1 endpoint is a Draft PR (not deployed), and machine 1's agent is held.
// The gate is still fully implemented and tested so the decision is made by code.
import { HOLDS, REMOTE_ALLOWLIST } from './policy.js';

export const HEARTBEAT_MAX_AGE_MS = 60_000;

export function transportOk(url) {
  try {
    const u = new URL(url);
    if (u.protocol === 'https:') return true;
    // plain http only for this same machine (loopback); never across a network
    return u.protocol === 'http:' && ['127.0.0.1', 'localhost', '[::1]'].includes(u.hostname);
  } catch { return false; }
}

// cfg: { endpoint, expected_receiver, token_present, owner_approval, grants: [capability] }
// obs: { receiver_id, heartbeat_at (ms), capabilities: [..], approval? } observed from the host, or null
export function gate(cfg, obs, capability, now = Date.now()) {
  const reasons = [];
  if (HOLDS.MCP_RUNTIME_MIGRATION !== 'RELEASED') reasons.push('HOLD:MCP_RUNTIME_MIGRATION=' + HOLDS.MCP_RUNTIME_MIGRATION);
  if (HOLDS.OWNER_HOLD !== 'RELEASED') reasons.push('HOLD:OWNER_HOLD=' + HOLDS.OWNER_HOLD);
  if (!cfg || !cfg.endpoint) reasons.push('NO_ENDPOINT_CONFIGURED');
  else if (!transportOk(cfg.endpoint)) reasons.push('TRANSPORT_NOT_HTTPS');
  if (!REMOTE_ALLOWLIST.includes(capability)) reasons.push('CAPABILITY_NOT_ALLOWLISTED');
  if (!cfg?.token_present) reasons.push('NOT_AUTHENTICATED');
  if (!cfg?.owner_approval) reasons.push('NO_OWNER_APPROVAL');
  if (!cfg?.grants?.includes(capability)) reasons.push('NO_PERMISSION_GRANT');
  if (!obs) reasons.push('HOST_NOT_SEEN');
  else {
    if (!cfg?.expected_receiver || obs.receiver_id !== cfg.expected_receiver) reasons.push('HOST_IDENTITY_MISMATCH');
    if (!obs.heartbeat_at || now - obs.heartbeat_at > HEARTBEAT_MAX_AGE_MS) reasons.push('HEARTBEAT_STALE');
    else if (obs.heartbeat_at - now > 5 * 60_000) reasons.push('HEARTBEAT_IN_FUTURE');
    if (!obs.capabilities?.includes(capability)) reasons.push('HOST_LACKS_CAPABILITY');
    if (obs.approval !== undefined && obs.approval !== 'approved') reasons.push('RECEIVER_NOT_APPROVED');
  }
  return { ok: reasons.length === 0, reasons, checked_at: new Date(now).toISOString() };
}

// Wake-on-LAN needs a UDP broadcast, which no browser API can send. Recorded, not faked.
export const WAKE_ON_LAN = { supported: false, reason: 'BROWSER_CANNOT_SEND_UDP_MAGIC_PACKET' };
