// MCP Lite PWA client: Thai, beginner-first. All data stays in this browser (IndexedDB).
// DOM is built with createElement/textContent only (no innerHTML with data) to keep it XSS-safe.
import { IDBStore } from '../core/store.js';
import { ensureDevice, trustDevice, revokeDevice, fingerprint } from '../core/device.js';
import * as L from '../core/ledger.js';
import { exportBundle, importBundle } from '../core/sync.js';
import { createBackup, verifyBackup, restoreBackup, listSnapshots, getSnapshot } from '../core/backup.js';
import { gate, WAKE_ON_LAN, HEARTBEAT_MAX_AGE_MS } from '../core/adapter.js';
import { parseReceiverStatus, receiverVerdict, observationFor, runtimeLiveness, connectionStatus, executionAuthorization, controlEvidence, isLocalReceiver } from '../core/receivers.js';
import { findConflicts, addClaim, removeClaim } from '../core/ports.js';
import { measureBrowser, inferenceDuty, chooseModel, REFERENCE_MODELS, bytesNeeded, storagePersistence, requestStoragePersistence } from '../core/resources.js';
import { saveResearch, deleteResearch, searchResearch, importSkillPack, selectSkill, BUILTIN_RESEARCH } from '../core/library.js';
import { runChecks, rebuildDedupe, markVerified } from '../core/checks.js';
import { verifyChain } from '../core/audit.js';
import { HOLDS, LOCAL_KINDS, REMOTE_KINDS, REMOTE_ALLOWLIST, isRemoteKind } from '../core/policy.js';
import { uuid, nowIso, sha256Text } from '../core/util.js';

const S = { store: null, device: null, session: uuid(), build: { version: 'dev', build_id: 'dev' }, adapter: { endpoint: '', expected_receiver: '', token: '', owner_approval: false, grants: [] }, newKey: null, pendingTrust: null };
window.__mcplite = S; // for QA scripts (read-only inspection)

// ---------- tiny DOM helpers ----------
function h(tag, attrs = {}, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null || v === false) continue;
    if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else if (k === 'class') el.className = v;
    else el.setAttribute(k, v === true ? '' : v);
  }
  for (const c of kids.flat()) if (c != null && c !== false) el.append(c instanceof Node ? c : String(c));
  return el;
}
const main = () => document.getElementById('main');
function toast(msg) {
  const t = h('div', { class: 'toast', role: 'status' }, msg);
  document.body.append(t);
  setTimeout(() => t.remove(), 3500);
}
function download(name, text) {
  const a = h('a', { href: URL.createObjectURL(new Blob([text], { type: 'application/json' })), download: name });
  document.body.append(a); a.click(); setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 1000);
}
function pickFile(accept = '') {
  return new Promise((resolve) => {
    const i = h('input', { type: 'file', accept, hidden: true });
    i.addEventListener('change', () => { resolve(i.files[0] || null); i.remove(); });
    document.body.append(i); i.click();
  });
}
const fmtTime = (iso) => (iso ? new Date(iso).toLocaleString('th-TH') : '-');
const fmtBytes = (n) => (n == null ? 'ไม่รองรับ' : n > 1e9 ? (n / 1e9).toFixed(2) + ' GB' : n > 1e6 ? (n / 1e6).toFixed(1) + ' MB' : Math.round(n / 1e3) + ' KB');
const confirmTwice = (a, b) => window.confirm(a) && window.confirm(b);

const STATE_TH = {
  QUEUED: ['รอทำ', 'info'], PENDING_INTENT: ['รอเครื่อง Windows (ยังไม่ส่ง)', 'warn'], RUNNING_LOCAL: ['กำลังทำ', 'info'],
  SUCCEEDED: ['เสร็จแล้ว', 'ok'], FAILED: ['ไม่สำเร็จ', 'bad'], CANCELLED: ['ยกเลิก', 'muted'], EXECUTION_UNKNOWN: ['ไม่แน่ใจว่าเสร็จหรือไม่', 'warn'],
  RETRY_ELIGIBLE: ['ลองใหม่ได้', 'info'], CONFLICT: ['ข้อมูลขัดกัน รอตัดสิน', 'bad'], REFUSED: ['ถูกปฏิเสธ', 'bad'], BLOCKED: ['ถูกระงับ', 'bad'],
};
// run47: wording for the three separate receiver answers (display only).
const CONNECTION_TH = { reachable: 'อ่านคิวได้', unreachable: 'อ่านคิวไม่ได้', unknown: 'ไม่มีข้อมูล' };
const AUTH_TH = {
  not_approved: 'ยังไม่อนุมัติ', denied_by_gate: 'ปิด (gate deny_all)', single_probe_only: 'เฉพาะ probe ที่อนุมัติหนึ่งรายการ',
  read_only_window: 'อ่านอย่างเดียวแบบจำกัดเวลา', general: 'ไม่มี gate (งานทั่วไป)', unknown: 'ไม่ทราบ (ยังไม่มีรายงาน)',
};
// run49: where a Hold/Gate answer comes from, and the words for each value (display only).
const EVIDENCE_TH = { local: 'จากไฟล์ในเครื่องนี้เมื่อ', build: 'รุ่นนี้ไม่มี gate (ตาม fingerprint)', report: 'ตามรายงานเมื่อ', none: 'ไม่มีหลักฐาน' };
const GATE_TH = { deny_all: 'ปิดทั้งหมด (deny_all)', single_probe: 'probe เดียว', read_only_window: 'อ่านอย่างเดียวจำกัดเวลา', none: 'ไม่มี gate', unknown: 'ไม่ทราบ' };
const HOLD_TH = { present: 'มี (หยุด watchdog)', absent: 'ไม่มี', unknown: 'ไม่ทราบ' };
const RUNNER_TH = { closed: 'ปิด', open: 'เปิด', unknown: 'ไม่ทราบ' };
const REPORT_TH = { passed: 'ผ่าน', completed: 'เสร็จ', failed: 'ไม่ผ่าน', error: 'ผิดพลาด', refused: 'ถูกปฏิเสธ', unknown: 'ไม่ทราบ' };
const SNAPSHOT_OLD_MS = 30 * 60_000;
const REASON_TH = {
  'HOLD:MCP_RUNTIME_MIGRATION=HOLD': 'ระบบเชื่อม Windows ยังอยู่ในสถานะพัก (MCP_RUNTIME_MIGRATION=HOLD)',
  'HOLD:OWNER_HOLD=PRESERVE': 'เจ้าของยังคงการพักระบบไว้ (OWNER_HOLD)',
  NO_ENDPOINT_CONFIGURED: 'ยังไม่ได้ใส่ที่อยู่เครื่อง Windows', TRANSPORT_NOT_HTTPS: 'ที่อยู่ต้องเป็น https (หรือ 127.0.0.1 บนเครื่องเดียวกัน)',
  CAPABILITY_NOT_ALLOWLISTED: 'คำสั่งนี้ไม่อยู่ในรายการที่อนุญาต', NOT_AUTHENTICATED: 'ยังไม่ได้ยืนยันตัวตน (ไม่มีโทเคน)',
  NO_OWNER_APPROVAL: 'เจ้าของยังไม่อนุมัติ', NO_PERMISSION_GRANT: 'ยังไม่ได้ให้สิทธิ์คำสั่งนี้', HOST_NOT_SEEN: 'ยังไม่เคยเห็นเครื่อง Windows ตอบกลับ',
  HOST_IDENTITY_MISMATCH: 'ตัวตนเครื่องไม่ตรงกับที่คาด', HEARTBEAT_STALE: 'สัญญาณชีพของเครื่องเก่าเกินไป', HOST_LACKS_CAPABILITY: 'เครื่องไม่รองรับคำสั่งนี้', RECEIVER_NOT_APPROVED: 'เครื่องยังไม่ได้รับอนุมัติ', HEARTBEAT_IN_FUTURE: 'เวลาสัญญาณชีพอยู่ในอนาคต (ไฟล์ไม่น่าเชื่อถือ)',
};
const SYNC_TH = {
  BAD_FORMAT: 'ไฟล์ไม่ใช่ไฟล์ซิงก์ของ MCP Lite', BAD_SIGNATURE: 'ลายเซ็นไม่ถูกต้อง (ไฟล์ถูกแก้หรือปลอม)', DEVICE_ID_KEY_MISMATCH: 'รหัสอุปกรณ์ไม่ตรงกับกุญแจ',
  OWN_BUNDLE: 'เป็นไฟล์ของเครื่องนี้เอง', BUNDLE_FROM_FUTURE: 'เวลาในไฟล์อยู่ในอนาคต', BUNDLE_TOO_OLD: 'ไฟล์เก่าเกินไป', REPLAY: 'ไฟล์นี้เคยนำเข้าแล้ว (กันการส่งซ้ำ)',
  PAYLOAD_HASH_MISMATCH: 'ข้อมูลงานในไฟล์ไม่ตรงกับค่าแฮช', UNKNOWN_STATE: 'สถานะงานไม่รู้จัก', BAD_RECORD: 'ข้อมูลงานไม่ครบ', BAD_FENCE: 'ค่า fence ผิด',
};

// ---------- status badges ----------
// navigator.onLine only says a network interface is up (Wi-Fi joined), not that the internet
// works. NET holds the result of a real request to this site that the service worker lets
// through to the network (?__probe=), so "Online" means a server actually answered.
const NET = { state: navigator.onLine ? 'checking' : 'offline', at: null };
const PROBE_TIMEOUT_MS = 5000;
const STALE_VERIFY_DAYS = 7;
async function probeNetwork() {
  if (!navigator.onLine) { NET.state = 'offline'; NET.at = Date.now(); return NET; }
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), PROBE_TIMEOUT_MS);
  try {
    const r = await fetch('build-info.json?__probe=' + Date.now(), { cache: 'no-store', signal: ctl.signal });
    // a captive portal or proxy can answer 200 with its own page: only our own build-info counts
    let mine = false;
    if (r.ok) { try { mine = (await r.json())?.name === 'MCP Lite PWA'; } catch { mine = false; } }
    NET.state = mine ? 'online' : 'no_internet';
  } catch { NET.state = navigator.onLine ? 'no_internet' : 'offline'; } finally { clearTimeout(timer); }
  NET.at = Date.now();
  return NET;
}
async function refreshNetwork() { await probeNetwork(); if (S.store) await renderBadges(); }
function networkBadge() {
  const at = NET.at ? ' · ตรวจ ' + fmtTime(new Date(NET.at).toISOString()) : '';
  if (NET.state === 'online') return h('span', { class: 'badge info', 'data-testid': 'badge-network', 'data-net': 'online', 'data-link': 'up', 'data-service': 'reachable', title: 'เครือข่าย: ต่ออยู่ · บริการ: ตอบกลับจริง' + at }, '● Online');
  if (NET.state === 'no_internet') return h('span', { class: 'badge warn', 'data-testid': 'badge-network', 'data-net': 'no_internet', 'data-link': 'up', 'data-service': 'unreachable', title: 'เครือข่าย: ต่ออยู่ · บริการ: ไม่ตอบ' + at }, '● เครือข่ายต่ออยู่ แต่บริการไม่ตอบ (ใช้งานออฟไลน์ได้)');
  if (NET.state === 'checking') return h('span', { class: 'badge', 'data-testid': 'badge-network', 'data-net': 'checking' }, '● กำลังตรวจเน็ต…');
  return h('span', { class: 'badge warn', 'data-testid': 'badge-network', 'data-net': 'offline', 'data-link': 'down', 'data-service': 'unknown', title: 'เครือข่าย: ไม่ได้ต่อ' + at }, '● Offline');
}
// Last Verified shows the RESULT of the last check, not only its time: a run with failures is
// red, warnings or a check older than STALE_VERIFY_DAYS are yellow.
function verifiedBadge(lv) {
  if (!lv) return h('span', { class: 'badge warn', 'data-testid': 'badge-verified', 'data-verified': 'never' }, 'Last Verified (Local): ยังไม่เคยตรวจ');
  const s = lv.summary || {};
  const ageDays = (Date.now() - Date.parse(lv.at)) / 86400000;
  const stale = !(ageDays <= STALE_VERIFY_DAYS);
  let cls = 'ok', state = 'pass', note = '';
  if (s.fail > 0) { cls = 'bad'; state = 'fail'; note = ' · พบปัญหา ' + s.fail + ' ข้อ'; }
  else if (s.warn > 0) { cls = 'warn'; state = 'warn'; note = ' · มีข้อควรระวัง ' + s.warn + ' ข้อ'; }
  if (stale) { if (cls === 'ok') cls = 'warn'; note += ' · เก่าเกิน ' + STALE_VERIFY_DAYS + ' วัน ควรตรวจใหม่'; }
  return h('span', { class: 'badge ' + cls, 'data-testid': 'badge-verified', 'data-verified': state + (stale ? '-stale' : ''),
    title: `ผ่าน ${s.pass ?? '?'} · เตือน ${s.warn ?? '?'} · ไม่ผ่าน ${s.fail ?? '?'}` }, 'Last Verified (Local): ' + fmtTime(lv.at) + note);
}
// Remote is verified separately from Local: it is the age and result of the last imported
// receiver status (read-only observation). It never says "pass" unless a receiver is
// fresh AND approved right now; the holds keep dispatch closed either way.
function remoteVerifiedBadge(rs) {
  if (!rs?.snapshot) return h('span', { class: 'badge warn', 'data-testid': 'badge-remote-verified', 'data-verified': 'never' }, 'Remote Verified: ยังไม่เคยตรวจ');
  const now = Date.now();
  const vs = rs.snapshot.receivers.map((r) => receiverVerdict(r, now));
  const ok = vs.filter((v) => v.verified).length;
  return h('span', { class: 'badge ' + (ok ? 'warn' : 'bad'), 'data-testid': 'badge-remote-verified', 'data-verified': ok ? 'some' : 'none',
    title: vs.map((v) => v.receiver_id.slice(0, 15) + ': ' + (v.verified ? 'ผ่าน' : v.reasons.join(','))).join('\n') },
  `Remote Verified: ${fmtTime(rs.snapshot.generated_at)} · ผ่าน ${ok}/${vs.length} เครื่อง`);
}
async function renderBadges() {
  const lv = await S.store.tx(['meta'], 'readonly', (t) => t.get('meta', 'last_verified'));
  const rs = await S.store.tx(['meta'], 'readonly', (t) => t.get('meta', 'receiver_status'));
  const b = document.getElementById('badges');
  b.replaceChildren(
    h('span', { class: 'badge ok', 'data-testid': 'badge-local' }, '● Local: ใช้งานได้'),
    networkBadge(),
    h('span', { class: 'badge bad', 'data-testid': 'badge-remote', title: 'MCP_RUNTIME_MIGRATION=HOLD' }, '● Remote: Blocked (HOLD)'),
    verifiedBadge(lv),
    remoteVerifiedBadge(rs),
    ...(HOLDS.PRODUCTION === 'NO_GO'
      ? [h('span', { class: 'badge warn', 'data-testid': 'badge-preview', title: 'PRODUCTION=NO_GO' }, '● PREVIEW: รุ่นทดลอง ใช้ข้อมูลทดสอบเท่านั้น')]
      : []),
  );
}

// ---------- pages ----------
const PAGES = [
  ['home', '🏠', 'หน้าหลัก', pageHome], ['connect', '🔗', 'การเชื่อมต่อ', pageConnect], ['devices', '📱', 'จัดการอุปกรณ์', pageDevices],
  ['ports', '🔌', 'จัดการพอร์ต', pagePorts], ['resources', '📊', 'จัดการทรัพยากร', pageResources], ['tasks', '✅', 'งานทั้งหมด', pageTasks],
  ['research', '📚', 'คลังงานวิจัย', pageResearch], ['tools', '🧰', 'เครื่องมือและ Skill', pageTools], ['repair', '🩺', 'ตรวจสอบและซ่อมระบบ', pageRepair],
  ['backup', '💾', 'สำรองและกู้คืน', pageBackup], ['settings', '⚙️', 'ตั้งค่า', pageSettings], ['security', '🛡️', 'ระบบความปลอดภัย', pageSecurity],
];

function renderNav(active) {
  const nav = document.getElementById('nav');
  nav.replaceChildren(...PAGES.map(([id, ico, name]) => h('a', { href: '#/' + id, 'aria-current': id === active ? 'page' : null, 'data-testid': 'nav-' + id },
    h('span', { class: 'ico', 'aria-hidden': 'true' }, ico), name)));
}

async function route() {
  const id = (location.hash.replace(/^#\//, '') || 'home').split('?')[0];
  const page = PAGES.find((p) => p[0] === id) || PAGES[0];
  renderNav(page[0]);
  document.getElementById('nav').classList.remove('open');
  document.getElementById('menuBtn').setAttribute('aria-expanded', 'false');
  const m = main();
  m.replaceChildren(h('p', { class: 'loading' }, 'กำลังโหลด…'));
  try {
    const content = await page[3]();
    m.replaceChildren(...[content].flat());
  } catch (e) {
    m.replaceChildren(h('div', { class: 'note bad' }, 'เกิดข้อผิดพลาด: ' + (e && e.message ? e.message : e)));
  }
  m.dataset.page = page[0];
  document.title = page[2] + ' · MCP Lite';
  await renderBadges();
}
const rerender = () => route();
const allTasks = () => S.store.tx(['tasks'], 'readonly', (t) => t.all('tasks'));

async function pageHome() {
  const tasks = await allTasks();
  const cnt = (f) => tasks.filter(f).length;
  return [
    h('h1', {}, 'MCP Lite'),
    h('p', { class: 'lead' }, 'โปรแกรมนี้ทำงานในเบราว์เซอร์ของคุณเอง ไม่ต้องติดตั้ง ไม่ต้องเปิดคอมพิวเตอร์ ข้อมูลทั้งหมดเก็บอยู่ในเครื่องนี้'),
    h('div', { class: 'grid' },
      h('div', { class: 'card' }, h('div', { class: 'muted small' }, 'งานรอทำ'), h('div', { class: 'stat', 'data-testid': 'home-queued' }, cnt((t) => ['QUEUED', 'RETRY_ELIGIBLE'].includes(t.state)))),
      h('div', { class: 'card' }, h('div', { class: 'muted small' }, 'งานเสร็จแล้ว'), h('div', { class: 'stat', 'data-testid': 'home-done' }, cnt((t) => t.state === 'SUCCEEDED'))),
      h('div', { class: 'card' }, h('div', { class: 'muted small' }, 'รอเครื่อง Windows'), h('div', { class: 'stat' }, cnt((t) => t.state === 'PENDING_INTENT'))),
      h('div', { class: 'card' }, h('div', { class: 'muted small' }, 'ต้องให้คุณตัดสิน'), h('div', { class: 'stat' }, cnt((t) => ['CONFLICT', 'EXECUTION_UNKNOWN'].includes(t.state))))),
    h('div', { class: 'card' },
      h('h2', {}, 'เริ่มใช้งาน 3 ขั้น'),
      h('ol', {},
        h('li', {}, 'ไปที่ ', h('a', { href: '#/tasks' }, 'งานทั้งหมด'), ' แล้วเพิ่มงานแรก'),
        h('li', {}, 'ไปที่ ', h('a', { href: '#/backup' }, 'สำรองและกู้คืน'), ' กด "สร้างไฟล์สำรอง" เก็บไว้ที่อื่นเป็นประจำ'),
        h('li', {}, 'อยากให้เปิดเร็วเหมือนแอป: ในเมนูเบราว์เซอร์เลือก "เพิ่มไปยังหน้าจอหลัก" (ไม่บังคับ)'))),
    h('div', { class: 'card' },
      h('h2', {}, 'ความหมายของป้ายสถานะ'),
      h('ul', {},
        h('li', {}, h('b', {}, 'Local'), ': ส่วนที่ทำงานในเครื่องนี้'),
        h('li', {}, h('b', {}, 'Online / Offline'), ': แยก 2 อย่าง คือเครื่องต่อเครือข่ายอยู่หรือไม่ และบริการตอบกลับจริงหรือไม่ (ตรวจทุก 1 นาที) Offline ก็ยังใช้งานในเครื่องได้'),
        h('li', {}, h('b', {}, 'Remote: Blocked'), ': การสั่งเครื่อง Windows ถูกพักไว้ตามคำสั่งเจ้าของ งานที่ต้องใช้ Windows จะถูกเก็บไว้ก่อน ไม่ส่งเอง'),
        h('li', {}, h('b', {}, 'Last Verified (Local)'), ': ผลและเวลาที่ตรวจระบบในเครื่องครั้งล่าสุด (กดตรวจได้ที่หน้า ตรวจสอบและซ่อมระบบ)'),
        h('li', {}, h('b', {}, 'Remote Verified'), ': เวลาของข้อมูลสถานะเครื่อง Windows ล่าสุด และจำนวนเครื่องที่ผ่านการตรวจ (นำเข้าที่หน้า การเชื่อมต่อ)'))),
    h('p', { class: 'muted small' }, `เวอร์ชัน ${S.build.version} · build ${S.build.build_id} · อุปกรณ์ ${S.device.device_id}`),
  ];
}

async function pageConnect() {
  const a = S.adapter;
  const cap = 'system_overview';
  const rs = await S.store.tx(['meta'], 'readonly', (t) => t.get('meta', 'receiver_status'));
  const snap = rs?.snapshot || null;
  const g = gate({ endpoint: a.endpoint, expected_receiver: a.expected_receiver, token_present: !!a.token, owner_approval: a.owner_approval, grants: a.grants },
    observationFor(snap, a.expected_receiver), cap);
  const now = Date.now();
  const ago = (ms) => (ms == null ? '-' : ms < 120000 ? Math.round(ms / 1000) + ' วินาที' : ms < 7200000 ? Math.round(ms / 60000) + ' นาที' : ms < 172800000 ? Math.round(ms / 3600000) + ' ชั่วโมง' : Math.round(ms / 86400000) + ' วัน');
  const receiverCard = h('div', { class: 'card', 'data-testid': 'receiver-status' },
    h('h2', {}, 'สถานะเครื่อง Windows (ข้อมูลอ่านอย่างเดียว)'),
    h('p', { class: 'small' }, 'โหมด Local ใช้งานได้เสมอแม้คอมพิวเตอร์ปิด · โหมด Remote ต้องผ่านทุกเงื่อนไข และเครื่องที่ยังไม่ผ่านการตรวจจะไม่ถูกส่งคำสั่งใดๆ'),
    h('p', { class: 'muted small' }, 'สร้างไฟล์สถานะบนเครื่อง Windows ด้วย tools/receiver_snapshot.py (อ่านจาก MCP Lite เดิมแบบอ่านอย่างเดียว) แล้วนำเข้าที่นี่ ไฟล์นี้ใช้ดูสถานะเท่านั้น ไม่ให้สิทธิ์สั่งงาน'),
    h('div', { class: 'row' }, h('button', { 'data-testid': 'receiver-import', onclick: () => doImportReceiverStatus() }, 'นำเข้าไฟล์สถานะเครื่อง')),
    snap ? [
      h('p', { class: 'small' }, `ข้อมูลเมื่อ ${fmtTime(snap.generated_at)} (${ago(now - Date.parse(snap.generated_at))} ที่แล้ว)` + (snap.host ? ` · tray ${snap.host.tray_state} · watchdog ${snap.host.watchdog_hold}` : '')),
      (() => { const cs = connectionStatus(snap); return h('p', { class: 'small', 'data-testid': 'connection-status', 'data-state': cs.state },
        'การเชื่อมต่อคิว: ' + (CONNECTION_TH[cs.state] || cs.state) + (cs.checked_at ? ' (ตรวจเมื่อ ' + fmtTime(cs.checked_at) + ')' : '')); })(),
      (now - Date.parse(snap.generated_at) > SNAPSHOT_OLD_MS)
        ? h('p', { class: 'note warn small', 'data-testid': 'snapshot-old' }, 'ไฟล์สถานะนี้เก่าแล้ว: ทุกค่าด้านล่างเป็นค่า ณ เวลาที่สร้างไฟล์ ไม่ใช่ตอนนี้') : null,
      h('table', {}, h('tbody', {}, snap.receivers.map((r) => {
        const v = receiverVerdict(r, now);
        const rl = runtimeLiveness(r, now);
        const ev = controlEvidence(snap, r);
        const local = isLocalReceiver(snap, r);
        const rep = r.last_report;
        return h('tr', { 'data-receiver': r.receiver_id, 'data-verified': String(v.verified), 'data-local': String(local) },
          h('td', {}, h('span', { class: 'badge ' + (v.verified ? 'ok' : 'bad') }, v.verified ? 'ผ่าน' : 'ไม่ผ่าน: ไม่ส่งคำสั่ง')),
          h('td', { class: 'mono small' }, (local ? 'เครื่องนี้ · ' : 'เครื่องอื่น · ') + (r.label || r.receiver_id.slice(0, 15) + '…'),
            h('div', { class: 'muted', 'data-testid': 'receiver-build' }, (r.runtime_version || r.agent_version || 'รุ่น ?') + (r.build?.label ? ' · ' + r.build.label + (local ? ' (ตาม runtime proof ล่าสุด)' : '') : ' · build ไม่ทราบ')
              + (local && snap.local.installed_build?.label ? ' · ติดตั้งอยู่ตอนนี้: ' + snap.local.installed_build.label : ''))),
          h('td', { class: 'small', 'data-testid': 'heartbeat-time' }, r.last_seen_at ? 'สัญญาณล่าสุด ' + fmtTime(r.last_seen_at) + ' (' + ago(v.age_ms) + ' ที่แล้ว' + (v.fresh ? '' : ' · หมดอายุ') + ')' : 'สัญญาณล่าสุด: ไม่ทราบ'),
          h('td', { class: 'small', 'data-testid': 'runtime-liveness', 'data-fresh': String(rl.fresh) }, rl.age_ms == null ? 'process: ไม่มีข้อมูล' : 'process ยังทำงาน ' + ago(rl.age_ms) + ' ที่แล้ว' + (rl.fresh ? '' : ' · หมดอายุ') + ' (ไม่ใช่สิทธิ์รับงาน)'),
          (() => { const ea = executionAuthorization(r, snap); return h('td', { class: 'small', 'data-testid': 'execution-authorization', 'data-state': ea.state, 'data-source': ea.source },
            'สิทธิ์รันงาน: ' + (AUTH_TH[ea.state] || ea.state) + ' · ' + (EVIDENCE_TH[ea.source] || ea.source) + (ea.observed_at ? ' ' + fmtTime(ea.observed_at) : '')); })(),
          h('td', { class: 'small', 'data-testid': 'hold-gate', 'data-hold': ev.watchdog_hold, 'data-gate': ev.gate_mode, 'data-runner': ev.runner_gate },
            'Hold: ' + (HOLD_TH[ev.watchdog_hold] || ev.watchdog_hold) + ' · Gate: ' + (GATE_TH[ev.gate_mode] || ev.gate_mode) + ' · Runner gate: ' + (RUNNER_TH[ev.runner_gate] || ev.runner_gate)),
          h('td', { class: 'small', 'data-testid': 'last-report', 'data-status': rep ? rep.status : 'none' },
            rep ? 'รายงานล่าสุด: ' + (rep.task || '?') + ' = ' + (REPORT_TH[rep.status] || rep.status) + (rep.ended_at ? ' (' + fmtTime(rep.ended_at) + ')' : ' (เวลาไม่ทราบ)') : 'รายงานล่าสุด: ไม่มีข้อมูล'),
          h('td', { class: 'small hide-sm' }, v.reasons.map((x) => REASON_TH[x] || x).join(' · ')));
      }))),
    ] : h('p', { class: 'muted small' }, 'ยังไม่มีข้อมูลสถานะเครื่อง'));
  const ep = h('input', { id: 'ep', value: a.endpoint, placeholder: 'https://… (ที่อยู่ DC Lite read-only)', autocomplete: 'off' });
  const rc = h('input', { id: 'rc', value: a.expected_receiver, placeholder: 'receiver-…', autocomplete: 'off' });
  const tk = h('input', { id: 'tk', type: 'password', value: a.token, placeholder: 'ไม่บันทึกลงเครื่อง เก็บในหน่วยความจำจนปิดหน้า', autocomplete: 'off' });
  return [
    h('h1', {}, 'การเชื่อมต่อ'),
    h('p', { class: 'lead' }, 'MCP Lite ใช้งานในเครื่องได้เสมอ การเชื่อมเครื่อง Windows เป็นทางเลือก และต้องผ่านการตรวจทุกข้อก่อนส่งงาน'),
    h('div', { class: 'note bad', 'data-testid': 'connect-blocked' }, 'ตอนนี้การเชื่อม Windows ถูกพักไว้: ', REASON_TH['HOLD:MCP_RUNTIME_MIGRATION=HOLD'], '. งานที่ต้องใช้ Windows จะเก็บเป็น "รอเครื่อง Windows" และไม่ถูกส่งเอง'),
    h('div', { class: 'card' },
      h('h2', {}, 'เครื่อง Windows (DC Lite / MCP Lite เดิม)'),
      h('label', { for: 'ep' }, 'ที่อยู่'), ep, h('label', { for: 'rc' }, 'รหัสเครื่องที่คาดไว้'), rc, h('label', { for: 'tk' }, 'โทเคน (ถ้ามี)'), tk,
      h('div', { class: 'row mt' }, h('button', { class: 'primary', onclick: () => { a.endpoint = ep.value.trim(); a.expected_receiver = rc.value.trim(); a.token = tk.value; rerender(); } }, 'ตรวจเงื่อนไขการเชื่อมต่อ')),
      h('h2', {}, 'ผลการตรวจ (' + (g.ok ? 'ผ่าน' : 'ยังไม่ผ่าน') + ')'),
      h('ul', { 'data-testid': 'gate-reasons' }, g.reasons.map((r) => h('li', {}, REASON_TH[r] || r, ' ', h('code', {}, r)))),
      h('p', { class: 'muted small' }, `ตรวจ: ตัวตนเครื่อง, การยืนยันตัวตน, การอนุมัติ, สัญญาณชีพ (ไม่เกิน ${HEARTBEAT_MAX_AGE_MS / 1000} วินาที), รายการคำสั่งที่อนุญาต (${REMOTE_ALLOWLIST.join(', ')}), ช่องทาง https และสิทธิ์`)),
    receiverCard,
    h('div', { class: 'card' },
      h('h2', {}, 'ปลุกเครื่อง (Wake-on-LAN)'),
      h('p', {}, 'เบราว์เซอร์ส่งสัญญาณปลุกเครื่องเองไม่ได้ (ต้องใช้ UDP broadcast ซึ่งเบราว์เซอร์ไม่อนุญาต) จึงไม่มีปุ่มนี้ในแอป'),
      h('p', { class: 'muted small' }, h('code', {}, WAKE_ON_LAN.reason))),
    h('div', { class: 'card' },
      h('h2', {}, 'ซิงก์กับอุปกรณ์อื่น (ไม่ต้องมีเซิร์ฟเวอร์)'),
      h('p', {}, '1) เครื่องต้นทางกด "ส่งออกไฟล์ซิงก์" 2) ส่งไฟล์ไปอีกเครื่อง (แชร์/อีเมลถึงตัวเอง/สาย USB) 3) เครื่องปลายทางกด "นำเข้าไฟล์ซิงก์" ไฟล์มีลายเซ็นของเครื่อง และนำเข้าซ้ำไม่ได้'),
      h('div', { class: 'row' },
        h('button', { class: 'primary', 'data-testid': 'sync-export', onclick: async () => { const b = await exportBundle(S.store, S.device); download(`mcplite-sync-${S.device.device_id.slice(4, 12)}-${Date.now()}.json`, JSON.stringify(b)); toast('ส่งออกไฟล์ซิงก์แล้ว'); } }, 'ส่งออกไฟล์ซิงก์'),
        h('button', { 'data-testid': 'sync-import', onclick: () => doImportSync() }, 'นำเข้าไฟล์ซิงก์')),
      S.pendingTrust ? trustPrompt() : null),
  ];
}

function trustPrompt() {
  const p = S.pendingTrust;
  return h('div', { class: 'note warn', 'data-testid': 'trust-prompt' },
    h('p', {}, `ไฟล์นี้มาจากอุปกรณ์ที่ยังไม่ได้จับคู่: "${p.name || ''}"`),
    h('p', {}, 'รหัสอุปกรณ์ ', h('code', {}, p.device_id), ' ลายนิ้วมือ ', h('code', {}, fingerprint(p.public_jwk))),
    p.revoked ? h('p', {}, 'อุปกรณ์นี้เคยถูกยกเลิกความเชื่อถือ') : null,
    h('p', {}, 'ตรวจให้แน่ใจว่าลายนิ้วมือตรงกับที่แสดงในหน้า "จัดการอุปกรณ์" ของอีกเครื่อง แล้วจึงกดเชื่อถือ'),
    h('div', { class: 'row' },
      h('button', { class: 'primary', 'data-testid': 'trust-accept', onclick: async () => { await trustDevice(S.store, p); const bundle = p.bundle; S.pendingTrust = null; await applyImport(bundle); } }, 'เชื่อถือและนำเข้า'),
      h('button', { onclick: () => { S.pendingTrust = null; rerender(); } }, 'ไม่เชื่อถือ')));
}

async function doImportSync(fileText) {
  let text = fileText;
  if (text == null) { const f = await pickFile('.json,application/json'); if (!f) return; text = await f.text(); }
  let bundle; try { bundle = JSON.parse(text); } catch { toast('อ่านไฟล์ไม่ได้'); return; }
  await applyImport(bundle);
}
async function applyImport(bundle) {
  const r = await importBundle(S.store, S.device, bundle);
  if (r.status === 'UNTRUSTED_DEVICE') { S.pendingTrust = { ...r, bundle }; location.hash = '#/connect'; await rerender(); return r; }
  if (r.status === 'MERGED') toast(`นำเข้าแล้ว: ใหม่ ${r.added} · อัปเดต ${r.updated} · ขัดกัน ${r.conflicts}`);
  else toast('ไม่นำเข้า: ' + (SYNC_TH[r.reason] || r.reason));
  S.lastSync = r;
  await rerender();
  return r;
}
window.__mcpliteImport = (text) => doImportSync(text); // QA hook: same path as the button
async function doImportReceiverStatus(fileText) {
  let text = fileText;
  if (text == null) { const f = await pickFile('.json,application/json'); if (!f) return null; text = await f.text(); }
  const r = parseReceiverStatus(text);
  if (!r.ok) { toast('ไม่นำเข้าไฟล์สถานะ: ' + r.errors.join(', ')); return r; }
  await S.store.tx(['meta'], 'readwrite', (t) => t.put('meta', { k: 'receiver_status', imported_at: nowIso(), snapshot: r.snapshot }));
  toast(`นำเข้าสถานะเครื่อง ${r.snapshot.receivers.length} เครื่องแล้ว (ดูอย่างเดียว)`);
  await rerender();
  return r;
}
window.__mcpliteReceiverStatus = (text) => doImportReceiverStatus(text); // QA hook: same path as the button

async function pageDevices() {
  const devs = await S.store.tx(['devices'], 'readonly', (t) => t.all('devices'));
  const TR = { SELF: ['เครื่องนี้', 'ok'], TRUSTED: ['เชื่อถือ', 'info'], REVOKED: ['ยกเลิกแล้ว', 'bad'] };
  return [
    h('h1', {}, 'จัดการอุปกรณ์'),
    h('p', { class: 'lead' }, 'อุปกรณ์แต่ละเครื่องมีกุญแจของตัวเองที่สร้างในเบราว์เซอร์ กุญแจลับไม่ออกจากเครื่องและไม่อยู่ในไฟล์สำรอง'),
    h('div', { class: 'card' }, h('h2', {}, 'เครื่องนี้'),
      h('p', {}, 'รหัส ', h('code', { 'data-testid': 'self-device-id' }, S.device.device_id)),
      h('p', {}, 'ลายนิ้วมือ ', h('code', {}, fingerprint(S.device.public_jwk))),
      h('p', { class: 'muted small' }, 'สร้างเมื่อ ' + fmtTime(S.device.created_at))),
    h('div', { class: 'card' }, h('h2', {}, 'อุปกรณ์ที่รู้จัก'),
      h('table', {}, h('thead', {}, h('tr', {}, h('th', {}, 'ชื่อ'), h('th', {}, 'สถานะ'), h('th', { class: 'hide-sm' }, 'รหัส'), h('th', {}, ''))),
        h('tbody', { 'data-testid': 'device-list' }, devs.map((d) => h('tr', {},
          h('td', {}, d.name), h('td', {}, h('span', { class: 'badge ' + TR[d.trust][1] }, TR[d.trust][0])), h('td', { class: 'hide-sm' }, h('code', {}, d.device_id)),
          h('td', {}, d.trust === 'TRUSTED' ? h('button', { class: 'danger', onclick: async () => { if (confirm('ยกเลิกความเชื่อถืออุปกรณ์นี้?')) { await revokeDevice(S.store, d.device_id); rerender(); } } }, 'ยกเลิกความเชื่อถือ') : '')))))),
    h('div', { class: 'note' }, 'เพิ่มอุปกรณ์: นำเข้าไฟล์ซิงก์จากอุปกรณ์นั้นในหน้า ', h('a', { href: '#/connect' }, 'การเชื่อมต่อ'), ' แล้วยืนยันลายนิ้วมือ'),
  ];
}

async function pagePorts() {
  const claims = await S.store.tx(['ports'], 'readonly', (t) => t.all('ports'));
  const { groups } = findConflicts(claims);
  const inConflict = new Set(groups.flat());
  const dev = h('input', { id: 'pdev', placeholder: 'เช่น คอมที่บ้าน' });
  const proto = h('select', { id: 'pproto' }, h('option', { value: 'tcp' }, 'TCP'), h('option', { value: 'udp' }, 'UDP'));
  const pf = h('input', { id: 'pfrom', type: 'number', min: 1, max: 65535, placeholder: '8765' });
  const pt = h('input', { id: 'pto', type: 'number', min: 1, max: 65535, placeholder: '(ถ้ามีช่วง)' });
  const pu = h('input', { id: 'ppurpose', placeholder: 'ใช้ทำอะไร' });
  return [
    h('h1', {}, 'จัดการพอร์ต'),
    h('p', { class: 'lead' }, 'ทะเบียนพอร์ตที่แต่ละเครื่องจะใช้ ช่วยหาการชนกันก่อนตั้งค่าจริง'),
    h('div', { class: 'note warn' }, 'เบราว์เซอร์เปิดหรือทดสอบพอร์ตไม่ได้ ข้อมูลในหน้านี้เป็น "สิ่งที่ประกาศไว้" ยังไม่ได้ตรวจกับเครื่องจริง (NOT_VERIFIED_FROM_BROWSER)'),
    groups.length ? h('div', { class: 'note bad', 'data-testid': 'port-conflicts' }, `พบพอร์ตชนกัน ${groups.length} กลุ่ม (แถวที่มีเครื่องหมาย ⚠)`) : h('div', { class: 'note ok', 'data-testid': 'port-conflicts' }, 'ไม่พบพอร์ตชนกัน'),
    h('div', { class: 'card' }, h('h2', {}, 'เพิ่มพอร์ต'),
      h('div', { class: 'grid' }, h('div', {}, h('label', { for: 'pdev' }, 'เครื่อง'), dev), h('div', {}, h('label', { for: 'pproto' }, 'โปรโตคอล'), proto),
        h('div', {}, h('label', { for: 'pfrom' }, 'พอร์ต'), pf), h('div', {}, h('label', { for: 'pto' }, 'ถึงพอร์ต'), pt), h('div', {}, h('label', { for: 'ppurpose' }, 'หน้าที่'), pu)),
      h('div', { class: 'row mt' }, h('button', { class: 'primary', 'data-testid': 'port-add', onclick: async () => {
        const r = await addClaim(S.store, { device: dev.value, protocol: proto.value, port_from: pf.value, port_to: pt.value || pf.value, purpose: pu.value });
        if (!r.ok) toast({ BAD_PORT_RANGE: 'เลขพอร์ตต้องอยู่ระหว่าง 1–65535', DEVICE_REQUIRED: 'ใส่ชื่อเครื่องก่อน', BAD_PROTOCOL: 'โปรโตคอลไม่ถูกต้อง' }[r.reason] || r.reason); else rerender();
      } }, 'เพิ่ม'))),
    h('div', { class: 'card' }, h('table', {}, h('thead', {}, h('tr', {}, h('th', {}, 'เครื่อง'), h('th', {}, 'พอร์ต'), h('th', { class: 'hide-sm' }, 'หน้าที่'), h('th', {}, ''))),
      h('tbody', {}, claims.length ? claims.map((c) => h('tr', {}, h('td', {}, inConflict.has(c.id) ? '⚠ ' : '', c.device), h('td', {}, `${c.protocol.toUpperCase()} ${c.port_from}${c.port_to !== c.port_from ? '–' + c.port_to : ''}`),
        h('td', { class: 'hide-sm' }, c.purpose), h('td', {}, h('button', { onclick: async () => { await removeClaim(S.store, c.id); rerender(); } }, 'ลบ')))) : h('tr', {}, h('td', { colspan: 4, class: 'muted' }, 'ยังไม่มีข้อมูล'))))),
  ];
}

async function pageResources() {
  const m = await measureBrowser();
  const [duty, why] = inferenceDuty(m);
  const [model, mwhy] = chooseModel(REFERENCE_MODELS, m, 2048);
  const ai = await localAiStatus();
  const row = (k, v) => h('tr', {}, h('th', {}, k), h('td', {}, v == null ? 'ไม่รองรับ / ยังไม่ได้วัด' : String(v)));
  return [
    h('h1', {}, 'จัดการทรัพยากร'),
    h('p', { class: 'lead' }, 'แสดงเฉพาะค่าที่เบราว์เซอร์นี้วัดได้จริง ค่าที่วัดไม่ได้จะเขียนว่า "ไม่รองรับ" และระบบจะเลือกทางที่ประหยัดที่สุด'),
    h('div', { class: 'card' }, h('table', { 'data-testid': 'resource-table' }, h('tbody', {},
      row('จำนวนเธรด CPU', m.cpu_threads), row('หน่วยความจำ (ค่าโดยประมาณจากเบราว์เซอร์)', m.device_memory_gb_hint == null ? null : m.device_memory_gb_hint + ' GB (ไม่ใช่ RAM ว่างจริง)'),
      row('แบตเตอรี่', m.battery_pct == null ? null : `${m.battery_pct}% ${m.charging ? '(กำลังชาร์จ)' : ''}`), row('สถานะความร้อน', m.thermal_status),
      row('พื้นที่ที่ใช้ / โควตา', m.storage_quota == null ? null : `${fmtBytes(m.storage_usage)} / ${fmtBytes(m.storage_quota)}`),
      row('ข้อมูลถูกล็อกไม่ให้ลบอัตโนมัติ', m.storage_persisted == null ? null : m.storage_persisted ? 'ใช่' : 'ยังไม่ (ขอได้ที่หน้า ตั้งค่า)'),
      row('Compute Pressure API', m.compute_pressure)))),
    h('div', { class: 'card' }, h('h2', {}, 'แผนการใช้ทรัพยากร'),
      h('p', {}, `สัดส่วนเวลาที่ให้งาน AI ในเครื่องทำงานได้: `, h('b', { 'data-testid': 'duty' }, Math.round(duty * 100) + '%'), ' ', h('code', {}, why)),
      h('p', {}, 'โมเดลที่เลือก: ', h('b', {}, model), ' ', h('code', {}, mwhy), ' — เบราว์เซอร์ไม่บอก RAM ว่างจริง จึงไม่เลือกโมเดลแบบเดา'),
      h('details', {}, h('summary', {}, 'สูตรที่ใช้ (จาก run28 budget.py)'),
        h('p', { class: 'mono' }, 'M = (P·b/8 + 2·L·C·d_kv·s)·(1+o)'),
        h('ul', {}, REFERENCE_MODELS.map((x) => h('li', {}, `${x.name}: ≈ ${fmtBytes(bytesNeeded(x, 2048))} ที่ context 2048`))))),
    h('div', { class: 'card' }, h('h2', {}, 'AI ในเครื่อง'), h('p', { 'data-testid': 'local-ai' }, ai.text)),
  ];
}
async function localAiStatus() {
  try {
    if (globalThis.LanguageModel?.availability) {
      const a = await globalThis.LanguageModel.availability();
      return { available: a === 'available', text: 'พบ AI ในตัวเบราว์เซอร์ (Prompt API) สถานะ: ' + a };
    }
  } catch { /* ignore */ }
  return { available: false, text: 'เบราว์เซอร์นี้ไม่มี AI ในเครื่องที่ใช้ได้ (ไม่มี Prompt API) งานอื่นยังใช้ได้ตามปกติ ไม่มีการเรียก AI แบบเสียเงิน' };
}

async function runLocalTool(task) {
  if (task.kind === 'local_checksum') {
    const f = await pickFile();
    if (!f) return { outcome: 'unknown', result: { note: 'ไม่ได้เลือกไฟล์' } };
    const d = await crypto.subtle.digest('SHA-256', await f.arrayBuffer());
    return { outcome: 'ok', result: { file: f.name, size: f.size, sha256: [...new Uint8Array(d)].map((x) => x.toString(16).padStart(2, '0')).join('') } };
  }
  if (task.kind === 'local_json_check') {
    const f = await pickFile('.json,application/json');
    if (!f) return { outcome: 'unknown', result: { note: 'ไม่ได้เลือกไฟล์' } };
    try { JSON.parse(await f.text()); return { outcome: 'ok', result: { file: f.name, valid_json: true } }; }
    catch (e) { return { outcome: 'failed', result: { file: f.name, valid_json: false, error: String(e.message).slice(0, 200) } }; }
  }
  return null; // manual tasks: owner marks done/failed
}

async function pageTasks() {
  const tasks = (await allTasks()).sort((a, b) => (a.created_at < b.created_at ? 1 : -1));
  if (!S.newKey) S.newKey = L.newIdempotencyKey();   // one key per form: double submit = same request
  const kind = h('select', { id: 'tkind', 'data-testid': 'task-kind' },
    h('optgroup', { label: 'ทำในเครื่องนี้' }, Object.entries(LOCAL_KINDS).map(([k, v]) => h('option', { value: k }, v))),
    h('optgroup', { label: 'ต้องใช้เครื่อง Windows (จะเก็บไว้ก่อน)' }, Object.entries(REMOTE_KINDS).map(([k, v]) => h('option', { value: k }, v))));
  const title = h('input', { id: 'ttitle', 'data-testid': 'task-title', placeholder: 'เช่น ตรวจไฟล์รายงาน', maxlength: 200 });
  const submit = async () => {
    const btn = document.querySelector('[data-testid=task-add]');
    try {
      const r = await L.createTask(S.store, S.device.device_id, { kind: kind.value, title: title.value, idempotency_key: S.newKey });
      if (r.status === 'CREATED') { S.newKey = null; toast('เพิ่มงานแล้ว'); }
      else if (r.status === 'DUPLICATE') toast('งานนี้ถูกเพิ่มไปแล้ว (กันการกดซ้ำ)');
      else toast('คำขอนี้ซ้ำกับงานอื่นที่ข้อมูลต่างกัน จึงไม่บันทึก');
      if (btn) btn.dataset.last = r.status;
      S.lastCreate = r.status;
      await rerender();
    } catch (e) { toast(e.message === 'TITLE_REQUIRED' ? 'กรุณาใส่ชื่องาน' : e.message); }
  };
  return [
    h('h1', {}, 'งานทั้งหมด'),
    h('p', { class: 'lead' }, 'งานทุกงานบันทึกในเครื่องทันที แม้ไม่มีอินเทอร์เน็ต งานที่ต้องใช้ Windows จะรอจนกว่าจะผ่านการตรวจสิทธิ์ ไม่ส่งเองอัตโนมัติ'),
    h('div', { class: 'card' }, h('h2', {}, 'เพิ่มงาน'),
      h('label', { for: 'tkind' }, 'ประเภทงาน'), kind, h('label', { for: 'ttitle' }, 'ชื่องาน'), title,
      h('div', { class: 'row mt' }, h('button', { class: 'primary', 'data-testid': 'task-add', onclick: submit }, 'เพิ่มงาน'))),
    h('div', { 'data-testid': 'task-list' }, tasks.length ? tasks.map(taskCard) : h('p', { class: 'muted' }, 'ยังไม่มีงาน')),
  ];
}

function taskCard(t) {
  const [label, cls] = STATE_TH[t.state] || [t.state, 'info'];
  const act = [];
  const btn = (text, fn, extra = {}) => act.push(h('button', { ...extra, onclick: async () => { await fn(); await rerender(); } }, text));
  if (['QUEUED', 'RETRY_ELIGIBLE'].includes(t.state) && !isRemoteKind(t.kind)) btn('เริ่ม', async () => {
    const st = await L.startLocal(S.store, t.task_id, S.session);
    if (!st.ok) return toast('เริ่มไม่ได้: ' + st.reason);
    const res = await runLocalTool(st.task);
    if (res) await L.finishLocal(S.store, t.task_id, st.fence_gen, res.outcome, res.result);
  }, { 'data-testid': 'task-start', class: 'primary' });
  if (t.state === 'RUNNING_LOCAL') {
    btn('เสร็จแล้ว', () => L.finishLocal(S.store, t.task_id, t.fence_gen, 'ok'), { 'data-testid': 'task-done', class: 'primary' });
    btn('ไม่สำเร็จ', () => L.finishLocal(S.store, t.task_id, t.fence_gen, 'failed'));
  }
  if (t.state === 'PENDING_INTENT') btn('ลองส่งไป Windows', async () => {
    const a = S.adapter;
    const cap = t.kind.replace(/^win_/, '');
    const g = gate({ endpoint: a.endpoint, expected_receiver: a.expected_receiver, token_present: !!a.token, owner_approval: a.owner_approval, grants: a.grants }, null, cap);
    await L.recordDispatchAttempt(S.store, t.task_id, g);
    toast('ยังส่งไม่ได้: ' + g.reasons.map((r) => REASON_TH[r] || r)[0]);
  }, { 'data-testid': 'task-dispatch' });
  if (t.state === 'EXECUTION_UNKNOWN') {
    btn('ตรวจแล้ว: เสร็จจริง', () => L.reconcile(S.store, t.task_id, 'done'));
    btn('ตรวจแล้ว: ยังไม่ได้ทำ', () => L.reconcile(S.store, t.task_id, 'not_done'));
  }
  if (t.state === 'CONFLICT') for (const c of t.candidates) btn('เลือก: ' + (STATE_TH[c] || [c])[0], () => L.resolveConflict(S.store, t.task_id, c), { 'data-testid': 'resolve-' + c });
  if (['QUEUED', 'PENDING_INTENT', 'RETRY_ELIGIBLE'].includes(t.state)) btn('ยกเลิก', () => L.cancelTask(S.store, t.task_id));
  return h('div', { class: 'card task', 'data-testid': 'task-card', 'data-state': t.state, 'data-task': t.task_id },
    h('div', {}, h('div', {}, h('b', {}, t.title), ' ', h('span', { class: 'state badge ' + cls, 'data-testid': 'task-state' }, label)),
      h('div', { class: 'muted small' }, (LOCAL_KINDS[t.kind] || REMOTE_KINDS[t.kind] || t.kind) + ' · ' + fmtTime(t.updated_at) + (t.origin_device !== S.device.device_id ? ' · จากอุปกรณ์อื่น' : '')),
      t.result ? h('div', { class: 'small mono' }, JSON.stringify(t.result)) : null,
      t.last_gate ? h('div', { class: 'small muted' }, 'ตรวจส่งล่าสุด: ' + t.last_gate.reasons.map((r) => REASON_TH[r] || r).join(' · ')) : null),
    h('div', { class: 'actions' }, act));
}

async function pageResearch() {
  const mine = await S.store.tx(['research'], 'readonly', (t) => t.all('research'));
  const q = h('input', { id: 'rq', placeholder: 'ค้นหา', 'data-testid': 'research-search' });
  const list = h('div', {});
  const draw = () => list.replaceChildren(...searchResearch([...mine, ...BUILTIN_RESEARCH.map((x) => ({ ...x, builtin: true }))], q.value).map((x) =>
    h('details', { class: 'card' }, h('summary', {}, h('b', {}, x.title), x.builtin ? h('span', { class: 'badge info ml' }, 'อ้างอิงในตัว') : ''),
      h('p', {}, x.body), x.source ? h('p', { class: 'muted small' }, 'ที่มา: ' + x.source) : null,
      x.builtin ? null : h('button', { class: 'danger', onclick: async () => { if (confirm('ลบรายการนี้?')) { await deleteResearch(S.store, x.id); rerender(); } } }, 'ลบ'))));
  q.addEventListener('input', draw); draw();
  const t = h('input', { id: 'rt', placeholder: 'หัวข้อ' }); const b = h('textarea', { id: 'rb', placeholder: 'เนื้อหา / สรุป' }); const s = h('input', { id: 'rs', placeholder: 'ที่มา (ลิงก์หรือชื่อเอกสาร)' });
  return [
    h('h1', {}, 'คลังงานวิจัย'),
    h('p', { class: 'lead' }, 'เก็บบันทึกงานวิจัยไว้ในเครื่อง ค้นหาได้แม้ออฟไลน์ รายการ "อ้างอิงในตัว" คือสูตรที่โปรแกรมนี้ใช้จริง'),
    h('div', { class: 'card' }, h('label', { for: 'rq' }, 'ค้นหา'), q), list,
    h('div', { class: 'card' }, h('h2', {}, 'เพิ่มบันทึก'), t, h('div', { class: 'sp' }), b, h('div', { class: 'sp' }), s,
      h('div', { class: 'row mt' }, h('button', { class: 'primary', 'data-testid': 'research-add', onclick: async () => {
        try { await saveResearch(S.store, { title: t.value, body: b.value, source: s.value }); toast('บันทึกแล้ว'); rerender(); } catch { toast('กรุณาใส่หัวข้อ'); }
      } }, 'บันทึก'))),
  ];
}

async function pageTools() {
  const skills = await S.store.tx(['skills'], 'readonly', (t) => t.all('skills'));
  const q = h('input', { id: 'sq', placeholder: 'พิมพ์สิ่งที่อยากทำ เช่น สำรองข้อมูล' });
  const out = h('p', { 'data-testid': 'skill-pick' });
  return [
    h('h1', {}, 'เครื่องมือและ Skill'),
    h('div', { class: 'card' }, h('h2', {}, 'เครื่องมือในเครื่อง (ใช้ได้ทันที)'), h('ul', {},
      h('li', {}, 'ตรวจ SHA-256 ของไฟล์ — เพิ่มงานประเภท "ตรวจ SHA-256" แล้วกดเริ่ม'),
      h('li', {}, 'ตรวจไฟล์ JSON — เพิ่มงานประเภท "ตรวจไฟล์ JSON" แล้วกดเริ่ม'),
      h('li', {}, 'สำรอง/กู้คืนข้อมูล, ส่งออก/นำเข้าไฟล์ซิงก์, ตรวจและซ่อมระบบ'))),
    h('div', { class: 'card' }, h('h2', {}, 'Skill (คำอธิบายวิธีทำงาน)'),
      h('p', { class: 'muted' }, 'Skill เป็นข้อความอธิบาย ไม่ใช่โปรแกรม การนำเข้าไม่ทำให้มีอะไรถูกรันเอง'),
      h('button', { 'data-testid': 'skill-import', onclick: async () => {
        const f = await pickFile('.json,application/json'); if (!f) return;
        try { const r = await importSkillPack(S.store, JSON.parse(await f.text()), f.name); toast(r.ok ? `นำเข้า ${r.count} skill` : 'ไม่พบ skill ในไฟล์'); rerender(); } catch { toast('อ่านไฟล์ไม่ได้'); }
      } }, 'นำเข้าชุด Skill (.json)'),
      h('p', {}, `มีอยู่ ${skills.length} skill`),
      h('label', { for: 'sq' }, 'ลองเลือก Skill ที่เหมาะ'), q,
      h('div', { class: 'row mt' }, h('button', { onclick: () => { const r = selectSkill(skills, q.value); out.textContent = r ? `แนะนำ: ${r.skill.title} (คะแนน ${r.score})` : 'ไม่พบ skill ที่ตรง'; } }, 'เลือก')), out),
  ];
}

async function swInfo() {
  const info = { supported: 'serviceWorker' in navigator, controlled: !!navigator.serviceWorker?.controller, caches: [] };
  try { info.caches = await caches.keys(); } catch { /* none */ }
  return info;
}

async function collectRepairChecks() {
  const checks = await runChecks(S.store, S.session);
  const sw = await swInfo();
  checks.push({ id: 'offline_ready', status: sw.controlled && sw.caches.some((c) => c.startsWith('mcplite-shell-')) ? 'PASS' : 'WARN', detail: sw.controlled ? 'service worker active; caches=' + sw.caches.join(',') : 'ยังไม่พร้อมออฟไลน์ (เปิดใหม่อีกครั้งเมื่อออนไลน์)' });
  const persisted = await storagePersistence();
  checks.push({ id: 'storage_persisted', status: persisted ? 'PASS' : 'WARN', detail: persisted ? 'persisted' : 'ยังไม่ล็อก เบราว์เซอร์อาจลบข้อมูลเมื่อพื้นที่เต็ม — สำรองข้อมูลเสมอ' });
  return checks;
}

async function pageRepair() {
  const checks = await collectRepairChecks();
  const audit = await S.store.tx(['audit'], 'readonly', (t) => t.all('audit'));
  const NAME = { database_open: 'ฐานข้อมูลในเครื่อง', device_identity: 'ตัวตนอุปกรณ์', audit_chain: 'บันทึกการทำงาน (ต่อกันครบ)', dedupe_index: 'ดัชนีกันงานซ้ำ', task_payload_hash: 'ความถูกต้องของข้อมูลงาน', interrupted_tasks: 'งานที่ค้างจากการปิดกะทันหัน', needs_owner: 'งานที่รอคุณตัดสิน', offline_ready: 'พร้อมใช้งานออฟไลน์', storage_persisted: 'กันเบราว์เซอร์ลบข้อมูล' };
  const CL = { PASS: 'ok', WARN: 'warn', FAIL: 'bad' };
  return [
    h('h1', {}, 'ตรวจสอบและซ่อมระบบ'),
    h('div', { class: 'row' },
      h('button', { class: 'primary', 'data-testid': 'run-checks', onclick: async () => {
        const c = await collectRepairChecks();
        const fail = c.filter((x) => x.status === 'FAIL').length;
        await markVerified(S.store, { pass: c.filter((x) => x.status === 'PASS').length, warn: c.filter((x) => x.status === 'WARN').length, fail });
        toast(fail ? 'พบปัญหา ' + fail + ' ข้อ' : 'ตรวจแล้ว ไม่พบปัญหาร้ายแรง'); rerender();
      } }, 'ตรวจระบบตอนนี้'),
      h('button', { onclick: async () => { const n = await L.recoverInterrupted(S.store, S.session); toast(`ย้ายงานค้าง ${n.length} งานไปที่ "ไม่แน่ใจว่าเสร็จหรือไม่"`); rerender(); } }, 'จัดการงานค้าง'),
      h('button', { onclick: async () => { await rebuildDedupe(S.store); toast('สร้างดัชนีกันงานซ้ำใหม่แล้ว'); rerender(); } }, 'สร้างดัชนีใหม่'),
      h('button', { onclick: async () => { const r = await navigator.serviceWorker?.getRegistration(); if (r) { await r.update(); toast('ตรวจหาเวอร์ชันใหม่แล้ว'); } else toast('ยังไม่มี service worker'); } }, 'ตรวจหาเวอร์ชันใหม่')),
    h('div', { class: 'card' }, h('table', { 'data-testid': 'check-table' }, h('tbody', {}, checks.map((c) => h('tr', { 'data-check': c.id, 'data-status': c.status },
      h('td', {}, h('span', { class: 'badge ' + CL[c.status] }, c.status)), h('td', {}, NAME[c.id] || c.id), h('td', { class: 'small muted hide-sm' }, c.detail)))))),
    h('details', { class: 'card' }, h('summary', {}, `บันทึกการทำงานล่าสุด (${audit.length} รายการ)`),
      h('table', {}, h('tbody', {}, audit.slice(-30).reverse().map((e) => h('tr', {}, h('td', { class: 'small' }, e.seq), h('td', { class: 'small' }, fmtTime(e.at)), h('td', { class: 'small mono' }, e.type)))))),
  ];
}

async function pageBackup() {
  const snaps = await listSnapshots(S.store);
  const result = h('div', { 'data-testid': 'restore-result' });
  return [
    h('h1', {}, 'สำรองและกู้คืน'),
    h('div', { class: 'note warn' }, 'ข้อมูลอยู่ในเบราว์เซอร์นี้เท่านั้น ถ้าล้างข้อมูลเบราว์เซอร์ ถอนการติดตั้ง หรือเครื่องหาย ข้อมูลจะหายไป ให้สร้างไฟล์สำรองเก็บไว้ที่อื่นเป็นประจำ'),
    h('div', { class: 'card' }, h('h2', {}, 'สร้างไฟล์สำรอง'),
      h('p', {}, 'ไฟล์มีค่าตรวจสอบ (SHA-256) ทุกส่วน ถ้าไฟล์ถูกแก้หรือเสีย ระบบจะไม่ยอมกู้คืน ไฟล์ไม่มีกุญแจลับของเครื่อง'),
      h('button', { class: 'primary', 'data-testid': 'backup-create', onclick: async () => {
        const b = await createBackup(S.store, S.build.version);
        const text = JSON.stringify(b);
        S.lastBackupText = text;
        download(`mcplite-backup-${new Date().toISOString().replace(/[:.]/g, '-')}.json`, text);
        toast('สร้างไฟล์สำรองแล้ว (' + sha256Text(text).slice(0, 12) + ')');
      } }, 'สร้างไฟล์สำรอง')),
    h('div', { class: 'card' }, h('h2', {}, 'กู้คืนจากไฟล์'),
      h('p', {}, 'ระบบจะตรวจไฟล์ทั้งหมดก่อน แล้วเก็บสำเนาข้อมูลปัจจุบันไว้อัตโนมัติ จากนั้นจึงแทนที่ทั้งหมดในครั้งเดียว (ถ้าผิดพลาดจะไม่เปลี่ยนอะไรเลย)'),
      h('button', { 'data-testid': 'backup-restore', onclick: async () => { const f = await pickFile('.json,application/json'); if (f) await doRestore(await f.text(), result); } }, 'เลือกไฟล์สำรองเพื่อกู้คืน'), result),
    h('div', { class: 'card' }, h('h2', {}, 'สำเนาอัตโนมัติก่อนกู้คืน (เก็บ 3 ชุดล่าสุด)'),
      snaps.length ? h('ul', {}, snaps.map((s) => h('li', {}, fmtTime(s.created_at), ' · งาน ', s.counts.tasks, ' ',
        h('button', { onclick: async () => download(s.id + '.json', JSON.stringify(await getSnapshot(S.store, s.id))) }, 'ดาวน์โหลด'), ' ',
        h('button', { onclick: async () => doRestore(JSON.stringify(await getSnapshot(S.store, s.id)), result) }, 'ย้อนกลับไปชุดนี้')))) : h('p', { class: 'muted' }, 'ยังไม่มี')),
  ];
}
async function doRestore(text, out, skipConfirm = false) {
  let b; try { b = JSON.parse(text); } catch { out.replaceChildren(h('div', { class: 'note bad' }, 'อ่านไฟล์ไม่ได้')); return { ok: false }; }
  const v = verifyBackup(b);
  if (!v.ok) { out.replaceChildren(h('div', { class: 'note bad', 'data-status': 'REJECTED' }, 'ไฟล์ไม่ผ่านการตรวจ ไม่ได้กู้คืน: ' + v.errors.join(', '))); return v; }
  if (!skipConfirm && !confirm(`ไฟล์ถูกต้อง (งาน ${v.counts.tasks} รายการ) แทนที่ข้อมูลปัจจุบันเลยหรือไม่? ข้อมูลปัจจุบันจะถูกเก็บเป็นสำเนาอัตโนมัติ`)) return { ok: false, reason: 'CANCELLED' };
  const r = await restoreBackup(S.store, b, S.build.version);
  toast(r.ok ? 'กู้คืนสำเร็จ' : 'กู้คืนไม่สำเร็จ');
  await rerender();
  const o = document.querySelector('[data-testid=restore-result]');
  if (o) o.replaceChildren(h('div', { class: 'note ' + (r.ok ? 'ok' : 'bad'), 'data-status': r.ok ? 'RESTORED' : 'FAILED' }, r.ok ? `กู้คืนแล้ว: งาน ${r.counts.tasks} รายการ` : 'กู้คืนไม่สำเร็จ'));
  return r;
}
window.__mcpliteRestore = (text) => doRestore(text, document.createElement('div'), true); // QA hook: same verify+restore path

async function pageSettings() {
  const persisted = await storagePersistence();
  const theme = h('select', { id: 'theme' }, ['auto', 'light', 'dark'].map((v) => h('option', { value: v, selected: (localStorage.getItem('mcplite-theme') || 'auto') === v }, { auto: 'ตามเครื่อง', light: 'สว่าง', dark: 'มืด' }[v])));
  theme.addEventListener('change', () => { localStorage.setItem('mcplite-theme', theme.value); applyTheme(); });
  return [
    h('h1', {}, 'ตั้งค่า'),
    h('div', { class: 'card' }, h('label', { for: 'theme' }, 'ธีม'), theme),
    h('div', { class: 'card' }, h('h2', {}, 'กันเบราว์เซอร์ลบข้อมูล'),
      h('p', {}, 'สถานะ: ', h('b', { 'data-testid': 'persist-state' }, persisted == null ? 'ไม่รองรับ' : persisted ? 'ล็อกแล้ว' : 'ยังไม่ล็อก')),
      h('p', { class: 'muted small' }, 'บางเบราว์เซอร์ (เช่น Safari) อาจลบข้อมูลของเว็บที่ไม่ได้เปิดใช้นานหรือไม่ได้เพิ่มไว้หน้าจอหลัก การล็อกไม่รับประกัน 100% ต้องสำรองข้อมูลเสมอ'),
      h('button', { 'data-testid': 'request-persistence', onclick: async () => { const outcome = await requestStoragePersistence(); toast(outcome === 'unknown' ? '\u0e22\u0e31\u0e07\u0e22\u0e37\u0e19\u0e22\u0e31\u0e19\u0e44\u0e21\u0e48\u0e44\u0e14\u0e49' : outcome === 'granted' ? 'ล็อกแล้ว' : 'เบราว์เซอร์ไม่อนุญาตตอนนี้'); rerender(); } }, 'ขอให้ล็อกข้อมูล')),
    h('div', { class: 'card' }, h('h2', {}, 'ล้างข้อมูลทั้งหมดในเครื่องนี้'),
      h('p', {}, 'จะลบงาน บันทึก และกุญแจของเครื่องนี้ ทำแล้วย้อนกลับไม่ได้ ถ้าไม่มีไฟล์สำรอง'),
      h('button', { class: 'danger', onclick: async () => {
        if (!confirmTwice('ล้างข้อมูลทั้งหมดในเครื่องนี้?', 'ยืนยันอีกครั้ง: คุณมีไฟล์สำรองแล้วใช่ไหม?')) return;
        S.store.close(); await new Promise((r) => { const q = indexedDB.deleteDatabase('mcplite'); q.onsuccess = q.onerror = q.onblocked = r; }); location.reload();
      } }, 'ล้างข้อมูลทั้งหมด')),
    h('p', { class: 'muted small' }, `เวอร์ชัน ${S.build.version} · build ${S.build.build_id}`),
  ];
}

async function pageSecurity() {
  const { audit, head, devs } = await S.store.tx(['audit', 'meta', 'devices'], 'readonly', async (t) => ({ audit: await t.all('audit'), head: await t.get('meta', 'audit_head'), devs: await t.all('devices') }));
  const ch = verifyChain(audit, head);
  return [
    h('h1', {}, 'ระบบความปลอดภัย'),
    h('div', { class: 'card' }, h('h2', {}, 'สถานะการพักระบบ (อ่านอย่างเดียว)'),
      h('table', { 'data-testid': 'holds' }, h('tbody', {}, Object.entries(HOLDS).map(([k, v]) => h('tr', {}, h('th', {}, k), h('td', {}, h('code', {}, v)))))),
      h('p', { class: 'muted small' }, 'แอปนี้ไม่มีปุ่มหรือคำสั่งเปลี่ยนค่าเหล่านี้ การเปลี่ยนต้องเป็นเวอร์ชันใหม่ที่เจ้าของอนุมัติ')),
    h('div', { class: 'card' }, h('h2', {}, 'หลักการ'), h('ul', {},
      h('li', {}, 'ไม่มีรหัสผ่าน คีย์ API หรือ credential อยู่ในไฟล์ของโปรแกรม'),
      h('li', {}, 'ข้อมูลไม่ถูกส่งออกจากเครื่อง เว้นแต่คุณกดส่งออกไฟล์เอง'),
      h('li', {}, 'กุญแจลับของอุปกรณ์สร้างในเบราว์เซอร์และส่งออกไม่ได้'),
      h('li', {}, 'ไฟล์ซิงก์ต้องมีลายเซ็นของอุปกรณ์ที่คุณเชื่อถือ และนำเข้าซ้ำไม่ได้'),
      h('li', {}, 'งานที่ต้องใช้ Windows ไม่ถูกส่งเอง ต้องผ่านการตรวจตัวตน สิทธิ์ การอนุมัติ และสัญญาณชีพทุกครั้ง'),
      h('li', {}, 'นโยบายความปลอดภัยของหน้า (CSP) ห้ามโหลดสคริปต์จากที่อื่น'))),
    h('div', { class: 'card' }, h('h2', {}, 'บันทึกการทำงาน'),
      h('p', { 'data-testid': 'audit-verify' }, ch.ok ? `ต่อกันครบ ${ch.count} รายการ (ไม่มีการแก้ไขย้อนหลัง)` : 'พบความผิดปกติ: ' + ch.reason),
      h('p', { class: 'muted small' }, `อุปกรณ์ที่เชื่อถือ ${devs.filter((d) => d.trust === 'TRUSTED').length} เครื่อง`)),
  ];
}

// ---------- service worker / update ----------
function showUpdate(reg) {
  const bar = document.getElementById('updateBar');
  bar.hidden = false;
  bar.replaceChildren(h('span', {}, 'มีเวอร์ชันใหม่พร้อมใช้ (ข้อมูลของคุณไม่หาย)'),
    h('button', { class: 'primary', 'data-testid': 'apply-update', onclick: () => reg.waiting && reg.waiting.postMessage({ type: 'SKIP_WAITING' }) }, 'อัปเดตตอนนี้'));
}
async function setupSW() {
  if (!('serviceWorker' in navigator)) return;
  try {
    const reg = await navigator.serviceWorker.register('./sw.js', { scope: './', updateViaCache: 'none' });
    S.swReg = reg;
    const track = (nw) => nw?.addEventListener('statechange', () => {
      if (nw.state === 'installed' && navigator.serviceWorker.controller) showUpdate(reg);
      if (nw.state === 'redundant') S.lastUpdateFailed = true;   // e.g. integrity check failed: old version keeps running
    });
    if (reg.waiting && navigator.serviceWorker.controller) showUpdate(reg);
    // run37: the browser may have started installing the new version before this page attached its
    // listener (updatefound already fired). Track that worker too, or the update bar never appears.
    if (reg.installing) track(reg.installing);
    reg.addEventListener('updatefound', () => track(reg.installing));
    let reloaded = false;
    navigator.serviceWorker.addEventListener('controllerchange', () => { if (!reloaded && S.hadController) { reloaded = true; location.reload(); } });
    S.hadController = !!navigator.serviceWorker.controller;
    if (!S.hadController) navigator.serviceWorker.addEventListener('controllerchange', () => { S.hadController = true; }, { once: true });
  } catch (e) { S.swError = String(e); }
}

function applyTheme() {
  const t = localStorage.getItem('mcplite-theme') || 'auto';
  if (t === 'auto') document.documentElement.removeAttribute('data-theme'); else document.documentElement.dataset.theme = t;
}

async function boot() {
  applyTheme();
  try { S.build = await (await fetch('./build-info.json', { cache: 'no-store' })).json(); } catch { /* offline: SW serves cached copy; dev has none */ }
  S.store = await IDBStore.open();
  S.device = await ensureDevice(S.store, 'อุปกรณ์นี้');
  S.recovered = await L.recoverInterrupted(S.store, S.session);
  document.getElementById('menuBtn').addEventListener('click', (e) => {
    const nav = document.getElementById('nav'); const open = !nav.classList.contains('open');
    nav.classList.toggle('open', open); e.currentTarget.setAttribute('aria-expanded', String(open));
  });
  window.addEventListener('hashchange', route);
  window.addEventListener('online', refreshNetwork);
  window.addEventListener('offline', refreshNetwork);
  document.addEventListener('visibilitychange', () => { if (document.visibilityState === 'visible') refreshNetwork(); });
  setInterval(() => { if (document.visibilityState === 'visible') refreshNetwork(); }, 60000);
  await route();
  refreshNetwork();
  if (S.recovered.length) toast(`พบงานที่ค้างจากการปิดครั้งก่อน ${S.recovered.length} งาน: ตั้งเป็น "ไม่แน่ใจว่าเสร็จหรือไม่"`);
  await setupSW();
  document.body.dataset.ready = '1';
}
boot().catch((e) => {
  const m = main();
  m.replaceChildren(h('div', { class: 'note bad' }, 'เปิดฐานข้อมูลในเครื่องไม่ได้: ' + (e?.message || e) + ' — ลองปิดแท็บอื่นของ MCP Lite หรือดูวิธีแก้ใน RECOVERY_GUIDE'));
  document.body.dataset.ready = 'error';
});
