// Research library and skill packs (local only).
// Skills are DESCRIPTIVE text (executable=false), like the KAPI skill packs; importing a pack
// never runs anything. Selection uses a simple token-overlap score.
import { nowIso, uuid, hashObj } from './util.js';
import { appendAudit } from './audit.js';

export function tokens(s) {
  return new Set(String(s || '').toLowerCase().split(/[^\p{L}\p{N}_]+/u).filter((w) => w.length > 1));
}
export function overlap(a, b) {
  const A = tokens(a), B = tokens(b);
  if (!A.size || !B.size) return 0;
  let n = 0; for (const x of A) if (B.has(x)) n++;
  return n / Math.sqrt(A.size * B.size);
}

export async function saveResearch(store, item) {
  const rec = { id: item.id || uuid(), title: String(item.title || '').trim().slice(0, 200), body: String(item.body || '').slice(0, 100_000),
    source: String(item.source || '').slice(0, 300), tags: (item.tags || []).slice(0, 20), builtin: false,
    created_at: item.created_at || nowIso(), updated_at: nowIso() };
  if (!rec.title) throw new Error('TITLE_REQUIRED');
  rec.content_hash = hashObj({ title: rec.title, body: rec.body, source: rec.source });
  await store.tx(['research', 'audit', 'meta'], 'readwrite', async (t) => {
    await t.put('research', rec);
    await appendAudit(t, 'RESEARCH_SAVED', { id: rec.id });
  });
  return rec;
}
export async function deleteResearch(store, id) {
  await store.tx(['research', 'audit', 'meta'], 'readwrite', async (t) => { await t.del('research', id); await appendAudit(t, 'RESEARCH_DELETED', { id }); });
}
export function searchResearch(items, q) {
  if (!q.trim()) return items;
  return items.map((x) => [overlap(q, x.title + ' ' + x.body + ' ' + (x.tags || []).join(' ')), x]).filter(([s]) => s > 0).sort((a, b) => b[0] - a[0]).map(([, x]) => x);
}

// Accepts a KAPI-style skill pack: { skills: [{ title|name, trigger|description, steps? }] } or a bare array.
export async function importSkillPack(store, json, packName) {
  const list = Array.isArray(json) ? json : json?.skills;
  if (!Array.isArray(list) || !list.length) return { ok: false, reason: 'NO_SKILLS_IN_FILE' };
  const recs = [];
  for (const s of list.slice(0, 500)) {
    const title = String(s.title || s.name || '').trim();
    if (!title) continue;
    const trigger = String(s.trigger || s.description || s.when || title);
    recs.push({ id: hashObj({ pack: packName, title }).slice(0, 32), pack: String(packName).slice(0, 80), title: title.slice(0, 200),
      trigger: trigger.slice(0, 1000), steps: Array.isArray(s.steps) ? s.steps.map(String).slice(0, 50) : [],
      executable: false, imported_at: nowIso() });
  }
  if (!recs.length) return { ok: false, reason: 'NO_VALID_SKILLS' };
  await store.tx(['skills', 'audit', 'meta'], 'readwrite', async (t) => {
    for (const r of recs) await t.put('skills', r);
    await appendAudit(t, 'SKILL_PACK_IMPORTED', { pack: packName, count: recs.length });
  });
  return { ok: true, count: recs.length };
}
export function selectSkill(skills, request, floor = 0.07) {
  let best = null;
  for (const s of skills) {
    const sc = overlap(request, s.trigger + ' ' + s.title);
    if (sc > floor && (!best || sc > best.score)) best = { skill: s, score: Math.round(sc * 1000) / 1000 };
  }
  return best;
}

// Built-in reference notes: the real formulas this app reuses (documentation, not user data).
export const BUILTIN_RESEARCH = [
  { id: 'ref-lamport', title: 'ลำดับเหตุการณ์ (Lamport clock)', source: 'run28 task_ledger.py',
    body: 'L := max(L_local, L_msg) + 1 ใช้เรียงลำดับเหตุการณ์ระหว่างอุปกรณ์โดยไม่ต้องพึ่งนาฬิกาที่ตรงกัน' },
  { id: 'ref-merge', title: 'การรวมข้อมูลแบบเซต (Set-based merge)', source: 'run29 sync_merge.py',
    body: 'ผลรวมของแต่ละงานคำนวณจากเซตของระเบียนทั้งหมด จึงสลับที่/จัดกลุ่ม/ทำซ้ำได้ผลเท่าเดิม ลำดับสถานะ QUEUED < RETRY_ELIGIBLE < RUNNING < EXECUTION_UNKNOWN < SUCCEEDED/FAILED ถ้าสถานะระดับเดียวกันไม่ตรงกันจะเป็น CONFLICT ให้เจ้าของตัดสิน' },
  { id: 'ref-fence', title: 'Fence กันผลลัพธ์ซ้ำ', source: 'run28/run29 ledger',
    body: 'ทุกครั้งที่เริ่มงาน fence_gen เพิ่มขึ้น ผลลัพธ์ที่มากับ fence เก่าจะถูกปฏิเสธ งานที่ถูกขัดจังหวะเป็น EXECUTION_UNKNOWN และต้องมีหลักฐานก่อนลองใหม่' },
  { id: 'ref-memory', title: 'หน่วยความจำที่โมเดลภาษาใช้', source: 'run28 budget.py',
    body: 'M = (P*b/8 + 2*L*C*d_kv*s) * (1+o) ใช้ได้เฉพาะเมื่อวัด RAM ที่ว่างจริง เบราว์เซอร์ไม่เปิดเผยค่านี้ จึงแสดงว่า "ยังไม่ได้วัด"' },
  { id: 'ref-thermal', title: 'แบบจำลองความร้อน RC', source: 'run29 runtime_plan.py / Port Core V4',
    body: 'C dT/dt = P - (T - A)/R, T_ss = A + P*R, tau = R*C ใช้ทำนายได้เมื่อวัดค่า R และ C ของเครื่องจริงแล้วเท่านั้น' },
];
