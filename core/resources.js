// Resource planner: browser port of run28 budget.py (choose_model, inference_duty) plus the
// run29 runtime_plan formulas. Nothing is guessed: a value the browser does not expose is
// reported as NOT_MEASURED and the policy falls back to the most conservative choice.
//   Memory model (decoder-only LM): M = (P*b/8 + 2*L*C*d_kv*s) * (1+o)
//   Duty: monotone non-increasing in thermal severity; battery < 15 % unplugged caps at 0.1.
//   Energy per token E = P_avg / r [J/token]; tokens per 1 % battery = 0.01*Q*3.6*V / E.
export const THERMAL = { NONE: 0, LIGHT: 1, MODERATE: 2, SEVERE: 3, CRITICAL: 4, EMERGENCY: 5, SHUTDOWN: 6 };

export function bytesNeeded(m, context) {
  const weights = (m.params * m.bits) / 8;
  const kv = 2 * m.layers * context * m.kv_width * (m.kv_bytes || 2);
  return (weights + kv) * (1 + (m.overhead ?? 0.15));
}

export function chooseModel(models, meas, context) {
  if (meas.avail_ram_bytes == null || meas.reserve_bytes == null) return ['NONE', 'RAM_NOT_MEASURED'];
  const budget = meas.avail_ram_bytes - meas.reserve_bytes;
  if (budget <= 0) return ['NONE', 'NO_RAM_HEADROOM'];
  const fit = models.filter((x) => bytesNeeded(x, context) <= budget);
  if (!fit.length) return ['NONE', 'NO_MODEL_FITS'];
  return [fit.reduce((a, b) => (b.params > a.params ? b : a)).name, 'FITS_MEASURED_BUDGET'];
}

export function inferenceDuty(m) {
  let duty, why;
  if (m.thermal_status == null) { duty = 0.25; why = 'THERMAL_STATUS_UNAVAILABLE'; }
  else if (m.thermal_status >= THERMAL.SEVERE) return [0, 'PAUSE_THERMAL_SEVERE_OR_WORSE'];
  else if (m.thermal_status === THERMAL.MODERATE) { duty = 0.25; why = 'THERMAL_MODERATE'; }
  else if (m.thermal_status === THERMAL.LIGHT) { duty = 0.5; why = 'THERMAL_LIGHT'; }
  else { duty = 1; why = 'THERMAL_NONE'; }
  if (m.thermal_headroom != null && m.thermal_headroom >= 0.9) { duty = Math.min(duty, 0.25); why += '+HEADROOM_LOW'; }
  if (m.battery_pct != null && m.charging === false && m.battery_pct < 15) { duty = Math.min(duty, 0.1); why += '+BATTERY_LOW'; }
  return [duty, why];
}

export function energyPerTokenJ(powerW, tokPerS) {
  if (!powerW || !tokPerS || powerW <= 0 || tokPerS <= 0) return null;
  return powerW / tokPerS;
}
export function tokensPerBatteryPercent(mah, volts, eTok) {
  if (!mah || !volts || !eTok) return null;
  return (0.01 * mah * 3.6 * volts) / eTok;
}

// A rejected or unavailable API is unknown, not a granted persistence promise.
export async function storagePersistence(nav = globalThis.navigator) {
  try {
    if (typeof nav?.storage?.persisted !== 'function') return null;
    const value = await nav.storage.persisted();
    return typeof value === 'boolean' ? value : null;
  } catch { return null; }
}

// Called only after the user's explicit request. Confirm the resulting state separately.
export async function requestStoragePersistence(nav = globalThis.navigator) {
  try {
    if (typeof nav?.storage?.persist !== 'function') return 'unknown';
    const granted = await nav.storage.persist();
    if (granted !== true) return granted === false ? 'denied' : 'unknown';
    return (await storagePersistence(nav)) === true ? 'granted' : 'unknown';
  } catch { return 'unknown'; }
}

// Browser-side measurements. Each value is null when the API does not exist.
export async function measureBrowser(nav = globalThis.navigator) {
  const out = {
    cpu_threads: nav?.hardwareConcurrency ?? null,
    device_memory_gb_hint: nav?.deviceMemory ?? null,    // coarse, capped hint: NOT available RAM
    avail_ram_bytes: null, reserve_bytes: null,             // browsers do not expose available RAM
    thermal_status: null, thermal_headroom: null,           // no thermal API in browsers
    battery_pct: null, charging: null,
    storage_usage: null, storage_quota: null, storage_persisted: null,
    compute_pressure: typeof globalThis.PressureObserver === 'function' ? 'SUPPORTED' : 'NOT_SUPPORTED',
    online: nav?.onLine ?? null,
  };
  try {
    if (nav?.getBattery) { const b = await nav.getBattery(); out.battery_pct = Math.round(b.level * 100); out.charging = b.charging; }
  } catch { /* not allowed */ }
  try {
    if (nav?.storage?.estimate) { const e = await nav.storage.estimate(); out.storage_usage = e.usage ?? null; out.storage_quota = e.quota ?? null; }
  } catch { /* not allowed */ }
  out.storage_persisted = await storagePersistence(nav);
  return out;
}

// Reference model specs (public architecture numbers) used only to show the formula;
// a choice is made only when available RAM is MEASURED, which browsers cannot do.
export const REFERENCE_MODELS = [
  { name: 'qwen3:0.6b (Q4)', params: 0.6e9, bits: 4, layers: 28, kv_width: 1024 },
  { name: 'qwen3:4b (Q4)', params: 4.0e9, bits: 4, layers: 36, kv_width: 1024 },
  { name: 'qwen3:8b (Q4)', params: 8.2e9, bits: 4, layers: 36, kv_width: 1024 },
];
