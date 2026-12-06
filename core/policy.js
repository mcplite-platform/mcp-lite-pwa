// Hold flags are read-only constants of this build. The app has NO code path that
// changes them; changing a hold means a new reviewed build approved by the owner.
export const HOLDS = Object.freeze({
  OWNER_HOLD: 'PRESERVE',
  WATCHDOG_HOLD: 'PRESERVE',
  MCP_RUNTIME_MIGRATION: 'HOLD',
  PRODUCTION: 'NO_GO',
});

export const SCHEMA_VERSION = 1;

// Task kinds that run on THIS device's own data only (run29 LOCAL_SCOPE idea, browser edition).
export const LOCAL_KINDS = Object.freeze({
  local_todo: 'งานในเครื่อง (ทำเองแล้วกดเสร็จ)',
  local_note: 'บันทึกในเครื่อง',
  local_checksum: 'ตรวจ SHA-256 ของไฟล์ในเครื่อง',
  local_json_check: 'ตรวจไฟล์ JSON ในเครื่อง',
});

// Remote kinds are stored as Local Pending Intents and are NEVER auto-dispatched.
// They map to the existing DC Lite read-only capabilities (contract mcp-lite.readonly/1);
// nothing here can write or execute on Windows.
export const REMOTE_KINDS = Object.freeze({
  win_system_overview: 'Windows: ดูภาพรวมระบบ (อ่านอย่างเดียว)',
  win_list_projects: 'Windows: รายการโปรเจกต์ (อ่านอย่างเดียว)',
  win_project_delivery_status: 'Windows: สถานะส่งมอบโปรเจกต์ (อ่านอย่างเดียว)',
});

export const REMOTE_ALLOWLIST = Object.freeze(['system_overview', 'list_projects', 'project_delivery_status']);

export const isLocalKind = (k) => Object.prototype.hasOwnProperty.call(LOCAL_KINDS, k);
export const isRemoteKind = (k) => Object.prototype.hasOwnProperty.call(REMOTE_KINDS, k);
