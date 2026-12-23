/**
 * Typed bridge to the Rust backend. Interfaces mirror the serde output of spinehog-core
 * (snake_case fields, lowercase enums). In `npm run dev` outside Tauri a mock backend is used.
 */
import { invoke as tauriInvoke, Channel } from "@tauri-apps/api/core";
import { IS_ANDROID } from "./platform";

// ---------- Types ----------
export type Verdict = "clean" | "suspicious" | "malicious";
export interface Finding { engine: string; name: string; description: string; score: number }
export type SignStatus = "valid" | "unsigned" | "ad_hoc" | "invalid" | "revoked" | "untrusted" | "unknown";
export interface SignInfo { status: SignStatus; signer?: string | null; team_id?: string | null; is_platform: boolean; notarized?: boolean | null; detail?: string | null }
export interface FileReport {
  path: string; member?: string | null; size: number; sha256: string; md5: string; kind?: string; kind_label: string;
  signature?: SignInfo | null; downloaded_from?: string | null; findings: Finding[]; score: number; verdict: Verdict; scanned_at: string;
  /** Android: the installed app this file belongs to. */
  app?: { package: string; label: string } | null;
}
export interface FolderEntry { name: string; path: string; size: number }
export interface FolderList { path: string; parent: string | null; folders: FolderEntry[]; files: FolderEntry[] }
export interface Insets { top: number; right: number; bottom: number; left: number }
export type ScanProfile = { type: "quick" } | { type: "full" } | { type: "custom"; paths: string[] };
export interface ScanProgress { files_scanned: number; files_skipped: number; threats: number; bytes: number; current: string; elapsed_ms: number }
export interface ScanSummary {
  id: string; profile: ScanProfile; started_at: string; finished_at: string; duration_ms: number; files_scanned: number;
  files_skipped: number; errors: number; bytes: number; cancelled: boolean; threats: FileReport[];
  /** Files and folders that could not be checked (capped list) and how many there were in total. */
  unchecked?: Unchecked[]; unchecked_total?: number;
}
export type UncheckedReason = "permission" | "read_error" | "private_folder" | "large_file" | "archive_partial" | "rule_error";
export interface Unchecked { path: string; reason: UncheckedReason | string }
export type ScanEvent = ({ type: "progress" } & ScanProgress) | ({ type: "threat" } & FileReport) | ({ type: "done" } & ScanSummary);
export interface AgentStatus {
  pid: number; version: string; started_at: string; heartbeat: string; heartbeat_unix?: number; watching: string[];
  files_checked: number; threats: number; persistence_items: number; running: boolean;
}
export interface ServiceStatus { installed: boolean; location: string }
export interface HistoryEvent { time: string; kind: string; target: string; detail: string }
/** Detection data the engine loaded: built-in + user YARA rules, Apple XProtect rules, hash DB. */
export interface Definitions {
  builtin_rules: number; user_rules: number; xprotect_version: string | null; xprotect_rules: number; total_rules: number;
  hashes: number; hashdb_updated: string | null; auto_update: boolean;
}
export interface Overview {
  version: string; protection: AgentStatus; service: ServiceStatus; rules: number; rule_warnings: string[]; hashes: number;
  hashdb_updated?: string | null; quarantined: number; last_scan?: ScanSummary | null; recent: HistoryEvent[]; data_dir: string;
  os: string; online_configured: boolean;
  /** Absent on older backends; the UI falls back to `rules` / `hashes`. */
  definitions?: Definitions;
}
export interface PersistenceItem {
  id: string; kind_id?: string; kind: string; location: string; name: string; disabled?: boolean; command: string;
  target?: string | null; target_exists: boolean; can_disable?: boolean; signature?: SignInfo | null; findings: Finding[]; score: number; verdict: Verdict;
}
/** A startup item the user turned off in Spinehog; it can be turned on again. */
export interface DisabledItem { id: string; kind_id: string; name: string; location: string; command: string; time: string; was_enabled?: boolean }
export interface PersistenceView { items: PersistenceItem[]; new_ids: string[]; has_baseline: boolean }
export interface QuarantineItem { id: string; original_path: string; sha256: string; size: number; detection: string; quarantined_at: string; mode?: number }
export interface OnlineResult { source: string; found: boolean; malicious: number; suspicious: number; total: number; label?: string | null; link?: string | null }
export interface LookupView { sha256: string; results: OnlineResult[]; errors: string[] }
export type Theme = "system" | "dark" | "light";
export type ScheduleMode = "off" | "daily" | "weekly";
export interface Config {
  watch_paths: string[]; auto_quarantine: boolean; notifications: boolean; watch_persistence: boolean; max_file_size_mb: number;
  scan_archives: boolean; check_signatures: boolean; exclusions: string[]; allowlist: string[]; virustotal_api_key: string;
  auto_update_lists: boolean; abusech_auth_key: string; online_lookup_on_scan: boolean; language: string; theme: Theme | string; ransomware_shield: boolean;
  protected_folders: string[]; ransomware_auto_suspend: boolean; scheduled_scan: ScheduleMode | string; scheduled_hour: number;
  data_shield: boolean; data_shield_trusted: string[]; data_shield_auto_suspend: boolean; scan_disk_images: boolean;
}
export type CheckStatus = "pass" | "warn" | "fail" | "unknown";
export type Severity = "low" | "medium" | "high" | "critical";
export interface PostureCheck {
  id: string; category: string; status: CheckStatus; severity: Severity; title: string; detail: string; fix: string;
  settings_url?: string | null; evidence?: string | null;
}
export interface PostureReport { score: number; checks: PostureCheck[]; os_name: string; os_version: string; checked_at: string }
export interface PermissionEntry {
  service: string; tcc_service: string; service_label: string; client: string; app_name: string; app_path?: string | null;
  allowed: boolean; scope: string; last_modified?: string | null; signature?: SignInfo | null; risk: Verdict; note?: string | null;
}
export interface PrivacyReport { readable: boolean; message?: string | null; entries: PermissionEntry[] }
export interface WifiInfo { interface: string; ssid?: string | null; security: string; secure: boolean; channel?: string | null }
export interface DnsServer { address: string; provider?: string | null; private: boolean }
export interface LanDevice { ip: string; mac: string; interface: string; is_gateway: boolean }
export interface Connection {
  pid: number; process: string; exe?: string | null; protocol: string; local: string; remote: string; remote_ip: string;
  remote_port: number; state: string; blocklisted: boolean; process_signed?: boolean | null;
}
export interface Listener { pid: number; process: string; protocol: string; address: string; port: number; exposed: boolean }
export interface NetworkReport {
  wifi?: WifiInfo | null; dns: DnsServer[]; gateway?: string | null; public_note?: string | null; lan_devices: LanDevice[];
  connections: Connection[]; listeners: Listener[]; findings: Finding[]; blocklist_size: number; blocklist_weak?: boolean; blocklist_updated?: string | null; checked_at: string;
}
export interface ProcessInfo {
  pid: number; ppid?: number | null; name: string; exe?: string | null; cmdline: string; user?: string | null; cpu: number;
  memory_bytes: number; started_at?: string | null; signature?: SignInfo | null; connections: number; suspended: boolean;
  findings: Finding[]; score: number; verdict: Verdict;
}
export type ProcessAction = "suspend" | "resume" | "kill";
export interface Suspect { pid: number; name: string; exe?: string | null; written_bytes: number; holds_files?: boolean; suspended: boolean }
export interface Incident { id: string; time: string; trigger: string; reason: string; folder: string; files: string[]; suspects: Suspect[] }
export interface FolderState { path: string; exists: boolean; canaries_ok: boolean }
export interface ShieldStatus { enabled: boolean; auto_suspend: boolean; folders: FolderState[]; incidents: Incident[] }
export interface DataAlert {
  id: string; time: string; level: "danger" | "warning" | string; reason: string; pid: number; name: string; exe?: string | null; signer?: string | null;
  sent_bytes: number; received_bytes: number; window_secs: number; remotes: string[]; suspended: boolean;
}
export interface ShredResult { files: number; bytes: number; failed: string[] }

// ---------- Transport ----------
export const IN_TAURI = typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
type MockModule = typeof import("./mock");
const mockModule: Promise<MockModule> | null = import.meta.env.DEV && !IN_TAURI ? import("./mock") : null;
export const IS_MOCK = mockModule !== null;

export async function invoke<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
  if (mockModule) return (await mockModule).mockInvoke(cmd, args) as Promise<T>;
  return tauriInvoke<T>(cmd, args);
}

/** Errors from the backend are already-localized strings. */
export function errText(e: unknown): string {
  if (typeof e === "string") return e;
  if (e instanceof Error) return e.message;
  try { return JSON.stringify(e); } catch { return String(e); }
}

// ---------- Commands ----------
export const api = {
  overview: () => invoke<Overview>("get_overview"),
  startScan: async (profile: ScanProfile, onEvent: (e: ScanEvent) => void): Promise<ScanSummary> => {
    if (mockModule) return (await mockModule).mockScan(profile, onEvent);
    const ch = new Channel<ScanEvent>();
    ch.onmessage = onEvent;
    return tauriInvoke<ScanSummary>("start_scan", { profile, onEvent: ch });
  },
  cancelScan: () => invoke<void>("cancel_scan"),
  isScanning: () => invoke<boolean>("is_scanning"),
  listPersistence: () => invoke<PersistenceView>("list_persistence"),
  acceptBaseline: () => invoke<void>("accept_persistence_baseline"),
  disableStartup: (id: string) => invoke<void>("disable_startup", { id }),
  enableStartup: (id: string) => invoke<void>("enable_startup", { id }),
  listDisabledStartup: () => invoke<DisabledItem[]>("list_disabled_startup"),
  scanSingle: (path: string) => invoke<FileReport | null>("scan_single", { path }),
  quarantine: (path: string, detection: string) => invoke<QuarantineItem>("quarantine_file", { path, detection }),
  listQuarantine: () => invoke<QuarantineItem[]>("list_quarantine"),
  restoreQuarantine: (id: string, trust: boolean) => invoke<string>("restore_quarantine", { id, trust }),
  deleteQuarantine: (id: string) => invoke<void>("delete_quarantine", { id }),
  allowFile: (sha256: string, path: string) => invoke<void>("allow_file", { sha256, path }),
  lookup: (target: string) => invoke<LookupView>("lookup_hash", { target }),
  getConfig: () => invoke<Config>("get_config"),
  saveConfig: (config: Config) => invoke<void>("save_config", { config }),
  updateDb: () => invoke<string>("update_db"),
  importHashes: (path: string) => invoke<string>("import_hashes", { path }),
  historyEvents: (limit: number) => invoke<HistoryEvent[]>("history_events", { limit }),
  historyScans: (limit: number) => invoke<ScanSummary[]>("history_scans", { limit }),
  /** Resolves to a warning when protection runs now but will not survive a restart. */
  startProtection: () => invoke<string | null>("start_protection"),
  stopProtection: () => invoke<void>("stop_protection"),
  protectionStatus: () => invoke<AgentStatus>("protection_status"),
  installService: () => invoke<ServiceStatus>("install_service"),
  uninstallService: () => invoke<void>("uninstall_service"),
  reveal: (path: string) => invoke<void>("reveal_path", { path }),
  setLanguage: (lang: string) => invoke<string>("set_language", { lang }),
  // New modules
  posture: () => invoke<PostureReport>("get_posture"),
  openSettings: (url: string) => invoke<void>("open_settings", { url }),
  privacy: () => invoke<PrivacyReport>("get_privacy"),
  revokePermission: (tccService: string, client: string) => invoke<void>("revoke_permission", { tccService, client }),
  network: () => invoke<NetworkReport>("get_network"),
  updateIpBlocklist: () => invoke<string>("update_ip_blocklist"),
  processes: () => invoke<ProcessInfo[]>("list_processes"),
  processAction: (pid: number, name: string, action: ProcessAction) => invoke<void>("process_action", { pid, name, action }),
  scanProcess: (pid: number) => invoke<FileReport | null>("scan_process", { pid }),
  ransomwareStatus: () => invoke<ShieldStatus>("ransomware_status"),
  applyRansomwareShield: () => invoke<ShieldStatus>("apply_ransomware_shield"),
  clearIncidents: () => invoke<void>("clear_incidents"),
  dataAlerts: () => invoke<DataAlert[]>("data_alerts"),
  clearDataAlerts: () => invoke<void>("clear_data_alerts"),
  trustDataProcess: (path: string) => invoke<void>("trust_data_process", { path }),
  shred: (paths: string[]) => invoke<ShredResult>("shred", { paths }),
  exportReport: (path: string, content: string) => invoke<void>("export_report", { path, content }),
  // Android only (src-tauri/src/android.rs)
  storageAccess: () => invoke<boolean>("storage_access"),
  requestStorageAccess: () => invoke<void>("request_storage_access"),
  uninstallApp: (name: string) => invoke<void>("uninstall_app", { package: name }),
  appInstalled: (name: string) => invoke<boolean>("app_installed", { package: name }),
  listFolder: (path?: string) => invoke<FolderList>("list_folder", { path }),
  windowInsets: () => invoke<Insets>("window_insets"),
  darkTheme: (on: boolean) => invoke<void>("dark_theme", { on }),
  leaveApp: () => invoke<void>("leave_app"),
};

// ---------- Dialogs / opener (mocked in the browser preview) ----------
export async function pickFolders(title?: string, confirm?: string): Promise<string[]> {
  if (IS_ANDROID) return (await import("./ui/filebrowser")).browse({ folder: true, title, confirm });
  if (mockModule) return (await mockModule).mockPick(true);
  const { open } = await import("@tauri-apps/plugin-dialog");
  const r = await open({ directory: true, multiple: true, title });
  return r === null ? [] : Array.isArray(r) ? r : [r];
}

export async function pickFiles(title?: string, filters?: { name: string; extensions: string[] }[]): Promise<string[]> {
  if (IS_ANDROID) return (await import("./ui/filebrowser")).browse({ folder: false, title, extensions: filters?.flatMap((f) => f.extensions) });
  if (mockModule) return (await mockModule).mockPick(false);
  const { open } = await import("@tauri-apps/plugin-dialog");
  const r = await open({ directory: false, multiple: true, title, filters });
  return r === null ? [] : Array.isArray(r) ? r : [r];
}

export async function pickSavePath(defaultPath: string, filterName: string): Promise<string | null> {
  if (IS_ANDROID) return `Download/${defaultPath}`; // the backend always saves to the Download folder
  if (mockModule) return `/Users/demo/Desktop/${defaultPath}`;
  const { save } = await import("@tauri-apps/plugin-dialog");
  return save({ defaultPath, filters: [{ name: filterName, extensions: ["html"] }] });
}

export async function openExternal(url: string): Promise<void> {
  if (mockModule || !IN_TAURI) { window.open(url, "_blank", "noopener"); return; }
  const { openUrl } = await import("@tauri-apps/plugin-opener");
  await openUrl(url);
}
