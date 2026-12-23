/** Shared application state + a tiny event bus. */
import { api, type Config, type Overview, type QuarantineItem, type PostureReport, type ShieldStatus, type FileReport, type ScanProfile, type ScanProgress, type ScanSummary, type DataAlert } from "./api";
import { realPath } from "./format";
import { openThreats } from "./score";

type Topic = "overview" | "config" | "quarantine" | "posture" | "shield" | "scan" | "resolved" | "smart" | "lang" | "history" | "alerts" | "storage";
const listeners = new Map<Topic, Set<() => void>>();

export function on(topic: Topic, fn: () => void): () => void {
  let set = listeners.get(topic);
  if (!set) listeners.set(topic, (set = new Set()));
  set.add(fn);
  return () => set!.delete(fn);
}
export function emit(topic: Topic) {
  listeners.get(topic)?.forEach((fn) => { try { fn(); } catch (e) { console.error(e); } });
}

export interface Resolution { how: "quarantined" | "trusted" | "uninstalled"; at: number }
const RESOLVED_KEY = "spinehog.resolved";
function loadResolved(): Map<string, Resolution> {
  try { return new Map(Object.entries(JSON.parse(localStorage.getItem(RESOLVED_KEY) ?? "{}") as Record<string, Resolution>)); } catch { return new Map(); }
}
function saveResolved() {
  // Newest 2000 are enough; the scan history itself is capped too.
  const recent = [...store.resolved].sort((a, b) => b[1].at - a[1].at).slice(0, 2000);
  try { localStorage.setItem(RESOLVED_KEY, JSON.stringify(Object.fromEntries(recent))); } catch { /* storage unavailable: session only */ }
}

export const store = {
  overview: null as Overview | null,
  config: null as Config | null,
  quarantine: [] as QuarantineItem[],
  posture: null as PostureReport | null,
  postureError: null as string | null,
  shield: null as ShieldStatus | null,
  /** Past scans, newest first. Unresolved threats stay visible after a later scan of another place. */
  scans: [] as ScanSummary[],
  dataAlerts: [] as DataAlert[],
  /** Trust covers the content (key: sha256), quarantine only one file (key: sha256 + path). How and when it was dealt with. Kept across restarts. */
  resolved: loadResolved(),
};

export async function refreshOverview(): Promise<Overview | null> {
  try { store.overview = await api.overview(); emit("overview"); } catch { /* keep previous */ }
  return store.overview;
}
export async function refreshQuarantine(): Promise<QuarantineItem[]> {
  try { store.quarantine = await api.listQuarantine(); emit("quarantine"); } catch { /* ignore */ }
  return store.quarantine;
}
export async function loadConfig(force = false): Promise<Config> {
  if (!store.config || force) { store.config = await api.getConfig(); emit("config"); }
  return store.config;
}
/** Merges `patch` into the current config and persists it. */
export async function patchConfig(patch: Partial<Config>): Promise<Config> {
  const fresh = await api.getConfig();
  const next = { ...fresh, ...patch };
  await api.saveConfig(next);
  store.config = next;
  emit("config");
  return next;
}
export async function refreshPosture(): Promise<PostureReport | null> {
  try { store.posture = await api.posture(); store.postureError = null; } catch (e) { store.postureError = String(e); }
  emit("posture");
  return store.posture;
}
export async function refreshShield(): Promise<ShieldStatus | null> {
  try { store.shield = await api.ransomwareStatus(); emit("shield"); } catch { /* command may be unavailable */ }
  return store.shield;
}

export async function refreshScans(): Promise<ScanSummary[]> {
  try {
    store.scans = (await api.historyScans(100)).sort((a, b) => Date.parse(b.finished_at) - Date.parse(a.finished_at));
    emit("history");
  } catch { /* keep previous */ }
  return store.scans;
}
export async function refreshDataAlerts(): Promise<DataAlert[]> {
  try { store.dataAlerts = await api.dataAlerts(); emit("alerts"); } catch { /* keep previous */ }
  return store.dataAlerts;
}

const fileKey = (sha: string, path: string) => `${sha}|${realPath(path)}`;
export function markResolved(sha: string, path: string, how: Resolution["how"]) {
  store.resolved.set(how === "trusted" ? sha : fileKey(sha, path), { how, at: Date.now() });
  saveResolved();
  emit("resolved");
}
/** Forgets a resolution, e.g. when a file leaves quarantine without being trusted. */
export function unresolve(sha: string, path: string) {
  const known = [sha, fileKey(sha, path)].filter((k) => store.resolved.delete(k));
  if (known.length) { saveResolved(); emit("resolved"); }
}
/** Windows reports resolved paths with a `\\?\` prefix. */
const samePath = (a: string, b: string) => a.replace(/^\\\\\?\\/, "") === b.replace(/^\\\\\?\\/, "");
/**
 * How a report was dealt with, or null. A file found again after it was dealt with counts as new,
 * and so does an identical copy in another place: quarantining one leaves the other on the disk.
 */
export function resolution(r: FileReport): Resolution["how"] | null {
  if (store.config?.allowlist.includes(r.sha256)) return "trusted";
  const scanned = Date.parse(r.scanned_at);
  if (store.quarantine.some((q) => q.sha256 === r.sha256 && samePath(q.original_path, realPath(r.path)) && Date.parse(q.quarantined_at) >= scanned)) return "quarantined";
  const x = [store.resolved.get(fileKey(r.sha256, r.path)), store.resolved.get(r.sha256)].find((v) => v && v.at >= scanned);
  return x?.how ?? null;
}
/** Threats from any past scan that nobody has dealt with and no later scan has cleared. */
export function unresolvedThreats(): FileReport[] {
  const scans = store.scans.length ? store.scans : store.overview?.last_scan ? [store.overview.last_scan] : [];
  return openThreats(scans, isResolved);
}
export function isResolved(r: FileReport): boolean {
  return resolution(r) !== null;
}

// ---------- Scan controller (shared by Scans, Smart Scan and the tray) ----------
export const scan = {
  running: false,
  profile: null as ScanProfile | null,
  progress: null as ScanProgress | null,
  threats: [] as FileReport[],
  summary: null as ScanSummary | null,
  error: null as string | null,
};

export async function runScan(profile: ScanProfile): Promise<ScanSummary | null> {
  if (scan.running) throw new Error("busy");
  Object.assign(scan, { running: true, profile, progress: null, threats: [], error: null });
  emit("scan");
  try {
    const summary = await api.startScan(profile, (e) => {
      if (e.type === "progress") scan.progress = e;
      else if (e.type === "threat") scan.threats.push(e);
      else return;
      emit("scan");
    });
    scan.summary = summary;
    return summary;
  } catch (e) {
    scan.error = String(e);
    return null;
  } finally {
    scan.running = false;
    emit("scan");
    refreshOverview();
    refreshScans();
    refreshQuarantine();
  }
}
