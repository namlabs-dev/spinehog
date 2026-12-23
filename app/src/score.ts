/**
 * Protection status, computed in the UI from everything we know about the machine.
 * The state comes from the most serious open item (not from a number): one critical item means
 * "at risk", one important item means "action needed", optional tips never change the state.
 * The 0–100 score is kept for reports only.
 */
import type { Config, DataAlert, FileReport, Overview, PostureReport, ScanProfile, ScanSummary, ShieldStatus } from "./api";
import type { MessageKey } from "./i18n";
import type { PageId } from "./router";
import { ageDays } from "./format";
import { IS_ANDROID } from "./platform";

export type FixId = "allow_storage" | "enable_realtime" | "install_service" | "enable_ransomware" | "review_threats" | "fix_posture" | "update_db" | "run_scan" | "configure_online" | "review_incidents" | "review_alerts" | "setup_detection" | "enable_schedule";

/** critical → at risk; important → action needed; tip → optional recommendation. */
export type FactorLevel = "critical" | "important" | "tip";

export interface Factor {
  id: FixId;
  level: FactorLevel;
  label: MessageKey;
  points: number; // negative
  page: PageId;
  pageArg?: string;
  params?: Record<string, string | number>;
}

export interface ScoreResult {
  score: number;
  state: "protected" | "attention" | "risk";
  factors: Factor[];
  unresolvedMalicious: number;
  unresolvedSuspicious: number;
}

export interface ScoreInputs {
  overview: Overview | null;
  config: Config | null;
  posture: PostureReport | null;
  shield: ShieldStatus | null;
  /** Unresolved threats from every past scan, see `openThreats`. */
  threats: FileReport[];
  dataAlerts: DataAlert[];
  /** Android: the user has not allowed access to the files yet. */
  storageMissing?: boolean;
}

/** Below this many malware hashes the database cannot recognise current malware. */
export const MIN_HASHES = 1000;

const isInside = (path: string, dir: string) => {
  const d = dir.replace(/[\\/]+$/, "");
  return path === dir || path.startsWith(`${d}/`) || path.startsWith(`${d}\\`);
};
/** Would a finished scan with profile `p` have found the file again? */
function covers(p: ScanProfile, older: ScanProfile, path: string): boolean {
  if (p.type === "custom") return p.paths.some((dir) => isInside(path, dir));
  return p.type === older.type || (p.type === "full" && older.type === "quick");
}

/**
 * Threats still open across the scan history (newest scan first). An old threat goes away only when
 * it was dealt with, or when a later, complete scan checked the same place and no longer found it.
 */
export function openThreats(scans: ScanSummary[], isResolved: (r: FileReport) => boolean): FileReport[] {
  const out: FileReport[] = [];
  const seen = new Set<string>();
  scans.forEach((s, n) => {
    const newer = scans.slice(0, n).filter((x) => !x.cancelled);
    for (const r of s.threats) {
      const key = `${r.path}\0${r.member ?? ""}`;
      if (seen.has(key)) continue;
      seen.add(key);
      if (isResolved(r)) continue;
      const cleared = newer.some((x) => covers(x.profile, s.profile, r.path) && !x.unchecked?.some((u) => isInside(r.path, u.path)));
      if (!cleared) out.push(r);
    }
  });
  return out;
}

export function computeScore(i: ScoreInputs): ScoreResult {
  const factors: Factor[] = [];
  const o = i.overview;
  const mal = i.threats.filter((t) => t.verdict === "malicious").length;
  const sus = i.threats.filter((t) => t.verdict === "suspicious").length;

  if (mal) factors.push({ id: "review_threats", level: "critical", label: "score.f.threats", points: -Math.min(45, 25 + mal * 10), page: "scans", pageArg: "open", params: { count: mal } });
  if (sus) factors.push({ id: "review_threats", level: "important", label: "score.f.suspicious", points: -Math.min(10, sus * 4), page: "scans", pageArg: "open", params: { count: sus } });
  if (i.storageMissing) factors.push({ id: "allow_storage", level: "important", label: "phone.storageShort", points: -15, page: "scans" });
  const incidents = i.shield?.incidents.length ?? 0;
  if (incidents) factors.push({ id: "review_incidents", level: "critical", label: "score.f.incidents", points: -40, page: "protection", pageArg: "ransomware", params: { count: incidents } });
  const danger = i.dataAlerts.filter((a) => a.level === "danger").length;
  if (i.dataAlerts.length) factors.push({ id: "review_alerts", level: danger ? "critical" : "important", label: "score.f.dataAlerts", points: danger ? -25 : -8, page: "protection", pageArg: "data", params: { count: i.dataAlerts.length } });
  if (o && !o.protection.running) factors.push({ id: "enable_realtime", level: "critical", label: "score.f.realtime", points: -25, page: "protection" });
  else if (o && !o.service.installed) factors.push({ id: "install_service", level: "important", label: "score.f.service", points: -5, page: "protection" });
  const rsOn = i.shield ? i.shield.enabled : !!i.config?.ransomware_shield;
  if (i.config && !rsOn) factors.push({ id: "enable_ransomware", level: "tip", label: "score.f.ransomware", points: -10, page: "protection", pageArg: "ransomware" });
  if (i.posture) {
    const p = Math.round((100 - i.posture.score) * 0.25);
    if (p > 0) {
      const open = i.posture.checks.filter((c) => c.status === "fail" || c.status === "warn");
      const serious = open.some((c) => c.status === "fail" && (c.severity === "high" || c.severity === "critical"));
      factors.push({ id: "fix_posture", level: serious ? "important" : "tip", label: "score.f.posture", points: -p, page: "health", params: { count: open.length } });
    }
  }
  if (o) {
    if (ageDays(o.last_scan?.finished_at) > 14) factors.push({ id: "run_scan", level: "important", label: o.last_scan ? "score.f.scanOld" : "score.f.noScan", points: -6, page: "smart" });
    const hasKey = !!i.config?.abusech_auth_key;
    const thin = (o.definitions?.hashes ?? o.hashes) < MIN_HASHES;
    if (thin && i.config) factors.push(hasKey
      ? { id: "update_db", level: "important", label: "score.f.dbEmpty", points: -10, page: "tools", params: { count: (o.definitions?.hashes ?? o.hashes) } }
      : { id: "setup_detection", level: "important", label: "score.f.detection", points: -10, page: "settings", pageArg: "online", params: { count: (o.definitions?.hashes ?? o.hashes) } });
    else if (ageDays(o.hashdb_updated) > 14 && hasKey) factors.push({ id: "update_db", level: "important", label: "score.f.db", points: -4, page: "tools" });
    if (!o.online_configured && !thin) factors.push({ id: "configure_online", level: "tip", label: "score.f.online", points: -3, page: "settings", pageArg: "online" });
  }
  if (i.config && (i.config.scheduled_scan === "off" || !i.config.scheduled_scan)) factors.push({ id: "enable_schedule", level: "tip", label: "score.f.schedule", points: -3, page: "protection", pageArg: "schedule" });

  // Nothing runs in the background on Android, so there is nothing to turn on there.
  if (IS_ANDROID) factors.splice(0, factors.length, ...factors.filter((f) => f.page !== "protection"));

  const score = Math.max(0, Math.min(100, 100 + factors.reduce((a, f) => a + f.points, 0)));
  const state: ScoreResult["state"] = factors.some((f) => f.level === "critical") ? "risk"
    : factors.some((f) => f.level === "important") ? "attention" : "protected";
  const rank: Record<FactorLevel, number> = { critical: 0, important: 1, tip: 2 };
  factors.sort((a, b) => rank[a.level] - rank[b.level] || a.points - b.points);
  return { score, state, factors, unresolvedMalicious: mal, unresolvedSuspicious: sus };
}
