/**
 * Smart Scan: one click runs every check Spinehog has, in sequence, and turns the results into a
 * single prioritized list of issues with one-click fixes. A failing step never aborts the run.
 */
import { api, errText, type FileReport, type Severity, type NetworkReport, type PostureReport, type ProcessInfo, type PrivacyReport, type PersistenceView } from "./api";
import { t, tEnum, type MessageKey } from "./i18n";
import { emit, runScan, scan, store, refreshOverview, isResolved, refreshPosture } from "./store";
import { quarantineReport, openThreat, reportName, resolvedLabel, topDetection, trustReport } from "./threat";
import { confirmDialog, toast } from "./ui/components";
import type { IconName } from "./ui/icons";
import type { BtnVariant } from "./ui/components";
import { go, type PageId } from "./router";
import { h } from "./ui/dom";
import { IS_ANDROID } from "./platform";
import { uninstallReport } from "./device";

export type StepId = "malware" | "startup" | "health" | "network" | "processes" | "privacy";
export type StepStatus = "pending" | "running" | "done" | "error" | "skipped";

export interface IssueAction { label: string; icon?: IconName; variant?: BtnVariant; run: () => Promise<boolean | void> | boolean | void }
export interface Issue {
  id: string;
  step: StepId;
  severity: Severity;
  title: string;
  detail?: string;
  mono?: string;
  actions: IssueAction[];
  resolved?: string;
  /** Malicious file that "Resolve all" may quarantine. */
  report?: FileReport;
}

export interface StepState { id: StepId; status: StepStatus; issues: number; note?: string; error?: string; startedAt?: number; ms?: number }

export const STEP_META: Record<StepId, { label: MessageKey; desc: MessageKey; icon: IconName; page: PageId }> = {
  malware: { label: "smart.step.malware", desc: "smart.step.malwareDesc", icon: "bug", page: "scans" },
  startup: { label: "smart.step.startup", desc: "smart.step.startupDesc", icon: "rocket", page: "startup" },
  health: { label: "smart.step.health", desc: "smart.step.healthDesc", icon: "gauge", page: "health" },
  network: { label: "smart.step.network", desc: "smart.step.networkDesc", icon: "network", page: "network" },
  processes: { label: "smart.step.processes", desc: "smart.step.processesDesc", icon: "cpu", page: "processes" },
  privacy: { label: "smart.step.privacy", desc: "smart.step.privacyDesc", icon: "eye", page: "privacy" },
};
export const STEP_ORDER: StepId[] = IS_ANDROID ? ["malware", "health"] : ["malware", "startup", "health", "network", "processes", "privacy"];

export const smart = {
  running: false,
  cancelled: false,
  startedAt: 0,
  finishedAt: 0,
  steps: STEP_ORDER.map((id) => ({ id, status: "pending" as StepStatus, issues: 0 })) as StepState[],
  issues: [] as Issue[],
  /** Raw data kept for the exported report. */
  data: {} as { scan?: { files: number; threats: FileReport[] }; posture?: PostureReport; network?: NetworkReport; processes?: ProcessInfo[]; privacy?: PrivacyReport; startup?: PersistenceView },
};

const SEV_RANK: Record<Severity, number> = { critical: 0, high: 1, medium: 2, low: 3 };
export function sortIssues(list: Issue[]): Issue[] {
  return [...list].sort((a, b) => SEV_RANK[a.severity] - SEV_RANK[b.severity]);
}

function setStep(id: StepId, patch: Partial<StepState>) {
  const s = smart.steps.find((x) => x.id === id)!;
  Object.assign(s, patch);
  emit("smart");
}

function resolveIssue(issue: Issue, label: string) {
  issue.resolved = label;
  emit("smart");
}

function scoreSeverity(score: number): Severity {
  return score >= 80 ? "high" : score >= 40 ? "medium" : "low";
}

// ---------- Step implementations ----------
function fileIssue(r: FileReport): Issue {
  const issue: Issue = {
    id: `file:${r.sha256}:${r.path}`,
    step: "malware",
    severity: r.verdict === "malicious" ? "critical" : "medium",
    title: `${tEnum("verdict", r.verdict)}: ${reportName(r)}`,
    detail: topDetection(r) || undefined,
    mono: r.app?.package ?? r.path,
    // An installed app has to be uninstalled one by one, with Android asking each time.
    report: r.verdict === "malicious" && !r.app ? r : undefined,
    actions: [],
  };
  issue.actions = [
    r.app ? { label: t("phone.uninstall"), icon: "trash", variant: "danger", run: () => uninstallReport(r, () => resolveIssue(issue, t("phone.uninstalled"))) }
    : { label: t("threat.quarantine"), icon: "archive", variant: "danger", run: async () => { if (await quarantineReport(r)) resolveIssue(issue, t("threat.quarantined")); } },
    { label: t("common.details"), icon: "info", run: () => openThreat(r, () => { if (isResolved(r)) resolveIssue(issue, resolvedLabel(r)); }) },
    { label: t(r.app ? "phone.trustApp" : "threat.allow"), icon: "badgeCheck", variant: "ghost", run: async () => { if (await trustReport(r)) resolveIssue(issue, t("threat.trusted")); } },
  ];
  return issue;
}

async function stepMalware(): Promise<Issue[]> {
  if (scan.running) throw new Error(t("smart.err.scanBusy"));
  const sumPromise = runScan({ type: "quick" });
  const summary = await sumPromise;
  if (!summary) throw new Error(scan.error ?? t("smart.err.scanFailed"));
  smart.data.scan = { files: summary.files_scanned, threats: summary.threats };
  setStep("malware", { note: t("smart.note.files", { count: summary.files_scanned }) });
  return summary.threats.filter((r) => !isResolved(r)).map(fileIssue);
}

async function stepStartup(): Promise<Issue[]> {
  const v = await api.listPersistence();
  smart.data.startup = v;
  const newSet = new Set(v.new_ids);
  setStep("startup", { note: t("smart.note.items", { count: v.items.length }) });
  const out: Issue[] = [];
  for (const i of v.items) {
    const isNew = newSet.has(i.id);
    if (i.verdict === "clean" && !isNew) continue;
    const issue: Issue = {
      id: `startup:${i.id}`,
      step: "startup",
      severity: i.verdict === "malicious" ? "critical" : i.verdict === "suspicious" ? "medium" : "low",
      title: i.verdict === "clean" ? t("smart.issue.newStartup", { name: i.name }) : `${tEnum("verdict", i.verdict)}: ${i.name}`,
      detail: `${i.kind}${i.findings.find((f) => f.score > 0) ? " · " + i.findings.filter((f) => f.score > 0).sort((a, b) => b.score - a.score)[0].name : ""}`,
      mono: i.target ?? i.location,
      actions: [],
    };
    issue.actions.push({ label: t("common.review"), icon: "arrowRight", run: () => go("startup") });
    if (i.can_disable && !i.disabled && i.verdict !== "clean") {
      issue.actions.push({
        label: t("persistence.turnOff"), icon: "ban", variant: "danger", run: async () => {
          const ok = await confirmDialog({ title: t("persistence.turnOffTitle", { name: i.name }), body: h("p", null, t("persistence.turnOffBody")), confirm: t("persistence.turnOff"), tone: "warn", icon: "ban" });
          if (!ok) return;
          await api.disableStartup(i.id);
          resolveIssue(issue, t("persistence.turnedOff"));
        },
      });
    }
    if (i.target && i.target_exists) {
      issue.actions.unshift({
        label: t("persistence.scanProgram"), icon: "scan", run: async () => {
          const r = await api.scanSingle(i.target!);
          if (r) openThreat(r); else toast(t("persistence.scanFailed"), "warn");
        },
      });
    }
    out.push(issue);
  }
  return out;
}

async function stepHealth(): Promise<Issue[]> {
  const p = await refreshPosture();
  if (!p) throw new Error(store.postureError ?? t("smart.err.generic"));
  smart.data.posture = p;
  setStep("health", { note: t("smart.note.score", { score: p.score }) });
  return p.checks.filter((c) => c.status === "fail" || c.status === "warn").map((c) => {
    const sev: Severity = c.status === "warn" && c.severity !== "low" ? (c.severity === "critical" ? "high" : c.severity === "high" ? "medium" : "low") : c.severity;
    const issue: Issue = { id: `posture:${c.id}`, step: "health", severity: sev, title: c.title, detail: c.detail, actions: [] };
    if (c.settings_url) issue.actions.push({ label: t("health.openSettings"), icon: "external", variant: "primary", run: async () => { await api.openSettings(c.settings_url!); } });
    issue.actions.push({ label: t("health.howToFix"), icon: "wrench", run: () => go("health", c.id) });
    return issue;
  });
}

async function stepNetwork(): Promise<Issue[]> {
  const n = await api.network();
  smart.data.network = n;
  setStep("network", { note: t("smart.note.connections", { count: n.connections.length }) });
  const out: Issue[] = [];
  for (const c of n.connections.filter((c) => c.blocklisted)) {
    out.push({
      id: `c2:${c.pid}:${c.remote}`, step: "network", severity: "critical",
      title: t("smart.issue.c2", { process: c.process, ip: c.remote_ip }), mono: c.exe ?? c.process,
      actions: [{ label: t("common.review"), icon: "arrowRight", run: () => go("processes", String(c.pid)) }],
    });
  }
  n.findings.filter((f) => f.score > 0).forEach((f, idx) => out.push({
    id: `net:${idx}:${f.name}`, step: "network", severity: scoreSeverity(f.score), title: f.name, detail: f.description,
    actions: [{ label: t("common.review"), icon: "arrowRight", run: () => go("network") }],
  }));
  return out;
}

async function stepProcesses(): Promise<Issue[]> {
  const ps = await api.processes();
  smart.data.processes = ps;
  setStep("processes", { note: t("smart.note.processes", { count: ps.length }) });
  return ps.filter((p) => p.verdict !== "clean").map((p) => {
    const issue: Issue = {
      id: `proc:${p.pid}`, step: "processes", severity: p.verdict === "malicious" ? "critical" : "medium",
      title: `${tEnum("verdict", p.verdict)}: ${p.name} (PID ${p.pid})`,
      detail: p.findings.filter((f) => f.score > 0).map((f) => f.name).join(" · ") || undefined,
      mono: p.exe ?? undefined, actions: [],
    };
    issue.actions = [
      { label: t("proc.scan"), icon: "scan", run: async () => { const r = await api.scanProcess(p.pid); if (r) openThreat(r); else toast(t("proc.scanNone"), "info"); } },
      {
        label: t("proc.kill"), icon: "octagonX", variant: "danger", run: async () => {
          const ok = await confirmDialog({ title: t("proc.killTitle", { name: p.name }), body: h("p", null, t("proc.killBody")), confirm: t("proc.kill"), tone: "danger" });
          if (!ok) return;
          await api.processAction(p.pid, p.name, "kill");
          resolveIssue(issue, t("proc.killed"));
        },
      },
      { label: t("common.review"), icon: "arrowRight", variant: "ghost", run: () => go("processes", String(p.pid)) },
    ];
    return issue;
  });
}

async function stepPrivacy(): Promise<Issue[]> {
  const pr = await api.privacy();
  smart.data.privacy = pr;
  if (!pr.readable) {
    setStep("privacy", { note: t("smart.note.privacyLocked") });
    return [{
      id: "privacy:fda", step: "privacy", severity: "low", title: t("privacy.lockedTitle"), detail: pr.message ?? t("privacy.lockedBody"),
      actions: [{ label: t("privacy.openFda"), icon: "external", variant: "primary", run: async () => { await api.openSettings(FDA_URL); } }],
    }];
  }
  setStep("privacy", { note: t("smart.note.permissions", { count: pr.entries.filter((e) => e.allowed).length }) });
  return pr.entries.filter((e) => e.allowed && e.risk !== "clean").map((e) => {
    const issue: Issue = {
      id: `perm:${e.tcc_service}:${e.client}`, step: "privacy", severity: e.risk === "malicious" ? "high" : "medium",
      title: t("smart.issue.permission", { app: e.app_name, service: e.service_label }), detail: e.note ?? undefined, mono: e.app_path ?? e.client, actions: [],
    };
    issue.actions = [{
      label: t("privacy.revoke"), icon: "ban", variant: "danger", run: async () => {
        const ok = await confirmDialog({ title: t("privacy.revokeTitle", { app: e.app_name, service: e.service_label }), body: h("p", null, t("privacy.revokeBody")), confirm: t("privacy.revoke"), tone: "warn" });
        if (!ok) return;
        await api.revokePermission(e.tcc_service, e.client);
        resolveIssue(issue, t("privacy.revoked"));
      },
    }];
    return issue;
  });
}

export const FDA_URL = "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles";

const RUNNERS: Record<StepId, () => Promise<Issue[]>> = {
  malware: stepMalware, startup: stepStartup, health: stepHealth, network: stepNetwork, processes: stepProcesses, privacy: stepPrivacy,
};

export async function runSmartScan() {
  if (smart.running) return;
  Object.assign(smart, {
    running: true, cancelled: false, startedAt: Date.now(), finishedAt: 0, issues: [], data: {},
    steps: STEP_ORDER.map((id) => ({ id, status: "pending", issues: 0 })),
  });
  emit("smart");
  for (const id of STEP_ORDER) {
    if (smart.cancelled) { setStep(id, { status: "skipped" }); continue; }
    const started = Date.now();
    setStep(id, { status: "running", startedAt: started });
    try {
      const issues = await RUNNERS[id]();
      if (smart.cancelled && id === "malware") { smart.issues.push(...issues); setStep(id, { status: "skipped", issues: issues.length, ms: Date.now() - started }); continue; }
      smart.issues.push(...issues);
      setStep(id, { status: "done", issues: issues.length, ms: Date.now() - started });
    } catch (e) {
      setStep(id, { status: "error", error: errText(e), ms: Date.now() - started });
    }
  }
  smart.running = false;
  smart.finishedAt = Date.now();
  emit("smart");
  refreshOverview();
  const n = smart.issues.length;
  if (n) toast(t("smart.toastIssues", { count: n }), "warn");
  else if (smartIncomplete()) toast(t("smart.toastIncomplete"), "warn");
  else toast(t("smart.toastClean"), "success");
}

/** True when the last run was stopped or a check failed, so "no issues" would be a false promise. */
export function smartIncomplete(): boolean {
  return smart.cancelled || smart.steps.some((s) => s.status === "error" || s.status === "skipped");
}

export async function cancelSmartScan() {
  if (!smart.running) return;
  smart.cancelled = true;
  emit("smart");
  if (scan.running) await api.cancelScan().catch(() => {});
}

/** Quarantines every unresolved malicious file found by the run. */
export async function resolveAllSafe(): Promise<void> {
  const targets = smart.issues.filter((i) => i.report && !i.resolved);
  if (!targets.length) return;
  const ok = await confirmDialog({
    title: t("smart.resolveTitle"),
    body: h("div", null, h("p", null, t("smart.resolveBody", { count: targets.length })),
      h("ul", { class: "plain-list" }, targets.slice(0, 8).map((i) => h("li", { class: "mono small" }, i.mono ?? i.title)))),
    confirm: t("smart.resolveConfirm"),
    tone: "danger",
    icon: "archive",
  });
  if (!ok) return;
  let done = 0;
  for (const i of targets) {
    if (await quarantineReport(i.report!)) { i.resolved = t("threat.quarantined"); done++; }
  }
  emit("smart");
  toast(t("smart.resolvedCount", { ok: done, total: targets.length }), done === targets.length ? "success" : "warn");
}
