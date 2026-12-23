import { t, num, tEnum, type MessageKey } from "../i18n";
import { h, mount } from "../ui/dom";
import { icon } from "../ui/icons";
import { btn, busy, callout, card, confirmDialog, hero, navRow, pageHeader, toast } from "../ui/components";
import { go, registerPage, type PageCtx } from "../router";
import { on, runScan, scan, store, isResolved, refreshOverview, refreshQuarantine, refreshScans, unresolvedThreats, loadConfig } from "../store";
import { IS_ANDROID } from "../platform";
import { storageCallout } from "../device";
import { pickFiles, pickFolders, api, type ScanProfile, type ScanSummary, type Unchecked } from "../api";
import { duration, formatBytes, formatDate, timeAgo } from "../format";
import { definitionsRow } from "../ui/definitions";
import { quarantineReport, threatRow } from "../threat";
import { exportScanReport } from "../report";
import { smart, runSmartScan } from "../smartscan";

let shown: ScanSummary | null = null;

export async function startScan(profile: ScanProfile) {
  if (scan.running) { toast(t("scan.alreadyRunning"), "warn"); return; }
  shown = null;
  const s = await runScan(profile);
  if (s) {
    shown = s;
    const n = s.threats.length;
    if (n) toast(t("scan.doneThreats", { count: n }), "warn");
    else if (s.cancelled || !s.files_scanned) toast(t(s.cancelled ? "scan.doneCancelled" : "scan.doneNothing"), "warn");
    else toast(t("scan.doneClean"), "success");
  } else if (scan.error) toast(scan.error, "error");
}

export function profileLabel(p: ScanProfile): string {
  if (p.type === "custom") return t("profile.custom");
  return t(`profile.${p.type}`);
}

/** When a scan of this type last finished, from the scan history (newest first). */
const lastRun = (type: ScanProfile["type"]) => store.scans.find((x) => !x.cancelled && x.profile.type === type)?.finished_at;

/** What the scan covers, then when it last ran (only if it ever did). */
const modeText = (desc: MessageKey, type: ScanProfile["type"]) => {
  const at = lastRun(type);
  return at ? `${t(desc)} ${t("scans.lastRun", { when: timeAgo(at) })}` : t(desc);
};

function runningView(): HTMLElement {
  const p = scan.progress;
  const found = scan.threats.length;
  return h("div", { class: "scan-live" },
    hero({
      mood: found ? "bad" : "scan", live: true,
      title: found ? t("scans.foundSoFar", { count: found }) : t("side.scanning"),
      lines: [[scan.profile ? profileLabel(scan.profile) : "", t("smart.liveFiles", { files: num(p?.files_scanned ?? 0), size: formatBytes(p?.bytes ?? 0) }), duration(p?.elapsed_ms ?? 0)].filter(Boolean).join(" · ")],
      progress: null, mono: p?.current ?? t("scan.loadingRules"),
      actions: btn(t("scan.stop"), () => api.cancelScan(), { variant: "primary", icon: "x" }),
    }),
    scan.threats.length ? h("div", { class: "threat-list list" }, scan.threats.map((r) => threatRow(r))) : null);
}

const REASONS: string[] = ["permission", "private_folder", "read_error", "large_file", "archive_partial", "rule_error"];

/** What the scan could not check, grouped by reason, so "no threats" is never read as "everything was checked". */
function uncheckedView(s: ScanSummary): HTMLElement | null {
  const list = s.unchecked ?? [];
  const total = s.unchecked_total ?? list.length;
  if (!total) return null;
  const groups = new Map<string, Unchecked[]>();
  for (const u of list) groups.set(u.reason, [...(groups.get(u.reason) ?? []), u]);
  const order = [...groups].sort((a, b) => REASONS.indexOf(a[0]) - REASONS.indexOf(b[0]));
  return h("details", { class: "card unchecked" },
    h("summary", null, icon("eyeOff", 24), h("span", { class: "item-text" }, h("b", null, t("unchecked.title", { count: total })), h("span", { class: "muted small" }, t("unchecked.sub"))), icon("chevronDown", 24, "chev")),
    order.map(([reason, items]) => h("div", { class: "unchecked-group" },
      h("h4", null, t((REASONS.includes(reason) ? `unchecked.${reason}` : "unchecked.read_error") as MessageKey), " ", h("span", { class: "group-n" }, num(items.length))),
      h("ul", { class: "plain-list" }, items.slice(0, 50).map((u) => h("li", { class: "mono small" }, u.path))),
      items.length > 50 ? h("p", { class: "muted small" }, t("unchecked.more", { count: items.length - 50 })) : null)),
    total > list.length ? h("p", { class: "muted small" }, t("unchecked.capped", { shown: list.length, total })) : null);
}

/** Threats from earlier scans that were never dealt with. */
function openThreatsView(rerender: () => void): HTMLElement | null {
  const inShown = new Set(shown?.threats.map((r) => r.path) ?? []);
  const list = unresolvedThreats().filter((r) => !inShown.has(r.path));
  if (!list.length) return null;
  return card(t("scans.openTitle", { count: list.length }), [
    h("div", { class: "threat-list list" }, list.slice(0, 50).map((r) => threatRow(r, rerender))),
    list.length > 50 ? h("p", { class: "muted small" }, t("unchecked.more", { count: list.length - 50 })) : null,
  ], { class: "open-threats", subtitle: t("scans.openSub"), list: true });
}

function summaryView(s: ScanSummary, rerender: () => void): HTMLElement {
  const mal = s.threats.filter((x) => x.verdict === "malicious");
  const sus = s.threats.filter((x) => x.verdict === "suspicious");
  const openMal = mal.filter((x) => !isResolved(x));
  const movable = openMal.filter((x) => !x.app);
  const partial = s.cancelled || !s.files_scanned;
  const tone = openMal.length ? "bad" : partial || sus.some((x) => !isResolved(x)) ? "warn" : "ok";
  const headline = mal.length ? t("summary.malicious", { count: mal.length }) : sus.length ? t("summary.suspicious", { count: sus.length }) : s.cancelled ? t("summary.incomplete") : !s.files_scanned ? t("summary.nothing") : t("summary.clean");
  return h("div", { class: "scan-summary" },
    hero({ mood: tone, title: [headline, s.cancelled && s.threats.length ? t("summary.cancelled") : ""].filter(Boolean).join(" "), lines: [
      `${profileLabel(s.profile)} · ${formatDate(s.finished_at)}`,
      [`${num(s.files_scanned)} ${t("dash.files").toLocaleLowerCase()}`, formatBytes(s.bytes), duration(s.duration_ms), `${num(s.files_skipped)} ${t("scans.skipped")}`, s.errors ? `${num(s.errors)} ${t("scans.unreadable")}` : ""].filter(Boolean).join(" · "),
    ], actions: [
        movable.length > 1 ? btn(t("summary.quarantineAll"), async (e) => {
          const ok = await confirmDialog({ title: t("summary.quarantineAll"), body: h("p", null, t("smart.resolveBody", { count: movable.length })), confirm: t("smart.resolveConfirm"), tone: "danger", icon: "archive" });
          if (!ok) return;
          await busy(e.currentTarget as HTMLButtonElement, async () => {
            let n = 0;
            for (const r of movable) if (await quarantineReport(r)) n++;
            toast(t("summary.quarantinedCount", { ok: n, total: movable.length }), "success");
          });
          rerender();
        }, { variant: "primary", icon: "archive" }) : btn(t("common.done"), () => { shown = null; rerender(); }, { variant: "primary", icon: "check" }),
        btn(t("report.export"), (e) => busy(e.currentTarget as HTMLButtonElement, () => exportScanReport(s)), { variant: "ghost" }),
        movable.length > 1 ? btn(t("common.close"), () => { shown = null; rerender(); }, { variant: "ghost" }) : null,
    ] }),
    s.errors || s.unchecked?.some((u) => u.reason === "permission" || u.reason === "private_folder") ? callout("info", t("summary.fullDiskAccess"), "lock") : null,
    s.threats.length ? h("div", { class: "threat-list list" }, [...mal, ...sus].map((r) => threatRow(r, rerender))) : null,
    uncheckedView(s));
}

function render(ctx: PageCtx) {
  const busyNow = scan.running || smart.running;
  const cfg = store.config;
  const sched = cfg?.scheduled_scan ?? "off";
  const pickAndScan = (pick: () => Promise<string[]>) => async () => { const paths = await pick(); if (paths.length) void startScan({ type: "custom", paths }); };
  const modes = card(null,
    h("ul", { class: "mode-list list" },
      navRow({ icon: "listChecks", title: t("smart.title"), tag: t("scans.recommended"), text: t("smart.subtitle"), disabled: scan.running && !smart.running, onOpen: () => { go("smart"); if (!smart.running) void runSmartScan(); } }),
      navRow({ icon: "zap", title: t("scan.quick"), text: modeText("scan.quickDesc", "quick"), disabled: busyNow, onOpen: () => startScan({ type: "quick" }) }),
      navRow({ icon: "hardDrive", title: t("scan.full"), text: modeText("scan.fullDesc", "full"), disabled: busyNow, onOpen: () => startScan({ type: "full" }) }),
      navRow({ icon: "folderOpen", title: t("scans.folderTitle"), text: modeText("scans.folderDesc", "custom"), disabled: busyNow, onOpen: pickAndScan(() => pickFolders(t("scan.pickFolders"), t("phone.scanFolder"))) }),
      navRow({ icon: "fileSearch", title: t("scans.fileTitle"), text: t("scans.fileDesc"), disabled: busyNow, onOpen: pickAndScan(() => pickFiles(t("scan.pickFiles"))) })), { list: true });
  const more = card(t("scans.more"),
    h("ul", { class: "mode-list list" },
      IS_ANDROID ? null : navRow({ icon: "calendar", title: t("sched.title"),
        text: sched === "off" ? t("sched.offTitle") : t("sched.onTitle", { freq: tEnum("sched", sched), hour: `${String(cfg?.scheduled_hour ?? 12).padStart(2, "0")}:00` }), onOpen: () => go("protection", "schedule") }),
      navRow({ icon: "history", title: t("scans.history"), text: t("scans.historyDesc"), onOpen: () => go("history") }),
      definitionsRow(store.overview)), { list: true });
  const dropHint = h("div", { class: "drop-hint" }, icon("upload", 24), h("div", { class: "item-text" }, h("b", null, t("drop.hintTitle")), h("span", null, t("drop.hint"))));
  // A running scan and its result take the place of the page title.
  const live = scan.running ? runningView() : shown ? summaryView(shown, () => render(ctx)) : null;
  mount(ctx.root,
    live ?? pageHeader(t("scan.title"), t("scan.subtitle")),
    storageCallout(),
    scan.running && smart.running ? callout("info", t("scans.partOfSmart"), "listChecks", btn(t("common.open"), () => go("smart"), { variant: "ghost" })) : null,
    !scan.running ? openThreatsView(() => render(ctx)) : null,
    !scan.running ? modes : null,
    !scan.running ? more : null,
    !scan.running && !IS_ANDROID ? dropHint : null);
}

registerPage("scans", async (ctx) => {
  if (ctx.arg === "quick" || ctx.arg === "full") { void startScan({ type: ctx.arg }); }
  else if (ctx.arg === "last") { const o = store.overview ?? (await refreshOverview()); if (o?.last_scan) shown = o.last_scan; }
  else if (ctx.arg === "open") shown = null;
  else if (!scan.running && !shown && scan.summary) shown = scan.summary;
  render(ctx);
  void Promise.all([refreshScans(), refreshQuarantine(), loadConfig().catch(() => null)]).then(() => { if (ctx.alive()) render(ctx); });
  let pending = false;
  for (const topic of ["overview", "history", "quarantine", "storage"] as const) ctx.onDispose(on(topic, () => { if (ctx.alive() && !scan.running) render(ctx); }));
  ctx.onDispose(on("scan", () => {
    if (pending) return;
    pending = true;
    requestAnimationFrame(() => {
      pending = false;
      if (!ctx.alive()) return;
      if (!scan.running && scan.summary && !shown) shown = scan.summary;
      render(ctx);
    });
  }));
  ctx.onDispose(on("resolved", () => { if (!scan.running) render(ctx); }));
});

/** Used by the history page to show a past scan. */
export function showSummary(s: ScanSummary) { shown = s; go("scans"); }
