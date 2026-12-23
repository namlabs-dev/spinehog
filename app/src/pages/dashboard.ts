import { t, num, tEnum, type MessageKey } from "../i18n";
import { h, mount, type Child } from "../ui/dom";
import { icon, type IconName } from "../ui/icons";
import { btn, busy, card, toggle, empty, hero, navRow, toast } from "../ui/components";
import { definitionsRow } from "../ui/definitions";
import { go, registerPage, type PageCtx } from "../router";
import { loadConfig, on, refreshDataAlerts, refreshScans, unresolvedThreats, patchConfig, refreshOverview, refreshPosture, refreshQuarantine, refreshShield, store, scan } from "../store";
import { computeScore, type Factor } from "../score";
import { enableRealtime, setRansomwareShield, setSchedule } from "../actions";
import { FDA_URL, runSmartScan, smart } from "../smartscan";
import { formatBytes, timeAgo } from "../format";
import { quarantineReport, reportName } from "../threat";
import { api, errText, type HistoryEvent } from "../api";

export const EVENT_ICON: Record<string, IconName> = {
  scan: "scan", scan_completed: "scan", detected: "bug", threat_detected: "bug", quarantined: "archive", restored: "restore",
  deleted: "trash", agent_started: "shieldCheck", agent_stopped: "shieldOff", persistence_new: "rocket", allowlisted: "badgeCheck",
  lookup: "globe", hashdb_update: "database", baseline: "listChecks", error: "octagonX", ransomware: "folderLock", shred: "fileX", shredded: "fileX",
  permission_revoked: "ban", scheduled_scan: "calendar", startup_disabled: "ban", startup_enabled: "rocket",
};
export const EVENT_TONE: Record<string, string> = {
  detected: "bad", threat_detected: "bad", error: "bad", ransomware: "bad", agent_stopped: "warn", persistence_new: "warn",
  quarantined: "good", agent_started: "good", allowlisted: "info",
};

export function timeline(events: HistoryEvent[], limit = 8): HTMLElement {
  if (!events.length) return empty(t("events.empty"), "clock");
  return h("ol", { class: "timeline list" }, events.slice(0, limit).map((e) =>
    h("li", { class: `tl-item tone-${EVENT_TONE[e.kind] ?? "none"}` },
      h("span", { class: "tl-ico" }, icon(EVENT_ICON[e.kind] ?? "activity", 24)),
      h("div", { class: "tl-body" },
        h("div", { class: "tl-head" }, h("b", null, tEnum("event", e.kind)), h("time", { title: e.time }, timeAgo(e.time))),
        e.target ? h("div", { class: "tl-target mono" }, e.target) : null,
        e.detail ? h("div", { class: "tl-detail" }, e.detail) : null))));
}

async function quickFix(f: Factor, b: HTMLButtonElement) {
  switch (f.id) {
    case "enable_realtime": await busy(b, enableRealtime); break;
    case "enable_ransomware": await busy(b, () => setRansomwareShield(true)); break;
    case "enable_schedule": await busy(b, () => setSchedule("weekly")); break;
    case "allow_storage": await busy(b, requestStorage); break;
    case "run_scan": go("smart", "start"); break;
    default: go(f.page, f.pageArg);
  }
}

/** Items that open a page instead of fixing something in place. */
const REVIEW_ONLY = new Set(["review_threats", "review_incidents", "review_alerts", "setup_detection", "fix_posture", "configure_online", "update_db"]);

function issueRow(f: Factor): HTMLElement {
  const b = btn(t(REVIEW_ONLY.has(f.id) ? "common.review" : "common.fix"), (e) => quickFix(f, e.currentTarget as HTMLButtonElement),
    { variant: f.level === "critical" ? "tonal" : "ghost" });
  return h("li", { class: `issue-row lv-${f.level}` },
    icon(f.level === "critical" ? "octagonX" : f.level === "important" ? "alert" : "info", 24, "issue-lv", f.level !== "tip"),
    h("span", { class: "item-text" },
      h("span", { class: "issue-label" }, t(f.label, f.params)),
      f.level === "tip" ? null : h("span", { class: "issue-level" }, t(`dash.level.${f.level}` as MessageKey))),
    b);
}

/** One item of the protection list: the text opens its page, the switch acts in place. */
function moduleRow(o: { icon: IconName; title: string; status: string; tone: "good" | "warn" | "bad" | "none"; control?: Child; onOpen: () => void }): HTMLElement {
  const row = navRow({ icon: o.icon, title: o.title, text: o.status, tone: o.tone, onOpen: o.onOpen, end: o.control ? null : undefined });
  if (o.control) row.appendChild(h("span", { class: "module-ctl" }, o.control));
  return row;
}

/** The headline, the line under it and the single action of the home page. */
function homeHero(res: ReturnType<typeof computeScore>, needs: Factor[]): HTMLElement {
  const o = store.overview;
  if (!o) return hero({ mood: "ok", title: t("common.loading") });
  const last = o.last_scan ? t("dash.scannedAgo", { when: timeAgo(o.last_scan.finished_at).toLocaleLowerCase() }) : t("dash.neverScanned");
  const scanNow = btn(t("dash.scanNow"), () => { go("smart"); void runSmartScan(); }, { variant: "primary", icon: "scan", disabled: scan.running });
  if (smart.running || scan.running) {
    const page = smart.running ? "smart" : "scans";
    return hero({ mood: "scan", title: t("side.scanning"), lines: [scan.progress ? t("smart.liveFiles", { files: num(scan.progress.files_scanned), size: formatBytes(scan.progress.bytes) }) : null], progress: null, actions: btn(t("dash.viewScan"), () => go(page), { variant: "primary" }) });
  }
  if (res.state === "risk") {
    const threats = unresolvedThreats().filter((r) => r.verdict === "malicious");
    const only = threats.length === 1 ? threats[0]! : null;
    if (only && !only.app && !only.member) {
      const folder = only.path.split(/[\\/]/).slice(-2, -1)[0];
      return hero({ mood: "bad", title: t("dash.malwareTitle", { count: 1 }), lines: [folder ? t("dash.inFolder", { name: reportName(only), folder }) : reportName(only)],
        actions: [btn(t("threat.quarantine"), (e) => busy(e.currentTarget as HTMLButtonElement, () => quarantineReport(only)), { variant: "primary", icon: "archive" }), btn(t("common.details"), () => go("scans", "open"), { variant: "ghost" })] });
    }
    if (res.unresolvedMalicious) return hero({ mood: "bad", title: t("dash.malwareTitle", { count: res.unresolvedMalicious }), lines: [only ? reportName(only) : last], actions: btn(t("dash.reviewThreats"), () => go("scans", "open"), { variant: "primary", icon: "bug" }) });
    const why = res.factors[0]?.id === "review_incidents" ? "dash.riskIncidents" : res.factors[0]?.id === "review_alerts" ? "dash.riskAlerts" : "dash.riskRealtime";
    return hero({ mood: "bad", title: t("dash.risk"), lines: [t(why)], actions: scanNow });
  }
  if (res.state === "attention") return hero({ mood: "warn", title: t("dash.attention"), lines: [o.last_scan ? `${t("dash.issues", { count: needs.length })} · ${last}` : last], actions: scanNow });
  return hero({ mood: "ok", title: t("dash.protected"), lines: [last], actions: scanNow });
}

import { IS_ANDROID } from "../platform";
import { requestStorage, storageMissing } from "../device";
const WELCOME_KEY = "spinehog.welcomeDone";
const welcomeDone = () => { try { return localStorage.getItem(WELCOME_KEY) === "1"; } catch { return true; } };

/** First-run guide: the three things that decide whether Spinehog can really protect this computer. */
function welcome(ctx: PageCtx): HTMLElement | null {
  const o = store.overview;
  if (!o || !store.config || welcomeDone()) return null;
  const mac = store.posture ? /mac/i.test(store.posture.os_name) : o.data_dir.includes("/Library/");
  const step = (n: number, done: boolean, title: MessageKey, desc: MessageKey, action: HTMLElement | null) =>
    h("li", { class: ["guide-step", done && "is-done"] },
      h("span", { class: "guide-n" }, done ? icon("checkCircle", 24, "", true) : String(n)),
      h("div", { class: "guide-body" }, h("b", null, t(title)), h("p", null, t(desc))),
      done ? null : action);
  const steps: ((n: number) => HTMLElement)[] = [
    ...(IS_ANDROID ? [] : [(n: number) => step(n, o.protection.running, "guide.realtime", "guide.realtimeDesc", btn(t("guide.turnOn"), (e) => busy(e.currentTarget as HTMLButtonElement, enableRealtime), { variant: "tonal" }))]),
    (n) => step(n, !!store.config!.abusech_auth_key, "guide.key", "guide.keyDesc", btn(t("guide.addKey"), () => go("settings", "online"), { variant: "ghost" })),
  ];
  // The phone guide has a single step, so it goes away once that is done.
  if (IS_ANDROID && store.config.abusech_auth_key) return null;
  if (mac) steps.unshift((n) => step(n, false, "guide.fda", "guide.fdaDesc", btn(t("privacy.openFda"), () => busy(null, () => api.openSettings(FDA_URL)), { variant: "ghost" })));
  return card(t("guide.title"), h("ol", { class: "guide-list list" }, steps.map((f, i) => f(i + 1))), {
    class: "guide", subtitle: t("guide.sub"), list: true,
    actions: btn(t("guide.done"), () => { try { localStorage.setItem(WELCOME_KEY, "1"); } catch { /* not remembered */ } render(ctx); }, { variant: "ghost" }),
  });
}

function render(ctx: PageCtx) {
  const o = store.overview;
  const cfg = store.config;
  const res = computeScore({ overview: o, config: cfg, posture: store.posture, shield: store.shield, threats: unresolvedThreats(), dataAlerts: store.dataAlerts, storageMissing: storageMissing() });
  const needs = res.factors.filter((f) => f.level !== "tip");
  const tips = res.factors.filter((f) => f.level === "tip");

  // ----- What to fix (only when there is something) -----
  const group = (title: string, list: Factor[]) => list.length ? card(title, h("ul", { class: "issue-list list" }, list.map(issueRow)), { class: "issues", list: true }) : null;

  // ----- Protection list -----
  const rt = o?.protection.running ?? false;
  const rsOn = store.shield ? store.shield.enabled : !!cfg?.ransomware_shield;
  const incidents = store.shield?.incidents.length ?? 0;
  const posture = store.posture;
  const netIssues = smart.data.network ? smart.data.network.findings.filter((f) => f.score > 0).length + smart.data.network.connections.filter((c) => c.blocklisted).length : null;
  const qn = store.quarantine.length;
  const dsOn = !!cfg?.data_shield;
  const modules = card(t("dash.modules"),
    h("ul", { class: "modules list" },
      ...(IS_ANDROID ? [] : [moduleRow({
        icon: "shield", title: t("mod.realtime"), tone: rt ? "good" : "bad",
        status: rt ? t("mod.realtimeOn", { count: o?.protection.watching.length ?? 0 }) : t("mod.off"),
        control: toggle(rt, async (v, el) => {
          if (v) { el.disabled = true; await enableRealtime(); el.disabled = false; } else go("protection");
        }, t("mod.realtime")),
        onOpen: () => go("protection"),
      }),
      moduleRow({
        icon: "folderLock", title: t("mod.ransomware"), tone: incidents ? "bad" : rsOn ? "good" : "none",
        status: incidents ? t("mod.incidents", { count: incidents }) : rsOn ? t("mod.ransomwareOn", { count: store.shield?.folders.length ?? cfg?.protected_folders.length ?? 0 }) : t("mod.off"),
        control: toggle(rsOn, async (v, el) => { el.disabled = true; await setRansomwareShield(v); el.disabled = false; }, t("mod.ransomware"), { disabled: !cfg }),
        onOpen: () => go("protection", "ransomware"),
      }),
      moduleRow({
        icon: "activity", title: t("protect.tabData"), tone: dsOn && rt ? "good" : dsOn ? "warn" : "none",
        status: !dsOn ? t("mod.off") : rt ? t("mod.dataOn") : t("mod.dataNeedsAgent"),
        control: toggle(dsOn, async (v, el) => {
          el.disabled = true;
          try { await patchConfig({ data_shield: v }); if (v && !rt) await enableRealtime(); } catch (e) { toast(errText(e), "error"); }
          el.disabled = false;
          ctx.rerender();
        }, t("protect.tabData"), { disabled: !cfg }),
        onOpen: () => go("protection", "data"),
      })]),
      moduleRow({
        icon: "gauge", title: t("mod.health"), tone: posture ? (posture.score >= 80 ? "good" : posture.score >= 50 ? "warn" : "bad") : "none",
        status: posture ? t("mod.healthScore", { score: posture.score }) : store.postureError ? t("mod.unavailable") : t("common.checking"),
        onOpen: () => go("health"),
      }),
      IS_ANDROID ? null : moduleRow({
        icon: "globe", title: t("mod.network"), tone: netIssues === null ? "none" : netIssues ? "warn" : "good",
        status: netIssues === null ? t("mod.networkIdle") : netIssues ? t("mod.networkIssues", { count: netIssues }) : t("mod.networkOk"),
        onOpen: () => go("network"),
      }),
      IS_ANDROID ? null : moduleRow({
        icon: "archive", title: t("nav.quarantine"), tone: qn ? "warn" : "none",
        status: qn ? t("dash.inQuarantine", { count: qn }) : t("quarantine.empty"),
        onOpen: () => go("quarantine"),
      }),
      IS_ANDROID ? moduleRow({ icon: "history", title: t("scans.history"), tone: "none", status: t("scans.historyDesc"), onOpen: () => go("history") }) : null,
      definitionsRow(o)), { list: true });

  mount(ctx.root,
    homeHero(res, needs),
    welcome(ctx),
    group(t("dash.issues", { count: needs.length }), needs),
    group(t("dash.tips"), tips),
    modules,
    o?.rule_warnings.length ? card(t("overview.ruleWarnings"), o.rule_warnings.map((w) => h("div", { class: "mono small" }, w))) : null,
    IS_ANDROID ? h("p", { class: "phone-note" }, t("phone.realtime")) : null,
  );
}

registerPage("dashboard", async (ctx) => {
  render(ctx);
  let pending = false;
  const schedule = () => {
    if (pending || !ctx.alive()) return;
    pending = true;
    requestAnimationFrame(() => { pending = false; if (ctx.alive()) render(ctx); });
  };
  for (const topic of ["overview", "config", "quarantine", "posture", "shield", "resolved", "smart", "history", "alerts", "storage", "scan"] as const) ctx.onDispose(on(topic, schedule));
  const jobs: Promise<unknown>[] = [refreshOverview(), refreshQuarantine(), loadConfig(true).catch(() => null), refreshScans()];
  if (!IS_ANDROID) jobs.push(refreshShield(), refreshDataAlerts());
  if (!store.posture) jobs.push(refreshPosture());
  await Promise.all(jobs);
  const timer = setInterval(() => { refreshOverview(); if (!IS_ANDROID) { refreshShield(); refreshDataAlerts(); } }, 15000);
  ctx.onDispose(() => clearInterval(timer));
});
