import { t, tEnum, num } from "../i18n";
import { h, mount } from "../ui/dom";
import { icon } from "../ui/icons";
import { btn, busy, callout, card, confirmDialog, empty, mainSwitch, pageHeader, pill, segmented, settingRow, spinner, tabs, toast, toggle } from "../ui/components";
import { pathList } from "../ui/pathlist";
import { registerPage, type PageCtx } from "../router";
import { emit, loadConfig, patchConfig, refreshOverview, refreshDataAlerts, refreshShield, store } from "../store";
import { api, errText, type Config, type DataAlert, type Incident } from "../api";
import { disableRealtime, enableRealtime, setRansomwareShield, setSchedule } from "../actions";
import { formatBytes, formatDate, timeAgo } from "../format";
import { refreshSidebar } from "../shell";

type Tab = "shield" | "data" | "ransomware" | "schedule";
let tab: Tab = "shield";

function fileShield(ctx: PageCtx, cfg: Config): HTMLElement {
  const o = store.overview!;
  const a = o.protection;
  const os = o.os;
  const serviceNote = `${t("realtime.serviceNote")} ${os === "macos" ? t("realtime.serviceNoteMac") : os === "windows" ? t("realtime.serviceNoteWindows") : t("realtime.serviceNoteLinux")}`;
  return h("div", { class: "stack" },
    mainSwitch(t(a.running ? "protect.fsOn" : "protect.fsOff"), a.running ? t("protect.fsOnDesc", { since: timeAgo(a.started_at) }) : t("realtime.offDetail"),
      toggle(a.running, async (v, el) => { el.disabled = true; await busy(null, v ? enableRealtime : disableRealtime); ctx.rerender(); }, t(a.running ? "realtime.stop" : "realtime.start")), a.running),
    a.running ? h("dl", { class: "live-stats" },
      h("div", null, h("dt", null, t("protect.filesChecked")), h("dd", null, num(a.files_checked))),
      h("div", { class: a.threats ? "txt-bad" : "" }, h("dt", null, t("protect.threatsBlocked")), h("dd", null, num(a.threats))),
      h("div", null, h("dt", null, t("protect.startupWatched")), h("dd", null, num(a.persistence_items))),
      h("div", null, h("dt", null, t("protect.foldersWatched")), h("dd", null, num(a.watching.length)))) : null,
    card(t("realtime.autostart"), [
      settingRow(t(o.service.installed ? "realtime.serviceInstalled" : "protect.serviceMissingTitle"), o.service.installed ? o.service.location : t("realtime.serviceMissing"),
        o.service.installed
          ? btn(t("realtime.uninstallService"), async (e) => {
            const ok = await confirmDialog({ title: t("realtime.uninstallService"), body: h("p", null, t("protect.uninstallBody")), confirm: t("realtime.uninstallService"), tone: "warn" });
            if (!ok) return;
            await busy(e.currentTarget as HTMLButtonElement, async () => { await api.uninstallService(); toast(t("realtime.serviceRemovedToast"), "success"); await refreshOverview(); refreshSidebar(); });
            ctx.rerender();
          }, { variant: "ghost" })
          : btn(t("realtime.installService"), async (e) => {
            await busy(e.currentTarget as HTMLButtonElement, async () => { await api.installService(); toast(t("realtime.serviceInstalledToast"), "success"); await refreshOverview(); refreshSidebar(); });
            ctx.rerender();
          }, { variant: "tonal" }), o.service.installed ? "checkCircle" : "alert"),
    ], { subtitle: serviceNote, list: true }),
    card(t("protect.watched"), pathList(cfg.watch_paths, async (v) => {
      try { await patchConfig({ watch_paths: v }); toast(t("realtime.savedToast"), "success"); } catch (e) { toast(errText(e), "error"); }
    }, { addLabel: t("common.addFolder"), emptyText: t("realtime.noFolders") }), { subtitle: t("protect.watchedSub"), list: true }),
    card(t("protect.behaviour"), [
      settingRow(t("protect.scanDmg"), t("protect.scanDmgDesc"), toggle(cfg.scan_disk_images, (v) => saveFlag("scan_disk_images", v), t("protect.scanDmg")), "download"),
      settingRow(t("realtime.autoQuarantine"), t("protect.autoQuarantineDesc"), toggle(cfg.auto_quarantine, (v) => saveFlag("auto_quarantine", v), t("realtime.autoQuarantine")), "archive"),
      settingRow(t("realtime.warnPersistence"), t("protect.warnPersistenceDesc"), toggle(cfg.watch_persistence, (v) => saveFlag("watch_persistence", v), t("realtime.warnPersistence")), "rocket"),
      settingRow(t("realtime.notifications"), t("protect.notificationsDesc"), toggle(cfg.notifications, (v) => saveFlag("notifications", v), t("realtime.notifications")), "bell"),
    ], { list: true }),
    callout("info", t("realtime.limitNote"), "info"));
}

async function saveFlag(key: "auto_quarantine" | "watch_persistence" | "notifications" | "ransomware_auto_suspend" | "data_shield" | "data_shield_auto_suspend" | "scan_disk_images", v: boolean) {
  try { await patchConfig({ [key]: v }); toast(t("realtime.savedToast"), "success"); } catch (e) { toast(errText(e), "error"); }
}

function incidentCard(inc: Incident, rerender: () => void): HTMLElement {
  return h("div", { class: "incident" },
    h("div", { class: "inc-head" }, icon("alert", 24, "txt-bad", true),
      h("div", { class: "item-text" }, h("b", null, tEnum("rsTrigger", inc.trigger)), h("div", { class: "small muted" }, formatDate(inc.time), " · ", h("span", { class: "mono" }, inc.folder)))),
    h("p", null, inc.reason),
    inc.files.length ? h("details", { class: "inc-files" }, h("summary", null, t("rs.affectedFiles", { count: inc.files.length })),
      h("ul", { class: "plain-list" }, inc.files.slice(0, 50).map((f) => h("li", { class: "mono small" }, f)))) : null,
    inc.suspects.length ? h("div", { class: "suspects" }, h("div", { class: "small muted" }, t("rs.suspects")),
      inc.suspects.map((s) => h("div", { class: "suspect" },
        icon("cpu", 24),
        h("div", { class: "sus-main" }, h("b", null, `${s.name} (PID ${s.pid})`), h("div", { class: "small muted" }, t("rs.wrote", { size: formatBytes(s.written_bytes) }), s.exe ? " · " : "", s.exe ? h("span", { class: "mono" }, s.exe) : null)),
        s.suspended ? pill(t("rs.suspended"), "warn", "pause") : null,
        s.suspended ? btn(t("proc.resume"), async (e) => {
          const ok = await confirmDialog({ title: t("rs.resumeTitle", { name: s.name }), body: h("p", null, t("rs.resumeBody")), confirm: t("proc.resume"), tone: "warn" });
          if (!ok) return;
          await busy(e.currentTarget as HTMLButtonElement, async () => { await api.processAction(s.pid, s.name, "resume"); s.suspended = false; toast(t("proc.resumed"), "success"); });
          rerender();
        }, { variant: "tonal" }) : null,
        btn(t("proc.kill"), async (e) => {
          const ok = await confirmDialog({ title: t("proc.killTitle", { name: s.name }), body: h("p", null, t("proc.killBody")), confirm: t("proc.kill"), tone: "danger" });
          if (!ok) return;
          await busy(e.currentTarget as HTMLButtonElement, async () => { await api.processAction(s.pid, s.name, "kill"); toast(t("proc.killed"), "success"); });
        }, { variant: "danger" })))) : null);
}

function alertCard(a: DataAlert, rerender: () => void): HTMLElement {
  const danger = a.level === "danger";
  return h("div", { class: "incident" },
    h("div", { class: "inc-head" }, icon("alert", 24, danger ? "txt-bad" : "txt-warn", true),
      h("div", { class: "item-text" }, h("b", null, `${tEnum("ds.reason", a.reason)}: ${a.name} (PID ${a.pid})`),
        h("div", { class: "small muted" }, formatDate(a.time), " · ", t("ds.sent", { size: formatBytes(a.sent_bytes), secs: a.window_secs })))),
    a.exe ? h("div", { class: "mono small" }, a.exe) : null,
    h("div", { class: "small muted" }, a.signer ? `${t("ds.signer")}: ${a.signer}` : t("ds.unsigned")),
    a.remotes.length ? h("div", { class: "small" }, `${t("ds.to")}: `, h("span", { class: "mono" }, a.remotes.join(", "))) : null,
    h("div", { class: "suspects" }, h("div", { class: "suspect" },
      h("div", { class: "sus-main" }, a.suspended ? pill(t("rs.suspended"), "warn", "pause") : null),
      a.suspended
        ? btn(t("proc.resume"), async (e) => {
          await busy(e.currentTarget as HTMLButtonElement, async () => {
            try { await api.processAction(a.pid, a.name, "resume"); a.suspended = false; toast(t("proc.resumed"), "success"); } catch { toast(t("ds.gone"), "info"); }
          });
          rerender();
        }, { variant: "tonal" })
        : btn(t("proc.suspend"), async (e) => {
          await busy(e.currentTarget as HTMLButtonElement, async () => {
            try { await api.processAction(a.pid, a.name, "suspend"); a.suspended = true; toast(t("proc.suspended"), "success"); } catch { toast(t("ds.gone"), "info"); }
          });
          rerender();
        }, { variant: "tonal" }),
      btn(t("proc.kill"), async (e) => {
        const ok = await confirmDialog({ title: t("proc.killTitle", { name: a.name }), body: h("p", null, t("proc.killBody")), confirm: t("proc.kill"), tone: "danger" });
        if (!ok) return;
        await busy(e.currentTarget as HTMLButtonElement, async () => {
          try { await api.processAction(a.pid, a.name, "kill"); toast(t("proc.killed"), "success"); } catch { toast(t("ds.gone"), "info"); }
        });
      }, { variant: "danger" }),
      a.exe ? btn(t("ds.trust"), async (e) => {
        const ok = await confirmDialog({ title: t("ds.trustTitle", { name: a.name }), body: h("p", null, t("ds.trustBody")), confirm: t("ds.trust"), tone: "warn" });
        if (!ok) return;
        await busy(e.currentTarget as HTMLButtonElement, async () => { await api.trustDataProcess(a.exe!); toast(t("ds.trusted"), "success"); });
        rerender();
      }, { variant: "ghost" }) : null)));
}

function dataShield(ctx: PageCtx, cfg: Config, alerts: DataAlert[]): HTMLElement {
  const enabled = cfg.data_shield;
  const running = !!store.overview?.protection.running;
  return h("div", { class: "stack" },
    mainSwitch(t(enabled ? "ds.on" : "ds.off"), t("ds.desc"), toggle(enabled, async (v) => { await saveFlag("data_shield", v); cfg.data_shield = v; ctx.rerender(); }, t("ds.toggle")), enabled),
    h("ul", { class: "how-list" },
      h("li", null, icon("fingerprint", 24), t("ds.how1")),
      h("li", null, icon("cpu", 24), t("ds.how2")),
      h("li", null, icon("siren", 24), t("ds.how3"))),
    !running && enabled ? callout("warn", t("ds.needsAgent"), "alert", btn(t("realtime.start"), async (e) => { await busy(e.currentTarget as HTMLButtonElement, enableRealtime); ctx.rerender(); }, { variant: "ghost" })) : null,
    card(t("ds.alerts"), alerts.length
      ? h("div", { class: "list" }, alerts.map((a) => alertCard(a, () => ctx.rerender())))
      : empty(t("ds.noAlerts"), "shieldCheck", t("ds.noAlertsSub")), {
      list: true,
      actions: alerts.length ? btn(t("ds.clear"), async (e) => {
        await busy(e.currentTarget as HTMLButtonElement, async () => { await api.clearDataAlerts(); await refreshDataAlerts(); });
        ctx.rerender();
      }, { variant: "ghost" }) : null,
    }),
    card(t("protect.behaviour"), settingRow(t("ds.autoSuspend"), t("ds.autoSuspendDesc"),
      toggle(cfg.data_shield_auto_suspend, (v) => saveFlag("data_shield_auto_suspend", v), t("ds.autoSuspend")), "pause"), { list: true }),
    card(t("ds.trustedList"), pathList(cfg.data_shield_trusted, async (v) => {
      try { await patchConfig({ data_shield_trusted: v }); toast(t("realtime.savedToast"), "success"); } catch (e) { toast(errText(e), "error"); }
    }, { addLabel: t("common.add"), emptyText: t("ds.trustedEmpty") }), { list: true }),
    callout("info", t("ds.limit"), "info"));
}

function ransomware(ctx: PageCtx, cfg: Config): HTMLElement {
  const st = store.shield;
  const enabled = st ? st.enabled : cfg.ransomware_shield;
  const folderState = (p: string) => {
    const f = st?.folders.find((x) => x.path === p);
    if (!enabled) return pill(t("rs.inactive"), "none");
    if (!f) return pill(t("rs.pending"), "none");
    if (!f.exists) return pill(t("rs.missing"), "warn", "alert");
    return f.canaries_ok ? pill(t("rs.guarded"), "good", "shieldCheck") : pill(t("rs.canaryTouched"), "bad", "siren");
  };
  const incidents = st?.incidents ?? [];
  return h("div", { class: "stack" },
    mainSwitch(t(enabled ? "rs.on" : "rs.off"), t("rs.desc"), toggle(enabled, async (v, el) => { el.disabled = true; await setRansomwareShield(v); el.disabled = false; ctx.rerender(); }, t("rs.toggle")), enabled),
    h("ul", { class: "how-list" },
      h("li", null, icon("fingerprint", 24), t("rs.how1")),
      h("li", null, icon("activity", 24), t("rs.how2")),
      h("li", null, icon("fileText", 24), t("rs.how3"))),
    card(t("rs.folders"), pathList(cfg.protected_folders, async (v) => {
      try {
        await patchConfig({ protected_folders: v });
        if (enabled) { store.shield = await api.applyRansomwareShield(); emit("shield"); }
        toast(t("realtime.savedToast"), "success");
        ctx.rerender();
      } catch (e) { toast(errText(e), "error"); }
    }, { addLabel: t("common.addFolder"), status: folderState }), { subtitle: t("rs.foldersSub"), list: true }),
    card(t("protect.behaviour"), settingRow(t("rs.autoSuspend"), t("rs.autoSuspendDesc"), toggle(cfg.ransomware_auto_suspend, async (v) => {
      await saveFlag("ransomware_auto_suspend", v);
      if (enabled) { try { store.shield = await api.applyRansomwareShield(); emit("shield"); } catch { /* ignore */ } }
    }, t("rs.autoSuspend")), "pause"), { list: true }),
    card(t("rs.incidents"), incidents.length
      ? h("div", { class: "list" }, incidents.map((i) => incidentCard(i, () => ctx.rerender())))
      : empty(t("rs.noIncidents"), "shieldCheck", t("rs.noIncidentsSub")), {
      list: true,
      actions: incidents.length ? btn(t("rs.clear"), async (e) => {
        await busy(e.currentTarget as HTMLButtonElement, async () => { await api.clearIncidents(); await refreshShield(); });
        ctx.rerender();
      }, { variant: "ghost" }) : null,
    }),
    !store.overview?.protection.running && enabled ? callout("warn", t("rs.needsAgent"), "alert", btn(t("realtime.start"), async (e) => { await busy(e.currentTarget as HTMLButtonElement, enableRealtime); ctx.rerender(); }, { variant: "ghost" })) : null);
}

function schedule(ctx: PageCtx, cfg: Config): HTMLElement {
  const mode = (["off", "daily", "weekly"].includes(cfg.scheduled_scan) ? cfg.scheduled_scan : "off") as "off" | "daily" | "weekly";
  const hourSel = h("select", { "aria-label": t("sched.hour"), disabled: mode === "off" },
    Array.from({ length: 24 }, (_, i) => h("option", { value: String(i), selected: i === cfg.scheduled_hour }, `${String(i).padStart(2, "0")}:00`)));
  hourSel.addEventListener("change", async () => { await setSchedule(mode, +hourSel.value); });
  return h("div", { class: "stack" },
    card(mode === "off" ? t("sched.offTitle") : t("sched.onTitle", { freq: tEnum("sched", mode), hour: `${String(cfg.scheduled_hour).padStart(2, "0")}:00` }), [
      settingRow(t("sched.frequency"), null, segmented([
        { value: "off", label: tEnum("sched", "off") }, { value: "daily", label: tEnum("sched", "daily") }, { value: "weekly", label: tEnum("sched", "weekly") },
      ], mode, async (v) => { await setSchedule(v); ctx.rerender(); }, t("sched.frequency")), "calendar"),
      settingRow(t("sched.hour"), t("sched.hourDesc"), hourSel, "clock"),
    ], { subtitle: t("sched.desc"), list: true }),
    !store.overview?.protection.running && mode !== "off" ? callout("warn", t("sched.needsAgent"), "alert") : null);
}

async function render(ctx: PageCtx) {
  mount(ctx.root, pageHeader(t("protect.title"), t("protect.subtitle")), spinner(t("common.loading")));
  let cfg: Config;
  try {
    [cfg] = await Promise.all([loadConfig(true), store.overview ? Promise.resolve(store.overview) : refreshOverview(), refreshShield()]);
  } catch (e) {
    mount(ctx.root, pageHeader(t("protect.title")), callout("bad", errText(e)));
    return;
  }
  if (!ctx.alive() || !store.overview) return;
  const alerts = await api.dataAlerts().catch(() => [] as DataAlert[]);
  if (!ctx.alive()) return;
  const body = h("div");
  const draw = () => mount(body, tab === "shield" ? fileShield(ctx, cfg) : tab === "data" ? dataShield(ctx, cfg, alerts) : tab === "ransomware" ? ransomware(ctx, cfg) : schedule(ctx, cfg));
  mount(ctx.root,
    pageHeader(t("protect.title"), t("protect.subtitle")),
    tabs<Tab>([
      { value: "shield", label: t("protect.tabShield") },
      { value: "data", label: t("protect.tabData") },
      { value: "ransomware", label: t("protect.tabRansomware") },
      { value: "schedule", label: t("protect.tabSchedule") },
    ], tab, (v) => { tab = v; draw(); }, t("protect.title")),
    body);
  draw();
}

registerPage("protection", (ctx) => {
  if (ctx.arg === "ransomware" || ctx.arg === "schedule" || ctx.arg === "shield" || ctx.arg === "data") tab = ctx.arg;
  // Re-render in place so the selected tab survives (ctx.rerender would re-apply the route argument).
  const local: PageCtx = { ...ctx, rerender: () => { if (ctx.alive()) render(local); } };
  render(local);
  const timer = setInterval(async () => {
    await Promise.all([refreshOverview(), refreshShield()]);
  }, 10000);
  ctx.onDispose(() => clearInterval(timer));
});
