import { t, num } from "../i18n";
import { h, mount, type Child } from "../ui/dom";
import { icon } from "../ui/icons";
import { btn, busy, callout, card, hero, pill } from "../ui/components";
import { registerPage, type PageCtx } from "../router";
import { on, scan } from "../store";
import { STEP_META, STEP_ORDER, cancelSmartScan, smartIncomplete, resolveAllSafe, runSmartScan, smart, sortIssues, type Issue, type StepState } from "../smartscan";
import { duration, formatBytes } from "../format";
import type { Severity } from "../api";
import { exportSmartReport } from "../report";
import { errText } from "../api";
import { toast } from "../ui/components";

function stepState(s: StepState): Child {
  if (s.status === "running") return h("span", { class: "spin" });
  if (s.status === "done") return s.issues ? icon("alert", 24, "txt-warn", true) : icon("checkCircle", 24, "txt-good", true);
  if (s.status === "error") return icon("octagonX", 24, "txt-bad", true);
  if (s.status === "skipped") return icon("ban", 24);
  return null;
}

function stepList(): HTMLElement {
  return h("ol", { class: "steps list" }, smart.steps.map((s) => {
    const m = STEP_META[s.id];
    const live = s.id === "malware" && s.status === "running" && scan.progress;
    const outcome = s.status === "done" ? (s.issues ? t("smart.issuesN", { count: s.issues }) : t("smart.noIssues")) : s.status === "error" ? t("smart.failed") : s.status === "skipped" ? t("smart.skipped") : null;
    const note = s.status === "error" ? s.error ?? "" : live ? t("smart.liveFiles", { files: num(scan.progress!.files_scanned), size: formatBytes(scan.progress!.bytes) }) : s.note ?? t(m.desc);
    return h("li", { class: `step st-${s.status}` },
      icon(m.icon, 24, "step-ico"),
      h("div", { class: "item-text" },
        h("div", { class: "step-title" }, t(m.label)),
        h("div", { class: "step-desc" }, outcome && s.status !== "done" ? `${outcome}. ${note}` : note),
        live ? h("div", { class: "mono step-cur ellipsis" }, scan.progress!.current) : null),
      h("div", { class: "step-end" },
        s.status === "done" ? h("span", null, outcome) : null,
        s.ms !== undefined ? h("span", { class: "step-time" }, duration(s.ms)) : null,
        stepState(s)));
  }));
}

const SEV_ORDER: Severity[] = ["critical", "high", "medium", "low"];

function issueItem(i: Issue): HTMLElement {
  const m = STEP_META[i.step];
  return h("li", { class: ["issue", i.resolved && "is-done"] },
    icon(m.icon, 24, "issue-ico"),
    h("div", { class: "item-text" },
      h("div", { class: "issue-title" }, i.title),
      h("div", { class: "issue-detail" }, i.detail ? `${t(m.label)} · ${i.detail}` : t(m.label)),
      i.mono ? h("div", { class: "issue-mono mono" }, i.mono) : null),
    h("div", { class: "issue-actions" },
      i.resolved ? pill(i.resolved, "good", "check") : i.actions.map((a, n) => btn(a.label, (e) => busy(e.currentTarget as HTMLButtonElement, async () => { await a.run(); }), { variant: n === 0 ? "tonal" : "ghost" }))));
}

function results(): Child {
  const issues = sortIssues(smart.issues);
  const open = issues.filter((i) => !i.resolved);
  const counts = Object.fromEntries(SEV_ORDER.map((s) => [s, open.filter((i) => i.severity === s).length])) as Record<Severity, number>;
  const fixable = issues.filter((i) => i.report && !i.resolved).length;
  const incomplete = smartIncomplete();
  // Red means something harmful was found. A weak setting, however serious, only needs attention, as on Home.
  const harmful = open.some((i) => i.step !== "health" && (i.severity === "critical" || i.severity === "high"));
  const tone = harmful ? "bad" : open.length || incomplete ? "warn" : "ok";
  const errors = smart.steps.filter((s) => s.status === "error").length;
  return [
    hero({
      mood: tone, title: open.length ? t("smart.resultIssues", { count: open.length }) : t(incomplete ? "smart.resultIncomplete" : "smart.resultClean"),
      lines: [
        open.length ? SEV_ORDER.filter((s) => counts[s]).map((s) => `${num(counts[s])} ${t(`severity.${s}`).toLocaleLowerCase()}`).join(" · ") : t(incomplete ? "smart.incompleteSub" : "smart.allClearSub"),
        [t("smart.resultMeta", { time: duration(smart.finishedAt - smart.startedAt) }), smart.cancelled ? t("smart.cancelled") : "", errors ? t("smart.stepErrors", { count: errors }) : ""].filter(Boolean).join(" · "),
      ],
      actions: [
        fixable ? btn(t("smart.resolveAll", { count: fixable }), () => resolveAllSafe(), { variant: "primary", icon: "archive" }) : btn(t("smart.again"), () => runSmartScan(), { variant: "primary", icon: "refresh" }),
        fixable ? btn(t("smart.again"), () => runSmartScan(), { variant: "ghost" }) : null,
        btn(t("report.export"), (e) => busy(e.currentTarget as HTMLButtonElement, async () => { try { await exportSmartReport(); } catch (err) { toast(errText(err), "error"); } }), { variant: "ghost" }),
      ],
    }),
    SEV_ORDER.map((sev) => {
      const list = issues.filter((i) => i.severity === sev);
      return list.length ? card(`${t(`severity.${sev}`)} (${num(list.length)})`, h("ul", { class: "issue-items list" }, list.map(issueItem)), { list: true, class: `issue-group sev-${sev}` }) : null;
    }),
  ];
}

function render(ctx: PageCtx) {
  if (!smart.startedAt) {
    mount(ctx.root,
      hero({ mood: "ok", title: t("smart.title"), lines: [t("smart.subtitle")], actions: btn(t("dash.scanNow"), () => runSmartScan(), { variant: "primary", icon: "scan", disabled: scan.running }) }),
      scan.running ? callout("info", t("smart.err.scanBusy")) : null,
      card(t("smart.whatChecks"), stepList(), { list: true, subtitle: t("smart.startSub") }));
    return;
  }
  const done = smart.steps.filter((s) => s.status !== "pending" && s.status !== "running").length;
  const p = scan.running ? scan.progress : null;
  mount(ctx.root,
    smart.running ? hero({
      mood: "scan", title: t("side.scanning"), live: true,
      lines: [[t("smart.progress", { done: Math.min(done + 1, STEP_ORDER.length), total: STEP_ORDER.length }), p ? t("smart.liveFiles", { files: num(p.files_scanned), size: formatBytes(p.bytes) }) : ""].filter(Boolean).join(" · ")],
      progress: (done / STEP_ORDER.length) * 100,
      actions: btn(t("smart.cancel"), () => cancelSmartScan(), { variant: "primary", icon: "x", disabled: smart.cancelled }),
    }) : results(),
    card(t("smart.steps"), stepList(), { list: true }));
}

registerPage("smart", (ctx) => {
  if (ctx.arg === "start" && !smart.running) runSmartScan();
  render(ctx);
  let pending = false;
  const schedule = () => {
    if (pending) return;
    pending = true;
    requestAnimationFrame(() => { pending = false; if (ctx.alive()) render(ctx); });
  };
  ctx.onDispose(on("smart", schedule));
  ctx.onDispose(on("scan", () => { if (smart.running) schedule(); }));
  ctx.onDispose(on("resolved", schedule));
});
