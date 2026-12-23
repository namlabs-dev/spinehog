import { IS_ANDROID } from "../platform";
import { t, tEnum, num } from "../i18n";
import { h, mount } from "../ui/dom";
import { icon } from "../ui/icons";
import { btn, callout, card, chips, empty, pageHeader, pill, searchBox, skeleton, tableEl, tabs } from "../ui/components";
import { registerPage, type PageCtx } from "../router";
import { api, errText, type HistoryEvent, type ScanSummary } from "../api";
import { duration, formatDate } from "../format";
import { timeline } from "./dashboard";
import { profileLabel, showSummary } from "./scans";

type Kind = "all" | "threats" | "protection" | "actions" | "system";
const KIND_GROUP: Record<string, Exclude<Kind, "all">> = {
  detected: "threats", ransomware: "threats", data_alert: "threats", persistence_new: "threats",
  agent_started: "protection", agent_stopped: "protection", scheduled_scan: "protection", baseline: "protection",
  quarantined: "actions", restored: "actions", deleted: "actions", allowlisted: "actions", shredded: "actions", permission_revoked: "actions", lookup: "actions", data_trusted: "actions", startup_disabled: "actions", startup_enabled: "actions", process_suspend: "actions", process_resume: "actions", process_kill: "actions", dmg_scanned: "protection",
  error: "system",
};

let kind: Kind = "all";
let tab: "events" | "scans" = "events";

async function render(ctx: PageCtx) {
  const head = pageHeader(t("history.title"), t("history.subtitle"));
  mount(ctx.root, head, h("div", { class: "card" }, skeleton(6)));
  let events: HistoryEvent[] = [];
  let scans: ScanSummary[] = [];
  try {
    [events, scans] = await Promise.all([api.historyEvents(500), api.historyScans(100)]);
  } catch (e) {
    if (ctx.alive()) mount(ctx.root, head, callout("bad", errText(e)));
    return;
  }
  if (!ctx.alive()) return;

  let q = "";
  const evBody = h("div");
  const drawEvents = () => {
    const list = events.filter((e) => (kind === "all" || (KIND_GROUP[e.kind] ?? "system") === kind)
      && (!q || `${tEnum("event", e.kind)} ${e.target} ${e.detail}`.toLowerCase().includes(q)));
    mount(evBody, list.length ? timeline(list, 300) : empty(t("events.empty"), "clock"));
  };
  const count = (k: Exclude<Kind, "all">) => events.filter((e) => (KIND_GROUP[e.kind] ?? "system") === k).length;

  const eventsView = h("div", { class: "stack" },
    h("div", { class: "toolbar" },
      chips<Kind>([
        { value: "all", label: t("common.all"), count: events.length },
        { value: "threats", label: t("history.kThreats"), count: count("threats") },
        { value: "protection", label: t("history.kProtection"), count: count("protection") },
        { value: "actions", label: t("history.kActions"), count: count("actions") },
        { value: "system", label: t("history.kSystem"), count: count("system") },
      ], kind, (v) => { kind = v; drawEvents(); }),
      searchBox(t("history.search"), (v) => { q = v; drawEvents(); })),
    evBody);
  drawEvents();

  const alerts = (s: ScanSummary) => (s.threats.length ? pill(String(s.threats.length), "bad", "bug") : pill(t("history.none"), "good", "check"));
  // A table does not fit a phone: there each scan is one row to tap.
  const scansView = scans.length && IS_ANDROID
    ? h("ul", { class: "modules list" }, scans.map((s) => h("li", { class: "module" },
      h("button", { type: "button", class: "module-link", on: { click: () => showSummary(s) } },
        h("div", { class: "item-text" },
          h("div", { class: "module-title" }, profileLabel(s.profile)),
          h("div", { class: "module-status" }, formatDate(s.started_at)),
          h("div", { class: "module-status" }, `${t("history.colFiles")}: ${num(s.files_scanned)} · ${duration(s.duration_ms)}`)),
        alerts(s), icon("chevronRight", 24)))))
    : scans.length
    ? card(null, tableEl([t("history.colTime"), t("history.colType"), { label: t("history.colFiles"), class: "num" }, { label: t("history.colDuration"), class: "num" }, t("history.colAlerts"), ""],
      scans.map((s) => h("tr", null,
        h("td", null, formatDate(s.started_at)),
        h("td", null, profileLabel(s.profile), s.cancelled ? h("span", { class: "muted" }, " · ", t("summary.cancelled")) : null),
        h("td", { class: "num" }, num(s.files_scanned)),
        h("td", { class: "num" }, duration(s.duration_ms)),
        h("td", null, alerts(s)),
        h("td", null, btn(t("common.details"), () => showSummary(s), { variant: "ghost" }))))), { class: "table-card" })
    : empty(t("history.empty"), "scan");

  const body = h("div");
  const draw = () => mount(body, tab === "events" ? eventsView : scansView);
  mount(ctx.root, head,
    tabs<"events" | "scans">([
      { value: "events", label: t("history.events") },
      { value: "scans", label: t("history.scans") },
    ], tab, (v) => { tab = v; draw(); }, t("history.title")),
    body);
  draw();
}

registerPage("history", render);
