import { t, num } from "../i18n";
import { h, mount } from "../ui/dom";
import { icon } from "../ui/icons";
import { btn, busy, callout, card, chips, confirmDialog, empty, pageHeader, pill, signBadge, skeleton, toast } from "../ui/components";
import { registerPage, type PageCtx } from "../router";
import { api, errText, type PermissionEntry, type PrivacyReport, type Verdict } from "../api";
import { formatDate } from "../format";
import { FDA_URL, smart } from "../smartscan";

/** Most sensitive services first. */
const SERVICE_ORDER = ["full_disk_access", "accessibility", "screen_capture", "input_monitoring", "camera", "microphone", "post_event", "automation", "endpoint_security", "app_management"];
const RISK_RANK: Record<Verdict, number> = { malicious: 0, suspicious: 1, clean: 2 };

type Filter = "all" | "risky" | "thirdParty";
let filter: Filter = "all";

function entryRow(e: PermissionEntry, reload: () => void): HTMLElement {
  const tone = e.risk === "malicious" ? "bad" : e.risk === "suspicious" ? "warn" : "good";
  return h("div", { class: `perm-row tone-${tone}` },
    h("div", { class: "perm-app" }, icon("app", 24),
      h("div", { class: "item-text" },
        h("b", { class: "ellipsis", title: e.app_name }, e.app_name),
        h("div", { class: "mono small muted ellipsis", title: e.app_path ?? e.client }, e.app_path ?? e.client),
        e.note ? h("div", { class: "small perm-note" }, e.note) : null)),
    h("div", { class: "perm-badges" },
      signBadge(e.signature),
      e.risk !== "clean" ? pill(t(e.risk === "malicious" ? "privacy.riskHigh" : "privacy.riskReview"), tone, "alert") : pill(t("privacy.riskOk"), "good"),
      e.allowed ? null : pill(t("privacy.denied"), "none"),
      e.last_modified ? h("span", { class: "small muted" }, formatDate(e.last_modified)) : null),
    e.allowed ? btn(t("privacy.revoke"), async (ev) => {
      const ok = await confirmDialog({ title: t("privacy.revokeTitle", { app: e.app_name, service: e.service_label }), body: h("p", null, t("privacy.revokeBody")), confirm: t("privacy.revoke"), tone: "warn", icon: "ban" });
      if (!ok) return;
      await busy(ev.currentTarget as HTMLButtonElement, async () => { await api.revokePermission(e.tcc_service, e.client); toast(t("privacy.revoked"), "success"); reload(); });
    }, { variant: e.risk === "clean" ? "ghost" : "tonal" }) : h("span"));
}

function view(r: PrivacyReport, reload: () => void): HTMLElement[] {
  const out: HTMLElement[] = [];
  if (!r.readable) {
    out.push(h("section", { class: "fda-banner" },
      icon("lock", 48, "", true),
      h("div", null,
        h("h2", null, t("privacy.lockedTitle")),
        h("p", null, t("privacy.lockedBody")),
        r.message ? h("p", { class: "small muted" }, r.message) : null,
        h("ol", { class: "steps-list" }, h("li", null, t("privacy.fdaStep1")), h("li", null, t("privacy.fdaStep2")), h("li", null, t("privacy.fdaStep3"))),
        h("div", { class: "row" },
          btn(t("privacy.openFda"), (e) => busy(e.currentTarget as HTMLButtonElement, () => api.openSettings(FDA_URL)), { variant: "primary" }),
          btn(t("common.retry"), () => reload(), { icon: "refresh" })))));
    if (!r.entries.length) return out;
  }
  const risky = r.entries.filter((e) => e.risk !== "clean");
  const thirdParty = r.entries.filter((e) => !e.signature?.is_platform);
  out.push(risky.length ? callout("warn", t("privacy.riskySummary", { count: risky.length }), "eye") : callout("good", t("privacy.allOk", { count: r.entries.length }), "shieldCheck"));
  const body = h("div", { class: "stack" });
  const draw = () => {
    const list = r.entries.filter((e) => filter === "all" || (filter === "risky" && e.risk !== "clean") || (filter === "thirdParty" && !e.signature?.is_platform));
    const services = [...new Set(list.map((e) => e.service))].sort((a, b) => {
      const ia = SERVICE_ORDER.indexOf(a), ib = SERVICE_ORDER.indexOf(b);
      return (ia < 0 ? 99 : ia) - (ib < 0 ? 99 : ib) || a.localeCompare(b);
    });
    mount(body, services.length ? services.map((svc) => {
      const items = list.filter((e) => e.service === svc).sort((a, b) => RISK_RANK[a.risk] - RISK_RANK[b.risk] || a.app_name.localeCompare(b.app_name));
      const allowed = items.filter((e) => e.allowed).length;
      return card(items[0].service_label, h("div", { class: "perm-list list" }, items.map((e) => entryRow(e, reload))), {
        list: true,
        subtitle: t("privacy.appsAllowed", { count: allowed }),
        actions: items.some((e) => e.risk !== "clean") ? pill(t("privacy.needsReview"), "warn") : null,
      });
    }) : empty(t("privacy.none"), "shieldCheck"));
  };
  draw();
  out.push(h("div", { class: "toolbar" }, chips<Filter>([
    { value: "all", label: t("common.all"), count: r.entries.length },
    { value: "risky", label: t("privacy.filterRisky"), count: risky.length },
    { value: "thirdParty", label: t("privacy.filterThirdParty"), count: thirdParty.length },
  ], filter, (v) => { filter = v; draw(); })), body);
  return out;
}

async function render(ctx: PageCtx) {
  const head = pageHeader(t("privacy.title"), t("privacy.subtitle"), btn(t("common.refresh"), () => render(ctx), { icon: "refresh" }));
  mount(ctx.root, head, h("div", { class: "card" }, skeleton(6)));
  try {
    const r = await api.privacy();
    smart.data.privacy = r;
    if (!ctx.alive()) return;
    mount(ctx.root, head, ...view(r, () => render(ctx)), h("p", { class: "small muted center" }, t("privacy.footnote", { count: num(r.entries.length) })));
  } catch (e) {
    if (ctx.alive()) mount(ctx.root, head, callout("bad", errText(e)));
  }
}

registerPage("privacy", render);
