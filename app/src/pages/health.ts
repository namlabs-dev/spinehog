import { t, tEnum, num } from "../i18n";
import { h, mount } from "../ui/dom";
import { icon, type IconName } from "../ui/icons";
import { btn, card, busy, callout, pageHeader, ring, severityBadge, skeleton, statusBadge, empty } from "../ui/components";
import { registerPage, type PageCtx } from "../router";
import { refreshPosture, store } from "../store";
import { api, type PostureCheck, type CheckStatus } from "../api";
import { formatDate } from "../format";

const ST_ICON: Record<CheckStatus, IconName> = { pass: "checkCircle", warn: "alert", fail: "octagonX", unknown: "help" };
const ST_RANK: Record<CheckStatus, number> = { fail: 0, warn: 1, unknown: 2, pass: 3 };

function checkRow(c: PostureCheck, open: boolean): HTMLElement {
  const tone = c.status === "pass" ? "good" : c.status === "fail" ? "bad" : c.status === "warn" ? "warn" : "none";
  const det = h("details", { class: `check tone-${tone}`, id: `chk-${c.id}`, open: open || undefined },
    h("summary", null,
      icon(ST_ICON[c.status], 24, "check-ico", true),
      h("span", { class: "check-main" }, h("b", null, c.title), h("span", { class: "check-detail" }, c.detail)),
      h("span", { class: "check-badges" }, c.status !== "pass" ? severityBadge(c.severity) : null, statusBadge(c.status)),
      icon("chevronDown", 24, "chev")),
    h("div", { class: "check-body" },
      c.fix ? h("div", { class: "fix" }, h("h4", null, t("health.howToFix")), h("div", { class: "fix-text" }, c.fix)) : null,
      c.status === "pass" ? h("p", { class: "muted small" }, t("health.passNote")) : null,
      c.evidence ? h("div", { class: "evidence" }, h("h4", null, t("health.evidence")), h("pre", { class: "mono" }, c.evidence)) : null,
      c.settings_url ? h("div", { class: "row" }, btn(t("health.openSettings"), (e) => busy(e.currentTarget as HTMLButtonElement, () => api.openSettings(c.settings_url!)), { variant: c.status === "pass" ? "default" : "tonal" })) : null));
  return det;
}

async function render(ctx: PageCtx, force: boolean) {
  const recheck = btn(t("health.recheck"), async (e) => { await busy(e.currentTarget as HTMLButtonElement, async () => { await render(ctx, true); }); }, { icon: "refresh" });
  const head = pageHeader(t("health.title"), t("health.subtitle"), recheck);
  if (force || !store.posture) {
    mount(ctx.root, head, h("div", { class: "card" }, skeleton(5)));
    await refreshPosture();
    if (!ctx.alive()) return;
  }
  const p = store.posture;
  if (!p) { mount(ctx.root, head, callout("bad", store.postureError ?? t("smart.err.generic"))); return; }
  const counts = { pass: 0, warn: 0, fail: 0, unknown: 0 } as Record<CheckStatus, number>;
  p.checks.forEach((c) => counts[c.status]++);
  const cats = [...new Set(p.checks.map((c) => c.category))];
  mount(ctx.root, head,
    h("section", { class: "health-hero" },
      ring(p.score, 112, { label: t("health.score") }),
      h("div", { class: "hh-text" },
        h("h2", null, p.score >= 80 ? t("health.good") : p.score >= 50 ? t("health.fair") : t("health.poor")),
        h("p", { class: "muted" }, `${p.os_name} ${p.os_version} · ${t("health.checkedAt", { when: formatDate(p.checked_at) })}`),
        h("p", { class: "muted" }, (["pass", "warn", "fail", "unknown"] as const).filter((k) => counts[k]).map((k) => `${num(counts[k])} ${tEnum("check", k)}`).join(" · ")))),
    p.checks.length ? cats.map((cat) => {
      const list = p.checks.filter((c) => c.category === cat).sort((a, b) => ST_RANK[a.status] - ST_RANK[b.status]);
      return card(tEnum("category", cat), h("div", { class: "checks list" }, list.map((c) => checkRow(c, ctx.arg === c.id))), { list: true });
    }) : empty(t("health.none"), "gauge"));
  if (ctx.arg) document.getElementById(`chk-${ctx.arg}`)?.scrollIntoView({ block: "center", behavior: "smooth" });
}

registerPage("health", (ctx) => render(ctx, !store.posture));
