import { t } from "../i18n";
import { h, mount } from "../ui/dom";
import { icon } from "../ui/icons";
import { btn, busy, callout, chips, empty, pageHeader, pill, signBadge, skeleton, toast, verdictBadge, card, confirmDialog } from "../ui/components";
import { registerPage, type PageCtx } from "../router";
import { api, errText, type DisabledItem, type PersistenceItem, type PersistenceView } from "../api";
import { openThreat, scoreBreakdown } from "../threat";
import { smart } from "../smartscan";

type Filter = "flagged" | "new" | "all";
let filter: Filter = "flagged";
let cache: PersistenceView | null = null;
let turnedOff: DisabledItem[] = [];

async function turnOff(i: PersistenceItem): Promise<boolean> {
  const ok = await confirmDialog({
    title: t("persistence.turnOffTitle", { name: i.name }),
    body: h("div", { class: "stack-sm" }, h("p", null, t("persistence.turnOffBody")), h("p", { class: "mono small" }, i.location)),
    confirm: t("persistence.turnOff"), tone: "warn", icon: "ban",
  });
  if (!ok) return false;
  await api.disableStartup(i.id);
  toast(t("persistence.turnedOffToast", { name: i.name }), "success");
  return true;
}

function turnedOffCard(reload: () => void): HTMLElement | null {
  if (!turnedOff.length) return null;
  return card(t("persistence.offTitle"), h("ul", { class: "path-list list" }, turnedOff.map((d) => h("li", null,
    icon("ban", 24),
    h("span", { class: "pl-val", title: d.location }, h("b", null, d.name), " ", h("span", { class: "mono small muted" }, d.location)),
    btn(t("persistence.turnOn"), (e) => busy(e.currentTarget as HTMLButtonElement, async () => {
      await api.enableStartup(d.id);
      toast(t("persistence.turnedOnToast", { name: d.name }), "success");
      reload();
    }), { variant: "tonal" })))), { list: true, subtitle: t("persistence.offSub") });
}

function itemCard(i: PersistenceItem, isNew: boolean, reload: () => void): HTMLElement {
  const tone = i.verdict === "malicious" ? "bad" : i.verdict === "suspicious" ? "warn" : "good";
  const configPath = i.location.split(" ⟶ ")[0].split(" [")[0];
  return h("details", { class: `item-card tone-${tone}` },
    h("summary", null,
      icon("rocket", 24),
      h("span", { class: "item-text" },
        h("b", { class: "ellipsis", title: i.name }, i.name),
        h("span", { class: "small muted ellipsis" }, i.kind)),
      h("span", { class: "item-badges" },
        isNew ? pill(t("persistence.new"), "info") : null,
        i.disabled ? pill(t("persistence.disabled"), "none") : null,
        signBadge(i.signature), verdictBadge(i.verdict)),
      icon("chevronDown", 24, "chev")),
    h("div", { class: "item-body" },
      h("dl", { class: "kv" },
        h("dt", null, t("persistence.location")), h("dd", { class: "mono" }, i.location),
        i.command ? [h("dt", null, t("persistence.command")), h("dd", { class: "mono small" }, i.command.slice(0, 600))] : null,
        i.target ? [h("dt", null, t("persistence.program")), h("dd", { class: "mono" }, i.target, i.target_exists ? null : h("b", { class: "txt-bad" }, " ", t("persistence.missing")))] : null,
        i.signature?.signer ? [h("dt", null, t("threat.signatureLabel")), h("dd", null, i.signature.signer)] : null),
      i.findings.length ? scoreBreakdown(i.findings) : null,
      h("div", { class: "row wrap" },
        i.target && i.target_exists ? btn(t("persistence.scanProgram"), async (e) => {
          await busy(e.currentTarget as HTMLButtonElement, async () => {
            const r = await api.scanSingle(i.target!);
            if (r) openThreat(r); else toast(t("persistence.scanFailed"), "warn");
          });
        }, { variant: "tonal" }) : null,
        i.can_disable && !i.disabled ? btn(t("persistence.turnOff"), (e) => busy(e.currentTarget as HTMLButtonElement, async () => { if (await turnOff(i)) reload(); }), { variant: "tonal" }) : null,
        btn(t("persistence.revealConfig"), () => api.reveal(configPath).catch((e) => toast(errText(e), "error")), { variant: "ghost" }))));
}

async function render(ctx: PageCtx, reload: boolean) {
  const body = h("div");
  const head = pageHeader(t("persistence.title"), t("persistence.subtitle"), [
    btn(t("persistence.rescan"), () => render(ctx, true), { icon: "refresh" }),
    btn(t("persistence.saveBaseline"), async (e) => {
      await busy(e.currentTarget as HTMLButtonElement, async () => { await api.acceptBaseline(); toast(t("persistence.baselineSaved"), "success"); });
      render(ctx, true);
    }, { icon: "badgeCheck", title: t("persistence.saveBaselineTip") }),
  ]);
  mount(ctx.root, head, callout("info", t("persistence.subtitle2"), "info"), body);
  if (!cache || reload) {
    mount(body, h("div", { class: "card" }, h("p", { class: "muted" }, t("persistence.loading")), skeleton(6)));
    try { [cache, turnedOff] = await Promise.all([api.listPersistence(), api.listDisabledStartup().catch(() => [])]); smart.data.startup = cache; } catch (e) { if (ctx.alive()) mount(body, callout("bad", errText(e))); return; }
    if (!ctx.alive()) return;
  }
  const v = cache;
  const newSet = new Set(v.new_ids);
  const flagged = v.items.filter((i) => i.verdict !== "clean" || newSet.has(i.id));
  const list = h("div", { class: "list" });
  const draw = () => {
    const shown = filter === "all" ? v.items : filter === "new" ? v.items.filter((i) => newSet.has(i.id)) : flagged;
    const order = { malicious: 0, suspicious: 1, clean: 2 } as const;
    mount(list, shown.length
      ? [...shown].sort((a, b) => order[a.verdict] - order[b.verdict] || b.score - a.score).map((i) => itemCard(i, newSet.has(i.id), () => render(ctx, true)))
      : empty(t(filter === "flagged" ? "persistence.emptyFlagged" : "persistence.empty"), "shieldCheck"));
  };
  mount(body,
    !v.has_baseline ? callout("warn", t("persistence.noBaseline"), "badgeCheck") : null,
    h("div", { class: "toolbar" }, chips<Filter>([
      { value: "flagged", label: t("persistence.filterFlaggedLabel"), count: flagged.length },
      { value: "new", label: t("persistence.filterNewLabel"), count: v.new_ids.length },
      { value: "all", label: t("common.all"), count: v.items.length },
    ], filter, (f) => { filter = f; draw(); })),
    list,
    turnedOffCard(() => render(ctx, true)));
  draw();
}

registerPage("startup", (ctx) => render(ctx, !cache));
