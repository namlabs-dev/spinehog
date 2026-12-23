import { t, num } from "../i18n";
import { h, mount } from "../ui/dom";
import { icon } from "../ui/icons";
import { btn, busy, callout, confirmDialog, copyable, empty, pageHeader, searchBox, skeleton, toast } from "../ui/components";
import { registerPage, type PageCtx } from "../router";
import { api, errText, type QuarantineItem } from "../api";
import { baseName, formatBytes, formatDate, timeAgo } from "../format";
import { loadConfig, markResolved, unresolve, refreshOverview, refreshQuarantine, store } from "../store";
import { refreshSidebar } from "../shell";

async function restore(q: QuarantineItem): Promise<boolean> {
  const trust = h("input", { type: "checkbox" });
  const ok = await confirmDialog({
    title: t("quarantine.restoreTitle", { name: baseName(q.original_path) }),
    body: h("div", { class: "stack-sm" }, h("p", null, t("quarantine.restoreBody")), h("p", { class: "mono small" }, q.original_path),
      h("label", { class: "check-label" }, trust, h("span", null, h("b", null, t("quarantine.trustToo")), h("small", null, t("quarantine.trustTooHint"))))),
    confirm: t("quarantine.restore"), tone: "warn", icon: "restore",
  });
  if (!ok) return false;
  const path = await api.restoreQuarantine(q.id, trust.checked);
  if (trust.checked) { markResolved(q.sha256, q.original_path, "trusted"); await loadConfig(true).catch(() => null); } else unresolve(q.sha256, q.original_path);
  toast(t("quarantine.restoredToast", { path }), "success");
  return true;
}

async function remove(items: QuarantineItem[]): Promise<boolean> {
  const ok = await confirmDialog({
    title: items.length === 1 ? t("quarantine.deleteTitle", { name: baseName(items[0].original_path) }) : t("quarantine.deleteAllTitle", { count: items.length }),
    body: h("p", null, t("quarantine.deleteBody")),
    confirm: t("quarantine.delete"), tone: "danger", icon: "trash",
  });
  if (!ok) return false;
  for (const q of items) await api.deleteQuarantine(q.id);
  toast(t("quarantine.deletedToast"), "success");
  return true;
}

async function render(ctx: PageCtx) {
  const body = h("div");
  let q = "";
  const after = async () => { await Promise.all([refreshQuarantine(), refreshOverview()]); refreshSidebar(); if (ctx.alive()) draw(); };
  const head = pageHeader(t("quarantine.title"), t("quarantine.subtitle"));
  mount(ctx.root, head, body);
  mount(body, h("div", { class: "card" }, skeleton(4)));
  try { await refreshQuarantine(); } catch (e) { mount(body, callout("bad", errText(e))); return; }
  if (!ctx.alive()) return;

  const list = h("div", { class: "list" });
  const drawList = () => {
    const items = store.quarantine.filter((x) => !q || `${x.original_path} ${x.detection} ${x.sha256}`.toLowerCase().includes(q));
    mount(list, items.map((x) => h("div", { class: "q-item" },
      icon("fileX", 24),
      h("div", { class: "item-text" },
        h("b", { class: "ellipsis", title: x.original_path }, baseName(x.original_path)),
        h("div", { class: "mono small muted ellipsis", title: x.original_path }, x.original_path),
        h("div", { class: "q-meta small" },
          h("span", { class: "txt-bad" }, x.detection),
          h("span", { class: "muted", title: formatDate(x.quarantined_at) }, timeAgo(x.quarantined_at)),
          h("span", { class: "muted" }, formatBytes(x.size)),
          copyable(x.sha256, `${x.sha256.slice(0, 16)}…`))),
      h("div", { class: "q-actions" },
        btn(t("quarantine.restore"), async (e) => { await busy(e.currentTarget as HTMLButtonElement, async () => { if (await restore(x)) await after(); }); }, { variant: "ghost" }),
        btn(t("quarantine.delete"), async (e) => { await busy(e.currentTarget as HTMLButtonElement, async () => { if (await remove([x])) await after(); }); }, { variant: "danger" })))));
  };

  const draw = () => {
    const all = store.quarantine;
    if (!all.length) {
      mount(body, empty(t("quarantine.empty"), "hedgehog", t("quarantine.emptySub")));
      return;
    }
    mount(body,
      h("div", { class: "list-head" },
        h("div", { class: "item-text" }, h("h2", null, t("quarantine.count", { count: all.length })), h("p", null, t("quarantine.size", { size: formatBytes(all.reduce((a, b) => a + b.size, 0)) }))),
        btn(t("quarantine.deleteAll"), async (e) => { await busy(e.currentTarget as HTMLButtonElement, async () => { if (await remove([...all])) await after(); }); })),
      all.length > 4 ? h("div", { class: "toolbar" }, searchBox(t("quarantine.search"), (v) => { q = v; drawList(); }, q), h("span", { class: "spacer" }), h("span", { class: "muted small" }, num(all.length))) : null,
      list);
    drawList();
  };
  draw();
}

registerPage("quarantine", render);
