import { t, num } from "../i18n";
import { h, mount } from "../ui/dom";
import { icon } from "../ui/icons";
import { btn, busy, callout, card, modal, pageHeader, pill, toast } from "../ui/components";
import { go, registerPage, type PageCtx } from "../router";
import { IS_ANDROID } from "../platform";
import { api, errText, pickFiles, pickFolders, type LookupView } from "../api";
import { formatBytes, timeAgo, baseName } from "../format";
import { lookupResults } from "../threat";
import { loadConfig, refreshOverview, scan, store } from "../store";
import { exportScanReport, exportSmartReport } from "../report";
import { smart } from "../smartscan";

function lookupCard(initial?: string): HTMLElement {
  const input = h("input", { type: "text", class: "mono", placeholder: t("lookup.placeholder"), "aria-label": t("lookup.placeholder"), value: initial ?? "" });
  const out = h("div", { class: "lookup-out" });
  const run = async (b: HTMLButtonElement | null) => {
    const v = input.value.trim();
    if (!v) { input.focus(); return; }
    mount(out, h("p", { class: "muted" }, t("lookup.running")));
    await busy(b, async () => {
      try {
        const r: LookupView = await api.lookup(v);
        mount(out, h("div", { class: "small muted mono" }, "SHA-256 ", r.sha256), lookupResults(r));
      } catch (e) { mount(out, callout("bad", errText(e))); }
    });
  };
  const go1 = btn(t("lookup.go"), (e) => run(e.currentTarget as HTMLButtonElement), { variant: "primary" });
  input.addEventListener("keydown", (e) => { if (e.key === "Enter") run(go1); });
  const configured = store.overview?.online_configured;
  return card(t("lookup.title"), h("div", { class: "stack-sm" },
    configured === false ? callout("warn", t("tools.lookupNoKeys"), "key", btn(t("nav.settings"), () => go("settings", "online"), { variant: "ghost" })) : null,
    h("div", { class: "input-row" }, input,
      btn(t("lookup.pick"), async () => { const f = await pickFiles(t("lookup.pick")); if (f[0]) { input.value = f[0]; run(go1); } }, {}),
      go1),
    out), { subtitle: t("lookup.subtitle") });
}

function shredCard(): HTMLElement {
  let files: string[] = [];
  const folders = new Set<string>();
  const list = h("div");
  const shredBtn = btn(t("shred.go"), () => confirmShred(), { variant: "danger", disabled: true });
  const draw = () => {
    shredBtn.disabled = !files.length;
    mount(list, files.length
      ? h("ul", { class: "path-list list" }, files.map((f, i) => h("li", null, icon(folders.has(f) ? "folder" : "fileX", 24), h("span", { class: "mono pl-val", title: f }, f),
        btn(t("common.remove"), () => { files.splice(i, 1); draw(); }, { iconOnly: true, icon: "x", variant: "ghost" }))))
      : h("p", { class: "muted small" }, t("shred.none")));
  };
  const confirmShred = () => {
    const ack = h("input", { type: "checkbox", id: "shredAck" });
    const go2 = btn(t("shred.confirm", { count: files.length }), async (e) => {
      await busy(e.currentTarget as HTMLButtonElement, async () => {
        const r = await api.shred(files);
        m.close();
        files = [];
        draw();
        modal({
          title: t("shred.doneTitle"), icon: r.failed.length ? "alert" : "checkCircle", tone: r.failed.length ? "warn" : "ok",
          body: h("div", { class: "stack-sm" },
            h("p", null, t("shred.done", { count: r.files, size: formatBytes(r.bytes) })),
            r.failed.length ? [h("p", { class: "txt-warn" }, t("shred.failed", { count: r.failed.length })), h("ul", { class: "plain-list" }, r.failed.map((f) => h("li", { class: "mono small" }, f)))] : null),
        });
      });
    }, { variant: "danger", disabled: true });
    ack.addEventListener("change", () => { go2.disabled = !ack.checked; });
    const m = modal({
      title: t("shred.warnTitle"), icon: "alert", tone: "danger",
      body: h("div", { class: "stack-sm" },
        h("p", null, t("shred.warnBody", { count: files.length })),
        files.some((f) => folders.has(f)) ? callout("bad", t("shred.folderWarn"), "folder") : null,
        h("ul", { class: "plain-list scroll-y" }, files.slice(0, 30).map((f) => h("li", { class: "mono small" }, baseName(f)))),
        callout("info", t("shred.ssdNote"), "hardDrive"),
        h("label", { class: "check-label", for: "shredAck" }, ack, t("shred.ack"))),
      actions: [go2],
    });
  };
  draw();
  return card(t("shred.title"), h("div", { class: "stack-sm" },
    list,
    h("div", { class: "row wrap" },
      btn(t("shred.pick"), async () => {
        const picked = await pickFiles(t("shred.pick"));
        for (const p of picked) if (!files.includes(p)) files.push(p);
        draw();
      }, {}),
      btn(t("shred.pickFolder"), async () => {
        const picked = await pickFolders(t("shred.pickFolder"));
        for (const p of picked) { folders.add(p); if (!files.includes(p)) files.push(p); }
        draw();
      }, {}),
      shredBtn)), { subtitle: t("shred.desc") });
}

function dbCard(): HTMLElement {
  const o = store.overview;
  const hasKey = !!store.config?.abusech_auth_key;
  const status = h("div", { class: "db-status" });
  const draw = () => {
    const ov = store.overview;
    mount(status,
      h("div", { class: "db-stat" }, h("b", null, num(ov?.hashes ?? 0)), h("small", null, t("dash.signatures"))),
      h("div", { class: "db-stat" }, h("b", null, num(ov?.rules ?? 0)), h("small", null, t("dash.rules"))),
      h("div", { class: "db-stat" }, h("b", null, ov?.hashdb_updated ? timeAgo(ov.hashdb_updated) : "—"), h("small", null, t("tools.lastUpdate"))));
  };
  draw();
  return card(t("tools.db"), h("div", { class: "stack-sm" },
    status,
    !hasKey ? callout("info", t("tools.dbNeedsKey"), "key", btn(t("nav.settings"), () => go("settings", "online"), { variant: "ghost" })) : null,
    h("div", { class: "row wrap" },
      btn(t("settings.updateHashes"), async (e) => {
        await busy(e.currentTarget as HTMLButtonElement, async () => { toast(await api.updateDb(), "success"); await refreshOverview(); draw(); });
      }, { variant: "tonal", disabled: !hasKey, title: hasKey ? undefined : t("tools.dbNeedsKey") }),
      btn(t("settings.importHashes"), async (e) => {
        const f = await pickFiles(t("settings.importHashes"), [{ name: t("settings.hashListFilter"), extensions: ["txt", "csv", "tsv", "json", "jsonl", "hashes"] }]);
        if (!f[0]) return;
        await busy(e.currentTarget as HTMLButtonElement, async () => { toast(await api.importHashes(f[0]), "success"); await refreshOverview(); draw(); });
      }, {})),
    IS_ANDROID ? null : h("p", { class: "small muted" }, t("tools.yaraNote", { dir: o ? `${o.data_dir}/rules` : "rules" }))), { subtitle: t("tools.dbDesc") });
}

function reportCard(): HTMLElement {
  const hasSmart = !!smart.finishedAt;
  const lastScan = scan.summary ?? store.overview?.last_scan ?? null;
  return card(t("report.title"), h("div", { class: "stack-sm" },
    h("div", { class: "report-opts" },
      h("div", { class: "report-opt" }, icon("listChecks", 24), h("div", { class: "item-text" }, h("b", null, t("report.smartTitle")),
        h("div", { class: "small muted" }, hasSmart ? t("report.smartReady", { count: smart.issues.length }) : t("report.noSmart"))),
        hasSmart ? btn(t("report.export"), (e) => busy(e.currentTarget as HTMLButtonElement, exportSmartReport), { variant: "tonal" })
          : btn(t("dash.smartScan"), () => go("smart", "start"), { variant: "tonal" })),
      h("div", { class: "report-opt" }, icon("scan", 24), h("div", { class: "item-text" }, h("b", null, t("report.scanTitle")),
        h("div", { class: "small muted" }, lastScan ? t("report.scanReady", { files: num(lastScan.files_scanned), threats: lastScan.threats.length }) : t("dash.neverScanned"))),
        lastScan ? btn(t("report.export"), (e) => busy(e.currentTarget as HTMLButtonElement, () => exportScanReport(lastScan)), { variant: "tonal" }) : null)),
    h("p", { class: "small muted" }, t("report.privacy"))), { subtitle: t("report.desc") });
}

async function render(ctx: PageCtx) {
  await Promise.all([store.overview ? null : refreshOverview(), loadConfig().catch(() => null)]);
  if (!ctx.alive()) return;
  const initial = ctx.arg && ctx.arg !== "db" ? ctx.arg : undefined;
  mount(ctx.root,
    pageHeader(t("tools.title"), t("tools.subtitle")),
    h("div", { class: "stack" }, lookupCard(initial), shredCard(), dbCard(), reportCard()),
    h("p", { class: "small muted center" }, pill(t("tools.offline"), "good", "lock")));
  if (ctx.arg === "db") ctx.root.querySelectorAll(".card")[2]?.scrollIntoView({ block: "center" });
}

registerPage("tools", render);
