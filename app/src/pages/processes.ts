import { t, num } from "../i18n";
import { h, mount } from "../ui/dom";
import { icon } from "../ui/icons";
import { btn, busy, callout, confirmDialog, empty, pageHeader, pill, searchBox, signBadge, skeleton, toast, toggle, verdictBadge } from "../ui/components";
import { registerPage, type PageCtx } from "../router";
import { api, errText, type ProcessInfo } from "../api";
import { formatBytes, timeAgo } from "../format";
import { openThreat, scoreBreakdown } from "../threat";
import { smart } from "../smartscan";

type SortKey = "name" | "pid" | "user" | "cpu" | "memory" | "connections" | "score";
const VERDICT_RANK = { malicious: 2, suspicious: 1, clean: 0 } as const;

const state = { q: "", suspiciousOnly: false, auto: false, sort: "score" as SortKey, desc: true, expanded: new Set<number>() };

export async function confirmProcessAction(p: { pid: number; name: string }, action: "suspend" | "kill" | "resume"): Promise<boolean> {
  if (action !== "resume") {
    const ok = await confirmDialog({
      title: t(action === "kill" ? "proc.killTitle" : "proc.suspendTitle", { name: p.name }),
      body: h("p", null, t(action === "kill" ? "proc.killBody" : "proc.suspendBody")),
      confirm: t(action === "kill" ? "proc.kill" : "proc.suspend"),
      tone: action === "kill" ? "danger" : "warn",
      icon: action === "kill" ? "octagonX" : "pause",
    });
    if (!ok) return false;
  }
  await api.processAction(p.pid, p.name, action);
  toast(t(action === "kill" ? "proc.killed" : action === "suspend" ? "proc.suspended" : "proc.resumed"), "success");
  return true;
}

function sortVal(p: ProcessInfo, k: SortKey): number | string {
  switch (k) {
    case "name": return p.name.toLowerCase();
    case "pid": return p.pid;
    case "user": return (p.user ?? "").toLowerCase();
    case "cpu": return p.cpu;
    case "memory": return p.memory_bytes;
    case "connections": return p.connections;
    case "score": return VERDICT_RANK[p.verdict] * 1000 + p.score;
  }
}

async function render(ctx: PageCtx) {
  let list: ProcessInfo[] = [];
  let error: string | null = null;
  let loading = true;
  const highlight = ctx.arg ? Number(ctx.arg) : null;
  if (highlight) state.expanded.add(highlight);

  const tableWrap = h("div", { class: "table-wrap" });
  const countEl = h("span", { class: "muted small" });
  const summaryEl = h("div");

  const load = async () => {
    try {
      list = await api.processes();
      smart.data.processes = list;
      error = null;
    } catch (e) { error = errText(e); }
    loading = false;
    if (ctx.alive()) draw();
  };

  const header = (label: string, key: SortKey, cls = "") => {
    const active = state.sort === key;
    return h("th", { class: `sortable ${cls} ${active ? "active" : ""}`, "aria-sort": active ? (state.desc ? "descending" : "ascending") : "none" },
      h("button", { class: "th-btn", on: { click: () => { if (state.sort === key) state.desc = !state.desc; else { state.sort = key; state.desc = key !== "name" && key !== "user"; } draw(); } } },
        label, active ? icon(state.desc ? "chevronDown" : "chevronRight", 18, state.desc ? "" : "rot-up") : null));
  };

  const row = (p: ProcessInfo): HTMLElement[] => {
    const open = state.expanded.has(p.pid);
    const tone = p.verdict === "malicious" ? "row-bad" : p.verdict === "suspicious" ? "row-warn" : "";
    const tr = h("tr", { class: `proc-row ${tone} ${open ? "open" : ""} ${highlight === p.pid ? "row-hl" : ""}`, tabindex: "0", "aria-expanded": String(open),
      on: {
        click: () => { if (open) state.expanded.delete(p.pid); else state.expanded.add(p.pid); draw(); },
        keydown: (e: Event) => { const k = (e as KeyboardEvent).key; if (k === "Enter" || k === " ") { e.preventDefault(); (e.currentTarget as HTMLElement).click(); } },
      } },
      h("td", null, h("div", { class: "cell-main" }, icon(open ? "chevronDown" : "chevronRight", 20, "muted"), h("b", { class: "ellipsis", title: p.name }, p.name), p.suspended ? pill(t("proc.suspendedBadge"), "warn", "pause") : null)),
      h("td", { class: "mono num" }, String(p.pid)),
      h("td", { class: "ellipsis" }, p.user ?? "—"),
      h("td", { class: "num" }, h("div", { class: "cpu-cell" }, h("span", { class: "bar-mini" }, h("i", { style: `width:${Math.min(100, p.cpu).toFixed(0)}%` })), `${p.cpu.toFixed(1)}%`)),
      h("td", { class: "num" }, formatBytes(p.memory_bytes)),
      h("td", { class: "num" }, p.connections ? String(p.connections) : "—"),
      h("td", null, signBadge(p.signature)),
      h("td", null, verdictBadge(p.verdict)));
    if (!open) return [tr];
    const actions = h("div", { class: "row wrap" },
      btn(t("proc.scan"), async (e) => {
        await busy(e.currentTarget as HTMLButtonElement, async () => {
          const r = await api.scanProcess(p.pid);
          if (r) openThreat(r); else toast(t("proc.scanNone"), "info");
        });
      }, { variant: "tonal" }),
      p.suspended
        ? btn(t("proc.resume"), async (e) => { await busy(e.currentTarget as HTMLButtonElement, async () => { if (await confirmProcessAction(p, "resume")) await load(); }); }, { variant: "tonal" })
        : btn(t("proc.suspend"), async (e) => { await busy(e.currentTarget as HTMLButtonElement, async () => { if (await confirmProcessAction(p, "suspend")) await load(); }); }, { variant: "tonal" }),
      btn(t("proc.kill"), async (e) => { await busy(e.currentTarget as HTMLButtonElement, async () => { if (await confirmProcessAction(p, "kill")) await load(); }); }, { variant: "danger" }),
      p.exe ? btn(t("threat.reveal"), () => api.reveal(p.exe!).catch((e) => toast(errText(e), "error")), { variant: "ghost" }) : null);
    const detail = h("tr", { class: "proc-detail" }, h("td", { colspan: "8" },
      h("div", { class: "proc-detail-grid" },
        h("div", null,
          h("dl", { class: "kv" },
            h("dt", null, t("proc.exe")), h("dd", { class: "mono" }, p.exe ?? "—"),
            h("dt", null, t("proc.cmdline")), h("dd", { class: "mono small" }, p.cmdline || "—"),
            h("dt", null, t("proc.parent")), h("dd", { class: "mono" }, p.ppid != null ? String(p.ppid) : "—"),
            h("dt", null, t("proc.started")), h("dd", null, p.started_at ? timeAgo(p.started_at) : "—"),
            h("dt", null, t("threat.signatureLabel")), h("dd", null, signBadge(p.signature), p.signature?.signer ? ` ${p.signature.signer}` : "")),
          actions),
        h("div", null,
          h("h4", null, t("threat.why")),
          p.findings.length ? scoreBreakdown(p.findings) : h("p", { class: "muted small" }, t("proc.noFindings"))))));
    return [tr, detail];
  };

  const draw = () => {
    if (loading) { mount(tableWrap, skeleton(8)); return; }
    if (error) { mount(tableWrap, callout("bad", error)); return; }
    const q = state.q.toLowerCase();
    let shown = list.filter((p) => (!state.suspiciousOnly || p.verdict !== "clean")
      && (!q || `${p.name} ${p.pid} ${p.user ?? ""} ${p.exe ?? ""}`.toLowerCase().includes(q)));
    shown = shown.sort((a, b) => {
      const x = sortVal(a, state.sort), y = sortVal(b, state.sort);
      const c = x < y ? -1 : x > y ? 1 : 0;
      return state.desc ? -c : c;
    });
    const flagged = list.filter((p) => p.verdict !== "clean").length;
    countEl.textContent = t("proc.count", { shown: num(shown.length), total: num(list.length) });
    mount(summaryEl, flagged
      ? callout("warn", t("proc.flagged", { count: flagged }), "alert")
      : callout("good", t("proc.allClean"), "checkCircle"));
    mount(tableWrap, shown.length
      ? h("table", { class: "table proc-table" },
        h("thead", null, h("tr", null,
          header(t("proc.name"), "name"), header("PID", "pid", "num"), header(t("proc.user"), "user"), header("CPU", "cpu", "num"),
          header(t("proc.memory"), "memory", "num"), header(t("proc.conns"), "connections", "num"),
          h("th", null, t("proc.signature")), header(t("proc.verdict"), "score"))),
        h("tbody", null, shown.flatMap(row)))
      : empty(t("proc.none"), "cpu"));
  };

  let timer: number | undefined;
  const setAuto = (v: boolean) => {
    state.auto = v;
    if (timer) clearInterval(timer);
    timer = v ? window.setInterval(() => { if (ctx.alive()) void load(); }, 5000) : undefined;
  };
  ctx.onDispose(() => { if (timer) clearInterval(timer); });

  mount(ctx.root,
    pageHeader(t("proc.title"), t("proc.subtitle"), btn(t("common.refresh"), (e) => busy(e.currentTarget as HTMLButtonElement, load), { icon: "refresh" })),
    summaryEl,
    h("div", { class: "toolbar" },
      searchBox(t("proc.search"), (v) => { state.q = v; draw(); }, state.q),
      toggle(state.suspiciousOnly, (v) => { state.suspiciousOnly = v; draw(); }, t("proc.suspiciousOnly"), { showLabel: true }),
      toggle(state.auto, (v) => setAuto(v), t("proc.autoRefresh"), { showLabel: true }),
      h("span", { class: "spacer" }), countEl),
    h("div", { class: "card table-card" }, h("div", { class: "card-body" }, tableWrap)));
  draw();
  setAuto(state.auto);
  await load();
  if (highlight) document.querySelector(".row-hl")?.scrollIntoView({ block: "center" });
}

registerPage("processes", render);
