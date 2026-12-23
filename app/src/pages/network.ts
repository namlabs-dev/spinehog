import { t, num } from "../i18n";
import { h, mount } from "../ui/dom";
import { btn, busy, callout, card, chips, empty, pageHeader, pill, searchBox, skeleton, tableEl, toast } from "../ui/components";
import { go, registerPage, type PageCtx } from "../router";
import { api, errText, type NetworkReport, type Connection } from "../api";
import { formatDate, timeAgo } from "../format";
import { loadConfig, store } from "../store";
import { smart } from "../smartscan";

type ConnFilter = "all" | "flagged" | "unsigned" | "established";

function connRows(list: Connection[]): HTMLElement[] {
  return list.map((c) => h("tr", { class: c.blocklisted ? "row-bad" : c.process_signed === false ? "row-warn" : "" },
    h("td", null, h("div", { class: "cell-main" },
      h("b", null, c.process),
      c.blocklisted ? pill(t("net.c2"), "bad", "siren") : null,
      c.process_signed === false ? pill(t("net.unsigned"), "warn") : null),
      c.exe ? h("div", { class: "mono small muted ellipsis", title: c.exe }, c.exe) : null),
    h("td", { class: "mono" }, String(c.pid)),
    h("td", null, c.protocol.toUpperCase()),
    h("td", { class: "mono small" }, c.remote || "—"),
    h("td", null, h("span", { class: `state st-${c.state.toLowerCase()}` }, c.state || "—")),
    h("td", null, btn(t("common.review"), () => go("processes", String(c.pid)), { variant: "ghost", iconOnly: true, icon: "arrowRight" }))));
}

function view(ctx: PageCtx, n: NetworkReport, refresh: () => void): HTMLElement[] {
  const wifi = n.wifi;
  const flagged = n.findings.filter((f) => f.score > 0);
  let filter: ConnFilter = n.connections.some((c) => c.blocklisted) ? "flagged" : "all";
  let q = "";
  const connBody = h("div");
  const drawConns = () => {
    const list = n.connections.filter((c) =>
      (filter === "all" || (filter === "flagged" && c.blocklisted) || (filter === "unsigned" && c.process_signed === false) || (filter === "established" && c.state.toUpperCase() === "ESTABLISHED"))
      && (!q || `${c.process} ${c.remote} ${c.pid} ${c.exe ?? ""}`.toLowerCase().includes(q)));
    mount(connBody, list.length
      ? tableEl([t("net.process"), { label: "PID", width: "70px" }, { label: t("net.proto"), width: "64px" }, t("net.remote"), { label: t("net.state"), width: "120px" }, { label: "", width: "48px" }], connRows(list), "conn-table")
      : empty(t("net.noConnections"), "network"));
  };
  drawConns();

  const blocklistBtn = btn(t("net.updateBlocklist"), (e) => busy(e.currentTarget as HTMLButtonElement, async () => { toast(await api.updateIpBlocklist(), "success"); refresh(); }), { variant: "tonal" });

  return [
    flagged.length ? h("div", { class: "stack-sm" }, flagged.map((f) => callout(f.score >= 80 ? "bad" : "warn", h("div", null, h("b", null, f.name), " — ", f.description)))) : callout(n.blocklist_weak ? "info" : "good", t(n.blocklist_weak ? "net.noFindingsWeak" : "net.noFindings")),
    h("div", { class: "net-grid" },
      card(t("net.wifi"), wifi ? h("div", { class: "net-card" },
        h("div", { class: "big-val" }, wifi.ssid ?? t("net.hiddenSsid")),
        h("div", { class: "row wrap" }, pill(wifi.security || "—", wifi.secure ? "good" : "bad", wifi.secure ? "lock" : "alert"), wifi.channel ? pill(t("net.channel", { ch: wifi.channel }), "none") : null),
        h("div", { class: "small muted" }, wifi.secure ? t("net.wifiSecure") : t("net.wifiInsecure")))
        : h("div", { class: "muted" }, t("net.noWifi")), {}),
      card(t("net.dns"), n.dns.length ? h("ul", { class: "plain-list dns" }, n.dns.map((d) => h("li", null,
        h("span", { class: "mono" }, d.address),
        d.provider ? pill(d.provider, "info") : d.private ? pill(t("net.router"), "none") : pill(t("net.unknownProvider"), "warn"))))
        : h("div", { class: "muted" }, "—"), { subtitle: t("net.dnsSub") }),
      card(t("net.gateway"), h("div", { class: "net-card" },
        h("div", { class: "big-val mono" }, n.gateway ?? "—"),
        n.public_note ? h("div", { class: "small muted" }, n.public_note) : null,
        h("div", { class: "small" }, t("net.blocklist", { count: n.blocklist_size }), " · ", n.blocklist_updated ? t("net.updated", { when: timeAgo(n.blocklist_updated) }) : t("settings.neverUpdated")),
        n.blocklist_weak ? callout("warn", t("net.blocklistWeak"), "alert", store.config?.abusech_auth_key ? undefined : btn(t("defs.addKey"), () => go("settings", "online"), { variant: "ghost" })) : null,
        blocklistBtn))),
    card(t("net.listeners"), n.listeners.length ? tableEl([t("net.process"), { label: "PID", width: "70px" }, { label: t("net.proto"), width: "64px" }, t("net.address"), { label: t("net.port"), width: "80px" }, { label: t("net.exposure"), width: "150px" }],
      [...n.listeners].sort((a, b) => Number(b.exposed) - Number(a.exposed)).map((l) => h("tr", { class: l.exposed ? "row-warn" : "" },
        h("td", null, h("b", null, l.process)), h("td", { class: "mono" }, String(l.pid)), h("td", null, l.protocol.toUpperCase()),
        h("td", { class: "mono small" }, l.address), h("td", { class: "mono" }, String(l.port)),
        h("td", null, l.exposed ? pill(t("net.exposed"), "warn", "globe") : pill(t("net.localOnly"), "good", "lock")))))
      : empty(t("net.noListeners"), "lock"), { subtitle: t("net.listenersSub"), class: "table-card" }),
    card(t("net.connections"), h("div", null,
      h("div", { class: "toolbar" },
        chips<ConnFilter>([
          { value: "all", label: t("common.all"), count: n.connections.length },
          { value: "flagged", label: t("net.flagged"), count: n.connections.filter((c) => c.blocklisted).length },
          { value: "unsigned", label: t("net.unsignedFilter"), count: n.connections.filter((c) => c.process_signed === false).length },
          { value: "established", label: t("net.established"), count: n.connections.filter((c) => c.state.toUpperCase() === "ESTABLISHED").length },
        ], filter, (v) => { filter = v; drawConns(); }),
        searchBox(t("net.search"), (v) => { q = v; drawConns(); })),
      connBody), { class: "table-card" }),
    card(t("net.lan"), n.lan_devices.length ? tableEl([t("net.ip"), t("net.mac"), t("net.iface"), ""],
      n.lan_devices.map((d) => h("tr", null, h("td", { class: "mono" }, d.ip), h("td", { class: "mono small" }, d.mac), h("td", null, d.interface), h("td", null, d.is_gateway ? pill(t("net.router"), "info", "router") : null))))
      : empty(t("net.noLan"), "users"), { subtitle: t("net.lanSub"), class: "table-card" }),
    h("p", { class: "small muted center" }, t("net.checkedAt", { when: formatDate(n.checked_at) }), " · ", num(n.connections.length), " ", t("net.connections").toLowerCase()),
  ];
}

async function render(ctx: PageCtx) {
  const reload = btn(t("common.refresh"), () => render(ctx), { icon: "refresh" });
  const head = pageHeader(t("net.title"), t("net.subtitle"), reload);
  mount(ctx.root, head, h("div", { class: "card" }, skeleton(6)));
  try {
    const [n] = await Promise.all([api.network(), loadConfig().catch(() => null)]);
    smart.data.network = n;
    if (!ctx.alive()) return;
    mount(ctx.root, head, ...view(ctx, n, () => render(ctx)));
  } catch (e) {
    if (ctx.alive()) mount(ctx.root, head, callout("bad", errText(e)));
  }
}

registerPage("network", render);
