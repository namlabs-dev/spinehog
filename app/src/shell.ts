/** App chrome: sidebar navigation, status footer, theme handling, drag & drop overlay. */
import { api } from "./api";
import { t, num, resolveLang, setLang, translateDom } from "./i18n";
import { h, mount } from "./ui/dom";
import { icon } from "./ui/icons";
import { logo } from "./ui/hedgehog";
import { IS_ANDROID } from "./platform";
import { NAV_GROUPS, canGoBack, go, goBack, navParent, onNavigate, refreshCurrent, type PageId } from "./router";
import { emit, on, scan, store } from "./store";
import { smart } from "./smartscan";

// ---------- Theme ----------
const media = window.matchMedia("(prefers-color-scheme: dark)");
let themePref = localStorage.getItem("spinehog.theme") ?? "system";

export function applyTheme(pref?: string) {
  if (pref !== undefined) themePref = pref || "system";
  localStorage.setItem("spinehog.theme", themePref);
  const resolved = themePref === "dark" || themePref === "light" ? themePref : media.matches ? "dark" : "light";
  document.documentElement.dataset.theme = resolved;
  if (IS_ANDROID) api.darkTheme(resolved === "dark").catch(() => { /* only the colour of the system icons */ });
}
media.addEventListener("change", () => applyTheme());

// ---------- Sidebar ----------
const navButtons = new Map<PageId, HTMLButtonElement>();
const badges = new Map<PageId, HTMLElement>();
let footer: HTMLElement;
let scanFab: HTMLButtonElement;
let versionEl: HTMLElement;
let taglineEl: HTMLElement;

export function buildShell(app: HTMLElement): HTMLElement {
  const nav = h("nav", { class: "nav", "aria-label": "Spinehog" });
  for (const g of NAV_GROUPS) {
    const group = h("div", { class: ["nav-group", g.foot && "nav-foot"] });
    if (g.label && g.collapsible) {
      const key = `spinehog.nav.${g.label}`;
      const ids = g.items.map((i) => i.id);
      const head = h("button", { type: "button", class: "nav-label nav-toggle", "aria-expanded": "true" },
        h("span", { dataset: { i18n: g.label } }, t(g.label)), icon("chevronDown", 20, "nav-chev"));
      const setOpen = (open: boolean, remember: boolean) => {
        group.classList.toggle("collapsed", !open);
        head.setAttribute("aria-expanded", String(open));
        if (remember) localStorage.setItem(key, open ? "1" : "0");
      };
      head.addEventListener("click", () => setOpen(group.classList.contains("collapsed"), true));
      setOpen(localStorage.getItem(key) !== "0", false);
      // Never hide the page the user is on.
      onNavigate((id) => { if (ids.includes(id)) setOpen(true, false); });
      group.appendChild(head);
    } else if (g.label) {
      group.appendChild(h("div", { class: "nav-label", dataset: { i18n: g.label } }, t(g.label)));
    }
    const list = h("div", { class: "nav-items" });
    for (const it of g.items) {
      const badge = h("span", { class: "nav-badge hidden" });
      const b = h("button", { type: "button", class: "nav-item", dataset: { page: it.id }, title: t(it.label) },
        h("span", { class: "nav-ico" }, icon(it.icon, 24, "ico-line"), icon(it.icon, 24, "ico-fill", true)), h("span", { class: "nav-text", dataset: { i18n: it.label } }, t(it.label)), badge);
      b.addEventListener("click", () => go(it.id));
      navButtons.set(it.id, b);
      badges.set(it.id, badge);
      list.appendChild(b);
    }
    group.appendChild(list);
    nav.appendChild(group);
  }
  scanFab = h("button", { type: "button", class: "fab", on: { click: () => (scan.running || smart.running ? go(smart.running ? "smart" : "scans") : go("scans", "quick")) } });
  footer = h("div", { class: "side-status" });
  versionEl = h("div", { class: "side-ver" });
  taglineEl = h("small", { class: "brand-tag" }, t("app.tagline"));
  const back = h("button", { type: "button", class: "btn btn-icon btn-ghost phone-back", "aria-label": t("phone.back"), on: { click: () => goBack() } }, icon("arrowBack", 24));
  const main = h("main", { id: "main", tabindex: "-1" });
  mount(app,
    h("aside", { class: "sidebar" },
      h("div", { class: "brand" }, logo(32), h("div", { class: "brand-text" }, h("b", null, "Spinehog"), taglineEl)),
      scanFab,
      nav,
      h("div", { class: "side-foot" }, footer, versionEl)),
    IS_ANDROID ? back : null,
    main,
    h("div", { class: "drop-overlay", id: "dropOverlay", "aria-hidden": "true" },
      h("div", { class: "drop-box" }, icon("fileSearch", 48), h("b", null, t("drop.title")), h("span", null, t("drop.sub")))));
  onNavigate((page) => {
    const id = navParent(page);
    app.classList.toggle("has-back", canGoBack());
    back.setAttribute("aria-label", t("phone.back"));
    navButtons.forEach((b, k) => { b.classList.toggle("active", k === id); if (k === id) b.setAttribute("aria-current", "page"); else b.removeAttribute("aria-current"); });
  });
  on("scan", renderStatus);
  on("smart", renderStatus);
  on("overview", renderStatus);
  on("quarantine", renderStatus);
  // On a phone the strip behind the status bar has the colour of the page's hero until that is scrolled away.
  main.addEventListener("scroll", () => {
    const top = main.querySelector(".hero")?.getBoundingClientRect();
    app.classList.toggle("past-hero", !!top && top.bottom < 96);
  }, { passive: true });
  return main;
}

/** Re-applies translated labels in the chrome after a language change. */
export function relabelShell() {
  navButtons.forEach((b) => { const s = b.querySelector<HTMLElement>(".nav-text"); if (s?.dataset.i18n) b.title = s.textContent ?? ""; });
  taglineEl.textContent = t("app.tagline");
  mount(document.querySelector(".drop-box")!, icon("fileSearch", 48), h("b", null, t("drop.title")), h("span", null, t("drop.sub")));
  renderStatus();
}

function setBadge(id: PageId, text: string | null, tone = "") {
  const b = badges.get(id);
  if (!b) return;
  b.className = `nav-badge ${tone}${text === null ? " hidden" : ""}`;
  b.textContent = text ?? "";
}

function renderStatus() {
  const a = store.overview?.protection;
  const running = !!a?.running;
  setBadge("quarantine", store.quarantine.length ? num(store.quarantine.length) : null);
  setBadge("scans", scan.running || smart.running ? "" : null, "pulse");
  const busyScan = scan.running || smart.running;
  const fabLabel = t(busyScan ? "side.scanning" : "scan.quick");
  if (scanFab.title !== fabLabel) {
    scanFab.title = fabLabel;
    mount(scanFab, busyScan ? h("span", { class: "spin" }) : icon("scan", 24), h("span", { class: "fab-text" }, fabLabel));
  }
  const status = `${t("side.realtime")}: ${running ? t("side.checked", { files: num(a!.files_checked) }) : t("side.off")}`;
  mount(footer,
    h("button", { type: "button", class: `status-pill ${running ? "on" : "off"}`, title: status, "aria-label": status, on: { click: () => go("protection") } },
      icon(running ? "shieldCheck" : "shieldOff", 20, "", true),
      h("span", { class: "sp-text" }, h("b", null, t("side.realtime")), h("small", null, running ? t("side.checked", { files: num(a!.files_checked) }) : t("side.off")))));
  versionEl.textContent = store.overview ? t("app.version", { version: store.overview.version }) : "";
}

export async function refreshSidebar() {
  try {
    if (IS_ANDROID) { store.quarantine = await api.listQuarantine(); renderStatus(); return; }
    const [a, q] = await Promise.all([api.protectionStatus(), api.listQuarantine()]);
    if (store.overview) store.overview.protection = a;
    store.quarantine = q;
  } catch { /* backend not ready */ }
  renderStatus();
}

// ---------- Drag & drop ----------
export function showDropOverlay(show: boolean) {
  document.getElementById("dropOverlay")?.classList.toggle("in", show);
}

// ---------- Language ----------
/** Applies a configured language ("" = automatic) to the whole UI and tells the backend. */
export async function applyLanguage(configured: string | null | undefined, rerender = true) {
  const lang = resolveLang(configured);
  setLang(lang);
  translateDom(document.body);
  if (taglineEl) relabelShell();
  try { await api.setLanguage(lang); } catch { /* backend may not be ready */ }
  emit("lang");
  if (rerender) refreshCurrent();
}
