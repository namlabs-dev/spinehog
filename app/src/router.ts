import type { MessageKey } from "./i18n";
import type { IconName } from "./ui/icons";
import { IS_ANDROID } from "./platform";

export type PageId =
  | "dashboard" | "smart" | "scans" | "protection" | "health" | "network" | "processes" | "privacy" | "startup"
  | "tools" | "quarantine" | "history" | "settings";

export interface PageCtx {
  root: HTMLElement;
  arg?: string;
  /** false once the user navigated away (stop async work / timers). */
  alive: () => boolean;
  onDispose: (fn: () => void) => void;
  /** Re-render the same page with the same argument. */
  rerender: () => void;
}
export type PageFn = (ctx: PageCtx) => unknown;

export interface NavItem { id: PageId; label: MessageKey; icon: IconName }
export interface NavGroup { label: MessageKey | null; items: NavItem[]; collapsible?: boolean; foot?: boolean }
/** Smart Scan lives inside the scan center: its page highlights "Scans" in the sidebar. */
export const NAV_ALIAS: Partial<Record<PageId, PageId>> = { smart: "scans" };
/** Phone: five destinations in the bottom bar; the other pages open from one of them. */
const PHONE_NAV: NavGroup[] = [
  { label: null, items: [
    { id: "dashboard", label: "nav.dashboard", icon: "dashboard" },
    { id: "scans", label: "nav.scans", icon: "scan" },
    { id: "quarantine", label: "nav.quarantine", icon: "archive" },
    { id: "tools", label: "nav.tools", icon: "wrench" },
    { id: "settings", label: "nav.settings", icon: "settings" },
  ] },
];
const PHONE_PAGES = new Set<PageId>(["smart", "health", "history", ...PHONE_NAV[0].items.map((i) => i.id)]);
const DESKTOP_NAV: NavGroup[] = [
  { label: null, items: [
    { id: "dashboard", label: "nav.dashboard", icon: "dashboard" },
  ] },
  { label: "nav.group.protect", items: [
    { id: "scans", label: "nav.scans", icon: "scan" },
    { id: "protection", label: "nav.protection", icon: "shield" },
    { id: "quarantine", label: "nav.quarantine", icon: "archive" },
  ] },
  { label: "nav.group.inspect", collapsible: true, items: [
    { id: "health", label: "nav.health", icon: "gauge" },
    { id: "network", label: "nav.network", icon: "globe" },
    { id: "processes", label: "nav.processes", icon: "cpu" },
    { id: "privacy", label: "nav.privacy", icon: "eye" },
    { id: "startup", label: "nav.startup", icon: "rocket" },
  ] },
  { label: null, foot: true, items: [
    { id: "tools", label: "nav.tools", icon: "wrench" },
    { id: "history", label: "nav.history", icon: "history" },
    { id: "settings", label: "nav.settings", icon: "settings" },
  ] },
];

export const NAV_GROUPS = IS_ANDROID ? PHONE_NAV : DESKTOP_NAV;
const isTop = (id: PageId) => PHONE_NAV[0].items.some((i) => i.id === id);
/** Phone: the bottom bar page that the current page was opened from. */
let lastTop: PageId = "dashboard";
export const navParent = (id: PageId): PageId => (IS_ANDROID ? lastTop : NAV_ALIAS[id] ?? id);
export const canGoBack = () => IS_ANDROID && !!current && !isTop(current.id);
/** Phone: one step up. False when the user is already on the first page. */
export function goBack(): boolean {
  if (canGoBack()) go(lastTop);
  else if (current && current.id !== "dashboard") go("dashboard");
  else return false;
  return true;
}

const pages = new Map<PageId, PageFn>();
export function registerPage(id: PageId, fn: PageFn) { pages.set(id, fn); }

let current: { id: PageId; arg?: string; disposers: (() => void)[]; token: number } | null = null;
let token = 0;
let mainEl: HTMLElement;
const navListeners: ((id: PageId) => void)[] = [];

export function initRouter(main: HTMLElement) { mainEl = main; }
export function onNavigate(fn: (id: PageId) => void) { navListeners.push(fn); }
export function currentPage(): PageId | null { return current?.id ?? null; }

export function go(id: PageId, arg?: string) {
  if (IS_ANDROID && !PHONE_PAGES.has(id)) id = "dashboard";
  if (isTop(id)) lastTop = id;
  current?.disposers.forEach((d) => { try { d(); } catch { /* ignore */ } });
  document.querySelector(".drawer-wrap")?.remove();
  const my = ++token;
  current = { id, arg, disposers: [], token: my };
  const root = document.createElement("div");
  root.className = `page page-${id}`;
  mainEl.replaceChildren(root);
  mainEl.scrollTop = 0;
  navListeners.forEach((fn) => fn(id));
  const ctx: PageCtx = {
    root,
    arg,
    alive: () => current?.token === my,
    onDispose: (fn) => { if (current?.token === my) current.disposers.push(fn); else fn(); },
    rerender: () => { if (current?.token === my) go(id, keepArg(arg)); },
  };
  Promise.resolve(pages.get(id)?.(ctx)).catch((e) => console.error(e));
}

/** Arguments that trigger an action (start a scan…) must not be replayed on re-render. */
const ACTION_ARGS = new Set(["start", "quick", "full"]);
const keepArg = (arg?: string) => (arg && ACTION_ARGS.has(arg) ? undefined : arg);

/** Re-render the current page (e.g. after a language change). */
export function refreshCurrent() {
  if (current) go(current.id, keepArg(current.arg));
}
