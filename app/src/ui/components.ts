import { h, s, append, type Child } from "./dom";
import { icon, type IconName } from "./icons";
import { hedgehog, type Mood } from "./hedgehog";
import { t, tEnum, num } from "../i18n";
import type { Verdict, Severity, CheckStatus, SignInfo } from "../api";
import { errText } from "../api";
import { signSummary, signTone } from "../format";

// ---------- Buttons ----------
export type BtnVariant = "primary" | "danger" | "ghost" | "default" | "tonal" | "subtle" | "warn";
export interface BtnOpts { variant?: BtnVariant; icon?: IconName; small?: boolean; title?: string; disabled?: boolean; class?: string; iconOnly?: boolean }

export function btn(label: string, onClick: ((ev: MouseEvent) => unknown) | null, o: BtnOpts = {}): HTMLButtonElement {
  const b = h("button", {
    type: "button",
    class: ["btn", o.variant && o.variant !== "default" ? `btn-${o.variant}` : "", o.small ? "btn-sm" : "", o.iconOnly ? "btn-icon" : "", o.class ?? ""],
    title: o.title ?? (o.iconOnly ? label : undefined),
    "aria-label": o.iconOnly ? label : undefined,
    disabled: o.disabled,
  }, o.icon ? icon(o.icon, o.iconOnly ? 20 : 18) : null, o.iconOnly ? null : h("span", null, label));
  if (onClick) b.addEventListener("click", onClick);
  return b;
}

/** Runs an async action with the button in a busy state; errors become a toast. Returns the result or undefined on error. */
export async function busy<T>(b: HTMLButtonElement | null, fn: () => Promise<T>): Promise<T | undefined> {
  if (b) { b.disabled = true; b.classList.add("is-busy"); }
  try {
    return await fn();
  } catch (e) {
    toast(errText(e), "error");
    return undefined;
  } finally {
    if (b) { b.disabled = false; b.classList.remove("is-busy"); }
  }
}

// ---------- Toasts ----------
let toastHost: HTMLElement | null = null;
export function toast(msg: string, kind: "info" | "success" | "error" | "warn" = "info") {
  if (!toastHost) { toastHost = h("div", { class: "toasts", role: "status", "aria-live": "polite" }); document.body.appendChild(toastHost); }
  const el: HTMLElement = h("div", { class: `toast toast-${kind}` }, h("div", { class: "toast-msg" }, msg));
  el.appendChild(h("button", { class: "toast-x", type: "button", "aria-label": t("common.close"), on: { click: () => el.remove() } }, icon("x", 20)));
  toastHost.replaceChildren(el); // Material shows one snackbar at a time
  requestAnimationFrame(() => el.classList.add("in"));
  setTimeout(() => { el.classList.remove("in"); setTimeout(() => el.remove(), 250); }, kind === "error" ? 8000 : 4200);
}

// ---------- Modal / confirm ----------
export interface ModalOpts { title: string; body: Child; icon?: IconName; tone?: "danger" | "warn" | "info" | "ok"; actions?: HTMLButtonElement[]; wide?: boolean; onClose?: () => void }

export function modal(o: ModalOpts): { close: () => void; el: HTMLElement } {
  const prevFocus = document.activeElement as HTMLElement | null;
  const close = () => {
    overlay.classList.remove("in");
    document.removeEventListener("keydown", onKey);
    setTimeout(() => overlay.remove(), 180);
    prevFocus?.focus?.();
    o.onClose?.();
  };
  const onKey = (e: KeyboardEvent) => { if (e.key === "Escape") close(); };
  const dialog = h("div", { class: ["modal", o.wide && "modal-wide"], role: "dialog", "aria-modal": "true", "aria-label": o.title },
    h("div", { class: ["modal-head", o.icon && "has-icon"] },
      o.icon ? icon(o.icon, 24, `modal-ico tone-${o.tone ?? "info"}`) : null,
      h("h2", null, o.title),
      o.actions?.length ? null : h("button", { class: "btn btn-icon btn-ghost modal-x", type: "button", "aria-label": t("common.close"), on: { click: close } }, icon("x", 24)),
    ),
    h("div", { class: "modal-body" }, o.body),
    o.actions?.length ? h("div", { class: "modal-actions" }, o.actions) : null,
  );
  const overlay = h("div", { class: "overlay", on: { mousedown: (e) => { if (e.target === overlay) close(); } } }, dialog);
  document.body.appendChild(overlay);
  document.addEventListener("keydown", onKey);
  requestAnimationFrame(() => {
    overlay.classList.add("in");
    (dialog.querySelector(".modal-actions .btn:last-child") as HTMLElement | null)?.focus();
  });
  return { close, el: dialog };
}

/** In-app confirmation dialog (never window.confirm). Resolves true when confirmed. */
export function confirmDialog(o: { title: string; body: Child; confirm: string; tone?: "danger" | "warn" | "info"; icon?: IconName }): Promise<boolean> {
  return new Promise((resolve) => {
    let done = false;
    const finish = (v: boolean) => { if (!done) { done = true; resolve(v); m.close(); } };
    const m = modal({
      title: o.title, body: o.body, tone: o.tone ?? "warn", icon: o.icon ?? (o.tone === "danger" ? "alert" : "help"),
      actions: [btn(t("common.cancel"), () => finish(false)), btn(o.confirm, () => finish(true), { variant: o.tone === "danger" ? "danger" : "primary" })],
      onClose: () => { if (!done) { done = true; resolve(false); } },
    });
  });
}

// ---------- Drawer ----------
export function drawer(title: string, body: Child, headExtra?: Child): { close: () => void; body: HTMLElement } {
  document.querySelector(".drawer-wrap")?.remove();
  const close = () => { wrap.classList.remove("in"); document.removeEventListener("keydown", onKey); setTimeout(() => wrap.remove(), 220); };
  const onKey = (e: KeyboardEvent) => { if (e.key === "Escape") close(); };
  const bodyEl = h("div", { class: "drawer-body" }, body);
  const panel = h("aside", { class: "drawer", role: "dialog", "aria-modal": "true", "aria-label": title },
    h("div", { class: "drawer-head" }, h("h2", null, title), headExtra ?? null,
      h("button", { class: "btn btn-icon btn-ghost", type: "button", "aria-label": t("common.close"), on: { click: close } }, icon("x", 24))),
    bodyEl);
  const wrap = h("div", { class: "drawer-wrap", on: { mousedown: (e) => { if (e.target === wrap) close(); } } }, panel);
  document.body.appendChild(wrap);
  document.addEventListener("keydown", onKey);
  requestAnimationFrame(() => { wrap.classList.add("in"); (panel.querySelector(".drawer-head .btn") as HTMLElement | null)?.focus(); });
  return { close, body: bodyEl };
}

// ---------- Badges ----------
const VERDICT_TONE: Record<Verdict, string> = { malicious: "bad", suspicious: "warn", clean: "good" };
export function verdictBadge(v: Verdict): HTMLElement {
  return h("span", { class: `badge tone-${VERDICT_TONE[v]}` }, icon(v === "clean" ? "check" : v === "malicious" ? "skull" : "alert", 16, "", true), tEnum("verdict", v));
}
const SEV_TONE: Record<Severity, string> = { critical: "bad", high: "bad", medium: "warn", low: "info" };
export function severityBadge(sv: Severity): HTMLElement {
  return h("span", { class: `badge tone-${SEV_TONE[sv]} sev-${sv}` }, tEnum("severity", sv));
}
const STATUS_TONE: Record<CheckStatus, string> = { pass: "good", warn: "warn", fail: "bad", unknown: "none" };
const STATUS_ICON: Record<CheckStatus, IconName> = { pass: "check", warn: "alert", fail: "x", unknown: "help" };
export function statusBadge(st: CheckStatus): HTMLElement {
  return h("span", { class: `badge tone-${STATUS_TONE[st]}` }, icon(STATUS_ICON[st], 16, "", true), tEnum("check", st));
}
export function signBadge(sig?: SignInfo | null): HTMLElement {
  const tone = signTone(sig);
  const label = !sig ? t("sign.unknownShort") : sig.status === "valid" ? (sig.is_platform ? t("sign.platformShort") : t("sign.signedShort")) : tEnum("signShort", sig.status);
  return h("span", { class: `badge tone-${tone}`, title: signSummary(sig) }, icon(tone === "good" ? "badgeCheck" : tone === "bad" ? "octagonX" : "fingerprint", 16), label);
}
export function pill(text: string, tone: "good" | "warn" | "bad" | "info" | "none" = "none", ic?: IconName): HTMLElement {
  return h("span", { class: `badge tone-${tone}` }, ic ? icon(ic, 16) : null, text);
}

// ---------- Score ring ----------
export function scoreTone(score: number): "good" | "warn" | "bad" {
  return score >= 80 ? "good" : score >= 50 ? "warn" : "bad";
}

/** Circular score gauge. `value` null = unknown/loading. */
export function ring(value: number | null, size = 120, opts: { label?: string; stroke?: number; tone?: "good" | "warn" | "bad" } = {}): HTMLElement {
  const sw = opts.stroke ?? Math.max(4, Math.round(size / 18));
  const r = (size - sw) / 2;
  const c = 2 * Math.PI * r;
  const v = value === null ? 0 : Math.max(0, Math.min(100, value));
  const tone = opts.tone ?? (value === null ? "none" : scoreTone(v));
  const arc = s("circle", {
    cx: size / 2, cy: size / 2, r, fill: "none", "stroke-width": sw, "stroke-linecap": "round", class: "ring-val",
    "stroke-dasharray": `${c} ${c}`, "stroke-dashoffset": c, transform: `rotate(-90 ${size / 2} ${size / 2})`,
  });
  const svg = s("svg", { width: size, height: size, viewBox: `0 0 ${size} ${size}`, "aria-hidden": "true" },
    s("circle", { cx: size / 2, cy: size / 2, r, fill: "none", "stroke-width": sw, class: "ring-track" }), arc);
  requestAnimationFrame(() => requestAnimationFrame(() => arc.setAttribute("stroke-dashoffset", String(c * (1 - v / 100)))));
  return h("div", { class: `ring tone-${tone}`, style: `width:${size}px;height:${size}px`, role: "img", "aria-label": `${opts.label ?? ""} ${value ?? "—"}/100` },
    svg,
    h("div", { class: "ring-text" },
      h("b", { style: `font-size:${Math.round(size / 3.6)}px` }, value === null ? "—" : num(Math.round(v))),
      opts.label ? h("small", null, opts.label) : null),
  );
}

// ---------- Form controls ----------
export function toggle(checked: boolean, onChange: (v: boolean, el: HTMLInputElement) => unknown, label?: string, opts: { disabled?: boolean; id?: string; showLabel?: boolean } = {}): HTMLElement {
  const input = h("input", { type: "checkbox", role: "switch", checked, disabled: opts.disabled, id: opts.id, "aria-label": label });
  input.addEventListener("change", () => onChange(input.checked, input));
  return h("label", { class: "switch" }, input, h("span", { class: "switch-track" }, h("span", { class: "switch-thumb" }, icon("check", 16))), label && opts.showLabel ? h("span", { class: "switch-label" }, label) : null);
}

/** A settings row: title + description on the left, control on the right. */
export function settingRow(title: string, desc: string | null, control: Child, ic?: IconName): HTMLElement {
  return h("div", { class: "set-row" },
    ic ? icon(ic, 24, "set-ico") : null,
    h("div", { class: "set-text" }, h("div", { class: "set-title" }, title), desc ? h("div", { class: "set-desc" }, desc) : null),
    h("div", { class: "set-ctl" }, control));
}

/** The switch that turns a whole feature on or off, shown first on its page. */
export function mainSwitch(title: string, desc: string, control: Child, on: boolean): HTMLElement {
  return h("section", { class: ["main-switch", on && "on"] },
    h("div", { class: "item-text" }, h("h2", null, title), h("p", null, desc)), control);
}

export function segmented<T extends string>(options: { value: T; label: string; icon?: IconName }[], value: T, onChange: (v: T) => unknown, ariaLabel?: string): HTMLElement {
  const wrap = h("div", { class: "seg", role: "tablist", "aria-label": ariaLabel });
  for (const o of options) {
    const b = h("button", { type: "button", role: "tab", class: ["seg-btn", o.value === value && "on"], "aria-selected": o.value === value ? "true" : "false" },
      icon("check", 18, "seg-check"), o.icon ? icon(o.icon, 18, "seg-ico") : null, o.label);
    b.addEventListener("click", () => {
      wrap.querySelectorAll(".seg-btn").forEach((x) => { x.classList.remove("on"); x.setAttribute("aria-selected", "false"); });
      b.classList.add("on"); b.setAttribute("aria-selected", "true");
      onChange(o.value);
    });
    wrap.appendChild(b);
  }
  return wrap;
}

/** Primary tabs: switch between the sections of one page. */
export function tabs<T extends string>(options: { value: T; label: string; icon?: IconName }[], value: T, onChange: (v: T) => unknown, ariaLabel?: string): HTMLElement {
  const wrap = h("div", { class: "tabs", role: "tablist", "aria-label": ariaLabel });
  const select = (v: T, focus = false) => wrap.querySelectorAll<HTMLButtonElement>(".tab").forEach((x) => {
    const on = x.dataset.value === v;
    x.classList.toggle("on", on); x.setAttribute("aria-selected", String(on)); x.tabIndex = on ? 0 : -1;
    if (on && focus) x.focus();
  });
  for (const o of options) {
    wrap.appendChild(h("button", { type: "button", role: "tab", class: "tab", dataset: { value: o.value }, on: { click: () => { select(o.value); onChange(o.value); } } },
      h("span", { class: "tab-label" }, o.label)));
  }
  wrap.addEventListener("keydown", (e) => {
    if (e.key !== "ArrowRight" && e.key !== "ArrowLeft") return;
    const i = options.findIndex((o) => o.value === (document.activeElement as HTMLElement | null)?.dataset.value);
    if (i < 0) return;
    e.preventDefault();
    const next = options[(i + (e.key === "ArrowRight" ? 1 : -1) + options.length) % options.length]!;
    select(next.value, true); onChange(next.value);
  });
  select(value);
  return wrap;
}

export function chips<T extends string>(options: { value: T; label: string; count?: number }[], value: T, onChange: (v: T) => unknown): HTMLElement {
  const wrap = h("div", { class: "chips" });
  for (const o of options) {
    const b = h("button", { type: "button", class: ["chip", o.value === value && "on"], "aria-pressed": o.value === value ? "true" : "false" },
      icon("check", 18, "chip-check"), o.label, o.count !== undefined ? h("span", { class: "chip-n" }, num(o.count)) : null);
    b.addEventListener("click", () => {
      wrap.querySelectorAll(".chip").forEach((x) => { x.classList.remove("on"); x.setAttribute("aria-pressed", "false"); });
      b.classList.add("on"); b.setAttribute("aria-pressed", "true");
      onChange(o.value);
    });
    wrap.appendChild(b);
  }
  return wrap;
}

export function searchBox(placeholder: string, onInput: (q: string) => unknown, value = ""): HTMLElement {
  const input = h("input", { type: "search", placeholder, value, "aria-label": placeholder });
  input.addEventListener("input", () => onInput(input.value.trim().toLowerCase()));
  return h("div", { class: "search" }, icon("search", 24), input);
}

// ---------- Layout ----------
export function pageHeader(title: string, subtitle?: string | null, actions?: Child): HTMLElement {
  return h("header", { class: "page-head" },
    h("div", { class: "page-titles" }, h("h1", null, title), subtitle ? h("p", { class: "sub" }, subtitle) : null),
    actions ? h("div", { class: "page-actions" }, actions) : null);
}

/**
 * A titled section: the heading sits on the page, the content on its own surface.
 * With `list`, every child of the content becomes one item of a list group.
 */
export function card(title: string | null, body: Child, o: { icon?: IconName; actions?: Child; class?: string; subtitle?: string; list?: boolean } = {}): HTMLElement {
  return h("section", { class: ["card", o.class] },
    title ? h("div", { class: "card-head" },
      h("div", { class: "card-titles" }, h("h2", null, title), o.subtitle ? h("p", { class: "card-sub" }, o.subtitle) : null),
      o.actions ? h("div", { class: "card-actions" }, o.actions) : null) : null,
    h("div", { class: ["card-body", o.list && "list"] }, body));
}

/**
 * The coloured block at the top of a page: the hedgehog shows the state, one headline says it,
 * and the first action is the only filled button. Used for the home page and for every scan.
 */
export function hero(o: { mood: Mood; title: string; level?: "h1" | "h2"; lines?: (string | null | undefined | false)[]; mono?: string; progress?: number | null; actions?: Child; live?: boolean }): HTMLElement {
  const tone = o.mood === "scan" ? "ok" : o.mood;
  return h("section", { class: `hero hero-${tone}`, role: o.live ? "status" : undefined, "aria-live": o.live ? "off" : undefined },
    hedgehog(o.mood),
    h("div", { class: "hero-text" },
      h(o.level ?? "h1", { class: "hero-title" }, o.title),
      (o.lines ?? []).map((l) => (l ? h("p", null, l) : null)),
      o.progress !== undefined ? progressBar(o.progress) : null,
      o.mono ? h("p", { class: "hero-mono mono ellipsis" }, o.mono) : null,
      o.actions ? h("div", { class: "hero-actions" }, o.actions) : null));
}

/** A whole row that opens or starts something: icon, name, one line, and what it leads to. */
export function navRow(o: { icon: IconName; title: string; text?: string | null; tag?: string; tone?: "good" | "warn" | "bad" | "none"; end?: Child; disabled?: boolean; onOpen: (ev: MouseEvent) => unknown }): HTMLElement {
  const b = h("button", { type: "button", class: "module-link", disabled: o.disabled },
    icon(o.icon, 24),
    h("span", { class: "item-text" },
      h("span", { class: "module-title" }, o.title, o.tag ? h("span", { class: "mode-tag" }, o.tag) : null),
      o.text ? h("span", { class: "module-status" }, o.text) : null),
    o.end === undefined ? icon("chevronRight", 24, "module-go") : o.end);
  b.addEventListener("click", o.onOpen);
  return h("li", { class: `module tone-${o.tone ?? "none"}` }, b);
}

export function empty(text: string, ic: IconName | "hedgehog" = "checkCircle", sub?: string, action?: Child): HTMLElement {
  return h("div", { class: "empty" }, ic === "hedgehog" ? hedgehog("ok") : icon(ic, 40, "empty-ico"), h("div", { class: "empty-title" }, text), sub ? h("div", { class: "empty-sub" }, sub) : null, action ?? null);
}

export function spinner(text?: string): HTMLElement {
  return h("div", { class: "loading" }, h("span", { class: "spin", "aria-hidden": "true" }), text ? h("span", null, text) : null);
}

export function skeleton(lines = 3): HTMLElement {
  const el = h("div", { class: "skeleton-wrap", "aria-busy": "true" });
  for (let i = 0; i < lines; i++) el.appendChild(h("div", { class: "skeleton", style: `width:${70 + ((i * 37) % 30)}%` }));
  return el;
}

export function errorBox(e: unknown, retry?: () => unknown): HTMLElement {
  return h("div", { class: "callout tone-bad" }, icon("octagonX", 24), h("div", { class: "callout-body" }, errText(e)),
    retry ? btn(t("common.retry"), () => retry(), { small: true, icon: "refresh" }) : null);
}

export function callout(tone: "good" | "warn" | "bad" | "info", body: Child, ic?: IconName, action?: Child): HTMLElement {
  const defIcon: IconName = tone === "bad" ? "octagonX" : tone === "warn" ? "alert" : tone === "good" ? "shieldCheck" : "info";
  return h("div", { class: `callout tone-${tone}` }, icon(ic ?? defIcon, 24), h("div", { class: "callout-body" }, body), action ?? null);
}

export function stat(label: string, value: Child, sub?: Child, ic?: IconName, tone?: string): HTMLElement {
  return h("div", { class: ["stat", tone && `tone-${tone}`] },
    ic ? icon(ic, 24, "stat-ico") : null,
    h("div", { class: "stat-k" }, label), h("div", { class: "stat-v" }, value), sub ? h("div", { class: "stat-d" }, sub) : null);
}

export function mono(text: string, cls = ""): HTMLElement {
  return h("span", { class: `mono ${cls}`.trim() }, text);
}

export function progressBar(pct: number | null): HTMLElement {
  const bar = h("div", { class: ["progress", pct === null && "indeterminate"] }, h("i", { style: pct === null ? "" : `width:${Math.max(0, Math.min(100, pct))}%` }));
  return bar;
}

export function tableEl(head: (string | { label: string; class?: string; width?: string })[], rows: HTMLElement[], cls = ""): HTMLElement {
  return h("div", { class: `table-wrap ${cls}` }, h("table", null,
    h("thead", null, h("tr", null, head.map((c) => typeof c === "string" ? h("th", null, c) : h("th", { class: c.class, style: c.width ? `width:${c.width}` : undefined }, c.label)))),
    h("tbody", null, rows)));
}

export async function copyText(text: string) {
  try {
    await navigator.clipboard.writeText(text);
  } catch {
    const ta = h("textarea", { style: "position:fixed;opacity:0" }, text);
    document.body.appendChild(ta); ta.select(); document.execCommand("copy"); ta.remove();
  }
  toast(t("common.copied"), "success");
}

export function copyable(text: string, display?: string): HTMLElement {
  return h("span", { class: "copyable" }, mono(display ?? text), btn(t("common.copy"), () => copyText(text), { iconOnly: true, icon: "copy", small: true, variant: "ghost" }));
}

/** Adds the children to a fresh fragment (handy for conditional content). */
export function frag(...children: Child[]): DocumentFragment {
  const f = document.createDocumentFragment();
  append(f, ...children);
  return f;
}
