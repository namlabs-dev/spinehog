/**
 * Tiny DOM builder. Every string child becomes a Text node, so untrusted data (paths, process
 * names, finding text…) can never be interpreted as HTML. There is deliberately no innerHTML here.
 */

export type Child = Node | string | number | null | undefined | false | Child[];

type Handler<E extends Event = Event> = (ev: E) => unknown;

export interface Attrs {
  class?: string | (string | false | null | undefined)[];
  style?: string;
  dataset?: Record<string, string>;
  title?: string;
  /** Event listeners, e.g. `{ click: () => … }`. */
  on?: Partial<{ [K in keyof HTMLElementEventMap]: Handler<HTMLElementEventMap[K]> }>;
  [attr: string]: unknown;
}

function cls(v: Attrs["class"]): string {
  return Array.isArray(v) ? v.filter(Boolean).join(" ") : v ?? "";
}

export function append(parent: Node, ...children: Child[]) {
  for (const c of children) {
    if (c === null || c === undefined || c === false) continue;
    if (Array.isArray(c)) append(parent, ...c);
    else if (c instanceof Node) parent.appendChild(c);
    else parent.appendChild(document.createTextNode(String(c)));
  }
}

function applyAttrs(el: Element, attrs: Attrs | null | undefined) {
  if (!attrs) return;
  for (const [k, v] of Object.entries(attrs)) {
    if (v === undefined || v === null || v === false) continue;
    if (k === "class") {
      const c = cls(v as Attrs["class"]);
      if (c) el.setAttribute("class", c);
    } else if (k === "on") {
      for (const [ev, fn] of Object.entries(v as Record<string, Handler>)) if (fn) el.addEventListener(ev, fn);
    } else if (k === "dataset") {
      for (const [dk, dv] of Object.entries(v as Record<string, string>)) (el as HTMLElement).dataset[dk] = dv;
    } else if (k === "value" && "value" in el) {
      (el as HTMLInputElement).value = String(v);
    } else if (k === "checked" && "checked" in el) {
      (el as HTMLInputElement).checked = !!v;
    } else if (v === true) {
      el.setAttribute(k, "");
    } else {
      el.setAttribute(k, String(v));
    }
  }
}

export function h<K extends keyof HTMLElementTagNameMap>(tag: K, attrs?: Attrs | null, ...children: Child[]): HTMLElementTagNameMap[K] {
  const el = document.createElement(tag);
  applyAttrs(el, attrs);
  append(el, ...children);
  return el;
}

const SVG_NS = "http://www.w3.org/2000/svg";
export function s(tag: string, attrs?: Record<string, string | number | undefined> | null, ...children: Child[]): SVGElement {
  const el = document.createElementNS(SVG_NS, tag) as SVGElement;
  if (attrs) for (const [k, v] of Object.entries(attrs)) if (v !== undefined) el.setAttribute(k, String(v));
  append(el, ...children);
  return el;
}

export function clear(el: Element) {
  while (el.firstChild) el.removeChild(el.firstChild);
}

/** Replaces all children of `el`. */
export function mount(el: Element, ...children: Child[]) {
  clear(el);
  append(el, ...children);
}

export const $ = <T extends Element = HTMLElement>(sel: string, root: ParentNode = document) => root.querySelector(sel) as T | null;
