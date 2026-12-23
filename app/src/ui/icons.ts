import { s } from "./dom";
import { SYMBOLS } from "./symbols";

export type IconName = keyof typeof SYMBOLS;

/** Creates a Material Symbol (decorative: hidden from assistive tech). `filled` is the selected style. */
export function icon(name: IconName, size = 24, extraClass = "", filled = false): SVGElement {
  return s("svg", { viewBox: "0 -960 960 960", width: size, height: size, fill: "currentColor", "aria-hidden": "true", class: `ico ${extraClass}`.trim() },
    s("path", { d: SYMBOLS[name][filled ? 1 : 0] }));
}
