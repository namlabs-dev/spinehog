import { s } from "./dom";

/** What the hedgehog is doing: asleep, sniffing around, worried, or bristling at malware. */
export type Mood = "ok" | "scan" | "warn" | "bad";

const FACE = "M52 41C63 39 71 45 75 53.5C77 56 81.5 57.5 81.5 60.5C81.5 64 77 65.5 72 65.5C68 72 60 74.5 52 72.5C43 70 39.5 63 40.5 55.5C41.5 47.5 45.5 42.2 52 41Z";
/** Number of spikes, then the outer and inner radius. */
const COAT: Record<Mood, [number, number, number]> = { ok: [13, 34, 29.5], scan: [15, 37, 27], warn: [15, 40, 26], bad: [17, 45, 24] };

/** A star with soft corners: the coat of spikes. */
export function coat(n: number, outer: number, inner: number, cx = 52, cy = 54, start = -82): string {
  const pts = Array.from({ length: n * 2 }, (_, i) => {
    const a = ((start + (i * 180) / n) * Math.PI) / 180;
    const r = i % 2 ? inner : outer;
    return [cx + r * Math.cos(a), cy + r * Math.sin(a)] as const;
  });
  const near = (p: readonly [number, number], q: readonly [number, number], t: number) => `${(p[0] + (q[0] - p[0]) * t).toFixed(2)} ${(p[1] + (q[1] - p[1]) * t).toFixed(2)}`;
  return pts.map((p, i) => {
    const t = i % 2 ? 0.3 : 0.16;
    const prev = pts[(i - 1 + pts.length) % pts.length]!;
    const next = pts[(i + 1) % pts.length]!;
    return `${i ? "L" : "M"}${near(p, prev, t)}Q${p[0].toFixed(2)} ${p[1].toFixed(2)} ${near(p, next, t)}`;
  }).join("") + "Z";
}

const line = (d: string, w: number) => s("path", { d, class: "hog-line", fill: "none", "stroke-width": w, "stroke-linecap": "round" });

function eye(mood: Mood) {
  if (mood === "ok") return [line("M61 55.5Q64.5 59 68 55.5", 2.2)];
  const ball = s("circle", { cx: 64.5, cy: 55, r: mood === "bad" ? 3.4 : 3, class: "hog-ink hog-eye" });
  if (mood === "scan") return [ball];
  return [ball, line(mood === "bad" ? "M59.5 48.5L68 51" : "M60 50.5L67.5 48.5", 2.4)];
}

let lastMood: Mood | null = null;

export function hedgehog(mood: Mood): SVGElement {
  // Pages redraw often. Starting each animation part-way keeps the movement continuous.
  const phase = `animation-delay:-${Math.round(performance.now())}ms`;
  const changed = lastMood !== null && lastMood !== mood;
  lastMood = mood;
  return s("svg", { viewBox: "4 6 96 96", class: `hog hog-${mood}${changed ? " hog-new" : ""}`, "aria-hidden": "true" },
    s("g", { class: "hog-coat", style: changed && mood === "bad" ? "" : phase }, s("path", { d: coat(...COAT[mood]), class: "hog-spikes" })),
    s("path", { d: FACE, class: "hog-face" }),
    s("circle", { cx: 80, cy: 60, r: 3.5, class: "hog-ink" }),
    s("g", { class: "hog-look", style: phase }, ...eye(mood)));
}

/** The app mark: the same animal with its eyes open, on the colour of the icon. */
export function logo(size = 32): SVGElement {
  return s("svg", { viewBox: "0 0 72 72", width: size, height: size, class: "logo", "aria-hidden": "true" },
    s("rect", { width: 72, height: 72, rx: 18, class: "logo-bg" }),
    s("g", { transform: "translate(36 36) scale(.86) translate(-54 -54)" },
      s("path", { d: coat(13, 33, 24.5), class: "logo-spikes" }),
      s("path", { d: FACE, class: "logo-face" }),
      s("circle", { cx: 80, cy: 60, r: 3.4, class: "logo-ink" }),
      s("circle", { cx: 64.5, cy: 55, r: 3, class: "logo-ink" })));
}
