import { locale, num, t, tEnum } from "./i18n";
import type { SignInfo } from "./api";

export function formatBytes(n: number): string {
  const units = ["B", "KB", "MB", "GB", "TB"];
  let i = 0;
  while (n >= 1024 && i < units.length - 1) { n /= 1024; i++; }
  return `${num(n, i ? 1 : 0)} ${units[i]}`;
}

export function formatDate(iso?: string | null): string {
  if (!iso) return "—";
  const d = new Date(iso);
  return isNaN(+d) ? iso : d.toLocaleString(locale(), { dateStyle: "medium", timeStyle: "short" });
}

export function formatTime(iso?: string | null): string {
  if (!iso) return "—";
  const d = new Date(iso);
  return isNaN(+d) ? iso : d.toLocaleTimeString(locale(), { hour: "2-digit", minute: "2-digit" });
}

export function timeAgo(iso?: string | null): string {
  if (!iso) return t("time.never");
  const s = (Date.now() - +new Date(iso)) / 1000;
  if (isNaN(s)) return iso;
  if (s < 60) return t("time.justNow");
  const rtf = new Intl.RelativeTimeFormat(locale(), { numeric: "auto" });
  if (s < 3600) return rtf.format(-Math.floor(s / 60), "minute");
  if (s < 86400) return rtf.format(-Math.floor(s / 3600), "hour");
  if (s < 86400 * 60) return rtf.format(-Math.floor(s / 86400), "day");
  return rtf.format(-Math.floor(s / (86400 * 30)), "month");
}

export function ageDays(iso?: string | null): number {
  if (!iso) return Infinity;
  const d = +new Date(iso);
  return isNaN(d) ? Infinity : (Date.now() - d) / 86400000;
}

export function duration(ms: number): string {
  const sec = ms / 1000;
  if (sec < 60) return t("unit.secondsShort", { n: num(sec, sec < 10 ? 1 : 0) });
  const m = Math.floor(sec / 60);
  return t("unit.minSec", { m, s: Math.round(sec % 60) });
}

/** Strip the " ⟶ member" suffix the scanner adds for archive members. */
export function realPath(p: string): string {
  return p.split(" ⟶ ")[0];
}

export function baseName(p: string): string {
  const r = realPath(p).replace(/[\\/]+$/, "");
  const i = Math.max(r.lastIndexOf("/"), r.lastIndexOf("\\"));
  return i >= 0 ? r.slice(i + 1) : r;
}

export function signSummary(s?: SignInfo | null): string {
  if (!s) return t("sign.unknown");
  let text: string;
  if (s.status === "valid") text = s.is_platform ? t("sign.platform") : s.signer ? t("sign.validBy", { signer: s.signer }) : t("sign.valid");
  else text = tEnum("sign", s.status);
  if (s.notarized === true) text += ` · ${t("sign.notarized")}`;
  else if (s.notarized === false && s.status === "valid" && !s.is_platform) text += ` · ${t("sign.notNotarized")}`;
  return text;
}

/** "good" | "warn" | "bad" | "none" — for the signature badge colour. */
export function signTone(s?: SignInfo | null): "good" | "warn" | "bad" | "none" {
  if (!s) return "none";
  if (s.status === "valid") return "good";
  if (s.status === "invalid" || s.status === "revoked") return "bad";
  if (s.status === "unknown") return "none";
  return "warn";
}
