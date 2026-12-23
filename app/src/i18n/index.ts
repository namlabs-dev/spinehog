import { en, type MessageKey } from "./en";
import { vi } from "./vi";
import { ja } from "./ja";
import { ANDROID } from "./android";
import { IS_ANDROID } from "../platform";

export type Lang = "en" | "vi" | "ja";
export type Params = Record<string, string | number>;

export const LANGS: readonly Lang[] = ["en", "vi", "ja"];

/** Each language's name written in that language (shown in the language picker). */
export const LANG_NAMES: Record<Lang, string> = { en: "English", vi: "Tiếng Việt", ja: "日本語" };

type AnyDict = Partial<Record<string, string>>;
const EN: AnyDict = en;
const DICTS: Record<Lang, AnyDict> = { en, vi, ja };

let current: Lang = "en";

export function isLang(v: unknown): v is Lang {
  return typeof v === "string" && (LANGS as readonly string[]).includes(v);
}

/** Picks a supported language from the OS/browser preferences. */
export function detectLang(): Lang {
  const prefs = navigator.languages?.length ? navigator.languages : [navigator.language];
  for (const p of prefs) {
    const l = (p || "").toLowerCase();
    if (l.startsWith("vi")) return "vi";
    if (l.startsWith("ja")) return "ja";
    if (l.startsWith("en")) return "en";
  }
  return "en";
}

/** The effective language for a configured value ("" = automatic). */
export function resolveLang(configured?: string | null): Lang {
  return isLang(configured) ? configured : detectLang();
}

export function getLang(): Lang {
  return current;
}

export function setLang(lang: Lang) {
  current = lang;
  document.documentElement.lang = lang;
}

/** BCP 47 locale used for Intl formatting. */
export function locale(): string {
  return current === "vi" ? "vi-VN" : current === "ja" ? "ja-JP" : "en-US";
}

/** Formats a number for the current language. */
export function num(n: number, fractionDigits?: number): string {
  return new Intl.NumberFormat(locale(), fractionDigits === undefined ? undefined : { minimumFractionDigits: fractionDigits, maximumFractionDigits: fractionDigits }).format(n);
}

function lookup(key: string): string | undefined {
  const phone: AnyDict | null = IS_ANDROID ? ANDROID[current] : null;
  return phone?.[key] ?? DICTS[current][key] ?? EN[key];
}

/**
 * Translates `key`, substituting `{name}` placeholders from `params`.
 * When `params.count` is a number, a plural variant `key.<category>` (e.g. `key.one`) is preferred if it exists.
 * Numeric params are formatted with the current locale. Falls back to English, then to the key itself.
 */
export function t(key: MessageKey, params?: Params): string {
  return tk(key, params);
}

/** Like `t()` but for keys built at runtime (enum values from the backend…). */
export function tk(key: string, params?: Params): string {
  let s: string | undefined;
  if (params && typeof params.count === "number") {
    s = DICTS[current][`${key}.${new Intl.PluralRules(locale()).select(params.count)}`];
    // Language lacks this key entirely: use the English plural form.
    if (s === undefined && DICTS[current][key] === undefined) s = EN[`${key}.${new Intl.PluralRules("en-US").select(params.count)}`];
  }
  s ??= lookup(key) ?? key;
  if (!params) return s;
  return s.replace(/\{(\w+)\}/g, (m, name: string) => {
    const v = params[name];
    if (v === undefined) return m;
    return typeof v === "number" ? num(v) : v;
  });
}

/** Translates an enum-like value from the backend (`prefix.value`), falling back to the raw value. */
export function tEnum(prefix: string, value: string): string {
  const key = `${prefix}.${value}`;
  return lookup(key) ?? value;
}

export type { MessageKey };

/** Fills elements carrying `data-i18n="key"` (text) or `data-i18n-title="key"` (tooltip). */
export function translateDom(root: ParentNode = document) {
  root.querySelectorAll<HTMLElement>("[data-i18n]").forEach((el) => (el.textContent = tk(el.dataset.i18n!)));
  root.querySelectorAll<HTMLElement>("[data-i18n-title]").forEach((el) => (el.title = tk(el.dataset.i18nTitle!)));
}
