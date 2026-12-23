/** The detection data the engine uses, as a list row that updates it. */
import { IS_ANDROID } from "../platform";
import { api, type Definitions, type Overview } from "../api";
import { t, num } from "../i18n";
import { icon } from "./icons";
import { busy, navRow, toast } from "./components";
import { go } from "../router";
import { MIN_HASHES } from "../score";
import { refreshOverview, store } from "../store";
import { timeAgo, ageDays } from "../format";

/** Definitions from the backend, or a best-effort fallback for older backends. */
export function definitionsOf(o: Overview): Definitions {
  return o.definitions ?? {
    builtin_rules: o.rules, user_rules: 0, xprotect_version: null, xprotect_rules: 0, total_rules: o.rules,
    hashes: o.hashes, hashdb_updated: o.hashdb_updated ?? null, auto_update: false,
  };
}

/** The list row for the detection data: tapping it updates the data, or asks for the key it needs. */
export function definitionsRow(o: Overview | null): HTMLElement | null {
  if (!o) return null;
  const d = definitionsOf(o);
  const stale = ageDays(d.hashdb_updated) > 14 || d.hashes < MIN_HASHES;
  const needsKey = !!store.config && !store.config.abusech_auth_key;
  const rules = d.xprotect_version ? t("defs.rulesXp", { total: num(d.total_rules), version: d.xprotect_version, own: num(d.builtin_rules + d.user_rules) }) : t("defs.rules", { total: num(d.total_rules) });
  const parts = needsKey
    ? [t("defs.needsKey")]
    : [d.hashdb_updated ? t("defs.updated", { when: timeAgo(d.hashdb_updated) }) : t("defs.never"), t("defs.hashes", { count: num(d.hashes) })];
  // The automatic update is part of the background agent, which Android does not have.
  if (d.auto_update && !IS_ANDROID) parts.push(t("defs.auto"));
  const text = parts.join(" · ");
  const row = navRow({
    icon: "database", title: t("defs.title"), text: text.charAt(0).toUpperCase() + text.slice(1), tone: stale ? "warn" : "none",
    end: needsKey ? undefined : icon("refresh", 24, "module-go"),
    onOpen: async (e) => {
      if (needsKey) { go("settings", "online"); return; }
      await busy(e.currentTarget as HTMLButtonElement, async () => toast(await api.updateDb(), "success"));
      await refreshOverview();
    },
  });
  row.title = rules;
  return row;
}
