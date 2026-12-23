import { t, LANGS, LANG_NAMES, isLang } from "../i18n";
import { h, mount } from "../ui/dom";
import { icon } from "../ui/icons";
import { btn, busy, callout, card, copyable, pageHeader, segmented, settingRow, skeleton, toast, toggle } from "../ui/components";
import { pathList } from "../ui/pathlist";
import { registerPage, type PageCtx } from "../router";
import { IS_ANDROID } from "../platform";
import { api, errText, openExternal, type Config, type Theme } from "../api";
import { loadConfig, patchConfig, refreshOverview, store } from "../store";
import { applyLanguage, applyTheme } from "../shell";

async function save(patch: Partial<Config>, quiet = false) {
  try {
    await patchConfig(patch);
    if (!quiet) toast(t("settings.saved"), "success");
  } catch (e) { toast(errText(e), "error"); }
}

function secretInput(value: string, placeholder: string, onSave: (v: string) => unknown, label: string): HTMLElement {
  const input = h("input", { type: "password", class: "mono", value, placeholder, autocomplete: "off", spellcheck: "false", "aria-label": label });
  let shown = false;
  const eye = btn(t("settings.show"), () => {
    shown = !shown;
    input.type = shown ? "text" : "password";
    mount(eye, icon(shown ? "eyeOff" : "eye", 24));
    eye.title = t(shown ? "settings.hide" : "settings.show");
  }, { iconOnly: true, icon: "eye", variant: "ghost" });
  let last = value;
  const commit = () => { const v = input.value.trim(); if (v !== last) { last = v; onSave(v); } };
  input.addEventListener("change", commit);
  input.addEventListener("keydown", (e) => { if (e.key === "Enter") commit(); });
  return h("div", { class: "secret" }, input, eye);
}

function hashList(cfg: Config): HTMLElement {
  return pathList(cfg.allowlist, (v) => save({ allowlist: v }), { pick: false, allowTyping: true, placeholder: t("settings.allowlistPlaceholder"), emptyText: t("settings.allowlistEmpty") });
}

async function render(ctx: PageCtx) {
  const head = pageHeader(t("settings.title"), t("settings.subtitle"));
  mount(ctx.root, head, h("div", { class: "card" }, skeleton(6)));
  let cfg: Config;
  try { cfg = await loadConfig(true); if (!store.overview) await refreshOverview(); } catch (e) { mount(ctx.root, head, callout("bad", errText(e))); return; }
  if (!ctx.alive()) return;
  const o = store.overview;

  // Appearance & language
  const langSel = h("select", { "aria-label": t("settings.languageLabel") },
    h("option", { value: "", selected: !isLang(cfg.language) }, t("settings.languageAuto")),
    LANGS.map((l) => h("option", { value: l, selected: cfg.language === l }, LANG_NAMES[l])));
  langSel.addEventListener("change", async () => {
    await save({ language: langSel.value }, true);
    await applyLanguage(langSel.value);
    toast(t("settings.languageSaved"), "success");
  });
  const theme = (["system", "dark", "light"].includes(cfg.theme) ? cfg.theme : "system") as Theme;
  const appearance = card(t("settings.appearance"), [
    settingRow(t("settings.languageLabel"), t("settings.languageHint"), langSel, "languages"),
    settingRow(t("settings.theme"), t("settings.themeHint"), segmented<Theme>([
      { value: "system", label: t("settings.themeSystem"), icon: "monitor" },
      { value: "dark", label: t("settings.themeDark"), icon: "moon" },
      { value: "light", label: t("settings.themeLight"), icon: "sun" },
    ], theme, (v) => { applyTheme(v); save({ theme: v }, true); }, t("settings.theme")), "palette"),
    IS_ANDROID ? null : settingRow(t("realtime.notifications"), t("protect.notificationsDesc"), toggle(cfg.notifications, (v) => save({ notifications: v }), t("realtime.notifications")), "bell"),
  ], { list: true });

  // Scanning engine
  const maxSize = h("input", { type: "number", min: "1", max: "4096", value: String(cfg.max_file_size_mb), class: "num-input", "aria-label": t("settings.maxSize") });
  maxSize.addEventListener("change", () => { const v = Math.max(1, Math.min(4096, Math.round(+maxSize.value || 1))); maxSize.value = String(v); save({ max_file_size_mb: v }); });
  const scanning = card(t("settings.scanning"), [
    IS_ANDROID ? null : settingRow(t("realtime.autoQuarantine"), t("protect.autoQuarantineDesc"), toggle(cfg.auto_quarantine, (v) => save({ auto_quarantine: v }), t("realtime.autoQuarantine")), "archive"),
    settingRow(t("settings.scanArchives"), t("settings.scanArchivesHint"), toggle(cfg.scan_archives, (v) => save({ scan_archives: v }), t("settings.scanArchives")), "archive"),
    IS_ANDROID ? null : settingRow(t("settings.checkSignatures"), t("settings.checkSignaturesHint"), toggle(cfg.check_signatures, (v) => save({ check_signatures: v }), t("settings.checkSignatures")), "badgeCheck"),
    settingRow(t("settings.maxSize"), t("settings.maxSizeHint"), h("div", { class: "unit-input" }, maxSize, h("span", null, "MB")), "hardDrive"),
  ], { list: true });

  // Exclusions & allowlist
  const exclusions = card(t("settings.exclusions"), pathList(cfg.exclusions, (v) => save({ exclusions: v }), { allowTyping: true, placeholder: t("settings.exclusionsPlaceholder") }), { subtitle: t("settings.exclusionsHint"), list: true });
  const allowlist = card(t("settings.allowlist"), hashList(cfg), { subtitle: t("settings.allowlistHint"), list: true });

  // Online
  const online = card(t("settings.online"), [
    h("div", { class: "field" },
      h("div", { class: "field-head" }, h("b", null, "abuse.ch Auth-Key"), h("button", { type: "button", class: "link", on: { click: () => openExternal("https://auth.abuse.ch/") } }, t("settings.getAbuseKey"), icon("external", 18))),
      secretInput(cfg.abusech_auth_key, t("settings.abusePlaceholder"), (v) => save({ abusech_auth_key: v }).then(refreshOverview).then(() => { const el = online.querySelector<HTMLInputElement>('.set-row input[type="checkbox"]'); if (el) el.disabled = !v; }), "abuse.ch Auth-Key"),
      h("p", { class: "small muted" }, t("settings.abuseHint"))),
    h("div", { class: "field" },
      h("div", { class: "field-head" }, h("b", null, "VirusTotal API key"), h("button", { type: "button", class: "link", on: { click: () => openExternal("https://www.virustotal.com/gui/my-apikey") } }, t("settings.getVtKey"), icon("external", 18))),
      secretInput(cfg.virustotal_api_key, t("settings.vtPlaceholder"), (v) => save({ virustotal_api_key: v }).then(refreshOverview), "VirusTotal API key"),
      h("p", { class: "small muted" }, t("settings.vtHint"))),
    IS_ANDROID ? null : settingRow(t("settings.autoLists"), t("settings.autoListsHint"), toggle(cfg.auto_update_lists, (v) => save({ auto_update_lists: v }), t("settings.autoLists"), { disabled: !cfg.abusech_auth_key }), "refresh"),
    settingRow(t("settings.onlineOnScan"), t("settings.onlineOnScanHint"), toggle(cfg.online_lookup_on_scan, (v) => save({ online_lookup_on_scan: v }), t("settings.onlineOnScan")), "globe"),
  ], { subtitle: t("settings.onlineSub"), list: true });
  online.id = "online";

  // Privacy promise
  const promise = card(t("promise.title"), h("ul", { class: "promise-list list" },
    ["promise.p1", "promise.p2", "promise.p3", "promise.p4"].map((k) => h("li", null, icon("checkCircle", 24), h("span", null, t(k as "promise.p1"))))), { subtitle: t("promise.lead"), list: true });

  // About / data
  const about = card(t("settings.about"), h("div", { class: "stack-sm" },
    o ? h("dl", { class: "kv" },
      h("dt", null, t("settings.version")), h("dd", null, o.version),
      ...(IS_ANDROID ? [] : [h("dt", null, t("settings.dataDir")), h("dd", null, copyable(o.data_dir)),
        h("dt", null, t("settings.yara")), h("dd", { class: "small" }, t("tools.yaraNote", { dir: `${o.data_dir}/rules` }))])) : null,
    o && !IS_ANDROID ? h("div", { class: "row" }, btn(t("settings.openDataDir"), (e) => busy(e.currentTarget as HTMLButtonElement, () => api.reveal(o.data_dir)), { variant: "tonal" })) : null));

  mount(ctx.root, head, h("div", { class: "stack" }, appearance, scanning, exclusions, allowlist, online, promise, about));
  if (ctx.arg === "online") online.scrollIntoView({ block: "start" });
}

registerPage("settings", render);
