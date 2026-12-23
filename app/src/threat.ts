/** Threat actions + the "explainable detection" drawer. */
import { api, errText, type FileReport, type Finding, type LookupView, type Verdict } from "./api";
import { t, tEnum, num } from "./i18n";
import { h, mount, type Child } from "./ui/dom";
import { icon } from "./ui/icons";
import { btn, busy, callout, confirmDialog, copyable, drawer, mono, pill, spinner, toast, verdictBadge, signBadge, ring } from "./ui/components";
import { baseName, formatBytes, formatDate, realPath, signSummary } from "./format";
import { isResolved, resolution, markResolved, refreshOverview, refreshQuarantine, store } from "./store";
import { openExternal } from "./api";
import { IS_ANDROID } from "./platform";
import { uninstallReport } from "./device";

/** What to call the thing that was found: the app, the file inside an archive, or the file. */
export const reportName = (r: FileReport): string => r.member ?? r.app?.label ?? baseName(r.path);
export function resolvedLabel(r: FileReport): string {
  const how = resolution(r);
  return how === "trusted" ? t("threat.trusted") : how === "uninstalled" ? t("phone.uninstalled") : t("threat.quarantined");
}

export function topDetection(r: { findings: Finding[] }): string {
  return r.findings.filter((f) => f.score > 0).sort((a, b) => b.score - a.score)[0]?.name ?? "";
}

export async function quarantineReport(r: FileReport): Promise<boolean> {
  try {
    await api.quarantine(realPath(r.path), topDetection(r) || t("threat.userQuarantined"));
    markResolved(r.sha256, r.path, "quarantined");
    refreshQuarantine();
    refreshOverview();
    toast(t("threat.quarantinedToast"), "success");
    return true;
  } catch (e) {
    toast(errText(e), "error");
    return false;
  }
}

export async function trustReport(r: FileReport): Promise<boolean> {
  const ok = await confirmDialog({
    title: t(r.app ? "phone.trustAppTitle" : "threat.trustTitle"),
    body: h("div", null, h("p", null, t("threat.trustBody")), h("p", { class: "mono small muted" }, r.path)),
    confirm: t(r.app ? "phone.trustApp" : "threat.allow"),
    tone: "warn",
    icon: "badgeCheck",
  });
  if (!ok) return false;
  try {
    await api.allowFile(r.sha256, realPath(r.path));
    markResolved(r.sha256, r.path, "trusted");
    if (store.config && !store.config.allowlist.includes(r.sha256)) store.config.allowlist.push(r.sha256);
    toast(t("threat.allowedToast"), "success");
    return true;
  } catch (e) {
    toast(errText(e), "error");
    return false;
  }
}

/** Plain-language recommendation for a report. */
export function recommendation(r: FileReport): { tone: "bad" | "warn" | "good"; text: string } {
  if (r.app && r.verdict !== "clean") return r.verdict === "malicious" ? { tone: "bad", text: t("phone.recMalicious") } : { tone: "warn", text: t("phone.recSuspicious") };
  const engines = new Set(r.findings.filter((f) => f.score > 0).map((f) => f.engine));
  if (r.verdict === "malicious") {
    if (engines.has("hash") || engines.has("online")) return { tone: "bad", text: t("rec.knownMalware") };
    return { tone: "bad", text: t("rec.malicious") };
  }
  if (r.verdict === "suspicious") {
    if (r.signature && (r.signature.status === "invalid" || r.signature.status === "revoked")) return { tone: "warn", text: t("rec.tampered") };
    if (r.downloaded_from) return { tone: "warn", text: t("rec.suspiciousDownload", { origin: r.downloaded_from }) };
    return { tone: "warn", text: t("rec.suspicious") };
  }
  return { tone: "good", text: t("rec.clean") };
}

/** One bar per finding: how much each detection layer contributed to the score. */
export function scoreBreakdown(findings: Finding[]): HTMLElement {
  const rows = findings
    .filter((f) => f.score !== 0 || f.engine === "online")
    .sort((a, b) => b.score - a.score)
    .map((f) => {
      const w = Math.min(100, Math.abs(f.score));
      const tone = f.score < 0 ? "good" : f.score >= 50 ? "bad" : "warn";
      return h("li", { class: `bd-row tone-${tone}` },
        h("div", { class: "bd-top" },
          h("span", { class: "bd-eng" }, tEnum("engine", f.engine)),
          h("b", { class: "bd-name" }, f.name),
          h("span", { class: "bd-pts" }, `${f.score > 0 ? "+" : ""}${f.score}`)),
        h("div", { class: "bd-bar" }, h("i", { style: `width:${w}%` })),
        f.description ? h("div", { class: "bd-desc" }, f.description) : null);
    });
  if (!rows.length) return h("p", { class: "muted" }, t("threat.noFindings"));
  return h("ul", { class: "breakdown" }, rows);
}

function kv(label: string, value: Child): HTMLElement {
  return h("div", { class: "kv" }, h("div", { class: "kv-k" }, label), h("div", { class: "kv-v" }, value));
}

export function verdictTone(v: Verdict): "bad" | "warn" | "good" {
  return v === "malicious" ? "bad" : v === "suspicious" ? "warn" : "good";
}

export function lookupResults(r: LookupView): HTMLElement {
  return h("div", { class: "lookup-res" },
    h("div", { class: "mono small muted" }, `SHA-256: ${r.sha256}`),
    r.results.map((x) => {
      const v: Verdict = !x.found ? "clean" : x.source === "MalwareBazaar" || x.malicious >= 3 ? "malicious" : x.malicious > 0 ? "suspicious" : "clean";
      const text = !x.found ? t("lookup.notFound")
        : x.source === "VirusTotal" ? t("lookup.vtResult", { malicious: x.malicious, total: x.total }) + (x.suspicious ? t("lookup.vtSuspicious", { count: x.suspicious }) : "")
        : t("lookup.inMalwareDb");
      return h("div", { class: `lk-item tone-${x.found ? verdictTone(v) : "none"}` },
        h("div", { class: "lk-head" }, x.found ? verdictBadge(v) : pill(t("lookup.noData")), h("b", null, x.source),
          x.found && x.total ? h("span", { class: "lk-ratio" }, `${num(x.malicious)}/${num(x.total)}`) : null),
        h("div", { class: "lk-text" }, text),
        x.label ? h("div", { class: "small" }, t("lookup.identifiedAs"), " ", h("b", null, x.label)) : null,
        x.link ? btn(t("lookup.openReport"), () => openExternal(x.link!), { variant: "ghost" }) : null);
    }),
    r.errors.map((e) => callout("warn", e)));
}

/** Opens the side drawer explaining why a file was flagged. */
export function openThreat(r: FileReport, onChange?: () => void) {
  const rec = recommendation(r);
  const lookupBox = h("div");
  const actions = h("div", { class: "drawer-actions" });
  const renderActions = () => {
    const done = isResolved(r);
    mount(actions,
      done ? callout("good", t(({ trusted: "threat.isTrusted", uninstalled: "phone.isUninstalled", quarantined: "threat.isQuarantined" } as const)[resolution(r)!])) : null,
      !done && r.app ? btn(t("phone.uninstall"), (e) => busy(e.currentTarget as HTMLButtonElement, () => uninstallReport(r, () => { renderActions(); onChange?.(); })), { variant: "primary" })
      : !done && r.verdict !== "clean" ? btn(t(r.member ? "threat.quarantineArchive" : "threat.quarantine"), async (e) => {
        if (await busy(e.currentTarget as HTMLButtonElement, () => quarantineReport(r))) { renderActions(); onChange?.(); }
      }, { variant: "primary" }) : null,
      !done ? btn(t(r.app ? "phone.trustApp" : "threat.allow"), async () => { if (await trustReport(r)) { renderActions(); onChange?.(); } }, { variant: "tonal" }) : null,
      IS_ANDROID ? null : btn(t("threat.reveal"), () => busy(null, () => api.reveal(realPath(r.path))), { variant: "ghost" }),
      btn(t("threat.lookup"), async (e) => {
        mount(lookupBox, spinner(t("lookup.running")));
        try { mount(lookupBox, lookupResults(await api.lookup(r.sha256))); }
        catch (err) { mount(lookupBox, callout("bad", errText(err))); }
        (e.currentTarget as HTMLElement | null)?.blur();
      }, { variant: "ghost" }),
    );
  };
  renderActions();
  const body = h("div", { class: "threat-detail" },
    h("div", { class: `td-hero tone-${verdictTone(r.verdict)}` },
      ring(r.score, 92, { label: t("threat.risk"), tone: verdictTone(r.verdict) }),
      h("div", { class: "td-hero-text" },
        verdictBadge(r.verdict),
        h("h3", { class: "td-name" }, reportName(r)),
        h("div", { class: "mono small muted break" }, r.app?.package ?? r.path),
        topDetection(r) ? h("div", { class: "td-detect" }, topDetection(r)) : null)),
    callout(rec.tone, h("div", null, h("b", null, t("threat.recommended")), " ", rec.text), rec.tone === "good" ? "shieldCheck" : "hand"),
    actions,
    lookupBox,
    h("h4", { class: "section-title" }, t("threat.why")),
    h("p", { class: "muted small" }, t("threat.whyHint")),
    scoreBreakdown(r.findings),
    h("h4", { class: "section-title" }, t("threat.fileInfo")),
    h("div", { class: "kvs" },
      kv(t("threat.type"), `${r.kind_label} · ${formatBytes(r.size)}`),
      r.app ? null : kv(t("threat.signatureLabel"), h("span", null, signBadge(r.signature), " ", signSummary(r.signature))),
      r.signature?.team_id ? kv(t("threat.teamId"), mono(r.signature.team_id)) : null,
      r.app ? null : kv(t("threat.origin"), r.downloaded_from ? r.downloaded_from : t("threat.originUnknown")),
      kv("SHA-256", copyable(r.sha256)),
      kv("MD5", copyable(r.md5)),
      kv(t("threat.scannedAt"), formatDate(r.scanned_at))),
  );
  drawer(t("threat.title"), body);
}

/** Compact clickable row for threat lists. */
export function threatRow(r: FileReport, onChange?: () => void): HTMLElement {
  const done = isResolved(r);
  const row = h("div", { class: ["threat-row", `tone-${verdictTone(r.verdict)}`, done && "is-done"], tabindex: "0", role: "button", "aria-label": `${reportName(r)} — ${tEnum("verdict", r.verdict)}` },
    icon(r.verdict === "malicious" ? "octagonX" : "alert", 24, "tr-ico", true),
    h("div", { class: "item-text" },
      h("div", { class: "tr-title" }, h("b", null, reportName(r)), verdictBadge(r.verdict),
        done ? pill(resolvedLabel(r), "good", "check") : null),
      h("div", { class: "tr-sub mono" }, r.app?.package ?? r.path),
      topDetection(r) ? h("div", { class: "tr-detect" }, topDetection(r)) : null),
    h("div", { class: "tr-score" }, h("b", null, num(r.score)), h("small", null, "/100")),
    h("div", { class: "tr-actions" },
      !done && r.app ? btn(t("phone.uninstall"), (e) => {
        e.stopPropagation();
        void busy(e.currentTarget as HTMLButtonElement, () => uninstallReport(r, onChange));
      }, { variant: "tonal" })
      : !done && r.verdict !== "clean" ? btn(t("threat.quarantine"), async (e) => {
        e.stopPropagation();
        if (await busy(e.currentTarget as HTMLButtonElement, () => quarantineReport(r))) onChange?.();
      }, { variant: "tonal" }) : null,
      btn(t("common.details"), (e) => { e.stopPropagation(); openThreat(r, onChange); }, { iconOnly: true, icon: "chevronRight", variant: "ghost" })));
  const open = () => openThreat(r, onChange);
  row.addEventListener("click", open);
  row.addEventListener("keydown", (e) => { if (e.key === "Enter" && e.target === row) open(); });
  return row;
}
