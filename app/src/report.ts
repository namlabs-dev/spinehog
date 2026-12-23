/** Self-contained HTML reports (Smart Scan / scan results), saved via the dialog plugin + export_report. */
import { api, pickSavePath, type FileReport, type ScanSummary } from "./api";
import { t, tEnum, getLang, num } from "./i18n";
import { smart, sortIssues, STEP_META } from "./smartscan";
import { toast } from "./ui/components";
import { formatBytes, formatDate, duration } from "./format";

function esc(s: unknown): string {
  return String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]!);
}

const CSS = `
body{font-family:Roboto,"Noto Sans","Noto Sans JP","Hiragino Sans","Segoe UI",sans-serif;margin:0;background:#eceeea;color:#1a1c1e;font-size:14px;line-height:20px}
.wrap{max-width:840px;margin:0 auto;padding:32px 24px}
h1{font-size:28px;line-height:36px;font-weight:400;margin:0} h2{font-size:16px;line-height:24px;font-weight:500;margin:32px 0 12px}
b{font-weight:500}.muted{color:#43474d}
.card,.kpi,table{background:#fff;border-radius:12px}.card{padding:16px;margin:2px 0}.card table{background:none}
.sev{font-weight:500}.critical,.high{color:#ba1a1a}.medium{color:#954a00}.low{color:#0b5c44}.ok{color:#006e2a}
.mono{font-family:"Roboto Mono",ui-monospace,Menlo,Consolas,monospace;font-size:12px;word-break:break-all;color:#43474d}
table{width:100%;border-collapse:collapse} td,th{text-align:left;padding:12px 16px;border-bottom:1px solid #e2e2e5;vertical-align:top} tr:last-child td{border-bottom:0}
.kpis{display:flex;gap:2px;flex-wrap:wrap;margin:24px 0 12px}.kpi{flex:1;min-width:140px;padding:16px}
.kpi b{display:block;font-size:22px;line-height:28px;font-weight:400} footer{margin-top:32px;font-size:12px;color:#43474d}
`;

function doc(title: string, body: string): string {
  return `<!doctype html><html lang="${esc(getLang())}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${esc(title)}</title><style>${CSS}</style></head><body><div class="wrap">
<header><div><h1>${esc(title)}</h1><div class="muted">Spinehog · ${esc(formatDate(new Date().toISOString()))}</div></div></header>
${body}
<footer>${esc(t("report.footer"))}</footer></div></body></html>`;
}

function threatTable(list: FileReport[]): string {
  if (!list.length) return `<div class="card"><span class="sev ok">${esc(t("summary.clean"))}</span></div>`;
  return list.map((r) => `<div class="card"><span class="sev ${r.verdict === "malicious" ? "critical" : "medium"}">${esc(tEnum("verdict", r.verdict))}</span> <b>${esc(r.score)}/100</b>
<div class="mono">${esc(r.path)}</div><div class="mono">SHA-256 ${esc(r.sha256)}</div>
<table>${r.findings.filter((f) => f.score !== 0).map((f) => `<tr><td style="width:60px">${f.score > 0 ? "+" : ""}${esc(f.score)}</td><td style="width:110px">${esc(tEnum("engine", f.engine))}</td><td><b>${esc(f.name)}</b> — ${esc(f.description)}</td></tr>`).join("")}</table></div>`).join("");
}

export function smartReportHtml(): string {
  const issues = sortIssues(smart.issues);
  const kpis = `<div class="kpis">${(["critical", "high", "medium", "low"] as const).map((s) => `<div class="kpi"><span class="sev ${s}">${esc(t(`severity.${s}`))}</span><b>${num(issues.filter((i) => i.severity === s).length)}</b></div>`).join("")}</div>`;
  const steps = `<table>${smart.steps.map((s) => `<tr><td>${esc(t(STEP_META[s.id].label))}</td><td>${esc(tEnum("stepStatus", s.status))}</td><td>${esc(s.issues)}</td><td class="muted">${esc(s.error ?? s.note ?? "")}</td></tr>`).join("")}</table>`;
  const list = issues.map((i) => `<div class="card"><span class="sev ${i.severity}">${esc(t(`severity.${i.severity}`))}</span> <b>${esc(i.title)}</b> <span class="muted">· ${esc(t(STEP_META[i.step].label))}${i.resolved ? " · ✓ " + esc(i.resolved) : ""}</span>
${i.detail ? `<div>${esc(i.detail)}</div>` : ""}${i.mono ? `<div class="mono">${esc(i.mono)}</div>` : ""}</div>`).join("");
  const posture = smart.data.posture ? `<h2>${esc(t("health.title"))} — ${esc(smart.data.posture.score)}/100</h2><table>${smart.data.posture.checks.map((c) => `<tr><td>${esc(c.title)}</td><td>${esc(tEnum("check", c.status))}</td><td class="muted">${esc(c.detail)}</td></tr>`).join("")}</table>` : "";
  return doc(t("report.smartTitle"), `<div class="muted">${esc(t("smart.resultMeta", { time: duration(smart.finishedAt - smart.startedAt) }))}</div>
${kpis}<h2>${esc(t("smart.steps"))}</h2>${steps}<h2>${esc(t("report.issues"))}</h2>${list || `<div class="card"><span class="sev ok">${esc(t("smart.resultClean"))}</span></div>`}
${smart.data.scan ? `<h2>${esc(t("smart.step.malware"))}</h2>${threatTable(smart.data.scan.threats)}` : ""}${posture}`);
}

export function scanReportHtml(s: ScanSummary): string {
  return doc(t("report.scanTitle"), `<div class="kpis">
<div class="kpi">${esc(t("dash.files"))}<b>${num(s.files_scanned)}</b></div><div class="kpi">${esc(t("dash.duration"))}<b>${esc(duration(s.duration_ms))}</b></div>
<div class="kpi">${esc(t("scans.size"))}<b>${esc(formatBytes(s.bytes))}</b></div><div class="kpi">${esc(t("dash.threats"))}<b>${num(s.threats.length)}</b></div></div>
<div class="muted">${esc(formatDate(s.started_at))} → ${esc(formatDate(s.finished_at))}${s.cancelled ? " · " + esc(t("summary.cancelled")) : ""}</div>
<h2>${esc(t("report.threats"))}</h2>${threatTable(s.threats)}`);
}

async function saveHtml(name: string, html: string) {
  const path = await pickSavePath(name, t("report.htmlFilter"));
  if (!path) return;
  await api.exportReport(path, html);
  toast(t("report.saved", { path }), "success");
}

const stamp = () => new Date().toISOString().slice(0, 10);
export async function exportSmartReport() {
  if (!smart.finishedAt) { toast(t("report.noSmart"), "warn"); return; }
  await saveHtml(`spinehog-smart-scan-${stamp()}.html`, smartReportHtml());
}
export async function exportScanReport(s: ScanSummary) {
  await saveHtml(`spinehog-scan-${stamp()}.html`, scanReportHtml(s));
}
