import "@fontsource-variable/roboto";
import "@fontsource/roboto-mono/400.css";
import "@fontsource/roboto-mono/500.css";
import "./theme/colors.css";
import "./styles.css";
import "./android.css";
import { IS_ANDROID } from "./platform";
import { IN_TAURI, IS_MOCK } from "./api";
import { applyLanguage, applyTheme, buildShell, refreshSidebar, showDropOverlay } from "./shell";
import { go, initRouter } from "./router";
import { loadConfig, refreshOverview, refreshQuarantine } from "./store";
import { resolveLang, setLang, t, translateDom } from "./i18n";
import { startScan } from "./pages/scans";
import { toast } from "./ui/components";
import { setupDevice } from "./device";

// Pages register themselves with the router on import.
import "./pages/dashboard";
import "./pages/smart";
import "./pages/scans";
import "./pages/protection";
import "./pages/health";
import "./pages/network";
import "./pages/processes";
import "./pages/privacy";
import "./pages/startup";
import "./pages/tools";
import "./pages/quarantine";
import "./pages/history";
import "./pages/settings";

declare global {
  interface Window { __spinehogQuickScan?: () => void }
}

async function setupDragDrop() {
  if (!IN_TAURI || IS_ANDROID) return;
  const { getCurrentWebview } = await import("@tauri-apps/api/webview");
  await getCurrentWebview().onDragDropEvent((ev) => {
    const p = ev.payload;
    if (p.type === "enter" || p.type === "over") showDropOverlay(true);
    else if (p.type === "leave") showDropOverlay(false);
    else if (p.type === "drop") {
      showDropOverlay(false);
      if (p.paths.length) {
        go("scans");
        startScan({ type: "custom", paths: p.paths });
      }
    }
  });
}

async function boot() {
  applyTheme();
  setLang(resolveLang(""));
  const app = document.getElementById("app")!;
  const main = buildShell(app);
  initRouter(main);
  translateDom(document.body);

  // Tray menu "Quick scan" hook (called from the Rust side via eval).
  window.__spinehogQuickScan = () => { go("scans", "quick"); };

  try {
    const cfg = await loadConfig(true);
    applyTheme(cfg.theme || "system");
    await applyLanguage(cfg.language, false);
  } catch (e) {
    console.warn("config unavailable", e);
  }
  setupDevice().catch((e) => console.warn("device setup incomplete", e));
  go("dashboard");
  await Promise.allSettled([refreshOverview(), refreshQuarantine()]);
  refreshSidebar();
  setInterval(refreshSidebar, 5000);
  setupDragDrop().catch((e) => console.warn("drag & drop unavailable", e));
  if (IS_MOCK) toast(t("common.previewMode"), "info");
}

boot();
