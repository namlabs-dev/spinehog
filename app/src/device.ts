/** Android only: storage access, system bars, the Back button and uninstalling apps. */
import { api, errText, type FileReport, type Insets } from "./api";
import { t } from "./i18n";
import { goBack } from "./router";
import { emit, markResolved } from "./store";
import { btn, busy, callout, toast } from "./ui/components";
import { IS_ANDROID } from "./platform";

declare global {
  interface Window { __spinehogInsets?: (i: Insets) => void }
}

/** null until Android has answered. */
let storage: boolean | null = null;
export const storageMissing = () => IS_ANDROID && storage === false;

export async function checkStorage(): Promise<boolean> {
  try {
    const now = await api.storageAccess();
    if (now !== storage) { storage = now; emit("storage"); }
  } catch (e) { console.warn("storage access unknown", e); }
  return storage !== false;
}

export async function requestStorage(): Promise<void> {
  try { await api.requestStorageAccess(); } catch (e) { toast(errText(e), "error"); }
}

/** Explains why the access is needed and opens Android's page for it. Null when nothing is missing. */
export function storageCallout(): HTMLElement | null {
  if (!storageMissing()) return null;
  return callout("warn", t("phone.storage"), "folderLock",
    btn(t("phone.storageAllow"), (e) => busy(e.currentTarget as HTMLButtonElement, requestStorage), { variant: "tonal" }));
}

const UNINSTALL_WAIT_MS = 120_000;
/** Opens Android's uninstall dialog; `onGone` runs once the app has really been removed. */
export async function uninstallReport(r: FileReport, onGone?: () => void): Promise<void> {
  if (!r.app) return;
  const { package: name, label } = r.app;
  try { await api.uninstallApp(name); } catch (e) { toast(errText(e), "error"); return; }
  const until = Date.now() + UNINSTALL_WAIT_MS;
  const check = async () => {
    const there = await api.appInstalled(name).catch(() => true);
    if (!there) {
      markResolved(r.sha256, r.path, "uninstalled");
      toast(t("phone.uninstalledToast", { app: label }), "success");
      onGone?.();
    } else if (Date.now() < until) setTimeout(check, 1500);
  };
  setTimeout(check, 1500);
}

function applyInsets(i: Insets) {
  const s = document.documentElement.style;
  for (const side of ["top", "right", "bottom", "left"] as const) s.setProperty(`--inset-${side}`, `${i[side]}px`);
}

/** Back closes what is open on top first, then leaves the page, then the app. */
function onBack() {
  if (document.querySelector(".overlay, .drawer-wrap, .browser")) {
    document.dispatchEvent(new KeyboardEvent("keydown", { key: "Escape" }));
    return;
  }
  if (!goBack()) void api.leaveApp();
}

export async function setupDevice() {
  if (!IS_ANDROID) return;
  window.__spinehogInsets = applyInsets;
  void api.windowInsets().then(applyInsets).catch((e) => console.warn("insets unavailable", e));
  // The user grants the access in Android's settings and then comes back.
  document.addEventListener("visibilitychange", () => { if (document.visibilityState === "visible") void checkStorage(); });
  window.addEventListener("focus", () => void checkStorage());
  await checkStorage();
  if (!("__TAURI_INTERNALS__" in window)) return;
  const { onBackButtonPress } = await import("@tauri-apps/api/app");
  await onBackButtonPress(onBack);
}
