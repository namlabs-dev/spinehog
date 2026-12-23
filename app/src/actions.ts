/** One-click actions shared by the Dashboard, Protection page and Smart Scan. */
import { api, errText } from "./api";
import { t } from "./i18n";
import { emit, patchConfig, refreshOverview, refreshShield, store } from "./store";
import { toast } from "./ui/components";
import { refreshSidebar } from "./shell";

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

export async function enableRealtime(): Promise<boolean> {
  try {
    const warning = await api.startProtection();
    toast(t("protect.starting"), "info");
    // Loading the rules can take a while on a slow disk, so wait up to 20 seconds.
    let running = false;
    for (let i = 0; i < 33 && !running; i++) {
      await sleep(600);
      running = (await api.protectionStatus()).running;
    }
    await refreshOverview();
    refreshSidebar();
    if (!running) toast(t("protect.startFailed"), "error");
    else toast(warning || t("protect.started"), warning ? "warn" : "success");
    return running;
  } catch (e) {
    toast(errText(e), "error");
    return false;
  }
}

export async function disableRealtime(): Promise<boolean> {
  try {
    if (store.overview?.service.installed) toast(t("protect.stopWithService"), "info");
    await api.stopProtection();
    await sleep(1200);
    await refreshOverview();
    refreshSidebar();
    return true;
  } catch (e) {
    toast(errText(e), "error");
    return false;
  }
}

export async function setRansomwareShield(enabled: boolean): Promise<boolean> {
  try {
    await patchConfig({ ransomware_shield: enabled });
    try { store.shield = await api.applyRansomwareShield(); emit("shield"); } catch (e) { toast(errText(e), "error"); await refreshShield(); }
    toast(t(enabled ? "rs.enabledToast" : "rs.disabledToast"), enabled ? "success" : "info");
    return true;
  } catch (e) {
    toast(errText(e), "error");
    return false;
  }
}

export async function setSchedule(mode: string, hour?: number): Promise<boolean> {
  try {
    await patchConfig(hour === undefined ? { scheduled_scan: mode } : { scheduled_scan: mode, scheduled_hour: hour });
    toast(t("sched.saved"), "success");
    return true;
  } catch (e) {
    toast(errText(e), "error");
    return false;
  }
}
