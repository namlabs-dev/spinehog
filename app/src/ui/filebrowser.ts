/** Full-screen folder and file chooser for Android, where the system chooser gives no real paths. */
import { api, errText, type FolderEntry } from "../api";
import { t } from "../i18n";
import { formatBytes } from "../format";
import { storageCallout, checkStorage } from "../device";
import { on } from "../store";
import { h, mount } from "./dom";
import { icon } from "./icons";
import { btn, callout, spinner } from "./components";

const MAX_ROWS = 500;

export function browse(o: { folder: boolean; title?: string; extensions?: string[]; confirm?: string }): Promise<string[]> {
  return new Promise((resolve) => {
    const picked = new Set<string>();
    let here = "";
    let parent: string | null = null;
    let token = 0;
    const prevFocus = document.activeElement as HTMLElement | null;

    const close = (result: string[]) => {
      document.removeEventListener("keydown", onKey);
      off();
      el.remove();
      prevFocus?.focus?.();
      resolve(result);
    };
    const up = () => (parent ? void open(parent) : close([]));
    const onKey = (e: KeyboardEvent) => { if (e.key === "Escape") up(); };

    const where = h("div", { class: "browser-path" });
    const list = h("div", { class: "browser-list" });
    const ok = btn("", () => close(o.folder ? [here] : [...picked]), { variant: "primary" });
    const label = () => {
      ok.textContent = o.folder ? o.confirm ?? t("phone.useFolder") : t("phone.useFiles", { count: picked.size });
      ok.disabled = o.folder ? !here : !picked.size;
    };

    const folderRow = (f: FolderEntry) => h("li", null,
      h("button", { type: "button", class: "browser-row", on: { click: () => void open(f.path) } },
        icon("folder", 24, "", true), h("span", { class: "item-text" }, f.name), icon("chevronRight", 24)));
    const fileRow = (f: FolderEntry) => {
      if (o.folder) {
        return h("li", null, h("div", { class: "browser-row is-file" }, icon("fileText", 24),
          h("span", { class: "item-text" }, f.name), h("span", { class: "browser-size" }, formatBytes(f.size))));
      }
      const box = h("input", { type: "checkbox", checked: picked.has(f.path) });
      box.addEventListener("change", () => { if (box.checked) picked.add(f.path); else picked.delete(f.path); label(); });
      return h("li", null, h("label", { class: "browser-row" }, icon("fileText", 24),
        h("span", { class: "item-text" }, f.name, h("span", { class: "browser-size" }, formatBytes(f.size))), box));
    };

    async function open(path?: string) {
      const mine = ++token;
      mount(list, spinner(t("common.loading")));
      try {
        const f = await api.listFolder(path);
        if (mine !== token) return;
        here = f.path;
        parent = f.parent;
        const root = parent === null;
        mount(where, root ? null : btn(t("phone.up"), up, { iconOnly: true, icon: "arrowUp", variant: "ghost" }),
          h("span", { class: "item-text" }, root ? t("phone.storageName") : here.split("/").pop()));
        const files = o.extensions ? f.files.filter((x) => o.extensions!.includes(x.name.split(".").pop()!.toLowerCase())) : f.files;
        const rows = [...f.folders.map(folderRow), ...files.slice(0, MAX_ROWS).map(fileRow)];
        mount(list, storageCallout(),
          rows.length ? h("ul", { class: "list" }, rows) : h("p", { class: "browser-empty" }, t("phone.emptyFolder")),
          files.length > MAX_ROWS ? h("p", { class: "browser-empty" }, t("unchecked.more", { count: files.length - MAX_ROWS })) : null);
        list.scrollTop = 0;
      } catch (e) {
        if (mine !== token) return;
        mount(list, storageCallout() ?? callout("bad", errText(e)));
      }
      label();
    }

    const el = h("div", { class: "browser", role: "dialog", "aria-modal": "true", "aria-label": o.title ?? "" },
      h("header", { class: "browser-head" },
        btn(t("common.close"), () => close([]), { iconOnly: true, icon: "x", variant: "ghost" }),
        h("h2", null, o.title ?? "")),
      where, list,
      h("footer", { class: "browser-foot" }, ok));
    const off = on("storage", () => void open(here || undefined));
    document.addEventListener("keydown", onKey);
    document.body.appendChild(el);
    label();
    void checkStorage().then(() => open());
  });
}
