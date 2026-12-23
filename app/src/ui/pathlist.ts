import { h, mount } from "./dom";
import { icon } from "./icons";
import { btn } from "./components";
import { t } from "../i18n";
import { pickFolders } from "../api";

/**
 * Editable list of paths (or other strings). Folders are added through the native picker;
 * when `allowTyping` is set, a text field allows entering values manually (e.g. hashes, globs).
 */
export function pathList(initial: string[], onChange: (values: string[]) => unknown, o: { addLabel?: string; emptyText?: string; allowTyping?: boolean; placeholder?: string; pick?: boolean; status?: (v: string) => HTMLElement | null } = {}): HTMLElement {
  let values = [...initial];
  const list = h("ul", { class: "path-list list" });
  const commit = () => { draw(); onChange([...values]); };
  const draw = () => {
    mount(list, values.length
      ? values.map((v, i) => h("li", null,
        icon(o.pick === false ? "fingerprint" : "folder", 24),
        h("span", { class: "mono pl-val", title: v }, v),
        o.status ? o.status(v) : null,
        btn(t("common.remove"), () => { values.splice(i, 1); commit(); }, { iconOnly: true, icon: "x", variant: "ghost" })))
      : h("li", { class: "pl-empty" }, o.emptyText ?? t("common.none")));
  };
  draw();
  const input = o.allowTyping ? h("input", { type: "text", placeholder: o.placeholder ?? "", "aria-label": o.placeholder ?? o.addLabel ?? "" }) : null;
  const addTyped = () => {
    if (!input) return;
    const v = input.value.trim();
    if (v && !values.includes(v)) { values.push(v); commit(); }
    input.value = "";
  };
  input?.addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); addTyped(); } });
  return h("div", { class: "path-editor list" }, list,
    h("div", { class: "pl-add" },
      input,
      input ? btn(t("common.add"), addTyped, { variant: "tonal" }) : null,
      o.pick !== false ? btn(o.addLabel ?? t("common.addFolder"), async () => {
        const picked = await pickFolders(o.addLabel);
        let changed = false;
        for (const p of picked) if (!values.includes(p)) { values.push(p); changed = true; }
        if (changed) commit();
      }, { variant: "ghost", icon: "plus" }) : null));
}
