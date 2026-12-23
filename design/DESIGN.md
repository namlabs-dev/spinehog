# Spinehog design

Material Design 3, desktop. Tokens live in `app/src/theme/colors.css` (colour, light and dark) and at the top of `app/src/styles.css` (type, shape, motion). Never hard-code a colour in a page.

- **Colour:** seed `#0B5C44`, neutral white (or near-black) page. Green is for actions and selection. The `--hero-*` tokens colour the state: green fine or scanning, amber needs attention, red malware. State always comes with a title and the hedgehog pose, never colour alone. Regenerate with `scripts/colors.mjs`.
- **Hedgehog:** `app/src/ui/hedgehog.ts`. The coat is the message: asleep when fine, spines up while scanning, frowning when something needs attention, long red spines for malware. One per screen, only in the hero and empty states. Motion stops with reduced motion.
- **Type:** Roboto for text, Roboto Mono for paths, hashes and commands. Both are bundled; the app loads nothing from the network.
- **Icons:** Material Symbols, outlined; filled only for the selected destination and status icons.
- **Layout:** 264px navigation drawer, 88px rail at 1040px and below. Content is 840px wide, 1120px for tables. `hero()` opens Home, a running scan and its result.
- **Lists:** flat rows on the page, no boxes; `navRow()` makes the whole row open something. Row actions line up with the text.
- **Buttons:** one filled button per view, in the hero when there is one. Tonal or text for row actions. Dialog actions are text buttons.
- **Feedback:** one snackbar at a time; side sheet for threat details; dialogs only for decisions.
- **Do not use:** gradients, card borders, icons in tinted squares, all-caps labels, pill badges, emoji.
- **App icon:** `app/app-icon.svg`; regenerate with `npx tauri icon app-icon.svg` in `app/`, then delete the `android` and `ios` folders.

## Phone (Android)

Same tokens and components; the differences are in `app/src/android.css` under `[data-os="android"]`.

- **Navigation:** bottom navigation bar with five destinations. Security health and History open from Home, with a back arrow. The system back button does the same.
- **Layout:** one column, 16px margins. Buttons and choices go under their text instead of squeezing it. Touch targets are at least 48px.
- **Insets:** the app draws edge to edge. `MainActivity.kt` sends the sizes, the page uses `--inset-top` and the others.
- **Wording:** `app/src/i18n/android.ts` replaces desktop wording. Never promise background protection here: there is none.
- **Icon:** vector drawables in `app/src-tauri/gen/android/app/src/main/res`, drawn from `app-icon.svg`.
