/** Where the UI is running. The phone version has its own navigation, wording and fewer features. */
export const IS_ANDROID = /Android/i.test(navigator.userAgent)
  || (import.meta.env.DEV && new URLSearchParams(location.search).get("os") === "android");

document.documentElement.dataset.os = IS_ANDROID ? "android" : "desktop";
