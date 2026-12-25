// Light or dark: a choice kept in this browser, or the device's own setting.
const KEY = "fj_look";
const night = matchMedia("(prefers-color-scheme: dark)");
export const lookChoice = () => { try { return localStorage.getItem(KEY) || "system"; } catch { return "system"; } };
let current = lookChoice();
export function setLook(choice = current) {
  current = choice;
  try { localStorage.setItem(KEY, choice); } catch { /* lasts until the page is reloaded */ }
  document.documentElement.dataset.look = choice === "system" ? (night.matches ? "dark" : "light") : choice;
}
night.addEventListener("change", () => setLook());
