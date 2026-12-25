// How the interface is colored: choices kept in this browser.
const night = matchMedia("(prefers-color-scheme: dark)");

/** A setting stored under `key`, one of `ids`, the first when unset or unknown. */
function choice(key, ids) {
  let now = ids[0];
  try { const v = localStorage.getItem(key); if (ids.includes(v)) now = v; } catch { /* the default */ }
  return {
    get: () => now,
    set: (v) => { now = v; try { localStorage.setItem(key, v); } catch { /* lasts until the page is reloaded */ } apply(); },
  };
}

// Color-vision modes. Each one replaces only the signal colors (see app.css, which
// says how to add one). The setting appears once there is something to choose.
export const VISIONS = [{ id: "standard", name: "Standard" }];

export const look = choice("fj_look", ["system", "light", "dark"]);
export const vision = choice("fj_vision", VISIONS.map((v) => v.id));

export function apply() {
  const root = document.documentElement.dataset;
  root.look = look.get() === "system" ? (night.matches ? "dark" : "light") : look.get();
  root.vision = vision.get();
}
night.addEventListener("change", apply);
