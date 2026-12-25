// Hash routing: "#/jobs/<id>" → ["jobs", "<id>"].
import { useEffect, useState } from "../vendor/hooks.js";

const read = () => {
  const raw = location.hash.replace(/^#\/?/, "").split("?")[0];
  return raw.split("/").filter(Boolean).map((p) => {
    try { return decodeURIComponent(p); } catch { return p; }
  });
};

export const href = (...parts) => "#/" + parts.map(encodeURIComponent).join("/");
export const go = (...parts) => { location.hash = href(...parts); };

export function useRoute() {
  const [route, setRoute] = useState(read);
  useEffect(() => {
    const on = () => setRoute((old) => { const now = read(); return now.join("/") === old.join("/") ? old : now; });
    on(); // the address may have changed between the first render and now
    addEventListener("hashchange", on);
    return () => removeEventListener("hashchange", on);
  }, []);
  return route;
}
