const nf = new Intl.NumberFormat();
export const num = (n) => nf.format(+n || 0);
export const plural = (n, one, many = one + "s") => `${num(n)} ${+n === 1 ? one : many}`;
export const list = (items) => new Intl.ListFormat(undefined, { type: "conjunction" }).format(items);

const scale = (n, units) => { for (const [size, unit] of units) if (n >= size) return `${(n / size).toFixed(n / size < 10 ? 1 : 0)} ${unit}`; return null; };
export const speed = (h) => ((+h || 0) <= 0 ? "" : scale(+h, [[1e12, "TH/s"], [1e9, "GH/s"], [1e6, "MH/s"], [1e3, "kH/s"]]) || `${h} H/s`);
export const bytes = (n) => scale(+n || 0, [[2 ** 40, "TiB"], [2 ** 30, "GiB"], [2 ** 20, "MiB"], [2 ** 10, "KiB"]]) || `${+n || 0} B`;

/** A keyspace, given as a BigInt or decimal string: it can exceed a JS number. */
export function big(value) {
  const n = BigInt(value);
  if (n < 1000000n) return nf.format(n);
  for (const [digits, word] of [[16, null], [13, "trillion"], [10, "billion"], [7, "million"]]) {
    const len = String(n).length;
    if (len < digits) continue;
    if (!word) { const s = String(n); return `${s[0]}.${s.slice(1, 3)} × 10${sup(len - 1)}`; }
    return `${nf.format(Number(n / 10n ** BigInt(digits - 3)) / 100 )} ${word}`;
  }
  return String(n);
}
const sup = (n) => [...String(n)].map((d) => "⁰¹²³⁴⁵⁶⁷⁸⁹"[d]).join("");

/** Whole percent that never says 100 before it is, nor 0 once it has begun. */
export function percent(p) {
  const v = Math.max(0, Math.min(1, +p || 0));
  if (v === 0 || v === 1) return `${v * 100}%`;
  return v < 0.01 ? "under 1%" : `${Math.min(99, Math.floor(v * 100))}%`;
}

export function duration(secs) {
  if (secs < 60) return "under a minute";
  const m = Math.round(secs / 60);
  if (m < 60) return `${m} min`;
  const h = secs / 3600;
  if (h < 10) return `${Math.floor(h)} h ${Math.round((h % 1) * 60)} min`.replace(" 0 min", "").replace(/(\d+) h 60 min/, (_, x) => `${+x + 1} h`);
  if (h < 48) return `${Math.round(h)} h`;
  return `${nf.format(Math.round(h / 24))} days`;
}
export const left = (eta) => { if (!eta) return ""; const s = (new Date(eta) - Date.now()) / 1000; return s <= 0 ? "almost done" : `about ${duration(s)} left`.replace("about under", "under"); };

export function ago(when) {
  if (!when) return "never";
  const s = Math.max(0, (Date.now() - new Date(when)) / 1000);
  if (s < 45) return "just now";
  if (s < 3600) return `${Math.max(1, Math.round(s / 60))} min ago`;
  if (s < 86400) return `${Math.round(s / 3600)} h ago`;
  if (s < 86400 * 14) return plural(Math.round(s / 86400), "day") + " ago";
  return new Date(when).toLocaleDateString();
}
export const date = (when) => (when ? new Date(when).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" }) : "");
export const day = (when) => (when ? new Date(when).toLocaleDateString(undefined, { dateStyle: "medium" }) : "");
export const hashType = (x) => (x.hash_type == null ? "Unknown type" : x.hash_type_name || `Hash type ${x.hash_type}`);
