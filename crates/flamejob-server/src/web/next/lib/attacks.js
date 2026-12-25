// What each attack is, in plain words, and the inputs it takes. Mirrors the
// server's check (`rerun_prefill::check_attack_inputs`), which has the last word.
export const ATTACKS = [
  { mode: 0, name: "Try a wordlist", text: "Every word in a list, with optional rules that vary each word.", wordlist: true, rules: true },
  { mode: 3, name: "Try every combination", text: "Every password of a pattern, such as six digits.", mask: true },
  { mode: 6, name: "Word, then pattern", text: "Each word with characters added at the end, like summer24.", wordlist: true, mask: true },
  { mode: 7, name: "Pattern, then word", text: "Each word with characters added in front, like 24summer.", wordlist: true, mask: true },
  { mode: 1, name: "Join two wordlists", text: "Each word of one list followed by each word of another.", wordlist: true, wordlist2: true },
];
export const attack = (mode) => ATTACKS.find((a) => a.mode === mode) || { mode, name: `Attack ${mode}`, text: "" };

const SETS = { l: 26n, u: 26n, d: 10n, h: 16n, H: 16n, s: 33n, a: 95n, b: 256n };

/** Positions in a mask ("?x" is one), or null when the last "?" has no letter. */
export function maskParts(mask) {
  const out = [];
  for (let i = 0; i < mask.length; i++) {
    if (mask[i] !== "?") { out.push(mask[i]); continue; }
    if (++i >= mask.length) return null;
    out.push("?" + mask[i]);
  }
  return out;
}

/** How many passwords a mask covers, or null when it uses a custom set. */
export function maskSize(mask) {
  const parts = maskParts(mask);
  if (!parts || !parts.length) return null;
  let n = 1n;
  for (const p of parts) {
    if (p.length === 1 || p === "??") continue;
    if (!SETS[p[1]]) return null;
    n *= SETS[p[1]];
  }
  return n;
}

export const CHARSETS = [
  ["?d", "Digits (0-9)"],
  ["?l", "Lowercase letters"],
  ["?u", "Uppercase letters"],
  ["?a", "Any keyboard character"],
];
