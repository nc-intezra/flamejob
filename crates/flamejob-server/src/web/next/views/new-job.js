// Start a job in three steps: the hashes, the attack, a last look.
import { html, useEffect, useMemo, useRef, useState, useSession, Button, Check, Choices, Field, Note, Page, Problem, toast } from "../lib/ui.js";
import { useLive, refresh } from "../lib/live.js";
import { api, uploadHashes } from "../lib/api.js";
import { go } from "../lib/router.js";
import { big, bytes, num, percent, plural } from "../lib/format.js";
import { ATTACKS, attack, CHARSETS, maskParts, maskSize } from "../lib/attacks.js";
import { Browse, FilePick, RuleList } from "./files.js";

const fresh = () => ({
  step: 0, source: "new", file: null, pasted: "", listId: "", type: null, sensitive: false,
  mode: 0, w1: "", w2: "", rules: [], mask: "", extra: "", full: false, command: "", name: "",
  picked: false, // the hash type was chosen by hand, so detection must not replace it
  uploaded: null, // { id, sensitive }: the hashlist made by a start that was then refused
  starting: false, sent: null, problem: null, stop: new AbortController(),
});
// Kept outside the component so looking at another screen doesn't lose the form.
let draft = fresh(), redraw = () => {};
export const clearDraft = () => { draft.stop.abort(); draft = fresh(); redraw(); };

/** Runs `fn(signal-like isCurrent)` shortly after `key` stops changing. */
function useDelayed(key, fn, ms = 300) {
  const [state, set] = useState({});
  useEffect(() => {
    let live = true;
    if (key === null) { set({}); return; }
    set((s) => ({ ...s, busy: true }));
    const t = setTimeout(() => fn().then((data) => live && set({ data, for: key }), (error) => live && set({ error, for: key })), ms);
    return () => { live = false; clearTimeout(t); };
  }, [key]);
  return state;
}

// ---- hash type ----
const typeLabel = (t) => `${t.name || "Hash type"} (${t.mode})`;
function TypePick({ value, onChange }) {
  const types = useLive("/hash-types", { every: 0 });
  const [text, setText] = useState(null), [open, setOpen] = useState(false), [at, setAt] = useState(0);
  const listRef = useRef();
  const q = (text ?? "").trim().toLowerCase();
  const hits = useMemo(() => {
    const all = types.data || [];
    if (!q) return [...all].sort((a, b) => b.common - a.common).slice(0, 60);
    const score = (t) => (String(t.mode) === q ? 0 : t.name.toLowerCase() === q ? 1 : String(t.mode).startsWith(q) ? 2 : t.name.toLowerCase().startsWith(q) ? 3 : q.split(/\s+/).every((w) => t.name.toLowerCase().includes(w)) ? 4 : 9);
    const found = all.map((t) => [score(t), t]).filter(([s]) => s < 9).sort((a, b) => a[0] - b[0] || b[1].common - a[1].common || a[1].mode - b[1].mode).map(([, t]) => t);
    // A number hashcat knows but this server's list doesn't still works.
    if (/^\d{1,6}$/.test(q) && !all.some((t) => String(t.mode) === q)) found.unshift({ mode: Number(q), name: "" });
    return found.slice(0, 60);
  }, [types.data, q]);
  const pick = (t) => { onChange(t); setText(null); setOpen(false); };
  const keys = (e) => {
    if (e.key === "ArrowDown" || e.key === "ArrowUp") {
      e.preventDefault(); setOpen(true);
      const n = Math.max(0, Math.min(hits.length - 1, open ? at + (e.key === "ArrowDown" ? 1 : -1) : 0));
      setAt(n); requestAnimationFrame(() => listRef.current?.children[n]?.scrollIntoView({ block: "nearest" }));
    } else if (e.key === "Enter" && open) { e.preventDefault(); if (hits[at]) pick(hits[at]); }
    else if (e.key === "Escape" && open) { e.stopPropagation(); setOpen(false); setText(null); }
  };
  return html`<div class="field"><label for="hash-type">Hash type</label><div class="combo" onFocusOut=${(e) => { if (!e.currentTarget.contains(e.relatedTarget)) { setOpen(false); setText(null); } }}>
    <input id="hash-type" role="combobox" autocomplete="off" spellcheck=${false} aria-expanded=${open ? "true" : "false"} aria-controls="hash-type-list" aria-autocomplete="list" aria-activedescendant=${open && hits[at] ? `ht-${hits[at].mode}` : undefined}
      placeholder="Search by name or number, such as NTLM or 1000" value=${text ?? (value ? typeLabel(value) : "")}
      onFocus=${(e) => e.currentTarget.select()} onClick=${() => { setOpen(true); setAt(0); }} onInput=${(e) => { setText(e.currentTarget.value); setAt(0); setOpen(true); }} onKeyDown=${keys} />
    ${open && html`<div class="combo-list" role="listbox" id="hash-type-list" aria-label="Hash types" ref=${listRef}>
      ${hits.length ? hits.map((t, i) => html`<div role="option" id=${`ht-${t.mode}`} key=${t.mode} aria-selected=${i === at ? "true" : "false"} onMouseDown=${(e) => e.preventDefault()} onMouseMove=${() => at !== i && setAt(i)} onClick=${() => pick(t)}><span>${t.name || "Not in the list, use this number"}</span><span class="soft">${t.mode}</span></div>`)
        : html`<p class="soft" style=${{ padding: "8px 10px" }}>${types.error ? "Could not load the list. Type hashcat's number instead." : "Nothing matches. Hashcat's own number works too."}</p>`}</div>`}</div></div>`;
}

const lines = (text) => text.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);

// ---- step 1 ----
function Hashes({ d, set, next }) {
  const lists = useLive("/hashlists");
  const [over, setOver] = useState(false), [head, setHead] = useState(null);
  // Only the start of a file is read here: it can be gigabytes.
  useEffect(() => {
    let live = true;
    if (!d.file) { setHead(null); return; }
    const size = 1 << 20;
    d.file.slice(0, size).text().then((t) => {
      if (!live) return;
      const whole = d.file.size <= size, all = lines(whole ? t : t.slice(0, t.lastIndexOf("\n") + 1));
      setHead({ all, count: whole ? all.length : null });
    }, () => live && setHead({ all: [], count: 0, bad: true }));
    return () => { live = false; };
  }, [d.file]);
  const sample = d.source === "new" ? (d.file ? head?.all : lines(d.pasted)) || [] : [];
  const key = sample.length ? sample.slice(0, 50).join("\n") : null;
  const fits = useDelayed(key, () => api.post("/hash-types/detect", { lines: sample.slice(0, 50) }));
  const current = fits.for === key ? fits.data : null;
  useEffect(() => {
    if (!current || d.picked || (d.type && current.candidates.some((t) => t.mode === d.type.mode))) return;
    set({ type: current.candidates.find((t) => t.mode === current.suggested) || null, uploaded: null });
  }, [current]);
  const take = (file) => file && set({ file, pasted: "", name: d.name || file.name.replace(/\.[^.]+$/, ""), type: null, picked: false, uploaded: null });
  const count = d.file ? head?.count : sample.length;
  const ready = d.source === "old" ? !!d.listId : (d.file ? head && !head.bad && d.file.size > 0 : sample.length > 0) && !!d.type;
  const other = current?.candidates.filter((t) => t.mode !== d.type?.mode).slice(0, 6) || [];
  return html`<div class="step-body">
    <${Choices} columns legend="Which hashes?" value=${d.source} onChange=${(source) => set({ source })} options=${[
      { value: "new", title: "Add new hashes", text: "From a file, or pasted in." },
      { value: "old", title: "Use a hashlist from before", text: "Try another attack on hashes already here.", disabled: !lists.data?.length }]} />
    ${d.source === "old" ? html`<${Field} label="Hashlist"><select value=${d.listId} onChange=${(e) => set({ listId: e.currentTarget.value })}><option value="">Choose one</option>
        ${(lists.data || []).map((h) => html`<option key=${h.id} value=${h.id}>${h.name}: ${num(h.cracked)} of ${num(h.total)} found</option>`)}</select><//>`
    : html`<div class=${`drop ${over ? "is-over" : ""}`} onDragOver=${(e) => { e.preventDefault(); setOver(true); }} onDragLeave=${(e) => { if (!e.currentTarget.contains(e.relatedTarget)) setOver(false); }} onDrop=${(e) => { e.preventDefault(); setOver(false); take(e.dataTransfer.files[0]); }}>
        ${d.file ? html`<div class="inline"><span><b>${d.file.name}</b> <span class="soft">${bytes(d.file.size)}${count != null ? `, ${plural(count, "hash", "hashes")}` : ""}</span></span><${Browse} label="Choose another" onFiles=${(f) => take(f[0])} /><${Button} onClick=${() => set({ file: null, type: null, picked: false, uploaded: null })}>Remove<//></div>`
          : html`<div class="actions"><${Browse} label="Choose a file" onFiles=${(f) => take(f[0])} /><span class="soft">or drop one here, one hash per line</span></div>
            <label class="sr" for="paste">Paste hashes</label><textarea id="paste" rows="4" spellcheck=${false} placeholder="Or paste hashes here, one per line" value=${d.pasted} onInput=${(e) => set({ pasted: e.currentTarget.value, uploaded: null, ...(e.currentTarget.value.trim() ? {} : { type: null, picked: false }) })}></textarea>`}</div>
      ${d.file && (d.file.size === 0 || head?.bad) && html`<${Problem}>${head?.bad ? "This file can't be read. Choose it again." : "This file is empty."}<//>`}
      ${sample.length > 0 && html`<${TypePick} value=${d.type} onChange=${(type) => set({ type, picked: true, uploaded: null })} />
        <div aria-live="polite" class="stack">
        ${fits.busy ? html`<p class="soft">Checking what type of hash this is…</p>`
          : fits.error ? html`<${Note} tone="warn">The type could not be checked. Choose it above.<//>`
          : current?.mixed_at ? html`<${Note} tone="warn">Line ${current.mixed_at} looks like a different type from the lines before it. A job cracks one type, so split the file first.<//>`
          : current && !current.candidates.length ? html`<${Note} tone="warn">These lines don't look like any known hash. If they start with user names, remove those. Or choose the type above.<//>`
          : other.length > 0 && html`<div><p class="soft">${d.type ? "It could also be:" : `${plural(current.candidates.length, "type")} look like this. Choose the one these hashes came from:`}</p><div class="chips">${other.map((t) => html`<button type="button" class="chip" key=${t.mode} onClick=${() => set({ type: t, picked: true, uploaded: null })}>${t.name}</button>`)}</div></div>`}</div>
        <${Check} label="These hashes are sensitive" hint="They are never sent to rented cloud machines. You can change this later." checked=${d.sensitive} onChange=${(sensitive) => set({ sensitive })} />`}`}
    <div class="actions"><${Button} kind="primary" disabled=${!ready} onClick=${next}>Next: choose the attack<//></div></div>`;
}

// ---- step 2 ----
export function MaskInput({ value, onChange, placeholder, hint }) {
  const size = maskSize(value), parts = maskParts(value);
  const add = (set) => onChange(value + set);
  return html`<div class="field"><label for="mask">Pattern</label>
    <input id="mask" class="mono" spellcheck=${false} autocomplete="off" placeholder=${placeholder} value=${value} onInput=${(e) => onChange(e.currentTarget.value)} aria-describedby="mask-help" />
    <div class="chips" aria-label="Add a character">${CHARSETS.map(([set, name]) => html`<button type="button" class="chip" key=${set} onClick=${() => add(set)}>${name}</button>`)}
      ${value && html`<${Button} kind="link" onClick=${() => onChange(parts ? parts.slice(0, -1).join("") : value.slice(0, -1))}>Remove last<//>`}</div>
    <p class="hint" id="mask-help">${hint && !value ? hint : !value ? "Each button adds one character. Other text is used as it is: 2026?d?d is 2026 and two digits."
      : parts === null ? "The last ? needs a letter after it."
      : `${plural(parts.length, "character")}${size ? `, ${big(size)} combinations` : ""}.`}</p></div>`;
}

function Checked({ check }) {
  const r = check.data;
  if (check.error) return html`<${Problem} title="Could not check this" error=${check.error} />`;
  if (!r) return html`<p class="soft" role="status">Checking…</p>`;
  const bad = r.derived ? [r.derived.wordlist, r.derived.wordlist2, ...r.derived.rules].filter((x) => x && x.status !== "resolved") : [];
  const why = { ambiguous: "matches more than one uploaded file", not_found: "isn't an uploaded file", wrong_kind: "is a different kind of file" };
  return html`<div class="stack" role="status">${!r.ok && html`<div class="problem"><strong>This can't run yet</strong><ul style=${{ paddingLeft: "20px" }}>
      ${r.errors.map((e) => html`<li key=${e.index + e.token}><code>${e.token}</code> ${e.reason}</li>`)}${bad.filter((b) => !r.errors.some((e) => e.token === b.raw)).map((b) => html`<li key=${b.raw}><code>${b.raw}</code> ${why[b.status] || b.status}</li>`)}</ul></div>`}
    ${r.ok && r.normalized.some((x) => x === "-i" || x.startsWith("--increment")) && html`<${Note} tone="warn">A job with --increment can't be split between machines, so it fails when it starts. Leave it out and start one job per length.<//>`}
    ${r.ok && r.effective_preview.length > 0 && html`<div><p class="soft">What machines will run:</p><pre>${r.effective_preview.join(" ")}</pre></div>`}</div>`;
}

const inputsReady = (d) => {
  const a = attack(d.mode);
  return (!a.wordlist || d.w1) && (!a.wordlist2 || d.w2) && (!a.mask || (d.mask.trim() && maskParts(d.mask.trim())));
};
// Validation of the parts typed by hand; the server checks again when the job starts.
function useArgCheck(d) {
  const raw = d.full ? d.command.trim() : d.extra.trim();
  const mode = d.full ? "full_custom" : "semi_custom";
  const key = raw ? JSON.stringify([mode, raw, d.mode, d.source === "old" ? d.listId : null]) : null;
  const check = useDelayed(key, () => api.post("/jobs/args/validate", { raw, attack_mode: d.mode, mode, hashlist_id: d.source === "old" ? d.listId : null }));
  const now = check.for === key && !check.busy;
  return { ...check, needed: !!raw, ok: !raw ? !d.full : now && !!check.data?.ok, now };
}

function Attack({ d, set, next, check }) {
  const spec = attack(d.mode);
  const inputs = html`
    ${spec.wordlist && html`<${FilePick} label=${spec.wordlist2 ? "First wordlist" : "Wordlist"} kind="wordlist" value=${d.w1} onChange=${(w1) => set({ w1 })} />`}
    ${spec.wordlist2 && html`<${FilePick} label="Second wordlist" kind="wordlist" value=${d.w2} onChange=${(w2) => set({ w2 })} />`}
    ${spec.mask && html`<${MaskInput} value=${d.mask} onChange=${(mask) => set({ mask })} placeholder="?d?d?d?d" />`}
    ${spec.rules && html`<${RuleList} value=${d.rules} onChange=${(rules) => set({ rules })} />`}`;
  const derived = check.data?.derived, chosen = d.source === "new" ? d.type?.mode : null;
  const clash = d.full && derived?.hash_type != null && chosen != null && derived.hash_type !== chosen;
  return html`<div class="step-body">
    ${d.full ? html`<${Field} label="Hashcat command" hint="Name uploaded wordlists and rules by their file name. Leave out the hash file: the hashes from step 1 are used."><textarea rows="3" spellcheck=${false} placeholder="-a 0 rockyou.txt -r best64.rule -O" value=${d.command} onInput=${(e) => set({ command: e.currentTarget.value })}></textarea><//>`
      : html`<${Choices} legend="How should flamejob search?" value=${d.mode} onChange=${(mode) => set({ mode })} options=${ATTACKS.map((a) => ({ value: a.mode, title: a.name, text: a.text, body: inputs }))} />
        <details open=${!!d.extra}><summary>Extra hashcat options</summary><${Field} label="Options" hint="For tuning, such as -O for faster kernels with shorter passwords. The hashes, the attack and its files stay as chosen above."><input class="mono" spellcheck=${false} placeholder="-O -w 3" value=${d.extra} onInput=${(e) => set({ extra: e.currentTarget.value })} /><//></details>`}
    ${check.needed && html`<${Checked} check=${check} />`}
    ${clash && html`<${Problem}>The command says hash type ${derived.hash_type}, but step 1 says ${typeLabel(d.type)}. Make them the same.<//>`}
    <div><${Button} kind="link" onClick=${() => set({ full: !d.full })}>${d.full ? "Choose the attack from a list instead" : "Type the hashcat command instead"}<//></div>
    <div class="actions"><${Button} kind="primary" disabled=${!check.ok || clash || (!d.full && !inputsReady(d))} onClick=${next}>Next: check and start<//></div></div>`;
}

// ---- step 3 ----
function Review({ d, set, check, list }) {
  const { can } = useSession();
  const files = useLive("/files", { every: 0 }), agents = useLive(can("view_stats") || can("manage_agents") ? "/agents" : null);
  const file = (id) => files.data?.find((f) => f.id === id)?.name || "…";
  const spec = attack(d.mode);
  const online = agents.data?.filter((a) => a.connected).length;
  const auto = d.source === "old" ? `${list?.name || "job"}: ${d.full ? "custom command" : spec.name.toLowerCase()}` : d.file ? d.file.name.replace(/\.[^.]+$/, "") : "Pasted hashes";
  // The work belongs to this draft, not to the screen: it goes on if the person looks
  // elsewhere, and stops if they discard it.
  const start = async () => {
    const gone = () => d !== draft;
    set({ starting: true, problem: null });
    try {
      const name = d.name.trim() || auto;
      let listId = d.listId;
      if (d.source === "new") {
        if (!d.uploaded) {
          const { sensitive } = d;
          const made = await api.post("/hashlists", { name: d.file?.name || name, hash_type: d.type.mode, sensitive });
          if (gone()) return;
          const r = await uploadHashes(made.id, d.file || d.pasted, (sent) => set({ sent }), d.stop.signal);
          if (!r.total) throw new Error("No hashes were found in what you added.");
          set({ uploaded: { id: made.id, sensitive } }); // a second try after a refusal reuses it
        } else if (d.uploaded.sensitive !== d.sensitive) {
          await api.put(`/hashlists/${d.uploaded.id}/sensitive`, { sensitive: d.sensitive });
          set({ uploaded: { ...d.uploaded, sensitive: d.sensitive } });
        }
        listId = d.uploaded.id;
      }
      if (gone()) return;
      const config = d.full ? { rule_file_ids: [], extra_args: [], arg_mode: "full_custom", custom_raw: d.command.trim() } : {
        wordlist_file_id: spec.wordlist ? d.w1 : null, wordlist_file_id2: spec.wordlist2 ? d.w2 : null,
        rule_file_ids: spec.rules ? d.rules : [], mask: spec.mask ? d.mask.trim() : null, extra_args: [],
        ...(d.extra.trim() ? { extra_args: check.data.normalized, arg_mode: "semi_custom", custom_raw: d.extra.trim() } : {}),
      };
      const job = await api.post("/jobs", { name, hashlist_id: listId, attack_mode: d.full ? check.data?.derived?.attack_mode ?? 0 : d.mode, config });
      toast(`Started “${job.name}”`);
      const here = location.hash.startsWith("#/new");
      await refresh("/jobs", "/hashlists");
      if (gone()) return;
      clearDraft();
      if (here) go("jobs", job.id);
    } catch (problem) { set({ problem }); }
    finally { set({ starting: false, sent: null }); }
  };
  return html`<div class="step-body"><div class="review"><dl class="facts">
      <dt>Hashes</dt><dd>${d.source === "old" ? list?.name : d.file ? d.file.name : plural(lines(d.pasted).length, "pasted hash", "pasted hashes")}</dd>
      <dt>Hash type</dt><dd>${d.source === "old" ? list && `Type ${list.hash_type}` : typeLabel(d.type)}</dd>
      ${d.full ? html`<dt>Command</dt><dd class="mono">${d.command.trim()}</dd>` : html`<dt>Attack</dt><dd>${spec.name}</dd>
        ${spec.wordlist && html`<dt>${spec.wordlist2 ? "Wordlists" : "Wordlist"}</dt><dd>${file(d.w1)}${spec.wordlist2 ? `, then ${file(d.w2)}` : ""}</dd>`}
        ${spec.mask && html`<dt>Pattern</dt><dd class="mono">${d.mask.trim()}</dd>`}
        ${spec.rules && html`<dt>Rules</dt><dd>${d.rules.length ? d.rules.map(file).join(", then ") : "None"}</dd>`}
        ${d.extra.trim() && html`<dt>Options</dt><dd class="mono">${d.extra.trim()}</dd>`}`}</dl></div>
    <${Field} label="Job name"><input maxlength="200" placeholder=${auto} value=${d.name} onInput=${(e) => set({ name: e.currentTarget.value })} /><//>
    ${online === 0 && html`<${Note} tone="warn">No machines are connected right now. The job waits until one is.<//>`}
    <${Problem} title="The job did not start" error=${d.problem} />
    ${d.sent !== null && html`<p role="status">${d.sent >= 1 ? "Saving the hashes on the server…" : `Uploading the hashes, ${percent(d.sent)} sent`}</p>`}
    <div class="actions"><${Button} kind="primary" busy=${d.starting} onClick=${start}>Start job<//></div></div>`;
}

export function NewJob() {
  const [, again] = useState(0);
  useEffect(() => { redraw = () => again((n) => n + 1); return () => { redraw = () => {}; }; }, []);
  const d = draft;
  const set = (p) => { Object.assign(d, p); if (d === draft) redraw(); };
  const lists = useLive("/hashlists");
  const list = lists.data?.find((h) => h.id === d.listId);
  const check = useArgCheck(d);
  const to = (step) => { set({ step }); requestAnimationFrame(() => document.querySelector(".step.is-now h2")?.focus()); };
  const steps = [
    { title: "Hashes", view: html`<${Hashes} d=${d} set=${set} next=${() => to(1)} />`,
      said: () => (d.source === "old" ? list?.name : `${d.file ? d.file.name : plural(lines(d.pasted).length, "pasted hash", "pasted hashes")}, ${d.type && (d.type.name || d.type.mode)}`) },
    { title: "Attack", view: html`<${Attack} d=${d} set=${set} check=${check} next=${() => to(2)} />`, said: () => (d.full ? "Custom hashcat command" : attack(d.mode).name) },
    { title: "Check and start", view: html`<${Review} d=${d} set=${set} check=${check} list=${list} />`, said: () => "" },
  ];
  return html`<${Page} title="New job" actions=${html`<${Button} onClick=${() => { clearDraft(); go("jobs"); }}>Discard<//>`}>
    <ol class="steps">${steps.map((s, i) => html`<li key=${s.title} class=${`step ${i === d.step ? "is-now" : i < d.step ? "is-done" : ""}`} aria-current=${i === d.step ? "step" : undefined}>
      <span class="step-no" aria-hidden="true">${i + 1}</span>
      <div><div class="step-head"><h2 tabindex="-1">${s.title}</h2>${i < d.step && html`<span class="soft" style=${{ flex: 1 }}>${s.said()}</span><${Button} kind="link" disabled=${d.starting} aria-label=${`Change ${s.title.toLowerCase()}`} onClick=${() => to(i)}>Change<//>`}</div>
        ${i === d.step && s.view}</div></li>`)}</ol><//>`;
}
