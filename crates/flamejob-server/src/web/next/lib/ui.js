// Shared building blocks. Text always goes through Preact, which escapes it.
import { h, render, createContext, Fragment } from "../vendor/preact.js";
import { useContext, useEffect, useId, useRef, useState } from "../vendor/hooks.js";
import htm from "../vendor/htm.js";
import { percent } from "./format.js";
import { Icon } from "./icons.js";

export const html = htm.bind(h);
export { render, Fragment, Icon };
export { useEffect, useMemo, useRef, useState } from "../vendor/hooks.js";

export const Session = createContext(null);
/** { user, can(capability), config, signOut } */
export const useSession = () => useContext(Session);

// ---- messages that confirm an action ----
let showToast = () => {};
export const toast = (text) => showToast(text);
export function Toasts() {
  const [items, setItems] = useState([]);
  showToast = (text) => {
    const id = Math.random();
    setItems((x) => [...x.slice(-2), { id, text }]);
    setTimeout(() => setItems((x) => x.filter((t) => t.id !== id)), 5000);
  };
  return html`<div class="toasts" role="status">${items.map((t) => html`<div class="toast" key=${t.id}>${t.text}</div>`)}</div>`;
}

/** Runs an async action, tracking whether it is busy and what went wrong. */
export function useAction(fn) {
  const [state, set] = useState({ busy: false, error: null });
  const alive = useRef(true);
  useEffect(() => { alive.current = true; return () => { alive.current = false; }; }, []);
  const run = async (...args) => {
    set({ busy: true, error: null });
    try { const r = await fn(...args); if (alive.current) set({ busy: false, error: null }); return r; }
    catch (error) { if (alive.current) set({ busy: false, error }); return undefined; }
  };
  return { ...state, run, clear: () => set({ busy: false, error: null }) };
}

export const Button = ({ kind = "plain", busy, icon, children, class: cls = "", type = "button", disabled, ...rest }) =>
  html`<button type=${type} class=${`btn btn-${kind} ${cls}`} disabled=${disabled || busy} aria-busy=${busy ? "true" : undefined} ...${rest}>
    ${icon && html`<${Icon} name=${icon} size=${18} />`}${children}</button>`;

export const Problem = ({ error, title, children }) => (error || children) && html`<div class="problem" role="alert">
  ${title && html`<strong>${title}</strong>`}<p>${children || error.message}</p></div>`;
export const Note = ({ children, tone = "info" }) => html`<div class=${`note note-${tone}`}>${children}</div>`;
export const Empty = ({ title, children }) => html`<div class="empty"><h3>${title}</h3>${children}</div>`;

/** Shows children once data has arrived; an error with old data keeps the data. */
export function Loaded({ of, children, what = "this" }) {
  if (of.data !== undefined) return children(of.data);
  if (of.error) return html`<${Problem} title=${`Could not load ${what}`} error=${of.error} />`;
  return html`<p class="loading" role="status">Loading ${what}…</p>`;
}

export function Field({ label, hint, error, children, class: cls = "" }) {
  const id = useId();
  const described = [hint && id + "h", error && id + "e"].filter(Boolean).join(" ") || undefined;
  const child = Array.isArray(children) ? children.find(Boolean) : children;
  if (child?.props) Object.assign(child.props, { id: child.props.id || id, "aria-describedby": described, "aria-invalid": error ? "true" : undefined });
  return html`<div class=${`field ${cls}`}><label for=${child?.props?.id || id}>${label}</label>${children}
    ${hint && html`<p class="hint" id=${id + "h"}>${hint}</p>`}${error && html`<p class="field-error" id=${id + "e"}>${error}</p>`}</div>`;
}

export const Check = ({ label, hint, checked, onChange, disabled }) => html`<label class=${`check ${disabled ? "is-off" : ""}`}>
  <input type="checkbox" checked=${checked} disabled=${disabled} onChange=${(e) => onChange(e.currentTarget.checked)} />
  <span>${label}${hint && html`<small>${hint}</small>`}</span></label>`;

/** Radio cards. options: [{ value, title, text, disabled, body }] */
export function Choices({ legend, value, onChange, options, columns }) {
  const name = useId();
  return html`<fieldset class=${`choices ${columns ? "choices-wide" : ""}`}><legend>${legend}</legend>
    ${options.map((o) => html`<div class=${`choice ${o.value === value ? "is-on" : ""} ${o.disabled ? "is-off" : ""}`} key=${String(o.value)}>
      <label><input type="radio" name=${name} checked=${o.value === value} disabled=${o.disabled} onChange=${() => onChange(o.value)} />
        <span><b>${o.title}</b>${o.text && html`<small>${o.text}</small>`}</span></label>
      ${o.value === value && o.body && html`<div class="choice-body">${o.body}</div>`}</div>`)}</fieldset>`;
}

export function Dialog({ title, onClose, children, wide }) {
  const ref = useRef(), id = useId();
  useEffect(() => { const d = ref.current; d.showModal(); return () => d.close(); }, []);
  return html`<dialog ref=${ref} class=${wide ? "dialog is-wide" : "dialog"} aria-labelledby=${id}
      onCancel=${(e) => { e.preventDefault(); onClose(); }}
      onMouseDown=${(e) => { if (e.target === ref.current) onClose(); }}>
    <div class="dialog-in"><header><h2 id=${id}>${title}</h2>
      <button type="button" class="icon-btn" aria-label="Close" onClick=${onClose}><${Icon} name="close" /></button></header>
      ${children}</div></dialog>`;
}

/** Asks before something that can't be undone. `run` does it; the dialog closes when it succeeds. */
export function Confirm({ title, action, run, onClose, children, danger = true }) {
  const act = useAction(async () => { await run(); onClose(); });
  return html`<${Dialog} title=${title} onClose=${onClose}>
    <div class="stack">${children}<${Problem} error=${act.error} />
      <div class="actions"><${Button} kind=${danger ? "danger" : "primary"} busy=${act.busy} onClick=${act.run}>${action}<//>
      <${Button} onClick=${onClose}>Keep as it is<//></div></div><//>`;
}

/** items: [{ label, run, danger, hint }], falsy ones skipped */
export function Menu({ label, items }) {
  const [open, setOpen] = useState(false);
  const box = useRef(), btn = useRef();
  items = items.filter(Boolean);
  useEffect(() => {
    if (!open) return;
    box.current.querySelector("[role=menuitem]")?.focus();
    const away = (e) => { if (!box.current?.contains(e.target)) setOpen(false); };
    document.addEventListener("pointerdown", away);
    return () => document.removeEventListener("pointerdown", away);
  }, [open]);
  if (!items.length) return null;
  const close = () => { setOpen(false); btn.current?.focus(); };
  const keys = (e) => {
    if (e.key === "Escape") { e.stopPropagation(); close(); return; }
    if (e.key === "Tab") { setOpen(false); return; }
    const all = [...box.current.querySelectorAll("[role=menuitem]")], i = all.indexOf(document.activeElement);
    const to = { ArrowDown: (i + 1) % all.length, ArrowUp: (i - 1 + all.length) % all.length, Home: 0, End: all.length - 1 }[e.key];
    if (to !== undefined) { e.preventDefault(); all[to].focus(); }
  };
  return html`<div class="menu" ref=${box} onKeyDown=${open ? keys : undefined}>
    <button type="button" class="btn btn-plain" ref=${btn} aria-haspopup="menu" aria-expanded=${open ? "true" : "false"} aria-label=${label} title=${label} onClick=${() => setOpen(!open)}><${Icon} name="more" size=${18} /></button>
    ${open && html`<div class="menu-list" role="menu">${items.map((it) => html`<button type="button" role="menuitem" tabindex="-1" key=${it.label} class=${it.danger ? "is-danger" : ""}
      onClick=${() => { close(); it.run(); }}>${it.label}${it.hint && html`<small>${it.hint}</small>`}</button>`)}</div>`}</div>`;
}

/** Tab strip; panels are rendered by the caller. */
export function Tabs({ label, value, onChange, tabs }) {
  const move = (e) => {
    const i = tabs.findIndex((t) => t.id === value);
    const to = { ArrowRight: i + 1, ArrowLeft: i - 1, Home: 0, End: tabs.length - 1 }[e.key];
    if (to === undefined) return;
    e.preventDefault();
    const next = tabs[(to + tabs.length) % tabs.length].id;
    onChange(next);
    const strip = e.currentTarget;
    requestAnimationFrame(() => strip.querySelector("[aria-selected=true]")?.focus());
  };
  return html`<div class="tabs" role="tablist" aria-label=${label} onKeyDown=${move}>${tabs.map((t) => html`<button type="button" role="tab" key=${t.id}
    aria-selected=${t.id === value ? "true" : "false"} tabindex=${t.id === value ? 0 : -1} onClick=${() => onChange(t.id)}>${t.label}</button>`)}</div>`;
}

// ---- the flame: a job's progress, painted like a flame job on a fender ----
const LICKS = "M0 .7C16 .7 26 1.200 63 3.400 46 4.200 33 5 27 6.800c-2 .7-1.600 1.700 1 1.700 9 0 17 .8 24 2-12-.1-24 .5-31 2-2.300.6-2 1.500.4 1.600 5 .2 9 .7 13 1.700-9 .4-22 .5-34.400.5";
export function Flame({ value, state = "running", label = "Progress" }) {
  const p = Math.max(0, Math.min(1, +value || 0));
  const lit = state === "running";
  return html`<div class=${`flame ${lit ? "is-lit" : ""}`} role="progressbar" aria-label=${label} aria-valuemin="0" aria-valuemax="100" aria-valuenow=${Math.floor(p * 100)} aria-valuetext=${percent(p)}>
    <div class="flame-fill" style=${{ width: `${p * 100}%` }}><div class="flame-body"></div>
      ${lit && html`<svg class="flame-tip" viewBox="0 0 64 17" preserveAspectRatio="none" aria-hidden="true"><path class="flame-paint" d=${LICKS + "V.7Z"} /><path class="flame-stripe" d=${LICKS} /></svg>`}</div></div>`;
}

const STATES = {
  queued: ["Waiting", "wait"], assigned: ["Starting", "run"], running: ["Running", "run"], paused: ["Paused", "wait"],
  completed: ["Finished", "good"], exhausted: ["Searched everything", "done"], cancelled: ["Cancelled", "done"], error: ["Failed", "bad"],
};
export const stateName = (s) => STATES[s]?.[0] || s;
export const State = ({ of }) => html`<span class=${`state state-${STATES[of]?.[1] || "done"}`}>${stateName(of)}</span>`;
export const LIVE = ["queued", "assigned", "running", "paused"];

export function Copy({ text, label = "Copy", done = "Copied" }) {
  const [ok, setOk] = useState(null);
  const run = async () => {
    try { await navigator.clipboard.writeText(typeof text === "function" ? text() : text); setOk(true); } catch { setOk(false); }
    setTimeout(() => setOk(null), 2500);
  };
  return html`<${Button} onClick=${run}><span aria-live="polite">${ok === null ? label : ok ? done : "Copy blocked: select the text"}</span><//>`;
}

/** Saves text as a file through the browser. */
export function save(name, text, type = "text/plain") {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const a = document.createElement("a");
  a.href = url; a.download = name; a.click();
  setTimeout(() => URL.revokeObjectURL(url), 10000);
}

export const Page = ({ title, intro, actions, children }) => html`<div class="page"><header class="page-head"><div><h1 tabindex="-1">${title}</h1>${intro && html`<p>${intro}</p>`}</div>
  ${actions && html`<div class="actions">${actions}</div>`}</header>${children}</div>`;
export const Section = ({ title, intro, actions, children }) => html`<section class="section"><header><div><h2>${title}</h2>${intro && html`<p>${intro}</p>`}</div>${actions}</header>${children}</section>`;
