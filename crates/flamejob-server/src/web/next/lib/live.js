// Shared, self-refreshing GETs. Screens that ask for the same path share one
// request. The server's event stream says when something changed; a slow poll
// covers what it does not announce (a job that fails to launch, telemetry).
import { useEffect, useState } from "../vendor/hooks.js";
import { api, readEvents } from "./api.js";

const POLL_LIVE = 10000, POLL_ALONE = 3000, MIN_GAP = 1000;
const entries = new Map();
let streaming = false;

function entry(path) {
  let e = entries.get(path);
  if (!e) entries.set(path, (e = { path, state: { data: undefined, error: null }, text: null, subs: new Set(), timer: 0, last: 0, busy: null, next: null, every: null }));
  return e;
}

const tell = (e) => e.subs.forEach((fn) => fn(e.state));

/** Resolves once data asked for after this call has arrived. */
function load(e) {
  // A request already under way may have been answered before the change the caller
  // is waiting to see, so follow it with another.
  if (e.busy) return (e.next ??= e.busy.then(() => { e.next = null; return load(e); }));
  clearTimeout(e.timer);
  e.last = Date.now();
  e.busy = api.raw(e.path).then(
    ({ text, data }) => {
      if (text !== e.text || e.state.error) { e.text = text; e.state = { data, error: null }; tell(e); }
    },
    (error) => {
      if (error.status !== 401) { e.state = { data: e.state.data, error }; tell(e); }
    },
  ).finally(() => { e.busy = null; schedule(e); });
  return e.busy;
}

function schedule(e, wait) {
  clearTimeout(e.timer);
  if (!e.subs.size) return;
  if (wait === undefined && e.every === 0) return;
  e.timer = setTimeout(() => { if (document.hidden) schedule(e); else load(e); }, wait ?? e.every ?? (streaming ? POLL_LIVE : POLL_ALONE));
}

/** `every`: poll interval in ms, or 0 to load once. `path` null: load nothing. */
export function useLive(path, { every = null } = {}) {
  const [state, setState] = useState(() => (path ? entry(path).state : { data: undefined, error: null }));
  useEffect(() => {
    if (!path) { setState({ data: undefined, error: null }); return; }
    const e = entry(path);
    e.every = every;
    e.subs.add(setState);
    setState(e.state);
    if (!e.busy && (Date.now() - e.last > MIN_GAP || !e.text)) load(e); else if (!e.busy) schedule(e);
    return () => {
      e.subs.delete(setState);
      if (!e.subs.size) { clearTimeout(e.timer); setTimeout(() => { if (!e.subs.size && entries.get(path) === e) entries.delete(path); }, 30000); }
    };
  }, [path, every]);
  return { ...state, reload: () => path && refresh(path) };
}

/** Reload everything on screen whose path starts with one of the prefixes. */
export function refresh(...prefixes) {
  const jobs = [];
  for (const e of entries.values()) {
    if (!prefixes.some((p) => e.path.startsWith(p))) continue;
    if (e.subs.size) jobs.push(load(e)); else entries.delete(e.path);
  }
  return Promise.all(jobs);
}

// Events arrive many times a second on a busy fleet; reload at most once a second.
const soon = (prefix) => {
  for (const e of entries.values())
    if (e.subs.size && e.path.startsWith(prefix)) schedule(e, Math.max(0, MIN_GAP - (Date.now() - e.last)));
};

export function forget() {
  for (const e of entries.values()) clearTimeout(e.timer);
  entries.clear();
}

/** Follow the event stream until the returned function is called. */
export function follow() {
  let stop = false, wait = 1000, abort = null;
  (async () => {
    while (!stop) {
      abort = new AbortController();
      try {
        await readEvents(abort.signal, () => { streaming = true; wait = 1000; }, (ev) => {
          if (ev.type === "HashCracked") soon("/hashlists");
          soon("/jobs");
        });
      } catch { /* fall back to polling, then try again */ }
      streaming = false;
      if (stop) return;
      await new Promise((r) => setTimeout(r, wait));
      wait = Math.min(wait * 2, 30000);
    }
  })();
  return () => { stop = true; streaming = false; abort?.abort(); };
}

addEventListener("visibilitychange", () => {
  if (!document.hidden) for (const e of entries.values()) if (e.subs.size && e.every !== 0) load(e);
});
