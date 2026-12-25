import { html, render, useEffect, useMemo, useRef, useState, Session, Toasts, Button, Icon, Problem, LIVE } from "./lib/ui.js";
import { api, hasToken, setToken, whenSignedOut } from "./lib/api.js";
import { follow, forget, useLive } from "./lib/live.js";
import { setLook } from "./lib/look.js";
import { go, href, useRoute } from "./lib/router.js";
import { Login } from "./views/login.js";
import { Jobs } from "./views/jobs.js";
import { NewJob, clearDraft } from "./views/new-job.js";
import { Results } from "./views/results.js";
import { Files, stopUploads } from "./views/files.js";
import { Fleet } from "./views/fleet.js";
import { Settings } from "./views/settings.js";

setLook();

// Each destination appears only for people whose role can use it.
const PLACES = [
  { id: "jobs", label: "Jobs", view: Jobs, show: (can) => can("view_jobs") },
  { id: "results", label: "Results", view: Results, show: (can) => can("view_plaintext") },
  { id: "files", label: "Files", view: Files, show: (can) => can("ingest") },
  { id: "fleet", label: "Machines", icon: "fleet", view: Fleet, show: (can) => can("view_stats") || can("manage_agents") },
  { id: "settings", label: "Settings", view: Settings, show: () => true },
];

function Rail({ session, place, places }) {
  const jobs = useLive(session.can("view_jobs") ? "/jobs" : null);
  const live = (jobs.data || []).filter((j) => LIVE.includes(j.state)).length;
  return html`<header class="rail">
    <a class="wordmark" href=${href(places[0].id)} aria-label="flamejob, home">flamejob</a>
    ${session.can("submit_jobs") && html`<${Button} kind="primary" icon="plus" onClick=${() => go("new")}>New job<//>`}
    <nav aria-label="Main">${places.map((p) => html`<a key=${p.id} href=${href(p.id)} aria-current=${p.id === place ? "page" : undefined}>
      <${Icon} name=${p.icon || p.id} />${p.label}${p.id === "jobs" && live > 0 && html`<span class="count" aria-label=${`${live} unfinished`}>${live}</span>`}</a>`)}</nav>
    <div class="rail-foot"><strong>${session.user}</strong><span>${session.roles.join(", ") || "no role"}</span>
      <button type="button" onClick=${session.signOut}>Sign out</button>
      <a href="/">Classic dashboard</a><span>${session.config.version && `Version ${session.config.version}`}</span></div>
  </header>`;
}

function Shell({ session }) {
  const route = useRoute();
  const main = useRef(), first = useRef(true);
  const places = PLACES.filter((p) => p.show(session.can));
  const probe = useLive("/auth/me", { every: 15000 });
  useEffect(() => (session.can("view_jobs") ? follow() : undefined), []);
  let id = route[0], view;
  if (id === "new" && session.can("submit_jobs")) view = NewJob;
  else {
    const p = places.find((x) => x.id === id) || places[0];
    id = p.id; view = p.view;
  }
  // Tell screen readers and the keyboard that the screen changed.
  useEffect(() => {
    if (first.current) { first.current = false; return; }
    main.current?.scrollTo(0, 0);
    main.current?.querySelector("h1")?.focus({ preventScroll: true });
  }, [id, route[0] === "settings" ? route[1] : ""]);
  useEffect(() => { document.title = `${id === "new" ? "New job" : places.find((p) => p.id === id)?.label || ""} · flamejob`; }, [id]);
  return html`<div class="shell"><${Rail} session=${session} place=${id} places=${places} />
    <main class="main" ref=${main}>
      ${probe.error?.status === 0 && html`<div class="offline" role="status">Can't reach the server. What you see may be out of date; this page keeps trying.</div>`}
      <${view} key=${id} route=${route.slice(1)} /></main></div>`;
}

function App() {
  const [config, setConfig] = useState({ version: "", uploadLimit: 0 });
  const [me, setMe] = useState(null);
  const [state, setState] = useState(hasToken() ? "checking" : "out");
  const [notice, setNotice] = useState(null);
  const enter = async () => {
    try { setMe(await api.get("/auth/me")); setNotice(null); setState("in"); }
    catch (e) { if (e.status === 401) setState("out"); else { setNotice(e); setState("failed"); } }
  };
  const leave = (message) => { setToken(null); forget(); clearDraft(); stopUploads(); setMe(null); setNotice(message || null); setState("out"); };
  useEffect(() => {
    whenSignedOut(() => leave({ message: "Your session ended. Sign in again." }));
    fetch("./config.json").then((r) => r.json()).then(setConfig).catch(() => {});
    if (hasToken()) enter();
  }, []);
  const session = useMemo(() => me && {
    user: me.username, roles: me.roles, config,
    can: (c) => me.capabilities.includes(c),
    signOut: () => leave(),
  }, [me, config]);
  if (state === "checking") return html`<div class="signin"><span class="sr" role="status">Signing in…</span></div>`;
  if (state === "failed") return html`<div class="signin"><form onSubmit=${(e) => { e.preventDefault(); setState("checking"); enter(); }}>
    <${Problem} error=${notice} /><${Button} kind="primary" type="submit">Try again<//></form></div>`;
  if (state === "out" || !session) return html`<${Login} notice=${notice} onDone=${enter} />`;
  return html`<${Session.Provider} value=${session}><${Shell} session=${session} /><${Toasts} /><//>`;
}

const root = document.getElementById("root");
root.replaceChildren();
render(html`<${App} />`, root);
