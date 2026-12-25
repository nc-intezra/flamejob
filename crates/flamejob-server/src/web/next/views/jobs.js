// The queue: what needs a person first, then what is running, waiting and done.
import { html, useState, useSession, Button, Check, Confirm, Empty, Flame, Loaded, Page, Problem, State, toast } from "../lib/ui.js";
import { useLive, refresh } from "../lib/live.js";
import { api } from "../lib/api.js";
import { go, href } from "../lib/router.js";
import { ago, hashType, left, list, num, percent, plural } from "../lib/format.js";
import { JobDetail } from "./job.js";

const FINISHED = 12;
let onlyMine = false; // kept while looking at other screens
const inState = (...s) => (j) => s.includes(j.state);

function headline(jobs) {
  const n = (...s) => jobs.filter(inState(...s)).length;
  const parts = [[n("running", "assigned"), "running"], [n("queued"), "waiting"], [n("paused"), "paused"]].filter(([c]) => c);
  if (!parts.length) return "No jobs are running";
  const [[c, w], ...more] = parts;
  return `${plural(c, "job")} ${w}${more.length ? ", " + list(more.map(([k, v]) => `${k} ${v}`)) : ""}`;
}

function Row({ job, current }) {
  const active = ["running", "assigned", "paused"].includes(job.state);
  const right = job.state === "running" ? left(job.est_completion) : "";
  return html`<li><a class="job" href=${href("jobs", job.id)} aria-current=${current ? "true" : undefined}>
    <div><div class="job-name">${job.name}</div><div class="job-sub">${hashType(job)}</div></div>
    <div class="job-mid">${active
      ? html`<${Flame} value=${job.progress} state=${job.state} label=${`${job.name}, progress`} /><div class="bar-line"><span>${job.state === "running" ? `${percent(job.progress)} searched` : html`<${State} of=${job.state} />`}</span><span>${right}</span></div>`
      : html`<${State} of=${job.state} />${job.finished_at && html`<span class="job-sub"> ${ago(job.finished_at)}</span>`}`}</div>
    <div class="job-found"><b>${num(job.cracked)}</b> <span class="job-sub">of ${num(job.total)} found</span></div></a></li>`;
}

const Group = ({ title, jobs, selected }) => jobs.length > 0 && html`<section class="group"><h2>${title}</h2>
  <ul class="rows">${jobs.map((j) => html`<${Row} key=${j.id} job=${j} current=${j.id === selected} />`)}</ul></section>`;

export function Jobs({ route }) {
  const { can, user } = useSession();
  const selected = route[0];
  const jobs = useLive("/jobs"), history = useLive("/jobs/history");
  const [all, setAll] = useState(false), [find, setFind] = useState(""), [mine, setMine] = useState(onlyMine), [clearing, setClearing] = useState(false);
  const q = find.trim().toLowerCase();
  const match = (j) => (!mine || j.owner === user) && (!q || j.name.toLowerCase().includes(q) || hashType(j).toLowerCase().includes(q));

  const body = html`<${Loaded} of=${jobs} what="jobs">${(now) => {
    const past = history.data || [];
    const failed = now.filter(inState("error")).map((j) => past.find((p) => p.id === j.id) || j);
    const done = past.filter((j) => !failed.some((f) => f.id === j.id));
    const shown = done.filter(match);
    const cleared = now.filter(inState("completed", "exhausted", "cancelled", "error")).length;
    if (!now.length && !past.length) return html`<${Empty} title="No jobs yet">
      <p>A job takes a list of password hashes and searches for the passwords behind them.</p>
      ${can("submit_jobs") ? html`<${Button} kind="primary" onClick=${() => go("new")}>Start the first job<//>` : html`<p>Jobs appear here when an operator starts one.</p>`}<//>`;
    return html`
      ${can("submit_jobs") && (mine || [...now, ...past].some((j) => j.owner !== user)) && html`<div class="group"><${Check} label="Only my jobs" checked=${mine} onChange=${(on) => { onlyMine = on; setMine(on); }} /></div>`}
      ${(now.length + past.length > 8) && html`<div class="field group"><label class="sr" for="find-job">Find a job</label><input id="find-job" type="search" placeholder="Find a job by name or hash type" value=${find} onInput=${(e) => setFind(e.currentTarget.value)} /></div>`}
      <${Group} title="Needs a look" jobs=${failed.filter(match)} selected=${selected} />
      <${Group} title="Running" jobs=${now.filter(inState("running", "assigned", "paused")).filter(match)} selected=${selected} />
      <${Group} title="Waiting" jobs=${now.filter(inState("queued")).filter(match)} selected=${selected} />
      <${Group} title="Finished" jobs=${all || q ? shown : shown.slice(0, FINISHED)} selected=${selected} />
      ${!all && !q && shown.length > FINISHED && html`<${Button} onClick=${() => setAll(true)}>Show all ${num(shown.length)} finished jobs<//>`}
      ${can("submit_jobs") && cleared > 0 && !q && html`<div class="group"><${Button} onClick=${() => setClearing(true)}>Archive ended jobs<//></div>`}
      <${Problem} error=${history.error} title="Could not load finished jobs" />
      ${(q || mine) && !now.some(match) && !past.some(match) && html`<p class="soft">${q ? `No job matches “${find.trim()}”.` : "You have not started any jobs."}</p>`}`;
  }}<//>`;

  return html`<div class=${`split ${selected ? "has-detail" : ""}`}>
    <${Page} title=${jobs.data ? headline(jobs.data) : "Jobs"}>${body}<//>
    ${selected && html`<${JobDetail} key=${selected} id=${selected} />`}
    ${clearing && html`<${Confirm} title="Archive ended jobs?" action="Archive ended jobs" danger=${false} onClose=${() => setClearing(false)}
      run=${async () => { const r = await api.post("/jobs/clear"); toast(`Archived ${plural(r.cleared, "job")}`); refresh("/jobs"); }}>
      <p>This archives every finished, cancelled and failed job, including other people's. They stay in this list and their passwords are kept.</p>
      <p>Archived jobs can't be run again, and the details of their chunks are removed.</p><//>`}</div>`;
}
