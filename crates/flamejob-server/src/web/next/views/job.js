// One job: how it is going, what it found, how it is being run, where it came from.
import { html, useEffect, useRef, useState, useSession, useAction, Button, Check, Copy, Flame, Icon, Loaded, Menu, Note, Problem, State, Tabs, toast, stateName, LIVE } from "../lib/ui.js";
import { useLive, refresh } from "../lib/live.js";
import { api } from "../lib/api.js";
import { go, href } from "../lib/router.js";
import { ago, big, date, hashType, left, list, num, percent, plural, speed } from "../lib/format.js";
import { attack } from "../lib/attacks.js";
import { Plaintexts } from "./results.js";
import { CancelJob, Move, PauseJob, Pin, Prioritize, Rename, RunAgain, SpeedUp } from "./job-dialogs.js";

function Sentence({ job, archived }) {
  const found = job.cracked >= job.total && job.total > 0 ? `all ${num(job.total)} passwords` : `${num(job.cracked)} of ${plural(job.total, "password")}`;
  const on = (job.running_agents || []).length ? ` on ${list(job.running_agents)}` : "";
  const text = {
    queued: "Waiting for a free machine. It starts by itself.",
    assigned: "Starting. The size of the search is being worked out.",
    running: `Running${on}. The hashlist has ${found} found so far.`,
    paused: job.preempt_state === "requeued" ? "Stopped by an admin to free up machines. It carries on by itself, from where it stopped."
      : "Paused. When you resume it, the search starts again from the beginning.",
    completed: `Finished. The hashlist has ${found} found.`,
    exhausted: `Searched everything this attack covers. The hashlist has ${found} found.`,
    cancelled: `Cancelled. The hashlist has ${found} found.`,
    error: "This job failed before it could finish.",
  }[job.state] || stateName(job.state);
  return html`<p class="sentence">${text}${archived ? " It is archived." : ""}</p>`;
}

const Marked = ({ text }) => String(text).split(/`([^`]+)`/).map((p, i) => (i % 2 ? html`<code>${p}</code>` : p));

function Diagnosis({ id }) {
  const d = useLive(`/jobs/${id}/diagnosis`, { every: 0 });
  return html`<${Loaded} of=${d} what="the reason">${(v) => {
    const report = () => [`flamejob job ${v.job_id} (${v.name}), ${v.state}`, v.error && `error:\n${v.error}`,
      ...v.chunks.map((c) => `chunk ${c.keyspace_offset}+${c.keyspace_len} on ${c.agent || "unknown machine"}, failed ${c.failures} times:\n${c.error}`)].filter(Boolean).join("\n\n");
    return html`<div class="stack">
      ${v.diagnoses.map((x) => html`<div class="cause" key=${x.code}><h3>${x.title}</h3><p><${Marked} text=${x.cause} /></p>
        ${x.fixes.length > 0 && html`<p>Try this, in order:</p><ol>${x.fixes.map((f) => html`<li key=${f}><${Marked} text=${f} /></li>`)}</ol>`}</div>`)}
      <details><summary>What was reported</summary><div class="stack">
        <pre>${v.error || "No message was recorded."}</pre>
        ${v.chunks.map((c) => html`<div key=${c.task_id}><p class="soft">${c.agent || "Unknown machine"}, failed ${plural(c.failures, "time")}, ${ago(c.updated_at)}</p><pre>${c.error}</pre></div>`)}
        <div><${Copy} text=${report} label="Copy this report" /></div></div></details></div>`;
  }}<//>`;
}

function Overview({ job, archived }) {
  const { can } = useSession();
  const lineage = useLive(archived ? null : `/jobs/${job.id}/lineage`, { every: 0 });
  const files = useLive(can("ingest") || can("submit_jobs") ? "/files" : null, { every: 0 });
  const lists = useLive("/hashlists");
  const hl = (lists.data || []).find((h) => h.id === job.hashlist_id);
  const self = lineage.data?.ancestry?.[0];
  const mask = self?.mask;
  const mark = useAction(async (sensitive) => {
    await api.put(`/hashlists/${hl.id}/sensitive`, { sensitive });
    toast(sensitive ? "Marked sensitive. No more of it goes to cloud machines" : "No longer marked sensitive");
    await refresh("/hashlists");
  });
  const rule = (id) => files.data?.find((f) => f.id === id)?.name || "a deleted rule file";
  return html`<div class="stack"><dl class="facts">
    <dt>Attack</dt><dd>${self ? attack(self.attack_mode).name : archived ? "Not kept for archived jobs" : "…"}</dd>
    ${mask && html`<dt>Pattern</dt><dd class="mono">${mask}</dd>`}
    ${self?.rule_file_ids?.length > 0 && html`<dt>Rules</dt><dd>${files.data ? self.rule_file_ids.map(rule).join(", then ") : plural(self.rule_file_ids.length, "rule file")}</dd>`}
    <dt>Hash type</dt><dd>${hashType(job)}${job.hash_type != null && html` <span class="soft">(hashcat -m ${job.hash_type})</span>`}</dd>
    <dt>Hashlist</dt><dd>${hl ? (can("view_plaintext") ? html`<a href=${href("results", hl.id)}>${hl.name}</a>` : hl.name) : "…"}</dd>
    ${job.speed > 0 && job.state === "running" && html`<dt>Speed</dt><dd>${speed(job.speed)}</dd>`}
    ${job.pinned_agent && html`<dt>Only runs on</dt><dd>${job.pinned_agent}</dd>`}
    ${job.priority_override != null && html`<dt>Priority</dt><dd>${job.priority_override}, set by an admin</dd>`}
    ${job.owner && html`<dt>Started by</dt><dd>${job.owner}</dd>`}
    <dt>Created</dt><dd>${date(job.created_at)}</dd>
    ${job.finished_at && html`<dt>Ended</dt><dd>${date(job.finished_at)}</dd>`}</dl>
    ${hl && (can("ingest")
      ? html`<${Check} label="Sensitive hashlist" hint="Its hashes are never sent to rented cloud machines. This applies to every job on this hashlist." checked=${mark.busy ? !hl.sensitive : hl.sensitive} disabled=${mark.busy} onChange=${mark.run} />`
      : hl.sensitive && html`<${Note}>This hashlist is sensitive, so it is never sent to rented cloud machines.<//>`)}
    <${Problem} error=${mark.error} /></div>`;
}

const CHUNK = { pending: "Waiting", running: "Running", paused: "Paused", done: "Searched", failed: "Failed" };
function Work({ job }) {
  const tasks = useLive(`/jobs/${job.id}/tasks`);
  return html`<${Loaded} of=${tasks} what="chunks">${(t) => {
    if (!t.length) return html`<p class="soft">Nothing has been handed to a machine yet.</p>`;
    const shown = [...t].map((c, i) => ({ ...c, n: i + 1 })).sort((a, b) => (b.state === "running") - (a.state === "running") || b.n - a.n).slice(0, 200);
    return html`<div class="stack"><p class="soft">The search is split into chunks that machines work on side by side. ${plural(t.filter((c) => c.state === "done").length, "chunk")} searched, ${num(t.filter((c) => c.state === "running").length)} running.${t.length > 200 ? " The latest 200 are shown." : ""}</p>
      <div class="table-wrap"><table><thead><tr><th>Chunk</th><th>Part of the search</th><th>State</th><th>Searched</th><th class="right">Speed</th></tr></thead>
      <tbody>${shown.map((c) => html`<tr key=${c.id}><td>${c.n}</td><td class="soft">${num(c.keyspace_offset)} to ${num(c.keyspace_offset + c.keyspace_len)}</td><td>${CHUNK[c.state] || c.state}</td><td>${c.state === "done" ? "100%" : percent(c.progress)}</td><td class="right">${speed(c.state === "running" ? c.speed : 0) || "–"}</td></tr>`)}</tbody></table></div></div>`;
  }}<//>`;
}

function Family({ job }) {
  const lineage = useLive(`/jobs/${job.id}/lineage`, { every: 0 }), jobs = useLive("/jobs");
  const Row = ({ e }) => html`<li><div class="job"><div><div class="job-name">${jobs.data?.some((j) => j.id === e.id) ? html`<a href=${href("jobs", e.id)}>${e.name}</a>` : e.name}</div>
    <div class="job-sub">${attack(e.attack_mode).name}${e.mask ? html`, <span class="mono">${e.mask}</span>` : ""}</div></div>
    ${e.attack_mode === 3 && e.searched_keyspace && html`<div class="job-mid job-sub">${big(e.searched_keyspace)} passwords</div>`}</div></li>`;
  return html`<${Loaded} of=${lineage} what="the history">${(v) => {
    const from = v.ancestry.slice(1);
    if (!from.length && !v.children.length) return html`<p class="soft">This job was started from scratch, and nothing has been re-run from it.</p>`;
    return html`<div class="stack">
      ${from.length > 0 && html`<div><h3>Came from</h3><ul class="rows">${from.map((e) => html`<${Row} key=${e.id} e=${e} />`)}</ul></div>`}
      ${v.children.length > 0 && html`<div><h3>Run again as</h3><ul class="rows">${v.children.map((e) => html`<${Row} key=${e.id} e=${e} />`)}</ul></div>`}</div>`;
  }}<//>`;
}

export function JobDetail({ id }) {
  const { can } = useSession();
  const jobs = useLive("/jobs"), history = useLive("/jobs/history");
  const past = history.data?.find((j) => j.id === id);
  const now = jobs.data?.find((j) => j.id === id);
  const job = now && past ? { ...now, finished_at: past.finished_at } : now || past;
  const archived = !now && !!past;
  const [tab, setTab] = useState("overview"), [dialog, setDialog] = useState(null);
  const heading = useRef();
  useEffect(() => { heading.current?.focus({ preventScroll: true }); }, [!!job]);
  const act = useAction(async (what, said) => { await api.post(`/jobs/${id}/${what}`); toast(said); await refresh("/jobs"); });

  if (!job) {
    const loading = jobs.data === undefined || history.data === undefined;
    return html`<article class="detail"><${Button} class="back" kind="link" icon="back" onClick=${() => go("jobs")}>All jobs<//>
      ${jobs.error || history.error ? html`<${Problem} error=${jobs.error || history.error} />` : loading ? html`<p class="loading">Loading the job…</p>`
        : html`<${Problem}>This job isn't in the list any more. It may have been removed.<//>`}</article>`;
  }
  const requeued = job.preempt_state === "requeued" && job.state === "paused";
  const live = LIVE.includes(job.state), running = job.state === "running";
  const submit = can("submit_jobs"), schedule = can("manage_scheduling");
  const open = (D) => () => setDialog(() => D);
  const tabs = [
    { id: "overview", label: "Overview" },
    can("view_plaintext") && { id: "found", label: "Passwords" },
    !archived && { id: "work", label: "Chunks" },
    !archived && { id: "history", label: "History" },
  ].filter(Boolean);
  const Dlg = dialog;
  return html`<article class="detail" aria-label=${job.name}>
    <div class="detail-head"><${Button} class="back" kind="link" icon="back" onClick=${() => go("jobs")}>All jobs<//>
      <div class="found-line"><h1 tabindex="-1" ref=${heading} style=${{ flex: 1 }}>${job.name}</h1>
        <button type="button" class="icon-btn" aria-label="Close this job" onClick=${() => go("jobs")}><${Icon} name="close" /></button></div>
      <${State} of=${job.state} />
      ${["running", "paused", "assigned"].includes(job.state) && html`<div><${Flame} value=${job.progress} state=${job.state} /><div class="bar-line"><span>${percent(job.progress)} searched</span><span>${running ? left(job.est_completion) : ""}</span></div></div>`}
      <${Sentence} job=${job} archived=${archived} />
      <div class="actions">
        ${submit && !live && !archived && html`<${Button} kind="primary" onClick=${open(RunAgain)}>Run again<//>`}
        ${submit && running && html`<${Button} onClick=${open(PauseJob)}>Pause<//>`}
        ${submit && job.state === "paused" && !requeued && html`<${Button} kind="primary" busy=${act.busy} onClick=${() => act.run("resume", "Resuming the job")}>Resume<//>`}
        ${schedule && running && html`<${Button} onClick=${open(SpeedUp)}>Speed up<//>`}
        <${Menu} label="More actions" items=${[
          submit && live && { label: "Run again", hint: "Start a new job from this one", run: open(RunAgain) },
          submit && { label: "Rename", run: open(Rename) },
          can("manage_agents") && live && { label: "Choose a machine", hint: "Run only on one machine", run: open(Pin) },
          schedule && live && { label: "Set priority", run: open(Prioritize) },
          schedule && running && { label: "Free up its machines", hint: "Stop now and finish later", run: open(Move) },
          (submit || (schedule && running)) && live && { label: "Cancel job", danger: true, run: open(CancelJob) },
        ]} /></div>
      <${Problem} error=${act.error} /></div>
    ${job.state === "error" && html`<div class="stack" style=${{ marginBottom: "24px" }}><h2>Why it failed</h2><${Diagnosis} id=${job.id} /></div>`}
    <${Tabs} label="Job details" value=${tab} onChange=${setTab} tabs=${tabs} />
    <div class="tab-panel" role="tabpanel" aria-label=${tabs.find((t) => t.id === tab)?.label}>
      ${tab === "overview" && html`<${Overview} job=${job} archived=${archived} />`}
      ${tab === "found" && html`<${Plaintexts} hashlistId=${job.hashlist_id} name=${job.name} note="Everything found in this job's hashlist, by this or any other job." />`}
      ${tab === "work" && html`<${Work} job=${job} />`}
      ${tab === "history" && html`<${Family} job=${job} />`}</div>
    ${Dlg && html`<${Dlg} job=${job} onClose=${() => setDialog(null)} />`}</article>`;
}
