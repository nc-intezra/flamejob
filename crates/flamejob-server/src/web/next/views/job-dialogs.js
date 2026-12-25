// The things a person can do to a job. Each shows its consequence before it happens.
import { html, useEffect, useRef, useState, useSession, useAction, Button, Check, Choices, Confirm, Dialog, Field, Note, Problem, toast } from "../lib/ui.js";
import { useLive, refresh } from "../lib/live.js";
import { api } from "../lib/api.js";
import { go } from "../lib/router.js";
import { big, left, percent, plural } from "../lib/format.js";
import { ATTACKS, attack, maskParts } from "../lib/attacks.js";
import { FilePick, RuleList } from "./files.js";
import { MaskInput } from "./new-job.js";

const Footer = ({ act, label, onClose, disabled }) => html`<${Problem} error=${act.error} />
  <div class="actions"><${Button} kind="primary" type="submit" busy=${act.busy} disabled=${disabled}>${label}<//><${Button} onClick=${onClose}>Cancel<//></div>`;
const submit = (act) => (e) => { e.preventDefault(); act.run(); };

export function Rename({ job, onClose }) {
  const [name, setName] = useState(job.name);
  const act = useAction(async () => { await api.patch(`/jobs/${job.id}`, { name: name.trim() }); toast("Renamed"); onClose(); refresh("/jobs"); });
  return html`<${Dialog} title="Rename job" onClose=${onClose}><form class="stack" onSubmit=${submit(act)}>
    <${Field} label="Job name"><input autofocus maxlength="200" value=${name} onInput=${(e) => setName(e.currentTarget.value)} /><//>
    <${Footer} act=${act} label="Rename" onClose=${onClose} disabled=${!name.trim() || name.trim() === job.name} /></form><//>`;
}

export function CancelJob({ job, onClose }) {
  const { can } = useSession();
  return html`<${Confirm} title=${`Cancel “${job.name}”?`} action="Cancel job" onClose=${onClose} run=${async () => {
    if (can("submit_jobs")) await api.post(`/jobs/${job.id}/cancel`);
    else await api.post(`/jobs/${job.id}/preempt`, { mode: "cancel", reason: "cancelled from the web interface" });
    toast("Cancelled"); refresh("/jobs");
  }}><p>The search stops and can't be continued. Passwords already found are kept.</p>
    <p>To search again you would start a new job, from the beginning.</p><//>`;
}

export function PauseJob({ job, onClose }) {
  return html`<${Confirm} title=${`Pause “${job.name}”?`} action="Pause job" danger=${false} onClose=${onClose}
    run=${async () => { await api.post(`/jobs/${job.id}/pause`); toast("Pausing the job"); refresh("/jobs"); }}>
    <p>Its machines are freed for other jobs. Passwords already found are kept.</p>
    <p>When you resume it, the search starts again from the beginning.</p><//>`;
}

export function Pin({ job, onClose }) {
  const agents = useLive("/agents");
  const [pick, setPick] = useState(job.pinned_agent_id || "");
  const act = useAction(async () => {
    if (pick) await api.post(`/jobs/${job.id}/pin`, { agent_id: pick }); else await api.del(`/jobs/${job.id}/pin`);
    toast(pick ? "The job now runs only on that machine" : "The job can run on any machine"); onClose(); refresh("/jobs");
  });
  const chosen = agents.data?.find((a) => a.id === pick);
  return html`<${Dialog} title="Choose a machine" onClose=${onClose}><form class="stack" onSubmit=${submit(act)}>
    <${Field} label="Run this job on"><select value=${pick} onChange=${(e) => setPick(e.currentTarget.value)}><option value="">Any machine its owner may use</option>
      ${(agents.data || []).map((a) => html`<option key=${a.id} value=${a.id}>${a.name}${a.connected ? "" : " (not connected)"}</option>`)}</select><//>
    ${chosen && !chosen.connected && html`<${Note} tone="warn">${chosen.name} isn't connected. The job waits until it is.<//>`}
    <${Problem} error=${agents.error} /><${Footer} act=${act} label="Save choice" onClose=${onClose} disabled=${pick === (job.pinned_agent_id || "")} /></form><//>`;
}

export function Prioritize({ job, onClose }) {
  const [value, setValue] = useState(job.priority_override ?? ""), [reason, setReason] = useState("");
  const act = useAction(async () => {
    await api.post(`/jobs/${job.id}/priority`, { priority_override: value === "" ? null : Number(value), reason: reason.trim() || "set from the web interface" });
    toast(value === "" ? "Back to its normal priority" : `Priority set to ${value}`); onClose(); refresh("/jobs");
  });
  return html`<${Dialog} title="Set priority" onClose=${onClose}><form class="stack" onSubmit=${submit(act)}>
    <${Field} label="Priority" hint=${`Lower numbers go first. This job's normal priority is ${job.priority}. Leave empty to use it.`}><input autofocus type="number" step="1" value=${value} onInput=${(e) => setValue(e.currentTarget.value)} /><//>
    <${Field} label="Reason (optional)" hint="Saved in the audit log."><input maxlength="200" value=${reason} onInput=${(e) => setReason(e.currentTarget.value)} /><//>
    <${Footer} act=${act} label="Set priority" onClose=${onClose} /></form><//>`;
}

export function Move({ job, onClose }) {
  const pools = useLive("/admin/pools", { every: 0 });
  const [pool, setPool] = useState(""), [reason, setReason] = useState(""), [force, setForce] = useState(false);
  const act = useAction(async () => {
    await api.post(`/jobs/${job.id}/preempt`, { mode: "requeue", target_pool_id: pool || null, reason: reason.trim() || "freed from the web interface", force });
    toast("Freeing up its machines"); onClose(); refresh("/jobs");
  });
  return html`<${Dialog} title="Free up its machines" onClose=${onClose}><form class="stack" onSubmit=${submit(act)}>
    <p>The job stops now and goes back in the queue. It carries on from where it stopped when machines are free.</p>
    <${Field} label="Carry on using"><select value=${pool} onChange=${(e) => setPool(e.currentTarget.value)}><option value="">The same machines as before</option>
      ${(pools.data || []).map((p) => html`<option key=${p.id} value=${p.id}>Pool ${p.name}</option>`)}</select><//>
    <${Field} label="Reason (optional)" hint="Saved in the audit log."><input maxlength="200" value=${reason} onInput=${(e) => setReason(e.currentTarget.value)} /><//>
    <${Check} label="Stop it even if it just started or is nearly done" checked=${force} onChange=${setForce} />
    <${Footer} act=${act} label="Free up machines" onClose=${onClose} /></form><//>`;
}

export function SpeedUp({ job, onClose }) {
  const { can } = useSession();
  const cloud = can("manage_cloud");
  const status = useLive(cloud ? "/cloud/status" : null), pools = useLive(cloud ? "/admin/pools" : null, { every: 0 }), lists = useLive("/hashlists");
  const sensitive = lists.data?.find((h) => h.id === job.hashlist_id)?.sensitive;
  const usable = (status.data?.enabled ? status.data.pools : []).map((p) => ({ ...p, id: pools.data?.find((x) => x.name === p.agent_pool)?.id })).filter((p) => p.id);
  const [own, setOwn] = useState(true), [rent, setRent] = useState(false);
  const [pool, setPool] = useState(""), [most, setMost] = useState("1"), [spend, setSpend] = useState(""), [reason, setReason] = useState("");
  const poolId = pool || usable[0]?.id;
  const chosen = usable.find((p) => p.id === poolId);
  const act = useAction(async () => {
    const body = { add_local: own, reason: reason.trim() || "sped up from the web interface" };
    if (rent) body.burst = { pool_id: poolId, max_instances: Number(most), max_spend: Number(spend) };
    const r = await api.post(`/jobs/${job.id}/scale`, body);
    toast(r.burst && rent ? `Renting up to ${plural(r.burst.max_instances, "cloud machine")}` : "Using more of your own machines"); onClose(); refresh("/jobs", "/cloud");
  });
  const why = !cloud ? "Your role can't rent cloud machines."
    : lists.data === undefined || status.data === undefined ? status.error ? "Could not check the cloud pools." : "Checking…"
    : sensitive ? "Not possible: this hashlist is marked sensitive, so it stays on your own machines."
    : !status.data.enabled ? "Cloud machines are turned off in the server's configuration."
    : !usable.length ? "No cloud pool is set up." : null;
  const ready = (own || rent) && (!rent || (Number(most) >= 1 && Number.isInteger(Number(most)) && Number(spend) > 0));
  return html`<${Dialog} title=${`Speed up “${job.name}”`} onClose=${onClose}><form class="stack" onSubmit=${submit(act)}>
    <p>${percent(job.progress)} searched${job.est_completion ? `, ${left(job.est_completion)}` : ""}.</p>
    <${Check} label="Use more of our own machines" hint="Machines that come free pick this job up sooner. Other groups keep their fair share. No cost." checked=${own} onChange=${setOwn} />
    <${Check} label="Rent cloud machines for this job" hint=${why || "Costs money. The hashes leave your network and run on rented hardware. Renting stops when the job is done."} checked=${rent && !why} disabled=${!!why} onChange=${setRent} />
    ${rent && !why && html`<div class="fields">
      <${Field} label="Cloud pool" class="is-full"><select value=${poolId} onChange=${(e) => setPool(e.currentTarget.value)}>${usable.map((p) => html`<option key=${p.id} value=${p.id}>${p.name} (${p.provider}, up to ${p.max})</option>`)}</select><//>
      <${Field} label="Rent at most (machines)"><input type="number" min="1" max=${chosen?.max} step="1" value=${most} onInput=${(e) => setMost(e.currentTarget.value)} /><//>
      <${Field} label="Budget" hint="In the provider's currency. Used to choose how many machines to start."><input type="number" min="0.01" step="any" value=${spend} onInput=${(e) => setSpend(e.currentTarget.value)} /><//></div>
      <${Note} tone="warn">The budget does not stop machines that are already running, and it only limits how many start if a price is set for this pool. flamejob can't show what has been spent: check the provider's own page while this runs.<//>`}
    <${Field} label="Reason (optional)" hint="Saved in the audit log."><input maxlength="200" value=${reason} onInput=${(e) => setReason(e.currentTarget.value)} /><//>
    <${Footer} act=${act} label=${rent && !why ? "Speed up and rent machines" : "Speed up"} onClose=${onClose} disabled=${!ready} /></form><//>`;
}

export function RunAgain({ job, onClose }) {
  const lineage = useLive(`/jobs/${job.id}/lineage`, { every: 0 }), files = useLive("/files", { every: 0 });
  const self = lineage.data?.ancestry?.[0];
  if (!self || !files.data) return html`<${Dialog} title="Run again" onClose=${onClose}>
    ${lineage.error || files.error ? html`<${Problem} error=${lineage.error || files.error} />` : html`<p class="loading">Loading the job's settings…</p>`}<//>`;
  return html`<${RunAgainForm} job=${job} self=${self} files=${files.data} onClose=${onClose} />`;
}

const MOST_LENGTHS = 8; // jobs started in one go when covering a range of lengths

function RunAgainForm({ job, self, files, onClose }) {
  const mask0 = self.mask, len0 = mask0 ? maskParts(mask0)?.length || 0 : 0;
  const [how, setHow] = useState("same"), [len, setLen] = useState(String(len0 + 1)), [range, setRange] = useState(true);
  const [mode, setMode] = useState(self.attack_mode), [w1, setW1] = useState(""), [w2, setW2] = useState(""), [mask, setMask] = useState("");
  const [rules, setRules] = useState(self.rule_file_ids || []), [name, setName] = useState(""), [reason, setReason] = useState("");
  const spec = attack(how === "attack" ? mode : self.attack_mode);
  const rulesApply = how !== "longer" && spec.mode === 0;
  const body = {};
  if (name.trim()) body.name = name.trim();
  if (rulesApply && rules.join() !== (self.rule_file_ids || []).join()) body.rule_file_ids = rules;
  // hashcat can't split an --increment run between machines, so a range of lengths
  // becomes one job per length.
  const top = Number(len), okLen = Number.isInteger(top) && top > len0 && top <= len0 + MOST_LENGTHS;
  const lengths = how !== "longer" ? [null] : !okLen ? [] : range ? Array.from({ length: top - len0 }, (_, i) => len0 + 1 + i) : [top];
  if (how === "attack") {
    body.attack_mode = mode;
    if (spec.wordlist && w1) body.wordlist_file_id = w1;
    if (spec.wordlist2 && w2) body.wordlist_file_id2 = w2;
    if (spec.mask && mask.trim()) body.mask = mask.trim();
  }
  const bodies = lengths.map((n) => (n === null ? body : { ...body, extend_to_len: n, ...(lengths.length > 1 ? { name: `${name.trim() || job.name}, ${n} characters` } : {}) }));
  const key = JSON.stringify(bodies);
  const [preview, setPreview] = useState({});
  const seq = useRef(0);
  useEffect(() => {
    const mine = ++seq.current;
    setPreview((p) => ({ ...p, stale: true }));
    const t = setTimeout(() => (bodies.length ? Promise.all(bodies.map((b) => api.post(`/jobs/${job.id}/rerun`, { ...b, preview: true })))
      : Promise.reject(new Error(`Choose a length from ${len0 + 1} to ${len0 + MOST_LENGTHS}.`)))
      .then((data) => mine === seq.current && setPreview({ data }), (error) => mine === seq.current && setPreview({ error })), 250);
    return () => clearTimeout(t);
  }, [key]);
  const started = useRef([]);
  const act = useAction(async () => {
    // Shortest first, so the quickest answers come first. After a refusal (such as a
    // job limit) a second try carries on with the lengths that are left.
    if (started.current.key !== key) started.current = Object.assign([], { key });
    try {
      for (const b of bodies.slice(started.current.length)) started.current.push((await api.post(`/jobs/${job.id}/rerun`, { ...b, reason: reason.trim() || null })).job);
    } catch (e) {
      const n = started.current.length;
      if (n) { refresh("/jobs"); throw new Error(`${plural(n, "job was", "jobs were")} started, then the server refused the next: ${e.message}`); }
      throw e;
    }
    const jobs = started.current;
    toast(jobs.length > 1 ? `Started ${jobs.length} jobs, one per length` : `Started “${jobs[0].name}”`);
    onClose(); await refresh("/jobs"); go("jobs", jobs[0].id);
  });
  const all = preview.data, p = all?.[all.length - 1];
  const size = all?.every((x) => x.new_keyspace_preview) ? all.reduce((n, x) => n + BigInt(x.new_keyspace_preview), 0n) : null;
  const ruleName = (id) => files.find((f) => f.id === id)?.name || "a deleted rule file";
  const rulesUi = html`<${RuleList} value=${rules} onChange=${setRules} />`;
  return html`<${Dialog} wide title=${`Run “${job.name}” again`} onClose=${onClose}><form class="stack" onSubmit=${submit(act)}>
    <p class="soft">This starts a new job on the same hashlist. The original stays as it is.</p>
    <${Choices} legend="What should be different?" value=${how} onChange=${setHow} options=${[
      { value: "same", title: "Nothing", text: self.attack_mode === 0 ? "The same attack. You can change its rules." : "The same attack, for example after adding hashes.", body: self.attack_mode === 0 && rulesUi },
      { value: "longer", title: "Try longer passwords", disabled: !len0 || self.attack_mode !== 3,
        text: len0 && self.attack_mode === 3 ? `This job tried ${len0} characters. The new one doesn't repeat that.` : "Only for jobs that try every combination of a pattern.",
        body: html`<div class="fields"><${Field} label="Longest length"><input type="number" min=${len0 + 1} max=${len0 + MOST_LENGTHS} value=${len} onInput=${(e) => setLen(e.currentTarget.value)} /><//>
          <${Field} label="Lengths to try"><select value=${range ? "all" : "one"} onChange=${(e) => setRange(e.currentTarget.value === "all")}><option value="all">Every length from ${len0 + 1}, one job each</option><option value="one">Only the longest</option></select><//></div>` },
      { value: "attack", title: "A different attack or inputs", text: "Change the attack, the wordlists, the rules or the pattern.",
        body: html`<${Field} label="Attack"><select value=${mode} onChange=${(e) => setMode(Number(e.currentTarget.value))}>${ATTACKS.map((a) => html`<option key=${a.mode} value=${a.mode}>${a.name}</option>`)}</select><//>
          ${spec.wordlist && html`<${FilePick} label=${spec.wordlist2 ? "First wordlist" : "Wordlist"} kind="wordlist" value=${w1} onChange=${setW1} none="The same as before" />`}
          ${spec.wordlist2 && html`<${FilePick} label="Second wordlist" kind="wordlist" value=${w2} onChange=${setW2} none="The same as before" />`}
          ${spec.mask && html`<${MaskInput} value=${mask} onChange=${setMask} placeholder=${mask0 || "?d?d?d?d"} hint=${mask0 ? "Leave empty to use the same pattern." : undefined} />`}
          ${spec.rules && rulesUi}` },
    ]} />
    <div class="fields"><${Field} label="Name (optional)"><input maxlength="200" placeholder=${`${job.name} (re-run)`} value=${name} onInput=${(e) => setName(e.currentTarget.value)} /><//>
      <${Field} label="Reason (optional)" hint="Saved in the audit log."><input maxlength="200" value=${reason} onInput=${(e) => setReason(e.currentTarget.value)} /><//></div>
    <div class="review" aria-live="polite" aria-busy=${preview.stale ? "true" : undefined}>
      ${preview.error ? html`<${Problem} title="It can't run like this" error=${preview.error} />` : !p ? html`<p class="loading">Checking…</p>` : html`<h3>${all.length > 1 ? `${all.length} new jobs, one per length` : "The new job"}</h3><dl class="facts">
        <dt>Attack</dt><dd>${spec.name}</dd>
        ${p.effective_mask && html`<dt>${all.length > 1 ? "Patterns" : "Pattern"}</dt><dd class="mono">${all.map((x) => html`<div key=${x.effective_mask}>${x.effective_mask}</div>`)}</dd>`}
        ${spec.mode === 0 && html`<dt>Rules</dt><dd>${p.effective_rule_file_ids.length ? p.effective_rule_file_ids.map(ruleName).join(", then ") : "None"}</dd>`}
        ${spec.mode === 3 && size !== null && html`<dt>Passwords to try</dt><dd>${big(size)}</dd>`}</dl>
        ${p.warnings.map((w) => html`<${Note} key=${w} tone="warn">${w}<//>`)}`}</div>
    <${Footer} act=${act} label=${bodies.length > 1 ? `Start ${bodies.length} jobs` : "Start job"} onClose=${onClose} disabled=${preview.stale || !!preview.error || !p} /></form><//>`;
}
