// The machines that do the searching, their GPUs, and the pools they belong to.
import { html, useState, useSession, useAction, Button, Check, Confirm, Copy, Dialog, Empty, Field, Icon, Loaded, Note, Page, Problem, Section, toast } from "../lib/ui.js";
import { useLive, refresh } from "../lib/live.js";
import { api } from "../lib/api.js";
import { ago, day, list, num, plural, speed } from "../lib/format.js";

const OS = { linux: "Linux", windows: "Windows", macos: "macOS" };
const STATUS = { online: ["Connected", "good"], busy: ["Connected, all slots in use", "run"], away: ["Not connected", "done"], error: ["Connected, but reports a problem", "bad"], revoked: ["Not allowed to connect", "bad"] };
const HOT = 85, WARM = 80; // °C; the classic dashboard's alarm levels

// Remote GPUs are reported as "<machine>/<device>"; the server's own have no prefix.
const split = (name) => { const i = name.indexOf("/"); return i < 0 ? [null, name] : [name.slice(0, i), name.slice(i + 1)]; };

const Gpu = ({ d }) => {
  const t = d.temp, gpu = d.kind === "gpu" || t > 0;
  return html`<div class="gpu"><span>${split(d.name)[1]}</span>
    <span class=${`gpu-temp ${t >= HOT ? "is-hot" : t >= WARM ? "is-warm" : ""}`}>${t > 0 ? `${t} °C` : ""}${t >= WARM && html` <small>${t >= HOT ? "too hot" : "warm"}</small>`}</span>
    <span><span class="meter" role="meter" aria-label="Load" aria-valuemin="0" aria-valuemax="100" aria-valuenow=${d.util} style=${{ display: "block" }}><div style=${{ width: `${d.util}%` }}></div></span><span class="soft"><small>${d.util}% load${gpu && d.fan > 0 ? `, fan ${d.fan}%` : ""}</small></span></span>
    <span class="right">${speed(d.hashrate)}</span></div>`;
};

function Machine({ m, devices, manage, onDelete }) {
  const [text, tone] = STATUS[m.status === "error" && !m.connected ? "revoked" : m.status] || [m.status, "done"];
  return html`<li class="machine"><div class="machine-head"><h3>${m.name}</h3><span class=${`state state-${tone}`}>${text}</span>
      <span class="soft grow">${[OS[m.os] || m.os, m.connected ? null : m.last_seen ? `last seen ${ago(m.last_seen)}` : m.enrolled_at && `added ${day(m.enrolled_at)}, never connected`].filter(Boolean).join(", ")}</span>
      ${manage && m.id && !m.connected && html`<${Button} kind="link" aria-label=${`Remove ${m.name}`} onClick=${() => onDelete(m)}>Remove<//>`}</div>
    ${devices.length > 0 && m.connected && html`<div class="gpus">${devices.map((d) => html`<${Gpu} key=${d.name} d=${d} />`)}</div>`}</li>`;
}

function AddMachine({ onClose }) {
  const [name, setName] = useState(""), [claim, setClaim] = useState(null);
  const act = useAction(async () => setClaim(await api.post("/admin/agent-claims", { name: name.trim() })));
  return html`<${Dialog} title=${claim ? `Connect ${claim.name}` : "Add a machine"} onClose=${onClose}>${claim ? html`<div class="stack">
      <p>On the new machine, install the flamejob agent. Put these values in <code>/etc/flamejob-agent/agent.env</code> (Linux), set <code>FJ_AGENT_SERVER</code> there to the address of this server's API, then start the agent.</p>
      <div class="secret"><p>This code works once and is not shown again.</p><code>FJ_AGENT_CLAIM_TOKEN=${claim.claim_token}</code><code>FJ_AGENT_NAME=${claim.name}</code>
        <div><${Copy} text=${`FJ_AGENT_CLAIM_TOKEN=${claim.claim_token}\nFJ_AGENT_NAME=${claim.name}\n`} /></div></div>
      <p class="soft">The admin guide has the full steps, including Windows.</p>
      <div class="actions"><${Button} kind="primary" onClick=${onClose}>Done<//></div></div>`
    : html`<form class="stack" onSubmit=${(e) => { e.preventDefault(); act.run(); }}><${Field} label="Name of the machine" hint="People see this name when a job runs there."><input autofocus maxlength="64" placeholder="gpu-box-1" value=${name} onInput=${(e) => setName(e.currentTarget.value)} /><//>
      <${Problem} error=${act.error} /><div class="actions"><${Button} kind="primary" type="submit" busy=${act.busy} disabled=${!name.trim()}>Get a connection code<//><${Button} onClick=${onClose}>Cancel<//></div></form>`}<//>`;
}

function RemoveMachine({ m, twins, onClose }) {
  const pools = useLive("/admin/pools", { every: 0 }), jobs = useLive("/jobs");
  const inPools = (pools.data || []).filter((p) => p.agent_ids.includes(m.id)).map((p) => p.name);
  const pinned = (jobs.data || []).filter((j) => j.pinned_agent_id === m.id && ["queued", "assigned", "running", "paused"].includes(j.state)).length;
  return html`<${Confirm} title=${`Remove ${m.name}?`} action="Remove machine" onClose=${onClose} run=${async () => {
    try { await api.del(`/agents/${m.id}`); } catch (e) { if (e.status !== 404) throw e; }
    toast(`Removed ${m.name}`); refresh("/agents", "/devices", "/admin/pools", "/jobs");
  }}><p>Last seen ${ago(m.last_seen)}, added ${day(m.enrolled_at)}.</p>
    ${twins > 0 && html`<${Note} tone="warn">${plural(twins, "other machine has", "other machines have")} the same name. Check the dates above.<//>`}
    ${inPools.length > 0 && html`<p>It leaves ${inPools.length > 1 ? "the pools" : "the pool"} ${list(inPools)}.</p>`}
    ${pinned > 0 && html`<${Note} tone="warn">${plural(pinned, "unfinished job is", "unfinished jobs are")} set to run only on this machine. After this, any machine the owner may use can run them.<//>`}
    ${pools.error && html`<${Note} tone="warn">Its pools could not be checked. It leaves any it belongs to.<//>`}
    <p>Results are kept. To use the machine again you would add it with a new code. This can't be undone.</p><//>`;
}

function Pools({ agents }) {
  const pools = useLive("/admin/pools");
  const [name, setName] = useState(""), [gone, setGone] = useState(null);
  const act = useAction(async (fn) => { await fn(); await refresh("/admin/pools"); });
  const label = (id) => agents.find((a) => a.id === id)?.name || id.slice(0, 8);
  return html`<${Section} title="Pools" intro="A pool is a named set of machines. As soon as one pool exists, people who sign in through the directory can start jobs only if one of their groups may use a pool, and only on that pool's machines. Local accounts can use every machine.">
    <${Loaded} of=${pools} what="pools">${(all) => html`<div class="stack">
      ${all.length > 0 && html`<ul class="rows">${all.map((p) => html`<li class="machine" key=${p.id}><div class="machine-head"><h3 class="grow">${p.name}</h3><${Button} kind="link" aria-label=${`Delete pool ${p.name}`} onClick=${() => setGone(p)}>Delete pool<//></div>
        <div class="chips">${p.agent_ids.length ? p.agent_ids.map((id) => html`<button type="button" class="chip" key=${id} aria-label=${`Take ${label(id)} out of ${p.name}`} title="Take out of this pool" disabled=${act.busy} onClick=${() => act.run(() => api.del(`/admin/pools/${p.id}/members/${id}`))}><span class="inline">${label(id)} <${Icon} name="close" size=${14} /></span></button>`) : html`<span class="soft">No machines in this pool: jobs limited to it wait.</span>`}
          ${agents.some((a) => !p.agent_ids.includes(a.id)) && html`<select aria-label=${`Add a machine to ${p.name}`} style=${{ width: "auto" }} value="" disabled=${act.busy} onChange=${(e) => { const id = e.currentTarget.value; if (id) act.run(() => api.post(`/admin/pools/${p.id}/members`, { agent_id: id })); }}>
            <option value="">Add a machine</option>${agents.filter((a) => !p.agent_ids.includes(a.id)).map((a) => html`<option key=${a.id} value=${a.id}>${a.name}</option>`)}</select>`}</div></li>`)}</ul>`}
      <form class="inline" style=${{ maxWidth: "460px" }} onSubmit=${(e) => { e.preventDefault(); act.run(async () => { await api.post("/admin/pools", { name: name.trim() }); setName(""); }); }}>
        <input aria-label="New pool name" placeholder="New pool name" maxlength="64" value=${name} onInput=${(e) => setName(e.currentTarget.value)} /><${Button} type="submit" disabled=${!name.trim() || act.busy}>Create pool<//></form>
      <${Problem} error=${act.error} />
      ${gone && html`<${Confirm} title=${`Delete the pool ${gone.name}?`} action="Delete pool" onClose=${() => setGone(null)} run=${async () => { await api.del(`/admin/pools/${gone.id}`); toast(`Deleted ${gone.name}`); refresh("/admin/pools", "/admin/directory"); }}>
        <p>Its machines stay connected. Groups that could use this pool lose that permission.</p><//>`}</div>`}<//><//>`;
}

function Cloud() {
  const s = useLive("/cloud/status");
  if (!s.data?.enabled) return null;
  return html`<${Section} title="Rented cloud machines" intro="Started and stopped by flamejob as the queue needs them.">
    ${s.data.pools.length ? html`<div class="table-wrap"><table><thead><tr><th>Cloud pool</th><th>Joins pool</th><th>Running</th><th>Limit</th><th>Last change</th></tr></thead><tbody>
      ${s.data.pools.map((p) => html`<tr key=${p.name}><td>${p.name} <span class="soft">${p.provider}</span></td><td>${p.agent_pool}</td><td>${num(p.running)}${p.owned > p.running ? `, ${num(p.owned - p.running)} starting` : ""}${p.pending > 0 ? html` <span class="soft">(${num(p.pending)} more needed)</span>` : ""}</td><td>${num(p.max)}</td>
        <td>${p.last_action ? `${p.last_action === "scale_up" ? "Started" : "Stopped"} ${num(p.last_action_count)}, ${ago(p.last_action_at * 1000)}` : "None yet"}</td></tr>`)}</tbody></table></div>` : html`<p class="soft">No cloud pools are set up.</p>`}<//>`;
}

export function Fleet() {
  const { can } = useSession();
  const manage = can("manage_agents"), stats = can("view_stats");
  const agents = useLive("/agents"), devices = useLive(stats ? "/devices" : null, { every: 5000 });
  const [adding, setAdding] = useState(false), [gone, setGone] = useState(null), [old, setOld] = useState(false);
  const devs = devices.data || [];
  const own = devs.filter((d) => split(d.name)[0] === null);
  const hot = devs.filter((d) => d.temp >= HOT);
  const all = agents.data || [], up = all.filter((a) => a.connected);
  const longGone = (a) => !a.connected && Date.now() - new Date(a.last_seen || a.enrolled_at) > 14 * 86400000;
  const order = (a) => ({ error: 0, busy: 1, online: 1 }[a.status] ?? 2);
  const shown = all.filter((a) => old || !longGone(a)).sort((a, b) => order(a) - order(b) || a.name.localeCompare(b.name));
  return html`<${Page} title=${agents.data ? (all.length ? `${num(up.length)} of ${plural(all.length, "machine")} connected` : "Machines") : "Machines"}
      actions=${manage && html`<${Button} kind="primary" icon="plus" onClick=${() => setAdding(true)}>Add a machine<//>`}>
    <${Loaded} of=${agents} what="machines">${() => html`<div class="stack">
      ${hot.length > 0 && html`<div class="problem" role="alert"><strong>Too hot</strong><p>${list(hot.map((d) => `${d.name.replace("/", ", ")} is at ${d.temp} °C`))}. Check its fans and airflow.</p></div>`}
      ${!all.length && !own.length ? html`<${Empty} title="No machines yet"><p>${manage ? "Add a machine with a GPU, and jobs start running on it." : "An admin adds the machines that run jobs."}</p><//>`
        : html`<ul class="rows">${own.length > 0 && html`<${Machine} m=${{ name: "This server", status: "online", connected: true }} devices=${own} />`}
          ${shown.map((a) => html`<${Machine} key=${a.id} m=${a} manage=${manage} onDelete=${setGone} devices=${all.filter((x) => x.name === a.name).length > 1 && !a.connected ? [] : devs.filter((d) => split(d.name)[0] === a.name)} />`)}</ul>`}
      ${all.some(longGone) && html`<${Check} label=${`Show ${plural(all.filter(longGone).length, "machine")} not seen for two weeks`} checked=${old} onChange=${setOld} />`}
      <${Problem} error=${devices.error} title="Could not load GPU readings" />
      ${!stats && all.length > 0 && html`<p class="soft">Your role can't see GPU readings.</p>`}</div>`}<//>
    ${can("manage_cloud") && html`<div style=${{ marginTop: "28px" }}><${Cloud} /></div>`}
    ${manage && html`<div style=${{ marginTop: "28px" }}><${Pools} agents=${all} /></div>`}
    ${adding && html`<${AddMachine} onClose=${() => { setAdding(false); refresh("/agents"); }} />`}
    ${gone && html`<${RemoveMachine} m=${gone} twins=${all.filter((a) => a.name === gone.name).length - 1} onClose=${() => setGone(null)} />`}<//>`;
}
