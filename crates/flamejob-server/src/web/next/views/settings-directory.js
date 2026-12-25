// Signing in with Active Directory or LDAP, and what each directory group may do.
import { html, useState, useSession, useAction, Button, Check, Confirm, Dialog, Field, Loaded, Note, Problem, Section, toast } from "../lib/ui.js";
import { useLive, refresh } from "../lib/live.js";
import { api } from "../lib/api.js";
import { ago, list, num, plural } from "../lib/format.js";
import { SavedBy, Stale } from "./settings.js";

const CONFIG = "/admin/directory/config";
const items = (text) => text.split(",").map((s) => s.trim()).filter(Boolean);
const toForm = (c) => ({ ...c, servers: c.servers.join(", "), login_attributes: c.login_attributes.join(", "), base_dn: c.base_dn || "", bind_dn: c.bind_dn || "", default_role: c.default_role || "", bind_password: "", ca_bundle_pem: "", clear_ca_bundle: false });
const FIELDS = ["transport", "discovery", "domain", "use_global_catalog", "user_filter", "verify_hostname", "allow_insecure_tls", "plaintext_ack", "group_source", "cache_ttl_secs", "on_directory_down", "jwt_ttl_hours", "clear_ca_bundle"];
const toBody = (f, version) => ({
  ...Object.fromEntries(FIELDS.map((k) => [k, f[k]])), version,
  servers: items(f.servers), login_attributes: items(f.login_attributes),
  base_dn: f.base_dn.trim() || null, bind_dn: f.bind_dn.trim() || null, default_role: f.default_role || null,
  bind_password: f.bind_password || null, ca_bundle_pem: f.ca_bundle_pem.trim() || null,
});

export function Directory() {
  const c = useLive(CONFIG, { every: 0 });
  return html`<${Section} title="Directory sign-in" intro="People sign in with their Active Directory or LDAP account. Local accounts keep working, so you can't lock yourself out."><${Loaded} of=${c} what="the directory settings">${(v) => html`<${DirectoryForm} first=${v} />`}<//><//>`;
}

function DirectoryForm({ first }) {
  const { can } = useSession();
  const edit = can("manage_directory");
  const [saved, setSaved] = useState(first), [f, setF] = useState(() => toForm(first)), [turnOff, setTurnOff] = useState(false);
  const set = (p) => setF({ ...f, ...p });
  const load = (x) => { setSaved(x); setF(toForm(x)); };
  const reload = async () => { load(await api.get(CONFIG)); save.clear(); turn.clear(); };
  const dirty = JSON.stringify(f) !== JSON.stringify(toForm(saved));
  const save = useAction(async () => { load(await api.put(CONFIG, toBody(f, saved.version))); toast("Saved"); });
  const turn = useAction(async () => { load(await api.post(`/admin/directory/enable?version=${saved.version}`)); toast("Directory sign-in is on"); });
  const text = (key, label, hint, extra = {}) => html`<${Field} label=${label} hint=${hint}><input disabled=${!edit} spellcheck=${false} value=${f[key]} onInput=${(e) => set({ [key]: e.currentTarget.value })} ...${extra} /><//>`;
  const plain = f.transport === "plaintext";
  const stale = [save, turn].find((a) => a.error?.status === 409);
  return html`<div class="stack">
    <div class="review"><div class="inline"><span><b class=${`state state-${saved.enabled ? "good" : "done"}`}>${saved.enabled ? "Directory sign-in is on" : "Directory sign-in is off"}</b><br />
      <span class="soft">${saved.last_test_ok_at ? `Last worked in a test ${ago(saved.last_test_ok_at)}.` : "Not tested yet."}</span></span>
      ${edit && (saved.enabled ? html`<${Button} kind="danger" onClick=${() => setTurnOff(true)}>Turn off<//>` : html`<${Button} kind="primary" busy=${turn.busy} disabled=${dirty || !saved.last_test_ok_at} onClick=${turn.run}>Turn on<//>`)}</div>
      ${edit && !saved.enabled && (dirty || !saved.last_test_ok_at) && html`<p class="soft">To turn it on, save the settings and run a successful test below.</p>`}</div>
    ${!edit && html`<${Note}>You can view and test these settings. Only a superadmin can change them.<//>`}
    <form class="stack" onSubmit=${(e) => { e.preventDefault(); save.run(); }}>
      <div class="fields">
        <${Field} label="Connection"><select disabled=${!edit} value=${f.transport} onChange=${(e) => set({ transport: e.currentTarget.value })}><option value="ldaps">LDAPS (recommended)</option><option value="starttls">StartTLS on the normal port</option><option value="plaintext">Not encrypted</option></select><//>
        ${text("servers", "Domain controllers", "Host names, separated by commas.", { placeholder: "dc1.example.com, dc2.example.com" })}
        ${plain && html`<div class="is-full stack"><${Note} tone="warn">Every password would cross the network readable by anyone listening. StartTLS uses the same port and encrypts it.<//>
          <${Check} label="I accept that passwords are sent unencrypted" disabled=${!edit} checked=${f.plaintext_ack} onChange=${(plaintext_ack) => set({ plaintext_ack })} /></div>`}
        ${text("base_dn", "Search in", "The base DN.", { placeholder: "DC=example,DC=com" })}
        ${text("bind_dn", "Service account", "The DN flamejob uses to look people up.", { placeholder: "CN=svc-flamejob,OU=Service,DC=example,DC=com" })}
        <${Field} label="Service account password" hint=${saved.has_bind_password ? "One is stored, encrypted. Leave empty to keep it." : "Stored encrypted and never shown again."}><input type="password" autocomplete="new-password" disabled=${!edit} value=${f.bind_password} onInput=${(e) => set({ bind_password: e.currentTarget.value })} /><//>
        ${!plain && html`<${Field} label="Company CA certificate" class="is-full" hint=${saved.has_ca_bundle ? "One is stored. Leave empty to keep it." : "Needed when the domain controllers use certificates from your own CA. PEM format."}><textarea rows="3" spellcheck=${false} disabled=${!edit || f.clear_ca_bundle} placeholder="-----BEGIN CERTIFICATE-----" value=${f.ca_bundle_pem} onInput=${(e) => set({ ca_bundle_pem: e.currentTarget.value })}></textarea><//>
          ${saved.has_ca_bundle && html`<div class="is-full"><${Check} label="Remove the stored CA certificate" disabled=${!edit} checked=${f.clear_ca_bundle} onChange=${(clear_ca_bundle) => set({ clear_ca_bundle, ca_bundle_pem: "" })} /></div>`}`}
      </div>
      <details><summary>More settings</summary><div class="fields">
        ${text("user_filter", "User filter", "%u stands for the name typed at sign-in.", { class: "mono" })}
        ${text("login_attributes", "Names people can sign in with", "Directory attributes, separated by commas.")}
        <${Field} label="Role for everyone who can sign in" hint="People also get the roles of their groups."><select disabled=${!edit} value=${f.default_role} onChange=${(e) => set({ default_role: e.currentTarget.value })}><option value="">None: only mapped groups get in</option><option value="viewer">Viewer</option><option value="operator">Operator</option><option value="admin">Admin</option><option value="superadmin">Superadmin</option></select><//>
        <div class="is-full stack"><${Check} label="Search the global catalog" hint="Finds people across every domain of the forest." disabled=${!edit} checked=${f.use_global_catalog} onChange=${(use_global_catalog) => set({ use_global_catalog })} />
          ${!plain && html`<${Check} label="Check that certificates match the server name" disabled=${!edit} checked=${f.verify_hostname} onChange=${(verify_hostname) => set({ verify_hostname })} />
          <${Check} label="Accept any certificate" hint="For a lab only: anyone on the network could pose as your domain controller." disabled=${!edit} checked=${f.allow_insecure_tls} onChange=${(allow_insecure_tls) => set({ allow_insecure_tls })} />`}</div></div></details>
      ${stale ? html`<${Stale} error=${stale.error} onReload=${reload} />` : html`<${Problem} title="Not saved" error=${save.error} /><${Problem} title="Not turned on" error=${turn.error} />`}
      ${edit && html`<div class="actions"><${Button} kind="primary" type="submit" busy=${save.busy} disabled=${!dirty}>Save<//>${dirty && html`<${Button} onClick=${() => setF(toForm(saved))}>Undo changes<//>`}</div>`}<${SavedBy} of=${saved} /></form>
    <${Tests} dirty=${dirty} edit=${edit} onDone=${async () => { const x = await api.get(CONFIG); if (x.version === saved.version) setSaved(x); }} />
    ${turnOff && html`<${Confirm} title="Turn off directory sign-in?" action="Turn off" onClose=${() => setTurnOff(false)} run=${async () => { load(await api.post("/admin/directory/disable")); toast("Directory sign-in is off"); }}>
      <p>People with directory accounts can't sign in until it is turned on again. Local accounts keep working. The settings are kept.</p><//>`}</div>`;
}

function Tests({ dirty, edit, onDone }) {
  const [who, setWho] = useState(""), [steps, setSteps] = useState(null), [user, setUser] = useState(""), [pw, setPw] = useState(""), [login, setLogin] = useState(null);
  const test = useAction(async () => { setSteps(null); setSteps(await api.post("/admin/directory/test", { sample_user: who.trim() || null })); await onDone(); });
  const tryIn = useAction(async () => { setLogin(null); try { setLogin(await api.post("/admin/directory/test-login", { username: user.trim(), password: pw })); } finally { setPw(""); } });
  return html`<div class="stack section"><h2>Test it</h2>${dirty && html`<${Note} tone="warn">Tests use the saved settings, not the changes above. Save first.<//>`}
    <form class="stack" onSubmit=${(e) => { e.preventDefault(); test.run(); }}><${Field} label="Look up a person (optional)" hint="Checks the connection and the service account, then finds this person."><input spellcheck=${false} autocapitalize="none" value=${who} onInput=${(e) => setWho(e.currentTarget.value)} /><//>
      <div><${Button} type="submit" busy=${test.busy}>Test the connection<//></div></form>
    <${Problem} error=${test.error} />
    ${steps && html`<ul class="rows" role="status">${steps.steps.map((s) => html`<li class="machine" key=${s.name}><span class=${`state state-${s.ok ? "good" : "bad"}`}>${s.name}${s.ok ? "" : ", failed"}</span><span class="soft">${s.detail}</span></li>`)}</ul>`}
    ${edit && html`<form class="stack" onSubmit=${(e) => { e.preventDefault(); tryIn.run(); }}><h3>Try a sign-in</h3><p class="soft">Shows which roles someone would get, without signing them in.</p><div class="fields">
        <${Field} label="User name"><input autocomplete="off" autocapitalize="none" spellcheck=${false} value=${user} onInput=${(e) => setUser(e.currentTarget.value)} /><//>
        <${Field} label="Password"><input type="password" autocomplete="off" value=${pw} onInput=${(e) => setPw(e.currentTarget.value)} /><//></div>
      <div><${Button} type="submit" busy=${tryIn.busy} disabled=${!user.trim() || !pw}>Try this sign-in<//></div></form>
      <${Problem} error=${tryIn.error} />
      ${login && (login.ok ? html`<div class="review" role="status"><p class="state state-good">${login.detail}</p><dl class="facts"><dt>Roles</dt><dd>${login.roles.length ? list(login.roles) : "None, so this person can't use flamejob"}</dd><dt>Account SID</dt><dd class="mono">${login.sid || "Unknown"}</dd><dt>Group SIDs</dt><dd class="mono">${login.group_sids.join(", ") || "None"}</dd></dl></div>` : html`<${Problem}>${login.detail}<//>`)}`}</div>`;
}

// ---- groups: role, pools and share of each directory group in one place ----
const PATHS = ["/admin/directory/role-map", "/admin/directory/grants", "/admin/directory/quotas"];
const reload = () => refresh(...PATHS);
const shareText = (q) => (q ? [`weight ${num(q.weight)}`, q.floor_slots > 0 && `at least ${plural(q.floor_slots, "slot")}`, q.ceil_slots != null && `at most ${plural(q.ceil_slots, "slot")}`, q.max_submit_jobs != null && `up to ${plural(q.max_submit_jobs, "job")} at once`].filter(Boolean).join(", ") : "Normal");

export function Groups() {
  const { can } = useSession();
  const edit = can("manage_directory");
  const [roles, grants, quotas] = PATHS.map((p) => useLive(p));
  const [open, setOpen] = useState(null);
  const loaded = roles.data && grants.data && quotas.data;
  const groups = new Map();
  if (loaded) {
    const at = (r) => { if (!groups.has(r.group_sid)) groups.set(r.group_sid, { sid: r.group_sid, cn: null, roles: [], grants: [], quota: null }); const g = groups.get(r.group_sid); g.cn ||= r.group_cn; return g; };
    roles.data.forEach((r) => at(r).roles.push(r.role)); grants.data.forEach((r) => at(r).grants.push(r)); quotas.data.forEach((r) => { at(r).quota = r; });
  }
  const current = open === "new" ? { sid: "", cn: null, roles: [], grants: [], quota: null } : groups.get(open);
  return html`<${Section} title="Groups" intro="What the members of each directory group may do. Someone in several groups gets everything their groups allow. Once a pool exists, only members of a group that may use one can start jobs."
      actions=${edit && html`<${Button} onClick=${() => setOpen("new")}>Add a group<//>`}>
    <${Problem} error=${roles.error || grants.error || quotas.error} />
    ${!loaded ? html`<p class="loading">Loading groups…</p>` : !groups.size ? html`<${Note}>No groups yet. Until one has a role, people from the directory can sign in only if there is a role for everyone.<//>`
      : html`<div class="table-wrap"><table><thead><tr><th>Group</th><th>Roles</th><th>Pools</th><th>Share</th>${edit && html`<th><span class="sr">Actions</span></th>`}</tr></thead><tbody>
        ${[...groups.values()].map((g) => html`<tr key=${g.sid}><td>${g.cn && html`<div>${g.cn}</div>`}<span class="mono soft">${g.sid}</span></td><td>${g.roles.length ? list(g.roles) : "None"}</td><td>${g.grants.length ? list(g.grants.map((x) => x.pool_name || "Unnamed")) : "None"}</td><td>${shareText(g.quota)}</td>
          ${edit && html`<td class="right"><${Button} kind="link" aria-label=${`Change ${g.cn || g.sid}`} onClick=${() => setOpen(g.sid)}>Change<//></td>`}</tr>`)}</tbody></table></div>`}
    ${open && current && html`<${GroupForm} key=${open} group=${current} known=${groups} onClose=${() => setOpen(null)} />`}<//>`;
}

function GroupForm({ group, known, onClose }) {
  const isNew = !group.sid;
  const { can } = useSession();
  const pools = useLive(can("manage_agents") ? "/admin/pools" : null, { every: 0 });
  const [sid, setSid] = useState(group.sid), [cn, setCn] = useState(group.cn || ""), [roles, setRoles] = useState(group.roles), [granted, setGranted] = useState(group.grants.map((g) => g.pool_id));
  const q = group.quota, str = (v) => (v == null ? "" : String(v));
  const [own, setOwn] = useState(!!q), [weight, setWeight] = useState(str(q?.weight ?? 100)), [floor, setFloor] = useState(str(q?.floor_slots ?? 0)), [ceil, setCeil] = useState(str(q?.ceil_slots)), [most, setMost] = useState(str(q?.max_submit_jobs));
  const flip = (all, set, x, on) => set(on ? [...all, x] : all.filter((y) => y !== x));
  const [begun, setBegun] = useState(null); // a new group whose first save got part of the way
  const id = sid.trim(), bad = id && !/^S-1-(\d+-)*\d+$/i.test(id) ? "This doesn't look like a SID. It starts with S-1-." : isNew && known.has(id) && id !== begun ? "This group is already in the list." : null;
  const group_cn = cn.trim() || null;
  const nameLost = group_cn && !roles.length && !own;
  const act = useAction(async () => {
    // Each part is its own request, so a failure leaves the earlier ones saved; the
    // list is reloaded either way. Adding the same part twice does no harm.
    setBegun(id);
    try {
      const base = { group_sid: id, group_cn };
      const renamed = (group.cn || null) !== group_cn;
      for (const role of roles) if (renamed || !group.roles.includes(role)) await api.post(PATHS[0], { ...base, role });
      for (const role of group.roles) if (!roles.includes(role)) await api.del(PATHS[0], { ...base, role });
      for (const pool_id of granted) if (!group.grants.some((g) => g.pool_id === pool_id)) await api.post(PATHS[1], { group_sid: id, pool_id });
      for (const g of group.grants) if (!granted.includes(g.pool_id)) await api.del(PATHS[1], { group_sid: id, pool_id: g.pool_id });
      const quota = { ...base, weight: Number(weight) || 100, floor_slots: Number(floor) || 0, ceil_slots: ceil === "" ? null : Number(ceil), max_submit_jobs: most === "" ? null : Number(most) };
      if (own) await api.put(PATHS[2], quota); else if (q) await api.del(PATHS[2], quota);
    } finally { await reload(); }
    toast("Saved"); onClose();
  });
  const number = (label, hint, v, set, min) => html`<${Field} label=${label} hint=${hint}><input type="number" min=${min} step="1" value=${v} onInput=${(e) => set(e.currentTarget.value)} /><//>`;
  return html`<${Dialog} wide title=${isNew ? "Add a group" : `Change ${group.cn || "group"}`} onClose=${onClose}><form class="stack" onSubmit=${(e) => { e.preventDefault(); act.run(); }}>
    <div class="fields">${isNew ? html`<${Field} label="Group SID" error=${bad} hint="In PowerShell: (Get-ADGroup 'Name').SID.Value"><input autofocus class="mono" spellcheck=${false} placeholder="S-1-5-21-…" value=${sid} onInput=${(e) => setSid(e.currentTarget.value)} /><//>` : html`<div class="field"><b>Group SID</b><span class="mono">${sid}</span></div>`}
      <${Field} label="Name (optional)" hint=${nameLost ? "Kept only for a group with a role or its own share." : "Only shown here, to recognize it."}><input maxlength="128" value=${cn} onInput=${(e) => setCn(e.currentTarget.value)} /><//></div>
    <fieldset class="stack"><legend>Roles</legend>${["viewer", "operator", "admin", "superadmin"].map((r) => html`<${Check} key=${r} label=${r[0].toUpperCase() + r.slice(1)} checked=${roles.includes(r)} onChange=${(on) => flip(roles, setRoles, r, on)} />`)}</fieldset>
    ${pools.data && html`<fieldset class="stack"><legend>Pools their jobs may use</legend>${pools.data.length ? pools.data.map((p) => html`<${Check} key=${p.id} label=${p.name} checked=${granted.includes(p.id)} onChange=${(on) => flip(granted, setGranted, p.id, on)} />`) : html`<p class="soft">There are no pools, so jobs run on any machine.</p>`}</fieldset>`}
    <${Check} label="Give this group its own share of the machines" hint="Without this it gets the normal share: weight 100 and no limits." checked=${own} onChange=${setOwn} />
    ${own && html`<div class="fields">${number("Weight", "200 gets twice the machines of 100 when both are waiting.", weight, setWeight, 1)}${number("Always at least (slots)", "Kept for this group even when others wait.", floor, setFloor, 0)}
      ${number("Never more than (slots)", "Empty for no limit.", ceil, setCeil, 0)}${number("Jobs at once", "Waiting and running together. Empty for no limit.", most, setMost, 0)}</div>`}
    <${Problem} title="Not everything was saved" error=${act.error} />
    <div class="actions"><${Button} kind="primary" type="submit" busy=${act.busy} disabled=${!id || !!bad || (isNew && !roles.length && !granted.length && !own)}>${isNew ? "Add group" : "Save"}<//><${Button} onClick=${onClose}>Cancel<//></div></form><//>`;
}
