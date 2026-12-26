// Settings: your own (look, API keys) and, for admins, the site's.
import { html, useState, useSession, useAction, Button, Check, Choices, Confirm, Copy, Field, Loaded, Note, Page, Problem, Section, toast } from "../lib/ui.js";
import { useLive, refresh } from "../lib/live.js";
import { api } from "../lib/api.js";
import { look, vision, VISIONS } from "../lib/look.js";
import { href } from "../lib/router.js";
import { ago, date, day } from "../lib/format.js";
import { Directory, Groups } from "./settings-directory.js";

function Yours() {
  const [, redraw] = useState(0);
  const pick = (setting) => (v) => { setting.set(v); redraw((n) => n + 1); };
  return html`<${Section} title="Appearance"><div class="stack"><${Choices} legend="Light or dark" value=${look.get()} onChange=${pick(look)} options=${[
      { value: "system", title: "Same as this device" }, { value: "light", title: "Light" }, { value: "dark", title: "Dark" }]} />
      ${VISIONS.length > 1 && html`<${Choices} legend="Status colors" value=${vision.get()} onChange=${pick(vision)} options=${VISIONS.map((v) => ({ value: v.id, title: v.name, text: v.text }))} />`}</div><//>
    <${Keys} />`;
}

const SCOPES = [
  { value: "full", title: "Everything I can do", short: "Everything", text: "For the command line and your own scripts." },
  { value: "status", title: "Only read job status", short: "Job status only", text: "For a chat assistant or bot that answers “how far along is my job?”. Never shows passwords or hashes." },
  { value: "results", title: "Only collect found passwords", short: "Found passwords only", text: "For a data pipeline such as NiFi. It can't start jobs or change anything." },
  { value: "submit", title: "Only send in hashes and files", short: "Sending in only", text: "For a data pipeline such as NiFi. It can add hashes, wordlists and rules, and start jobs on the hashes it adds. It can't read anything back." },
];
function Keys() {
  const { can } = useSession();
  const keys = useLive("/auth/api-keys");
  const [name, setName] = useState(""), [days, setDays] = useState("365"), [scope, setScope] = useState("full"), [sensitive, setSensitive] = useState(false), [made, setMade] = useState(null), [gone, setGone] = useState(null);
  const act = useAction(async () => { setMade(await api.post("/auth/api-keys", { name: name.trim(), expires_in_days: Number(days), scope, include_sensitive: sensitive })); setName(""); refresh("/auth/api-keys"); });
  const state = (k) => (k.revoked ? "Revoked" : k.expires_at && new Date(k.expires_at) < Date.now() ? "Expired" : k.expires_at ? `Until ${day(k.expires_at)}` : "Never expires");
  return html`<${Section} title="API keys" intro="A key lets a program act as you. Give it only what it needs: it can never do more than your role allows."
      actions=${html`<a class="btn" href="/api/docs" target="_blank" rel="noopener">API reference</a>`}><div class="stack">
    <form class="fields" onSubmit=${(e) => { e.preventDefault(); act.run(); }}>
      <${Field} label="What is it for?"><input maxlength="64" placeholder="Laptop command line" value=${name} onInput=${(e) => setName(e.currentTarget.value)} /><//>
      <${Field} label="Works for"><select value=${days} onChange=${(e) => setDays(e.currentTarget.value)}><option value="30">30 days</option><option value="90">90 days</option><option value="365">1 year</option><option value="0">Always, until revoked</option></select><//>
      <div class="is-full"><${Choices} legend="What may it do?" value=${scope} onChange=${(s) => { setScope(s); setSensitive(s === "results"); }} options=${SCOPES.filter((s) => can({ results: "view_plaintext", submit: "ingest" }[s.value] || "view_jobs")).map((s) => ({ ...s,
        body: ["status", "results"].includes(s.value) && html`<${Check} label="Include hashlists marked sensitive" hint=${s.value === "status" ? "Tick this for an assistant on your own hardware. Leave it off if it uses an outside AI model: their jobs are then left out of every answer." : "Without this, their passwords are left out."} checked=${sensitive} onChange=${setSensitive} />` }))} /></div>
      <div class="is-full"><${Button} type="submit" busy=${act.busy} disabled=${!name.trim()}>Create key<//></div></form>
    <${Problem} error=${act.error} />
    ${made && html`<div class="secret" role="status"><p><b>Copy the key for ${made.name} now.</b> It is not shown again.</p><code>${made.key}</code><div class="actions"><${Copy} text=${made.key} label="Copy key" /><${Button} onClick=${() => setMade(null)}>I have saved it<//></div></div>`}
    <${Loaded} of=${keys} what="your keys">${(all) => (all.length ? html`<div class="table-wrap"><table><thead><tr><th>Key</th><th>May</th><th>Works</th><th>Last used</th><th><span class="sr">Actions</span></th></tr></thead><tbody>
      ${all.map((k) => html`<tr key=${k.id} class=${k.revoked ? "soft" : ""}><td>${k.name} <span class="mono soft">${k.prefix}…</span></td><td>${SCOPES.find((s) => s.value === k.scope)?.short || k.scope}${k.include_sensitive ? ", with sensitive" : ""}</td><td>${state(k)}</td><td>${ago(k.last_used_at)}</td>
        <td class="right">${!k.revoked && html`<${Button} kind="link" aria-label=${`Revoke ${k.name}`} onClick=${() => setGone(k)}>Revoke<//>`}</td></tr>`)}</tbody></table></div>` : html`<p class="soft">You have no keys.</p>`)}<//>
    ${gone && html`<${Confirm} title=${`Revoke ${gone.name}?`} action="Revoke key" onClose=${() => setGone(null)} run=${async () => { await api.del(`/auth/api-keys/${gone.id}`); toast(`Revoked ${gone.name}`); refresh("/auth/api-keys"); }}>
      <p>Anything using this key stops working straight away. This can't be undone.</p><//>`}</div><//>`;
}

const ROLES = [
  ["operator", "Operator", "Starts jobs, adds files and sees found passwords."],
  ["viewer", "Viewer", "Sees jobs and machines. Never sees passwords."],
  ["admin", "Admin", "Looks after machines, scheduling, accounts and settings. Can't start jobs or see passwords."],
  ["superadmin", "Superadmin", "Everything, including directory sign-in."],
];
function People() {
  const { roles } = useSession();
  const blank = { username: "", password: "", roles: ["operator"] };
  const [f, set] = useState(blank);
  const act = useAction(async () => { await api.post("/admin/users", { ...f, username: f.username.trim() }); toast(`Created ${f.username.trim()}`); set(blank); });
  const flip = (r, on) => set({ ...f, roles: on ? [...f.roles, r] : f.roles.filter((x) => x !== r) });
  return html`<${Section} title="Add a local account" intro="For people who don't sign in through the directory. flamejob can't list, change or remove accounts from here yet.">
    <form class="stack" onSubmit=${(e) => { e.preventDefault(); act.run(); }}><div class="fields">
      <${Field} label="User name"><input required autocomplete="off" autocapitalize="none" spellcheck=${false} value=${f.username} onInput=${(e) => set({ ...f, username: e.currentTarget.value })} /><//>
      <${Field} label="Password" hint="Tell them in person or through a password manager."><input required type="password" autocomplete="new-password" value=${f.password} onInput=${(e) => set({ ...f, password: e.currentTarget.value })} /><//></div>
      <fieldset class="stack"><legend>What may they do?</legend>${ROLES.filter(([r]) => r !== "superadmin" || roles.includes("superadmin")).map(([r, name, text]) => html`<${Check} key=${r} label=${name} hint=${text} checked=${f.roles.includes(r)} onChange=${(on) => flip(r, on)} />`)}</fieldset>
      <${Problem} title="The account was not created" error=${act.error} />
      <div><${Button} kind="primary" type="submit" busy=${act.busy} disabled=${!f.username.trim() || !f.password || !f.roles.length}>Create account<//></div></form><//>`;
}

/** A refused save (409): someone else changed the same settings meanwhile. */
export const Stale = ({ error, onReload }) => html`<div class="problem" role="alert"><strong>Not saved</strong><p>${error.message}</p>
  <p>Your changes are still in the form. Loading the current settings replaces them.</p><${Button} onClick=${onReload}>Load the current settings<//></div>`;
export const SavedBy = ({ of }) => of.updated_at && html`<p class="soft">Last changed ${date(of.updated_at)}${of.updated_by ? ` by ${of.updated_by}` : ""}.</p>`;

function Site() {
  const s = useLive("/admin/site-settings", { every: 0 });
  return html`<${Section} title="Secure address (HTTPS)" intro="Serve flamejob on the standard secure port with your own certificate. The current address keeps working."><${Loaded} of=${s} what="settings">${(v) => html`<${SiteForm} first=${v} />`}<//><//>`;
}
function SiteForm({ first }) {
  const [v, setV] = useState(first), [on, setOn] = useState(first.https_enabled), [cert, setCert] = useState(""), [key, setKey] = useState("");
  const load = (x) => { setV(x); setOn(x.https_enabled); setCert(""); setKey(""); };
  const act = useAction(async () => {
    const body = { https_enabled: on, version: v.version };
    if (cert.trim()) body.tls_cert_pem = cert.trim();
    if (key.trim()) body.tls_key_pem = key.trim();
    load(await api.put("/admin/site-settings", body)); toast("Saved");
    // The listener starts or stops a moment after the save.
    setTimeout(async () => { try { const x = await api.get("/admin/site-settings"); setV((old) => (x.version === old.version ? x : old)); } catch { /* the status line stays as saved */ } }, 1500);
  });
  return html`<form class="stack" onSubmit=${(e) => { e.preventDefault(); act.run(); }}>
    ${v.https_enabled && (v.https_listening ? html`<p class="state state-good">Running on ${v.https_bind}</p>`
      : html`<${Note} tone="warn">Turned on, but not running. Check that the certificate matches the key and that flamejob may use ${v.https_bind}; ports below 1024 need extra permission.<//>`)}
    <${Check} label="Serve flamejob over HTTPS" checked=${on} onChange=${setOn} />
    <${Field} label="Certificate" hint=${v.has_cert ? `One is stored (fingerprint ${v.cert_fingerprint?.slice(0, 23) || "unknown"}…). Leave empty to keep it.` : "PEM format, with the full chain."}><textarea rows="4" spellcheck=${false} placeholder="-----BEGIN CERTIFICATE-----" value=${cert} onInput=${(e) => setCert(e.currentTarget.value)}></textarea><//>
    <${Field} label="Private key" hint=${v.has_key ? "One is stored, encrypted. Leave empty to keep it." : "PEM format. It is stored encrypted and never shown again."}><textarea rows="4" spellcheck=${false} autocomplete="off" placeholder="-----BEGIN PRIVATE KEY-----" value=${key} onInput=${(e) => setKey(e.currentTarget.value)}></textarea><//>
    ${act.error?.status === 409 ? html`<${Stale} error=${act.error} onReload=${async () => { load(await api.get("/admin/site-settings")); act.clear(); }} />` : html`<${Problem} title="Not saved" error=${act.error} />`}
    <div class="actions"><${Button} kind="primary" type="submit" busy=${act.busy}>Save<//></div><${SavedBy} of=${v} /></form>`;
}

const PARTS = [
  { id: "you", label: "You", view: Yours, show: () => true },
  { id: "accounts", label: "Accounts", view: People, show: (can) => can("manage_users") },
  { id: "directory", label: "Directory sign-in", view: Directory, show: (can) => can("view_directory_config") },
  { id: "groups", label: "Groups", view: Groups, show: (can) => can("view_directory_config") },
  { id: "https", label: "Secure address", view: Site, show: (can) => can("manage_settings") },
];
export function Settings({ route }) {
  const { can } = useSession();
  const parts = PARTS.filter((p) => p.show(can));
  const at = parts.find((p) => p.id === route[0]) || parts[0];
  return html`<${Page} title="Settings"><div class=${parts.length > 1 ? "settings" : ""}>
    ${parts.length > 1 && html`<nav aria-label="Settings">${parts.map((p) => html`<a key=${p.id} href=${href("settings", p.id)} aria-current=${p.id === at.id ? "page" : undefined}>${p.label}</a>`)}</nav>`}
    <div><${at.view} key=${at.id} /></div></div><//>`;
}
