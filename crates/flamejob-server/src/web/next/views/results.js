// Found passwords, one hashlist at a time.
import { html, useMemo, useState, useSession, Button, Check, Copy, Empty, Loaded, Page, Problem, save, toast } from "../lib/ui.js";
import { useLive } from "../lib/live.js";
import { go, href } from "../lib/router.js";
import { num, plural } from "../lib/format.js";

const SHOWN = 200;
const line = (c) => `${c.hash}${c.salt ? ":" + c.salt : ""}:${c.plain}`;
// A cell that starts with = + - @ would run as a formula when a spreadsheet opens the file.
const cell = (v) => `"${(/^[=+\-@\t\r]/.test(v) ? "'" + v : v).replace(/"/g, '""')}"`;
const csv = (rows) => "hash,salt,password\r\n" + rows.map((c) => [c.hash, c.salt || "", c.plain].map(cell).join(",")).join("\r\n") + "\r\n";
const fileName = (name, ext) => `${name.replace(/[^\p{L}\p{N}._ -]+/gu, "_").slice(0, 80) || "results"}.${ext}`;

export function Plaintexts({ hashlistId, name, note }) {
  const found = useLive(`/hashlists/${hashlistId}/cracked`);
  const [find, setFind] = useState(""), [all, setAll] = useState(false);
  const rows = useMemo(() => {
    const q = find.trim().toLowerCase();
    return (found.data || []).filter((c) => !q || c.plain.toLowerCase().includes(q) || c.hash.toLowerCase().includes(q));
  }, [found.data, find]);
  return html`<${Loaded} of=${found} what="passwords">${(data) => {
    if (!data.length) return html`<${Empty} title="No passwords found yet"><p>They appear here as soon as a job finds one.</p><//>`;
    const shown = all ? rows : rows.slice(0, SHOWN);
    return html`<div class="stack">${note && html`<p class="soft">${note}</p>`}
      <div class="actions"><label class="sr" for="find-plain">Find a password or hash</label><input id="find-plain" type="search" placeholder="Find a password or hash" value=${find} onInput=${(e) => setFind(e.currentTarget.value)} style=${{ flex: "1 1 220px", width: "auto" }} />
        <${Copy} text=${() => rows.map(line).join("\n")} label=${find.trim() ? "Copy these" : "Copy all"} />
        <${Button} onClick=${() => { save(fileName(name, "csv"), csv(rows), "text/csv"); toast("Saved as a spreadsheet file"); }}>Save as CSV<//>
        <${Button} onClick=${() => { save(fileName(name, "txt"), rows.map(line).join("\n") + "\n"); toast("Saved as hash:password lines"); }}>Save as text<//></div>
      <${Problem} error=${found.error} />
      ${rows.length ? html`<div class="table-wrap"><table><thead><tr><th>Password</th><th>Hash</th></tr></thead><tbody>
        ${shown.map((c) => html`<tr key=${c.hash + ":" + (c.salt || "")}><td class="plain">${c.plain === "" ? html`<span class="soft">(empty)</span>` : c.plain}</td><td class="mono soft">${c.hash}${c.salt ? ":" + c.salt : ""}</td></tr>`)}</tbody></table></div>`
        : html`<p class="soft">Nothing matches “${find.trim()}”.</p>`}
      ${shown.length < rows.length && html`<div><${Button} onClick=${() => setAll(true)}>Show all ${num(rows.length)}<//></div>`}</div>`;
  }}<//>`;
}

export function Results({ route }) {
  const { can } = useSession();
  const lists = useLive("/hashlists");
  const [only, setOnly] = useState(true), [find, setFind] = useState("");
  const id = route[0];
  if (id) {
    const hl = lists.data?.find((h) => h.id === id);
    return html`<${Page} title=${hl?.name || "Results"} intro=${hl && `${num(hl.cracked)} of ${plural(hl.total, "password")} found.${hl.sensitive ? " This hashlist is marked sensitive: handle the results with care." : ""}`}
      actions=${html`<${Button} icon="back" onClick=${() => go("results")}>All results<//>`}><${Plaintexts} hashlistId=${id} name=${hl?.name || "results"} /><//>`;
  }
  return html`<${Page} title="Results" intro="Passwords found, by hashlist.">
    <${Loaded} of=${lists} what="hashlists">${(all) => {
      if (!all.length) return html`<${Empty} title="No hashlists yet"><p>Results are kept with the hashes they belong to. Start a job to add some.</p>${can("submit_jobs") && html`<${Button} kind="primary" onClick=${() => go("new")}>New job<//>`}<//>`;
      const q = find.trim().toLowerCase();
      const rows = all.filter((h) => (!only || h.cracked > 0) && (!q || h.name.toLowerCase().includes(q)));
      return html`<div class="stack">
        <div class="actions"><label class="sr" for="find-list">Find a hashlist</label><input id="find-list" type="search" placeholder="Find a hashlist" value=${find} onInput=${(e) => setFind(e.currentTarget.value)} style=${{ width: "320px" }} />
          <${Check} label="Only those with passwords found" checked=${only} onChange=${setOnly} /></div>
        ${rows.length ? html`<ul class="rows">${rows.map((h) => html`<li key=${h.id}><a class="job" href=${href("results", h.id)}><div><div class="job-name">${h.name}</div></div>
          <div class="job-mid job-sub">${h.sensitive ? "Sensitive" : ""}</div><div class="job-found"><b>${num(h.cracked)}</b> <span class="job-sub">of ${num(h.total)} found</span></div></a></li>`)}</ul>`
          : html`<p class="soft">${q ? `No hashlist matches “${find.trim()}”.` : "No passwords have been found yet."}</p>`}</div>`;
    }}<//><//>`;
}
