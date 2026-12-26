// Wordlists and rules, and the pickers other screens use to choose them.
import { html, useEffect, useRef, useState, useSession, Button, Confirm, Empty, Icon, Loaded, Note, Page, Problem, Section, toast } from "../lib/ui.js";
import { useLive, refresh } from "../lib/live.js";
import { api, uploadFile } from "../lib/api.js";
import { bytes, num, percent, plural } from "../lib/format.js";

const KINDS = { wordlist: ["Wordlists", "wordlist", "Lists of words to try, one per line."], rule: ["Rules", "rule file", "Hashcat rule files. Each rule changes every word in a list, for example by adding a year."] };

// Uploads go one at a time and carry on while the person looks at other screens, so
// the queue lives here and not in a component.
let queue = [], chain = Promise.resolve();
const watchers = new Set();
const setQueue = (next) => { queue = next; watchers.forEach((fn) => fn(queue)); };
const patch = (item, p) => { Object.assign(item, p); setQueue([...queue]); };
const drop = (item) => { item.stop.abort(); setQueue(queue.filter((x) => x !== item)); };
export const stopUploads = () => { queue.forEach((i) => i.stop.abort()); setQueue([]); };

function start(item) {
  patch(item, { state: "waiting", error: null });
  chain = chain.then(async () => {
    if (!queue.includes(item)) return;
    patch(item, { state: "sending", sent: 0 });
    try {
      const f = await uploadFile(item.file, item.kind, (sent) => patch(item, { sent }), item.stop.signal);
      setQueue(queue.filter((x) => x !== item));
      await refresh("/files");
      toast(`Added ${f.name}`);
      item.done?.(f);
    } catch (error) {
      if (!queue.includes(item)) return;
      patch(item, { state: "failed", error });
      toast(`${item.file.name} was not uploaded. See Files.`);
    }
  });
}

/** The uploads of one kind; with `onDone`, only those started by this caller. */
function useUploads(kind, onDone) {
  const { config } = useSession();
  const [all, setAll] = useState(queue);
  const me = useRef({}).current, alive = useRef(true);
  me.done = onDone;
  useEffect(() => { alive.current = true; watchers.add(setAll); setAll(queue); return () => { alive.current = false; watchers.delete(setAll); }; }, []);
  const add = (files) => {
    const items = [...files].map((file) => {
      const big = config.uploadLimit && file.size > config.uploadLimit;
      return { id: Math.random(), file, kind, owner: me, sent: 0, stop: new AbortController(), done: (f) => alive.current && me.done?.(f),
        state: big ? "too big" : "waiting", error: big ? { message: `Larger than the ${bytes(config.uploadLimit)} limit for one file.` } : null };
    });
    setQueue([...queue, ...items]);
    items.filter((i) => !i.error).forEach(start);
  };
  return { queue: all.filter((i) => i.kind === kind && (!onDone || i.owner === me)), add };
}

const Queue = ({ up }) => up.queue.map((i) => html`<div class="review" key=${i.id}><div class="inline"><span><b>${i.file.name}</b> <span class="soft">${bytes(i.file.size)}</span></span>
  ${i.state === "failed" && html`<${Button} onClick=${() => start(i)}>Try again<//>`}<${Button} onClick=${() => drop(i)}>${i.error ? "Dismiss" : "Stop"}<//></div>
  ${i.error ? html`<${Problem} error=${i.error} />` : html`<div class="meter" role="progressbar" aria-label=${`Uploading ${i.file.name}`} aria-valuenow=${Math.round(i.sent * 100)}><div style=${{ width: `${i.sent * 100}%` }}></div></div>
    <p class="soft">${i.state === "waiting" ? "Waiting for the upload before it" : i.sent >= 1 ? "Saving on the server…" : `${percent(i.sent)} sent`}</p>`}</div>`);

export const Browse = ({ label, onFiles, multiple, kind = "plain", id }) => {
  const input = useRef();
  return html`<${Button} id=${id} kind=${kind} onClick=${() => input.current.click()}>${label}<//>
    <input ref=${input} type="file" hidden multiple=${multiple} onChange=${(e) => { onFiles(e.currentTarget.files); e.currentTarget.value = ""; }} />`;
};

/** A select of uploaded files with an upload button beside it, so nobody has to leave a form to add one. */
export function FilePick({ label, kind, value, onChange, none, hint }) {
  const files = useLive("/files", { every: 0 });
  const up = useUploads(kind, (f) => onChange(f.id));
  const mine = (files.data || []).filter((f) => f.kind === kind);
  const id = useRef("pick-" + Math.random().toString(36).slice(2)).current;
  return html`<div class="field"><label for=${id}>${label}</label>
    <div class="inline"><select id=${id} value=${value || ""} onChange=${(e) => onChange(e.currentTarget.value)}>
      <option value="">${none || (mine.length ? "Choose one" : `No ${KINDS[kind][1]}s yet: upload one`)}</option>
      ${mine.map((f) => html`<option key=${f.id} value=${f.id}>${f.name} (${bytes(f.size_bytes)})</option>`)}</select>
      <${Browse} label="Upload" onFiles=${up.add} /></div>
    ${hint && html`<p class="hint">${hint}</p>`}<${Problem} error=${files.error} /><${Queue} up=${up} /></div>`;
}

/** Rule files in the order they apply. */
export function RuleList({ value, onChange }) {
  const files = useLive("/files", { every: 0 });
  const name = (id) => files.data?.find((f) => f.id === id)?.name || (files.data ? "Deleted rule file" : "…");
  return html`<div class="stack">
    ${value.length > 0 && html`<div class="field"><b>Rules, in order</b><ol class="ordered">${value.map((id, i) => html`<li key=${id + i}><span>${i + 1}. ${name(id)}</span>
      <button type="button" class="icon-btn" aria-label=${`Remove ${name(id)}`} onClick=${() => onChange(value.filter((_, x) => x !== i))}><${Icon} name="close" size=${18} /></button></li>`)}</ol></div>`}
    <${FilePick} label=${value.length ? "Add another rule file" : "Rules (optional)"} kind="rule" value="" none=${value.length ? "Choose one to add" : "No rules: try the words as they are"} onChange=${(id) => id && onChange([...value, id])}
      hint=${value.length > 1 ? "Every rule in one file is combined with every rule in the next, so each file multiplies the work." : undefined} /></div>`;
}

function Kind({ kind, files }) {
  const [title, one, intro] = KINDS[kind];
  const up = useUploads(kind);
  const [over, setOver] = useState(false), [gone, setGone] = useState(null);
  const mine = files.filter((f) => f.kind === kind);
  return html`<${Section} title=${title} intro=${intro} actions=${html`<${Browse} label=${`Upload ${one}s`} multiple onFiles=${up.add} />`}>
    <div class=${`stack ${over ? "drop is-over" : ""}`} onDragOver=${(e) => { e.preventDefault(); setOver(true); }} onDragLeave=${(e) => { if (!e.currentTarget.contains(e.relatedTarget)) setOver(false); }}
      onDrop=${(e) => { e.preventDefault(); setOver(false); up.add(e.dataTransfer.files); }}>
      <${Queue} up=${up} />
      ${mine.length ? html`<div class="table-wrap"><table><thead><tr><th>Name</th><th class="right">Size</th><th><span class="sr">Actions</span></th></tr></thead>
        <tbody>${mine.map((f) => html`<tr key=${f.id}><td style=${{ width: "70%" }}>${f.name}</td><td class="right">${bytes(f.size_bytes)}</td>
          <td class="right"><${Button} kind="link" aria-label=${`Delete ${f.name}`} onClick=${() => setGone(f)}>Delete<//></td></tr>`)}</tbody></table></div>`
        : html`<${Empty} title=${`No ${one}s yet`}><p>Drop files here, or use the upload button. Everyone who can start jobs can use them.</p><//>`}</div>
    ${gone && html`<${Confirm} title=${`Delete ${gone.name}?`} action=${`Delete ${one}`} onClose=${() => setGone(null)}
      run=${async () => { await api.del(`/files/${gone.id}`); toast(`Deleted ${gone.name}`); refresh("/files"); }}>
      <p>It is removed for everyone. ${kind === "rule" ? "Jobs that still need it run without it, so they search less than they were asked to." : "Jobs that still need it will fail, and running such a job again won't work."}</p><//>`}<//>`;
}

export function Files() {
  const files = useLive("/files"), usage = useLive("/files/usage");
  const u = usage.data;
  const intro = u && `${plural(u.file_count, "file")}, ${bytes(u.files_bytes)}${u.quota_bytes > 0 ? ` of the ${bytes(u.quota_bytes)} allowed` : ""}.${u.disk_total_bytes > 0 ? ` ${bytes(u.disk_available_bytes)} free on the server's disk.` : ""}`;
  const full = u && u.quota_bytes > 0 && u.files_bytes / u.quota_bytes > 0.9;
  return html`<${Page} title="Files" intro=${intro || "Wordlists and rules that jobs can use."}>
    ${full && html`<${Note} tone="warn">Storage is almost full. Delete files that are no longer needed, or ask an admin to raise the limit.<//>`}
    <${Loaded} of=${files} what="files">${(all) => {
      const other = all.filter((f) => !KINDS[f.kind]);
      return html`<${Kind} kind="wordlist" files=${all} /><${Kind} kind="rule" files=${all} />
        ${other.length > 0 && html`<p class="soft">${num(other.length)} other files are stored. They are not used by jobs started here.</p>`}`;
    }}<//><//>`;
}
