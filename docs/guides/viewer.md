# flamejob Viewer Guide

## 1. Introduction & audience

This guide is for **viewers** — people who need to watch flamejob without changing anything. As a viewer you can see the job queue and each job's progress, see finished jobs and why a failed job failed, follow live updates, and read device, agent and host metrics. You cannot submit, control or re-run jobs, upload or import data, or read cracked plaintext — those need the operator role (see the **Operator Guide**), and running the system is covered in the **Administrator Guide**.

This guide documents flamejob **2.7.4**. You'll use the browser dashboard, the `fj` command-line client and the `flamejob-tui` terminal dashboard in read-only fashion, against a `flamejobd` an admin has deployed.

## 2. Concepts primer

Just enough to read the dashboard:

- **Job** — a cracking run against a hashlist. It moves through states and reports progress.
- **Job states** — `queued` (waiting), `assigned` / `running` (being worked), `paused`, and the terminal `completed`, `exhausted`, `cancelled`, `error`.
- **Chunk / task** — a job is split across its keyspace into chunks that run on agents; each shows its own progress and speed.
- **Keyspace, progress, ETA** — keyspace is the total number of candidates to try; progress is how far through it the job is; ETA is the estimated time to finish at the current speed.
- **Cracked / total** — for a hashlist, how many of its hashes have been recovered so far.
- **Agent** — a worker machine that runs chunks; its status is online, busy, away or error.
- **Device** — a GPU or host the work runs on; the dashboard shows its temperature, utilisation, fan, memory, power, clocks and hashrate.
- **Re-run** — a job created from an earlier one; its **history** links the two.

## 3. Getting started

**Get access.** Ask an admin for an account with the `viewer` role — or, if your organisation uses Active Directory / LDAP sign-in, to map one of your groups to the viewer role. Directory users sign in with their usual directory username and password.

**The dashboard.** Open the URL your admin gave you and sign in. If it can't reach the API, open **API endpoint** on the sign-in screen and set the address your admin gives you.

**Point `fj` at the server** with `--server` or the `FJ_SERVER` environment variable (default `http://localhost:8443`):

```
export FJ_SERVER=https://flamejob.example.com:8443
```

**Log in**, then check your identity:

```
fj login --user bob --password '...'
fj whoami
```

The token is cached at `~/.config/flamejob/token` and reused by later commands and the TUI; `fj logout` clears it. Tokens expire (1 hour by default), so log in again if you start seeing auth errors. Add `--json` to any command for raw output. For scripts, mint a read-only **API key** from the dashboard (click your username → **API keys**); it carries your viewer role.

## 4. Watching jobs in the dashboard

*Requires the `ViewJobs` capability, which the viewer role has.*

The **Jobs** panel has two tabs:

- **Active** — the live queue: each job's hash type, state, progress, speed, ETA and the agents running it. Select a job to see its **Chunks** — per-chunk progress, speed and agent.
- **Completed** — every finished job, including ones cleared from the live queue, with their cracked / total counts. The passwords themselves need the operator role, so as a viewer you see the counts but not the plaintext.

**history** on a selected job shows the job it was re-run from (**Came from**) and any jobs re-run from it.

**Why a job failed.** A job in the `error` state shows its state as a link. Click it to see what happened, the likely cause with suggested fixes, and each failed chunk with the agent that ran it and its last error. **Copy details** copies it for a ticket to whoever owns the job. (The **Run this job again** button in that popup needs the operator role.)

A selected job may also show **sensitive hashlist** — its hashes are never sent to rented cloud machines.

The theme button (top-right) offers Mission Control (the default — with a KPI strip and an **Active alarms** list for hot devices, exhausted jobs, offline agents and queue depth), Tufte Dense (with sparklines), Workbench, Dark, Light and OLED. ⌘K / Ctrl-K opens a command palette to jump to a job, refresh, or switch views.

## 5. Monitoring with the TUI dashboard

`flamejob-tui` uses the same server and token as the CLI (set `FJ_SERVER`, or `FJ_TOKEN`; otherwise the cached login token). Launch it and you'll see the jobs queue, a per-job chunk breakdown, the aggregate keyspace / ETA, and devices and agents panels, refreshing about once a second.

| Key | Action |
| --- | --- |
| `j` / `k` (or ↓ / ↑) | Move between jobs |
| `r` | Refresh now |
| `f` | Hide / show finished jobs |
| `q` or Esc | Quit |

The TUI also has `p` (pause), `c` (cancel) and `C` (clear finished) keys, but those need the `SubmitJobs` capability, which viewers don't have — for you they do nothing.

## 6. Watching jobs from the CLI

From the CLI you can list and inspect jobs, hashlists and files:

```
fj job ls              # the queue: id, name, state, priority
fj job show <id>       # full detail for one job (JSON)
fj hashlist ls         # hashlists with cracked / total
fj file ls             # uploaded wordlists, rules, masks
```

To follow a job as it runs, stream its events:

```
fj job watch <id>
```

It prints job and task updates until you stop it with Ctrl-C. `fj hashlist cracked` — the recovered plaintext — needs `ViewPlaintext` and is not available to viewers.

## 7. Monitoring devices & agents

*Requires the `ViewStats` capability, which the viewer role has.*

The dashboard's **Devices** panel has one row per GPU (`{gpu-name}[{index}]`) and host CPU, with temperature, utilisation, fan, P-state, clocks and hashrate; `—` means the field wasn't reported. Click the **Devices** heading to switch between a flat list and one tab per host (handy when a box has several GPUs). The **Agents** panel shows each worker with a Linux or Windows icon (or a coloured dot) and its status: **online** (connected and usable), **busy** (fully loaded), **away** (not connected) or **error** (for example a GPU overheated, or the agent was revoked).

The TUI's devices and agents panels show the same. The data is also available from the API: `GET /devices` (the current snapshot), `GET /devices/{name}/history` (recent samples) and `GET /agents`.

## 8. Read-only CLI reference

The commands available to a viewer. Global flags: `--server <url>` (or `FJ_SERVER`) and `--json`.

| Command | Purpose |
| --- | --- |
| `fj login` / `fj whoami` / `fj logout` | Authenticate, check identity, clear token. |
| `fj job ls` | List jobs with id, name, state and priority. |
| `fj job show <id>` | Full job detail. |
| `fj job watch <id>` | Follow job / task events (SSE). |
| `fj hashlist ls` | List hashlists with cracked / total. |
| `fj file ls` | List uploaded files. |

Commands that change state or reveal plaintext are **not** available to viewers and return a *missing capability* error: `fj job {submit,pause,resume,cancel,prio}`, `fj hashlist {create,import,cracked}`, and `fj file {add,rm}`.

## 9. Troubleshooting

- **`missing capability` / `403`** — expected for anything beyond viewing. Submitting, controlling or re-running jobs, uploading or importing, changing sensitivity and reading cracked plaintext are operator actions; ask an admin if you need them.
- **`p` / `c` / `C` in the TUI do nothing** — they need `SubmitJobs`, which viewers don't have. This is by design.
- **Auth errors after a while** — your token expired (default 1 hour). Run `fj login` again.
- **An empty dashboard or job list** — there may simply be no jobs yet, or the server may be unreachable. Confirm `FJ_SERVER` (or the dashboard's **API endpoint**) points at the right control plane and that you're logged in (`fj whoami`).
- **A failed job says "the cause was not recorded"** — it failed before the 2.7.3 upgrade, or on an agent that hasn't been upgraded. Whoever owns the job can run it again to see the cause.

## 10. Reference

**Job states.** `queued` → `assigned` → `running`; `paused` is resumable; terminal states are `completed`, `exhausted`, `cancelled`, `error`. Task (chunk) states: `pending`, `running`, `paused`, `done`, `failed`.

**What a viewer can read** (capabilities `ViewJobs` + `ViewStats`): `GET /jobs`, `/jobs/{id}`, `/jobs/{id}/tasks`, `/jobs/{id}/lineage`, `/jobs/{id}/diagnosis`, `/jobs/history`, `/hashlists`, `/files`, `/events` (via `ViewJobs`); `GET /devices`, `/devices/{name}/history`, `/agents` (via `ViewStats`). The full API contract is at `GET /openapi.json`, browseable at `GET /docs`.

**More.** To do more than watch, you'll need the operator role — see the **Operator Guide**. For deployment and administration, see the **Administrator Guide**.
