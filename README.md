<p align="center">
  <img src="docs/images/flamejob-hero.jpg" alt="flamejob: a pearl-white lowrider with a gold-pinstriped flame job" width="100%">
</p>

# flamejob

Distributed hashcat job queue with a web UI, a TUI, and a CLI over one
OpenAPI-described API, GPU/CPU telemetry, LDAP/AD-aware multi-tenant RBAC,
cloud-GPU bursting, and metrics export for Prometheus/Zabbix/Grafana.

Design docs (architecture decision record and the build spec) live in the
project workspace.

## Status

**2.7.4** — current release. The single-box core (scheduler, keyspace chunking,
ingest/SSE, RBAC), the TUI/web dashboards + GPU/host telemetry, and distributed
agents (enrollment, WebSocket task protocol, remote runner) are all in place,
plus the multi-tenant, presentation, and cloud work layered on since then, and
the v2.7 job features (re-run/extend, fleet-wide fan-out, mid-flight scaling).
See [CHANGELOG.md](CHANGELOG.md) for the full history; the current capabilities:

- **Re-run and extend a job** — clone a finished job with overrides (same again,
  longer passwords, or a different attack or inputs, with a preview first)
  instead of mutating it; every clone records its parent, and
  `GET /jobs/{id}/lineage` returns both the jobs it came from and its
  `children`. Surfaced on a selected job as **run again** and **history**. See
  [Job lifecycle](#job-lifecycle) below.
- **Fleet-wide fan-out** — a job spreads across every eligible agent at start
  (`config.fanout = spread`, the default; `single` pins to one agent). A
  speculative tail re-slice, which hands a nearly-finished job's straggling
  chunks to idle agents, is off by default.
- **Mid-flight scaling and burst** — widen a running job across more local
  agents and/or burst it onto cloud GPUs under a machine cap and a per-job spend
  cap (`POST /jobs/{id}/scale`, **speed up** in the dashboard; scheduling
  managers only — operators do not get it).
- **Sensitive hashlists** — a hashlist flagged `sensitive` never runs on cloud
  machines: its chunks are kept off cloud-backed pools at every dispatch and its
  demand is not counted by the autoscaler. Set or clear it at submit or at any
  time after (`PUT /hashlists/{id}/sensitive`), including mid-job; every change
  is audited.
- **Nine attack types in the structured submit form** — straight, combinator
  (`-a 1`), mask, both hybrids (`-a 6`, `-a 7`), PCFG (`-a 4`), PRINCE (`-a 10`),
  word inside a mask (`-a 12`) and token mask (`-a 13`), with submits checked up
  front for the inputs the attack needs (`400` naming what is missing).
- **Needs hashcat 8.1.0 or newer** on every machine that cracks;
  `deploy/install-hashcat.sh` installs it, online or offline, with checksums.
- **Multi-tenant scheduling** — directory (AD/LDAP) auth with SID→role mapping,
  agent pools with per-group grants, weighted fair-share with per-group quotas,
  and preemption with priority-override and keyspace-handoff. See
  [Multi-tenant scheduling](#multi-tenant-scheduling) below.
- **Cloud GPU bursting** — a provider-agnostic autoscaler grows and shrinks the
  fleet on public-cloud GPUs (RunPod, Nebius) to match queue demand, off by
  default. See [Cloud bursting](#cloud-bursting) below.
- **Agent lifecycle** — enroll workers, and delete/retire an agent that has been
  replaced or is no longer in use; deleting it also removes its GPUs from the
  fleet/device view.
- **Distributed agents** on **Linux** (`.deb`, systemd) and **Windows** (NVIDIA;
  MSI + native Windows service) from the same binary and version, with a
  one-command fan-control setup on Linux (`fj-agent setup-xorg`).
- **API-key authentication** (`fj_…` bearer tokens, same roles as the user) for
  CLI and scripting, managed from the web UI.
- **Web dashboard** — live queue and fleet, a completed-jobs history tab that
  keeps cracked results reachable after a job is cleared, device grouping by
  host, job submit, agent enrollment and deletion, user/key administration, a
  cloud-autoscaler status panel, and selectable themes (Mission Control, Tufte
  Dense, Workbench, plus classic Dark/Light/OLED) — all WCAG-contrast tuned with
  focus-visible and reduced-motion support.
- **Observed-rate job ETAs**, **direct job→agent pinning**, **per-device
  hashrate** in telemetry, and **bulk wordlist/rule ingest** from the dashboard.
- **TLS end to end** — serve the API and dashboard over HTTPS from an enterprise
  certificate natively (including a runtime-togglable :443 listener), or front
  them with Caddy for automatic Let's Encrypt; worker agents connect over
  `wss://`, trusting the host's native roots plus an optional `--ca-bundle` for a
  private/Enterprise CA. See [docs/guides/tls.md](docs/guides/tls.md).

## Installation guide

New to flamejob? The [Installation, Usage and Administration Guide](docs/guides/installation-guide/FlameJob-Guide-2.7.4.pdf)
goes from an empty Ubuntu 24.04 computer to a working 2.7.4 installation: a
single server, distributed workers, and an optional standby server at a second
site. It is laid out for double-sided printing in a three-ring binder. Edit the
[Word version](docs/guides/installation-guide/FlameJob-Guide-2.7.4.docx).

## Workspace

| Crate | Purpose |
| --- | --- |
| `flamejob-core` | domain model, job/task state machines, `Runner` trait, Role/Capability |
| `flamejob-api` | OpenAPI DTOs (utoipa), the single wire contract |
| `flamejob-db` | Postgres pool, migrations, row models (sqlx) |
| `flamejob-runner` | hashcat subprocess driver + `--status-json` parser |
| `flamejob-server` | `flamejobd` — axum server, auth, scheduler, cloud autoscaler, routes |
| `flamejob-client` | typed async HTTP client |
| `flamejob-cli` | `fj` — the command-line client |
| `flamejob-tui` | ratatui dashboard |
| `flamejob-agent` | `fj-agent` — distributed GPU worker node |

## Quick start (dev)

```bash
# bring up Postgres + the server
docker compose -f deploy/docker-compose.yml up --build

# or run locally against a Postgres you provide
export FJ_DATABASE__DSN=postgres://flamejob@localhost/flamejob
cargo run --bin flamejobd

# use the CLI
cargo run --bin fj -- --server http://localhost:8443 job ls
```

The OpenAPI document is served at `/openapi.json`, health at `/healthz`,
Prometheus metrics at `/metrics`.

## Telemetry

`flamejobd` samples local GPU metrics via NVML (temp, utilization, memory,
P-state, power, fan, core/memory clock; it degrades to host CPU/RAM only when
no NVIDIA/NVML is present) and host CPU/RAM via `sysinfo` on a configurable
interval. Agents stream the same metrics for their own devices. Samples are
appended to `metric_samples`, the latest per device is kept in `current_devices`
(tagged with the reporting agent, so a deleted agent's devices leave the
snapshot), and gauges are exported on `/metrics`. Read the current snapshot at
`GET /devices` and per-device history at `GET /devices/{name}/history`. Configure
under `[telemetry]`: `enabled`, `sample_interval_secs`, `history_limit`.

## Distributed agents

Set `scheduler.runner = "remote"` to dispatch chunk tasks to enrolled worker
nodes instead of running hashcat on the control-plane box.

```bash
# 1. mint a one-time enrollment token (needs ManageAgents)
fj ... # or: curl -XPOST /admin/agent-claims -d '{"name":"gpu-box-1"}'

# 2. start a worker; it enrolls (CSR -> CA-signed client cert) then connects
fj-agent --server http://control-plane:8099 --name gpu-box-1 \
         --claim-token <token> --hashcat /usr/bin/hashcat
```

Enrollment (`POST /agent/enroll`) signs the agent's CSR with the server CA
(persisted under `{data_dir}/pki`) and returns the issued client certificate.
Agents then open `WS /agent/stream`, authenticate by presenting that
certificate (matched by fingerprint against the `agents` table), pull chunk
tasks, and push progress, cracked hashes and device telemetry. The scheduler
dispatches through a `RemoteRunner` that implements the same `Runner` trait as
the local hashcat runner, so chunking and ETA logic are unchanged. `GET /agents`
lists enrolled workers; `DELETE /agents/{id}` (ManageAgents) retires one that is
offline — surfaced as a **Delete** button on offline rows in the dashboard's
Agents panel — and an online agent is refused so a live session is never cut.

Agents run on **Linux** and **Windows** from the same binary and version. For a
Windows worker see [docs/guides/windows-agent.md](docs/guides/windows-agent.md).
Active GPU fan control is Linux-only; `fj-agent setup-xorg` provisions the
dedicated Coolbits Xorg (per-GPU virtual head), the agent drop-in, and sudoers
in one root command (see [docs/guides/admin.md](docs/guides/admin.md)). Windows
reports GPU telemetry but leaves fans to the driver.

> Transport note: the agent socket authenticates at the application layer (the
> agent sends its issued certificate in the WebSocket `Hello`, matched by
> fingerprint), independent of transport TLS. For transport, point the agent at
> an `https://` `--server` and it uses `wss://` automatically, trusting the
> host's native roots plus an optional `--ca-bundle` (`FJ_AGENT_CA_BUNDLE`) for a
> private/Enterprise CA — `--insecure-tls` skips verification (lab only).
> Terminate TLS natively on flamejobd (`[server].tls_cert`/`tls_key`) or at a
> reverse proxy — see [docs/guides/tls.md](docs/guides/tls.md).

## Multi-tenant scheduling

For shared fleets, flamejob schedules across tenants rather than first-come
first-served:

- **Directory auth (AD/LDAP).** Logins resolve against the configured directory
  (search-then-bind, `objectSid` → role via `tokenGroups`), after the local
  break-glass provider. Config is viewable/testable by admins and
  saved/enabled by superadmin (save → test → enable).
- **Agent pools.** Agents are grouped into pools; directory groups are granted
  pools, and job eligibility is computed at submit so a job only lands on agents
  its owner may use.
- **Weighted fair-share + quotas.** The scheduler selects the next job by a
  weighted max-min fair-share across groups, with per-group submit quotas.
- **Preemption.** A higher-priority job can preempt a running one; priority can
  be overridden (audited, `ManageScheduling`), and a preempted job's remaining
  keyspace is handed off (`--skip`/`--limit`) rather than lost — the same durable
  keyspace offset that makes cloud spot reclaim safe.

## Job lifecycle

A job is never edited in place once it has run; follow-on work is a new job
linked to the old one.

- **Re-run / extend** (`POST /jobs/{id}/rerun`) clones a job with overrides —
  the same attack again, a longer password length, or a different attack or
  inputs (`RerunRequest.wordlist_file_id` lets a mask job come back as a
  wordlist, combinator or hybrid attack). Inputs the new attack doesn't use are
  dropped from the clone. The dashboard previews the clone before creating it.
- **Lineage** — `jobs.parent_job_id` links each clone to its source;
  `GET /jobs/{id}/lineage` returns the ancestor chain and the direct `children`.
- **Scale** (`POST /jobs/{id}/scale`, `ManageScheduling`) widens a running job
  across more local agents and/or bursts it to cloud instances, bounded by a
  machine cap and a per-job spend cap. Burst instances are tracked durably
  (`cloud_instances`) and correlated to the agents they become.
- **Sensitivity** — `HashlistView.sensitive`, settable on `POST /hashlists` or
  via `PUT /hashlists/{id}/sensitive` by anyone with `Ingest`. A sensitive
  hashlist's chunks are never dispatched to cloud-backed pools; flipping it
  mid-job stops further cloud dispatch while chunks already running there
  finish.
- **Unknown keyspace is never "exhausted"** — a queued job is only claimed when
  an agent has a free slot to size it; an unanswered or zero keyspace probe
  requeues it, and three such failures mark it `error` with the reason.

## Cloud bursting

flamejob can grow and shrink its fleet on public-cloud GPUs automatically. A
flamejob agent is already an ideal burst worker — ephemeral, outbound-dialing
over WebSocket, identified by its client-cert fingerprint, needing no inbound
ports — so a cloud GPU instance that boots the agent image and enrolls simply
becomes another agent.

A provider-agnostic autoscaler sizes a cloud-backed pool to its queue demand,
launching instances when work is waiting and releasing idle ones back toward a
warm floor, within a cost ceiling, with a per-pool cooldown and a per-instance
minimum lifetime. Spot/preemptible reclaim is survived by the keyspace handoff
above, so the cheapest interruptible GPUs are safe for long cracks. Drivers for
**RunPod** and **Nebius** sit behind one `CloudDriver` trait (adding a provider
is a new driver, not a scheduler change). The autoscaler is **off by default**;
enable it per pool under `[cloud]`. A read-only **Cloud burst autoscaler** panel
(capability `ManageCloud`, `GET /cloud/status`) shows each pool's owned/running
instances, demand, and last scale action.

## Roles (RBAC)

- **superadmin** (local break-glass): everything, incl. run/modify any job and
  save/enable directory config.
- **admin**: manage users, agents, site settings, scheduling (priority override /
  preemption) and the cloud autoscaler; bulk-ingest wordlists/rules; view the job
  queue and view/test directory config; scale running jobs. Cannot submit jobs,
  view plaintext, or create a superadmin account — only a superadmin can grant
  the superadmin role (refused attempts are audited).
- **operator**: run/view and re-run jobs, ingest, set hashlist sensitivity, and
  view decrypted plaintext and stats. Cannot scale a running job.
- **viewer**: view jobs in progress and metrics.

Capabilities (`ManageUsers`, `SubmitJobs`, `Ingest`, `ViewPlaintext`,
`ViewStats`, `ViewJobs`, `ManageDirectory`, `ViewDirectoryConfig`,
`ManageAgents`, `ManageSettings`, `ManageScheduling`, `ManageCloud`) are resolved
live from a user's roles on every request; handlers gate on the capability, not
the role name.

## Build

```bash
cargo check --workspace
cargo test --workspace
```
