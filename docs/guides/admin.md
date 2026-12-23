# flamejob Administrator Guide

## 1. Introduction & audience

flamejob is a distributed hashcat job queue. A single control-plane service, `flamejobd`, holds the queue, splits each job across its keyspace, runs or dispatches the work, and exposes everything through one OpenAPI-described HTTP API. People reach it through a browser dashboard, the `fj` command-line client and a terminal dashboard (`flamejob-tui`); `fj-agent` worker nodes (Linux or Windows) let the control plane farm cracking out to a fleet of GPU machines.

This guide is for the people who stand that system up and keep it running: the **superadmin** (the local break-glass account) and **admin** roles, plus anyone responsible for deployment, configuration, users, the directory, the agent fleet, cloud bursting and monitoring. Running and watching jobs day to day is covered in the **Operator Guide** and the **Viewer Guide**; transport TLS has its own guide (`docs/guides/tls.md`), as does the Windows worker (`docs/guides/windows-agent.md`).

It documents flamejob **2.7.4**. The main changes since the 1.x guides:

- **2.7.4** — fleet jobs no longer end `exhausted` before their whole keyspace is searched, or fail with "no reason was reported"; jobs with custom arguments are sized with them; a directory login can't take over a local account; settings saves are refused if someone else changed them first (migration `0018`); the agent **Delete** button works. Upgrade every agent too (§19).
- **2.7.3** — a failed chunk now records hashcat's exit code and last output lines, and the dashboard's error popup explains the likely cause (`GET /jobs/{id}/diagnosis`, migration `0017`). Upgrade agents too (§19).
- **2.7.2** — dashboard screens for **run again**, **history** and **speed up**; all five attack types in the structured submit form; per-hashlist **sensitivity** that keeps a hashlist off cloud machines; an admin can no longer create a superadmin; a fix for jobs being marked `exhausted` without running.
- **2.7.0 / 2.7.1** — re-run and extend a job (`POST /jobs/{id}/rerun`), fleet-wide fan-out by default, mid-flight scale and cloud burst (`POST /jobs/{id}/scale`); a CORS fix for dashboard Save buttons.
- **2.6.0** — agents can connect over `wss://`/`https://` with `--ca-bundle`.
- **2.5.x** — the `hcargs` allowlist on every job's hashcat arguments (closes FJ-004); semi-custom and full-custom submit modes; combinator and hybrid attacks; directory LDAPS trust fix.
- **2.4.0** — cloud GPU burst autoscaler (RunPod, Nebius); deleting retired agents.
- **2.3.0** — `fj-agent setup-xorg` for headless fan control.
- **2.0.0 – 2.2.0** — **Active Directory / LDAP** sign-in with SID-based role mapping, **agent pools** and directory-group grants, **weighted fair-share** with per-group quotas, **preemption and priority override**; dashboard themes.
- **1.7.0** — bulk wordlist/rule ingest in the dashboard, storage quota, OS-aware agent icons; admins gained `Ingest`.

`CHANGELOG.md` has the full history.

## 2. Concepts primer

flamejob is one Cargo workspace. At runtime it is a few binaries:

- **`flamejobd`** — the control plane: an axum HTTP server that owns the queue, the scheduler, authentication, the API and the browser dashboard.
- **`fj`** — the command-line client used to log in, submit and control jobs, and manage hashlists and files.
- **`flamejob-tui`** — a terminal dashboard that polls the API.
- **`fj-agent`** — a GPU worker node that runs the hashcat chunks the control plane dispatches to it (Linux `.deb`, or a Windows MSI and service).

Behind them are library crates you will see named in logs and configuration: `flamejob-core` (domain model, state machines, the `Runner` trait, roles and capabilities, the error classifier), `flamejob-api` (the OpenAPI DTOs — the single wire contract), `flamejob-db` (the Postgres pool and migrations), `flamejob-runner` (the hashcat subprocess driver), and `flamejob-client` (the typed HTTP client shared by the CLI and TUI).

All state lives in one PostgreSQL database. Cracking is performed by hashcat, invoked either locally by `flamejobd` or remotely by `fj-agent` workers — a single configuration switch decides which (§7).

**The runner.** The *local* runner spawns hashcat as a subprocess on the control-plane box and pre-splits each job into chunks of `chunk_size`. The *remote* runner dispatches work to enrolled agents over a WebSocket and uses the **reservoir model**: it does not pre-split the keyspace, but draws a chunk sized to run about `target_secs` on that agent each time an eligible agent has a free slot, so a job spreads across the whole eligible fleet as soon as it starts.

**Pools and eligibility.** A **pool** is a named set of agents. Directory groups are granted pools; a directory user's jobs run only on agents in the pools their groups are granted. With no pools defined, or for local (non-directory) users, any agent may run any job (§16).

**Trust.** User requests carry a JWT (HS256) issued at login and signed with the server's `jwt_secret`, or a long-lived API key (§14); local passwords are stored as Argon2 hashes, and directory users are verified against AD/LDAP (§15). Agents authenticate with a client certificate: the control plane runs a small internal certificate authority that signs each agent's certificate at enrollment, and recognises the agent thereafter by that certificate's fingerprint. Cracked plaintext, the stored TLS key and the directory bind password are encrypted at rest with a separate key (§9).

## 3. Architecture overview

**Components.** A deployment is the `flamejobd` control plane, its PostgreSQL database, and — in distributed mode — one or more `fj-agent` workers, optionally including cloud instances launched by the burst autoscaler (§18). Clients (the browser dashboard, `fj`, the TUI, anything speaking the API) talk only to `flamejobd`.

**The life of a job.**

1. A client creates a hashlist (optionally marked **sensitive**), imports hashes into it, and uploads any wordlist / rule / mask files.
2. A client submits a job against that hashlist. The server checks the hashcat arguments against the `hcargs` allowlist, checks that the attack has the inputs it needs (for example `-a 6` needs a wordlist and a mask), works out which agents the job may use, and applies any group submit cap (HTTP `429`). The job enters the queue as `queued`.
3. When an agent has a free slot, the scheduler admits the job and asks hashcat for its keyspace (`hashcat --keyspace`, 20-second timeout). An unanswered or zero probe puts the job back in the queue; after three such failures the job is marked `error` with the reason.
4. Work runs as hashcat invocations with `--skip` / `--limit`, locally or on agents. Progress, speed, recovered counts, cracked hashes and device telemetry stream back as it runs. A **speculative** re-slice, which lets an idle agent take the tail of a slow last chunk, exists but is off by default (`[scheduler].reslice_enabled`).
5. Recovered plaintext is encrypted and stored. The job finishes `completed` — or early, as soon as every hash is cracked — and can also end `exhausted`, `cancelled` or `error`. A chunk that fails is retried; when it keeps failing, the job's error records the number of attempts and hashcat's last output (hash material redacted).

**How you observe it.** Live job and task events are published on `GET /events` (SSE). Device and host metrics are readable at `GET /devices` and exported for Prometheus at `GET /metrics`. Privileged actions are written to the `audit_events` table: priority overrides and preemption, scaling and cloud scale actions, re-runs, sensitivity changes, agent deletion, refused superadmin grants, and directory sign-ins and changes. Successful user creation, API keys, pool changes and site-settings changes are not yet audited. The full endpoint list is in §12.

## 4. Deployment & installation

**Prerequisites.** A Linux host — the packages and installer target **Ubuntu 22.04 or newer** — with `hashcat` on `PATH` and **PostgreSQL 16**. Ubuntu 22.04's own archive ships PostgreSQL 14, so for a local database on 22.04 add the PGDG repo (`apt.postgresql.org`) and install `postgresql-16`, or point at an external 16+ server. For GPU telemetry you also need the NVIDIA driver — without it flamejob still runs and reports host CPU/RAM only.

**hashcat 8.1.0 or newer** is required on every machine that cracks: each agent, and the server only if it uses the local runner. Ubuntu's own packages are too old (22.04 has 6.2.5, 24.04 has 6.2.6, 26.04 has 7.1.2). Install it with the script in `deploy/`, also shipped in `/usr/share/flamejob-agent/` and `/usr/share/flamejob-server/`:

```
sudo ./install-hashcat.sh                 # uses a local copy if there is one, else downloads
sudo ./install-hashcat.sh --offline       # never uses the network
./install-hashcat.sh --bundle ./hashcat   # on a connected machine: make an offline copy
sudo ./install-hashcat.sh --check         # check what is installed
```

Each release also attaches the offline copy as `flamejob-hashcat-8.1.0-offline.tar.gz`. The script accepts only the official release: it checks the archive's SHA-256 and MD5, or a hash over its files if it was repacked as `.zip` or `.tar.xz`. It removes Ubuntu's package, installs to `/usr/local` with a link at `/usr/bin/hashcat`, and confirms that PCFG, PRINCE, mask hybrid, token mask and a test crack work as each flamejob account. If anything fails, the previous hashcat is put back. It stops if hashcat is running, or if the change would lose a working CUDA setup.

The runtime must be there first: the **NVIDIA driver 500 or newer**, with **CUDA Toolkit 12 or newer** for full speed (without it hashcat falls back to OpenCL, which is slower), or PoCL 5 or newer for a CPU. Ubuntu 22.04's own CUDA and PoCL packages are older than that.

An agent without a usable hashcat exits at startup and says why; `fj-agent check-hashcat` gives the same answer by hand. The server refuses agents that don't report hashcat 8.1.0 or newer.

There are four ways to run flamejob; the `.deb` packages are the recommended path.

**Debian packages (recommended).** Each GitHub release attaches four `.deb`s, one per tool: `flamejob-server`, `flamejob-cli` (`fj`), `flamejob-tui`, and `flamejob-agent` (`fj-agent`), plus the Windows agent MSI. Install the ones a host needs with `apt` (use `./` and `apt`, not `dpkg -i`, so dependencies resolve):

```
# control-plane host
sudo apt install ./flamejob-server_2.7.4-1_amd64.deb \
                 ./flamejob-cli_2.7.4-1_amd64.deb \
                 ./flamejob-tui_2.7.4-1_amd64.deb
# a GPU worker
sudo apt install ./flamejob-agent_2.7.4-1_amd64.deb
```

Installing `flamejob-server` sets up a complete server: it creates the `flamejob` system user, generates `jwt.key` and `plain.key` (mode 600), writes a default **local-mode** `/etc/flamejob/flamejob.toml` (mode 640, only if one isn't already present, so upgrades keep your edits), installs the systemd unit, and **enables** the service. It does not *start* it — the database must be reachable first (see First boot). Edit the config for an external database or the remote runner before starting. `apt purge flamejob-server` removes the generated config and keys.

Installing `flamejob-agent` (on a worker) likewise sets up the worker: it creates the `flamejob-agent` system user, creates `/var/lib/flamejob-agent` (owned by that user, with the `pki`/`jobs`/`cache` subdirs the agent writes into), writes a default `/etc/flamejob-agent/agent.env` (mode 640), and installs and **enables** a systemd unit that runs the agent as that user. It does not *start* it — set the control-plane URL and a one-time claim token in `agent.env` first (see §7), and ensure `hashcat` is installed on the worker. `apt purge flamejob-agent` removes the generated `agent.env`. The `flamejob-cli` and `flamejob-tui` packages simply place their binary on `PATH`.

**Database login.** The default DSN, `postgres://flamejob@localhost/flamejob`, has no password, so it only connects if PostgreSQL's `pg_hba.conf` lets the `flamejob` role in without one. Don't solve that with `trust` for local TCP connections — any local user could then connect as `flamejob`. Use peer authentication over the Unix socket (a DSN such as `postgres:///flamejob?host=/var/run/postgresql&user=flamejob`, which works because the service runs as the `flamejob` OS user) or give the role a password and put it in the DSN.

**Docker Compose (quickest, for evaluation).** `deploy/docker-compose.yml` brings up PostgreSQL 16 and builds and runs `flamejobd`:

```
docker compose -f deploy/docker-compose.yml up --build
```

It wires the database and server together through `FJ_`-prefixed environment variables and publishes the API on `:8443`. The compose file sets `FJ_AUTH__JWT_SECRET` to a placeholder — change it before any real use. `deploy/docker-compose.caddy.yml` adds a Caddy reverse proxy with automatic TLS (`docs/guides/tls.md`).

**Native install from source + systemd.** From a source checkout, the interactive installer does the whole job — binaries, config, and service:

```
sudo deploy/install.sh
```

It checks for `hashcat`/`nvidia-smi`; creates the `flamejob` user; builds the binaries if they aren't already installed (this needs the Rust toolchain) and installs them to `/usr/bin`; asks whether PostgreSQL is `local` or `external`; **requires PostgreSQL 16** — it verifies an external DSN's server version or a local PG 16 install and stops with guidance if it can't confirm one (override with `FLAMEJOB_SKIP_PG_CHECK=1`); asks for a directory type (`none`/`ad`/`openldap` — the answer is not used; the directory is configured at runtime from the dashboard, §15); generates the keys; writes `/etc/flamejob/flamejob.toml`; and installs and enables the systemd unit. Like the package, it enables but does not *start* the service.

> **Tighten the config file after `install.sh`.** The installer writes `flamejob.toml` — which carries the JWT secret inline — with default permissions (world-readable). Restrict it before first start: `sudo chown flamejob:flamejob /etc/flamejob/flamejob.toml && sudo chmod 640 /etc/flamejob/flamejob.toml`. The `.deb` already does this.

The unit runs `flamejobd` as the `flamejob` user with `FLAMEJOB_CONFIG=/etc/flamejob/flamejob.toml`, restarts on failure, and grants `CAP_NET_BIND_SERVICE` so the optional HTTPS listener can bind :443 (§13).

**Container image.** The `Dockerfile` builds a release `flamejobd` and runs it on `:8443` — use it if you deploy your own orchestration against an external database.

**First boot.** Once the database is reachable, start the service: `sudo systemctl start flamejob-server`. `flamejobd` runs its migrations on startup, then serves. Confirm it is up with `GET /healthz` (returns `ok`).

**Seeding the superadmin.** On the very first boot, when the `users` table is empty, flamejob seeds a break-glass local account named `superadmin`. To set its password, export `FJ_BOOTSTRAP_PASSWORD` before that first start — for the systemd service, add it to the unit's environment (or run `flamejobd` by hand once). Otherwise a random password is generated and written to the log at warn level exactly once; capture it with `journalctl -u flamejob-server`, log in, and create real accounts (§6). Because there is no password-change API yet, prefer setting `FJ_BOOTSTRAP_PASSWORD` over leaving a usable password in the journal.

## 5. Configuration reference

flamejob reads configuration from three layers, in increasing precedence: built-in defaults, a TOML file, then environment variables. The TOML path is `/etc/flamejob/flamejob.toml` by default, overridable with the `FLAMEJOB_CONFIG` environment variable. Environment overrides use the `FJ_` prefix with `__` (double underscore) separating nested keys — so `[database].dsn` becomes `FJ_DATABASE__DSN` and `[auth].jwt_secret` becomes `FJ_AUTH__JWT_SECRET`.

| Section | Key | Default | Purpose |
| --- | --- | --- | --- |
| `[server]` | `bind` | `0.0.0.0:8443` | API listen address. |
| `[server]` | `tls_cert` / `tls_key` | *(none)* | PEM cert + key for the API; both set ⇒ API served over HTTPS, else plain HTTP (§7, `tls.md`). |
| `[database]` | `mode` | `local` | `local` = installer manages Postgres here; `external` = use `dsn`. |
| `[database]` | `dsn` | `postgres://flamejob@localhost/flamejob` | Postgres connection string. |
| `[database]` | `max_connections` | `10` | Connection-pool size. |
| `[auth]` | `jwt_secret` | `dev-insecure-change-me` | HS256 signing secret. **Must be changed.** |
| `[auth]` | `token_ttl_hours` | `1` | Login-token lifetime (minimum 1). Applies to local and directory users. |
| `[hashcat]` | `binary` | `/usr/bin/hashcat` | hashcat executable (local runner and keyspace probes). |
| `[hashcat]` | `data_dir` | `/var/lib/flamejob` | Working data: uploaded files, PKI, job scratch. |
| `[hashcat]` | `workload` | `3` | hashcat workload profile (1–4). |
| `[hashcat]` | `files_quota_bytes` | `0` | Soft cap on the total size of all uploaded files, in bytes (`0` = unlimited). An upload that would exceed it is rejected with HTTP 507; the dashboard's total-storage gauge fills toward it. Separate from the fixed 8 GiB per-request upload limit. |
| `[crypto]` | `plaintext_key_file` | *(none)* | Key file for encrypting cracked plaintext, the stored TLS key and the directory bind password (§9). |
| `[scheduler]` | `runner` | `local` | `local` = hashcat here; `remote` = dispatch to agents. |
| `[scheduler]` | `chunk_size` | `50000000` | **Local runner only:** keyspace units per pre-planned chunk; `0` / unknown = one task. |
| `[scheduler]` | `max_chunks` | `500` | **Local runner only:** upper bound on chunks per job. |
| `[scheduler]` | `local_parallelism` | `1` | Concurrent hashcat processes on the **local** runner. |
| `[scheduler]` | `local_agent_name` | host name | Name shown as the executing "agent" for local-runner work. |
| `[scheduler]` | `max_concurrent_jobs` | `8` | How many jobs run at once (admitted together); their chunks share the fleet's capacity. `0` = unlimited. |
| `[scheduler]` | `target_secs` | `900` | **Remote runner:** target run time of one chunk; a chunk is sized `agent rate × target_secs`. |
| `[scheduler]` | `chunk_min_len` | `1024` | **Remote runner:** smallest chunk, in keyspace units. |
| `[scheduler]` | `chunk_max_len` | `1000000000` | **Remote runner:** largest chunk, in keyspace units. |
| `[scheduler]` | `cold_rate` | `1000000` | **Remote runner:** assumed keyspace units/second for an agent's first chunk, before its speed has been measured. |
| `[scheduler]` | `reslice_enabled` | `false` | **Remote runner:** let an idle agent take the tail of a running chunk. Known defect: healthy jobs end in `error` ("no reason was reported"). Leave it off. |
| `[scheduler]` | `reslice_cooldown_secs` | `60` | **Remote runner:** minimum gap between speculative tail re-slices for one job. Used only with `reslice_enabled`. |
| `[telemetry]` | `enabled` | `true` | Run the local GPU/host collector. |
| `[telemetry]` | `sample_interval_secs` | `5` | Seconds between samples. |
| `[telemetry]` | `history_limit` | `500` | Max rows returned by the device-history endpoint. |
| `[web]` | `enabled` | `true` | Serve the browser dashboard (§13). |
| `[web]` | `bind` | `0.0.0.0:9443` | Dashboard listen address. |
| `[web]` | `tls_cert` / `tls_key` | *(none)* | PEM cert + key for the dashboard's `bind` port; both set ⇒ HTTPS, else plain HTTP. |
| `[web]` | `https_bind` | `0.0.0.0:443` | Address for the optional HTTPS listener a superadmin/admin enables at runtime from **Sitewide settings** (cert/key stored in the DB). Additive — `bind` stays as configured. Binding 443 needs `CAP_NET_BIND_SERVICE` (§13). |
| `[web]` | `api_base` | *(none)* | API URL the browser calls; unset ⇒ derived from the page host and API port. |
| `[web]` | `theme` | `mission` | Default dashboard theme: `mission`, `tufte`, `workbench` (design) or `dark`, `light`, `oled` (classic). Unknown values fall back to `mission`. |
| `[web]` | `allowed_origins` | *(any)* | CORS origins allowed to call the API; empty = any. |
| `[cloud]` | `enabled` | `false` | Master switch for the cloud burst autoscaler (§18). |
| `[cloud]` | `poll_secs` | `15` | Seconds between autoscaler passes (minimum 5). |
| `[[cloud.pools]]` | *(several)* | — | One entry per cloud-backed pool; see §18. |

**Watch for these.** The shipped `deploy/flamejob.toml.example` and `install.sh` don't write every section — notably `[scheduler].runner` and the `[telemetry]` and `[cloud]` blocks are absent or commented out. That is harmless, because the defaults above fill them in, but it means distributed mode, telemetry tuning and cloud bursting are enabled by adding those keys yourself (or via `FJ_` env vars). The example sets `theme = "dark"`; delete the line to get the `mission` default. The `flamejob-server` package writes a default config that already sets `[scheduler].runner = "local"` and points `[crypto].plaintext_key_file` at the generated key. Always replace the default `jwt_secret`, and point `[crypto].plaintext_key_file` at a real key so cracked plaintext is encrypted at rest (§9).

## 6. Identity, roles & access control

flamejob authorizes by **capability**, not by role directly: each API route requires a specific capability, and roles are bundles of capabilities. A user may hold several roles and gets the union of their capabilities.

| Capability | Superadmin | Admin | Operator | Viewer |
| --- | :---: | :---: | :---: | :---: |
| `ManageUsers` | ✓ | ✓ | | |
| `ManageAgents` | ✓ | ✓ | | |
| `ManageSettings` | ✓ | ✓ | | |
| `ManageScheduling` | ✓ | ✓ | | |
| `ManageCloud` | ✓ | ✓ | | |
| `ViewDirectoryConfig` | ✓ | ✓ | | |
| `ManageDirectory` | ✓ | | | |
| `SubmitJobs` | ✓ | | ✓ | |
| `Ingest` | ✓ | ✓ | ✓ | |
| `ViewPlaintext` | ✓ | | ✓ | |
| `ViewJobs` | ✓ | ✓ | ✓ | ✓ |
| `ViewStats` | ✓ | | ✓ | ✓ |

In practice:

- **Admins** manage people, agents, pools, sitewide settings (including TLS), scheduling overrides and cloud bursting; they can see the job queue (to pin, re-prioritise and preempt jobs) and bulk-upload wordlists and rules. They **cannot submit jobs, read cracked plaintext, or change the directory** (they can view and test its config). Admins don't hold `ViewStats`; `GET /agents` accepts `ManageAgents` instead so they can still list agents.
- **Operators** run and inspect jobs, ingest data and read plaintext, but cannot manage users, agents or scheduling.
- **Viewers** are read-only: jobs, hashlists, files, devices.
- The **superadmin** holds everything, including `ManageDirectory`.

**How auth works.** A client logs in at `POST /auth/login` with a username and password. The server tries **local accounts first** (an Argon2 password hash in `users`), then the directory if one is enabled (§15). On success it issues a JWT (HS256) signed with `[auth].jwt_secret`, carrying the user's id, username and roles and valid for `[auth].token_ttl_hours`. Clients send it as a `Bearer` token; `GET /auth/me` echoes the current identity and roles. Scripts should use API keys instead (§14).

**Creating users.** In the dashboard, the **Create a user** form (Administration panel) creates a local account with a username, a password and one or more roles. The same operation is `POST /admin/users` (requires `ManageUsers`). Only a **superadmin can grant the superadmin role**: since 2.7.2 a request from anyone else that includes it is refused with `403` before anything is written, and the attempt is audited (`user.create` / `denied`). The `fj` CLI handles login and identity (`fj login`, `fj whoami`) but does not wrap user creation.

> The server does not enforce a minimum password length — an empty password is accepted at creation and at login. Always set a real password; there is no API to change it afterwards.

**The break-glass superadmin.** The `superadmin` seeded on first boot (§4) is a local account for bootstrapping and emergencies. Once it exists, log in as it and create named admin and operator accounts rather than sharing it. flamejob ships account *creation* but not a password-change, disable or delete endpoint, so rotating a password — or disabling any account — is a database operation today (the `users` table carries a `disabled` flag that login and API keys honour; a password is an Argon2 PHC string in `users.password_hash`). Treat that as the current rotation path until later releases add self-service.

**Directory users.** With AD/LDAP enabled, directory users sign in with their directory credentials; their roles come from the groups they belong to, recomputed at every login. See §15, including how to find local accounts taken over by a directory sign-in before 2.7.4.

## 7. Managing the agent fleet (distributed mode)

By default the scheduler runs hashcat locally (`[scheduler].runner = "local"`). Set `runner = "remote"` to dispatch work to a fleet of enrolled `fj-agent` workers instead. In remote mode, every eligible agent with a free slot draws a chunk from a running job, sized to take about `[scheduler].target_secs` (default 15 minutes) at that agent's measured speed, so a job fans out across the whole eligible fleet as soon as it starts and faster agents get bigger chunks. Each agent advertises one slot (runs one chunk at a time); scale throughput by enrolling more agents.

**Enrolling an agent** is a one-time, token-gated certificate exchange:

1. On the control plane, mint a one-time claim token (requires `ManageAgents`): **Enroll an agent → Mint claim token** in the dashboard's Administration panel, or `POST /admin/agent-claims` with `{"name": "gpu-box-1"}`. The response contains a `claim_token`.
2. On the worker, start `fj-agent` with that token. On first run it generates a keypair and CSR, calls `POST /agent/enroll` with the claim token and CSR, and the server's CA signs and returns a client certificate. The agent stores the certificate and key under `{data_dir}/pki` (`agent.pem`, `agent.key.pem`, `ca.pem`):

```
fj-agent --server https://control-plane:8443 --name gpu-box-1 \
         --claim-token <token> --hashcat /usr/bin/hashcat
```

The claim token is single-use — it is consumed on enrollment and a second attempt is rejected.

3. Thereafter the agent opens `WS /agent/stream`, presents its certificate, and is matched by fingerprint against the `agents` table. Once welcomed it reports its OS and GPUs, advertises its free slot and begins pulling work.

**`fj-agent` options.** Each flag has an environment-variable equivalent; the full list, including fan control, is in §12.

| Flag | Env | Default | Meaning |
| --- | --- | --- | --- |
| `--server` | `FJ_AGENT_SERVER` | `http://127.0.0.1:8099` | Control-plane base URL — point at your `flamejobd`. `https://` makes the task stream use `wss://`. |
| `--ca-bundle` | `FJ_AGENT_CA_BUNDLE` | — | Extra CA certificates (PEM) to trust for an `https://` control plane, on top of the host's root store. |
| `--insecure-tls` | `FJ_AGENT_INSECURE_TLS` | off | Skip certificate verification. **Lab only.** |
| `--name` | `FJ_AGENT_NAME` | `agent` | Human-readable agent name. |
| `--claim-token` | `FJ_AGENT_CLAIM_TOKEN` | — | One-time enrollment token (first run only). |
| `--data-dir` | `FJ_AGENT_DATA_DIR` | `/var/lib/flamejob-agent` (Windows: `%ProgramData%\flamejob-agent`) | Certificate/key, file cache and scratch storage. |
| `--hashcat` | `FJ_AGENT_HASHCAT` | `/usr/bin/hashcat` (Windows: `hashcat.exe` on `PATH`) | hashcat binary on the worker. |
| `--workload` | `FJ_AGENT_WORKLOAD` | `3` | hashcat workload profile (1–4). |

Log verbosity is set with `FJ_LOG`. Note the agent's default `--server` port (`8099`) differs from the control plane's default bind (`8443`) — always set `--server` to the address and port your `flamejobd` actually listens on.

**Monitoring the fleet.** The dashboard's Agents panel (shown to roles with `ViewStats`) lists every enrolled worker with an OS icon (Linux or Windows; a plain dot for agents that haven't reported an OS) and its status. The same list is `GET /agents` (requires `ViewStats` or `ManageAgents`), whose `status` field is one of `online` (connected and usable), `busy` (connected, fully loaded), `away` (not connected — including enrolled agents that never connected) or `error` (reported an error such as a GPU over-temperature trip, or certificate revoked).

**Retiring an agent.** `DELETE /agents/{id}` (requires `ManageAgents`, audited) — the **Delete** button on an offline row — removes an agent that has been replaced or is no longer used, along with its pool memberships, any job pins and its GPUs in the device view. The dashboard asks first: it shows when the entry was last seen, when it enrolled and its ID (names are not unique), and which pools and unfinished pinned jobs are affected. A job that loses its pin can run on any agent its owner may use. In releases up to 2.7.3 the button does nothing when clicked; use the API there. An online agent is refused with `409`; stop it first. (The Agents panel needs `ViewStats`, so an admin uses the API; a superadmin can use the panel.) Device history in `metric_samples` is kept.

**Transport security.** Agent identity does **not** depend on transport TLS: the agent WebSocket (`/agent/stream`) and the agent file-download endpoint (`/agent/files/{id}`) authenticate at the *application* layer — the agent presents its issued certificate and the server matches it by fingerprint. But the stream carries hash lines, cracked results and the hashcat arguments the agent will run, so anything beyond a trusted LAN should use `https://` / `wss://` with a verified certificate (`--ca-bundle` for a private CA), never `--insecure-tls` or plain `ws://`. Ways to give the control plane TLS (full walkthrough in `docs/guides/tls.md`):

- **Native API TLS** — set `[server].tls_cert` and `[server].tls_key` (both, or neither) to serve the API over HTTPS directly from a pre-created certificate (e.g. from your enterprise CA), no proxy.
- **Native dashboard TLS** — `[web].tls_cert`/`tls_key` do the same for the dashboard's `bind` port.
- **Sitewide settings (runtime)** — a superadmin/admin pastes a cert + key in the dashboard and toggles HTTPS on `[web].https_bind` (default :443) live, without a restart; the private key is stored encrypted at rest (§13). This covers the dashboard only.
- **Caddy reverse proxy** — `deploy/caddy/` fronts `flamejobd` with automatic Let's Encrypt (or a `tls <cert> <key>` enterprise cert); `reverse_proxy` upgrades the agent WebSocket transparently.

`flamejobd` deliberately embeds no ACME client — automatic certificate renewal is delegated to Caddy, so an expiry or challenge failure can't take down the control plane.

**File distribution.** The control plane distributes wordlist and rule files to agents automatically. When a chunk references a wordlist or rule (by file id), the agent fetches it over `GET /agent/files/{id}` — authenticated with the same client certificate it uses on the WebSocket — and caches it under `{data_dir}/cache/{id}`, re-using the cached copy on later chunks. Masks travel inline and need no download.

**Agent-side data.** An agent keeps each chunk's hash file and results under `{data_dir}/jobs`, and a hashcat potfile, with no automatic clean-up. That potfile accumulates **cracked plaintext from every job the agent has run**, whoever submitted it. Keep `data_dir` readable only by the agent user, don't share worker hosts with untrusted users, and clear `{data_dir}/jobs` on a schedule that suits your retention policy.

**Resilience and limits.** If an agent disconnects mid-chunk, the control plane fails its in-flight chunk so it is retried elsewhere; a reclaimed spot instance is handled the same way. The scheduler admits up to `[scheduler].max_concurrent_jobs` jobs at once and shares free slots between them by weighted fair share across directory groups (§16), in priority order within a group. Nine hashcat attack types are supported: dictionary (`-a 0`, optionally with rules), combinator (`-a 1`), mask (`-a 3`), PCFG (`-a 4`), the hybrids (`-a 6`, `-a 7`, `-a 12`), PRINCE (`-a 10`) and token mask (`-a 13`). PCFG, PRINCE and token mask jobs stay on agents with the hashcat release that sized the job, so keep the fleet on one release. PCFG and PRINCE keep large tables on the GPU (about 760 MiB for the default PCFG ruleset); a chunk on a GPU that can't hold them fails with the reason instead of searching the wrong part. Rule files are accepted only with `-a 0`.

**Pinning a job.** A superadmin or admin can pin a job to one agent from the dashboard (click the job name and choose an agent, or **Auto (any agent)** to unpin), or with `POST /jobs/{id}/pin` `{"agent_id": "…"}` / `DELETE /jobs/{id}/pin` (requires `ManageAgents`). A pinned job's chunks run only on that agent.

### Distributed quick start

A complete control plane + agent + dashboard bring-up, tying together the pieces above.

**1. Control plane (remote mode).** With Postgres 16 and hashcat in place, start `flamejobd` with the remote runner and a seeded superadmin:

```
export FJ_DATABASE__DSN='postgres://flamejob@localhost/flamejob'
export FJ_AUTH__JWT_SECRET='<a real secret>'
export FJ_SCHEDULER__RUNNER=remote
export FJ_BOOTSTRAP_PASSWORD='<superadmin password>'
flamejobd        # migrations run, superadmin seeded, listening on :8443
```

Check that `curl -s http://localhost:8443/healthz` returns `ok`.

**2. Log in and mint a one-time claim token** (needs `ManageAgents`; the superadmin has it). Use the dashboard's **Mint claim token** button, or the API with the token `fj login` caches:

```
export FJ_SERVER=http://control-plane:8443
fj login --user superadmin --password '<superadmin password>'
TOKEN=$(cat ~/.config/flamejob/token)
curl -s -X POST http://control-plane:8443/admin/agent-claims \
     -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
     -d '{"name":"gpu-box-1"}'          # -> { "claim_token": "<token>", ... }
```

**3. Start the agent (GPU box).** First run enrolls with the claim token (the CA signs its cert, stored under `--data-dir/pki`), then opens the WebSocket. Override `--server` — the agent defaults to port 8099:

```
fj-agent --server http://control-plane:8443 --name gpu-box-1 \
         --claim-token <token> --hashcat /usr/bin/hashcat
```

The token is single-use; later restarts reconnect with the stored cert (drop `--claim-token`). Verify with `GET /agents` (status `online`) or `GET /devices`.

**4. Submit work.** The superadmin can submit; admins cannot, so normally an operator does this.

```
fj hashlist create --name demo -m 1000        # -> <hashlist-id>
fj hashlist import <hashlist-id> hashes.txt
fj job submit --hashlist <hashlist-id> --name demo-run --attack-mode 0 --wordlist rockyou.txt
```

`--wordlist` accepts either an already-uploaded file id (UUID) or a path to a local wordlist, which `fj` uploads for you. The agent fetches the wordlist from the control plane on first use — no pre-staging needed. A mask attack instead takes `--mask` (e.g. `--mask '?a?a?a?a'` with `--attack-mode 3`).

**5. Watch it.** Open the dashboard (`http://control-plane:9443`), or run `FJ_SERVER=http://control-plane:8443 flamejob-tui` — the job shows its per-chunk progress and ETA, and the agent's GPUs appear in the devices panel.

This example uses plain `http://`; for anything off a trusted network, give `flamejobd` TLS and point agents and clients at the `https://` address (see *Transport security* above).

## 8. Telemetry, metrics & monitoring

`flamejobd` runs a local telemetry collector that samples device and host metrics on an interval, persists them, and exports them for scraping. It reads NVIDIA GPUs via NVML — temperature, utilisation, memory, P-state, power, fan, and core and memory clocks — and host CPU/RAM via `sysinfo`. With no NVIDIA/NVML present it degrades gracefully to host CPU/RAM only.

Tune it under `[telemetry]`: `enabled` turns the collector on or off, `sample_interval_secs` sets the cadence (default 5s), and `history_limit` caps how many rows the history endpoint returns.

Samples are appended to `metric_samples`; the latest per device is kept in `current_devices`. Read them through the API:

- `GET /devices` (requires `ViewStats`) — the current snapshot, one row per device.
- `GET /devices/{name}/history` (requires `ViewStats`) — recent samples for one device, newest first, bounded by `history_limit`.

For dashboards and alerting, `GET /metrics` exposes the same figures as Prometheus gauges — scrape it from Prometheus, Zabbix or Grafana. `GET /metrics` needs no authentication; restrict it at the network or proxy if that matters to you.

Connected agents (§7) push their own device telemetry up the WebSocket — while a chunk runs, and every `FJ_AGENT_METRICS_INTERVAL_SECS` (default 5) while idle — and it lands in the same `current_devices` snapshot, tied to the reporting agent. So `GET /devices` and `/metrics` show the whole fleet in one place, and deleting an agent removes its devices from the snapshot.

## 9. Data security & cryptography

**Encrypted at rest.** Recovered plaintext is encrypted (AES-256-GCM) before it is written to the database and decrypted only when read back through `GET /hashlists/{id}/cracked`, which requires `ViewPlaintext`. The same key protects the TLS private key stored by Sitewide settings and the directory service-bind password. The key comes from `[crypto].plaintext_key_file`; the package and installer generate one (`/etc/flamejob/plain.key`, a random 256-bit key).

> If `plaintext_key_file` is unset **or the file is missing**, the server silently falls back to a key derived from `jwt_secret`; after the key changes, previously stored plaintext reads back as an empty string with no error. Always configure a real key file, keep it with your backups, and never change it on a live system.

**Login tokens.** JWTs are signed with `[auth].jwt_secret` (the installer writes `/etc/flamejob/jwt.key`). Keep it secret and stable: changing it invalidates every outstanding token, and the built-in default (`dev-insecure-change-me`) must never reach production. API keys are validated against the database and are not affected by a secret change (§14).

**Agent PKI.** The control plane's certificate authority — the key and certificate it uses to sign agent certificates — is persisted under `{data_dir}/pki` (that is, under `[hashcat].data_dir`, `/var/lib/flamejob` by default). Each agent holds its own issued certificate and key under its own `{data_dir}/pki`.

**Sensitive hashlists.** A hashlist marked **sensitive** never leaves your own hardware: its jobs cannot be burst to a cloud pool, the autoscaler does not count their demand, and their chunks are not dispatched to agents in a cloud-backed pool. The check runs at every dispatch, so marking a hashlist sensitive mid-job stops further chunks going to cloud agents (chunks already running there finish). Anyone with `Ingest` can set or clear the flag at any time; every change is audited (`hashlist.sensitive`). New hashlists are not sensitive by default — set the flag at creation for client data that must stay on-premises.

**What to protect and back up.** Treat these as secrets with tight file permissions: `jwt.key`, `plain.key`, `flamejob.toml` (it carries the JWT secret inline), and the CA material under the server's `pki/`. On workers, protect `agent.env`, the agent's `pki/` and its `jobs/` directory and potfile (§7). Losing the plaintext key makes existing cracked results unreadable; losing the CA means re-enrolling every agent. Back up the server-side items alongside the database (§10).

## 10. Operations & maintenance

**Service control.** Under the systemd unit, manage `flamejobd` with `systemctl status|restart|stop flamejob-server`. It runs as the `flamejob` user and reads its configuration from `FLAMEJOB_CONFIG`.

**Logs.** The server logs through `tracing`; set the level with the `FJ_LOG` environment variable (e.g. `FJ_LOG=debug`). Remember that the one-time break-glass password is emitted here, at warn level, on first boot.

**Migrations and upgrades.** The schema is managed by the bundled migrations, which run automatically when `flamejobd` starts — there is no separate migrate step. 2.7.4 ships `0001_init` through `0018_settings_version`:

| Migration | Adds |
| --- | --- |
| `0001`–`0003` | Core schema, telemetry, agents |
| `0004_api_keys` | API keys |
| `0005_job_pinning` | Pin a job to an agent |
| `0006_job_history` | Completed-jobs archive |
| `0007_site_settings` | Runtime TLS settings |
| `0008_agent_os` | Agent OS |
| `0009_directory` | AD/LDAP config and role map |
| `0010_agent_pools` | Pools, group grants, pool-aware jobs |
| `0011_group_quota` | Fair-share weights and quotas |
| `0012_preemption` | Priority override and preemption |
| `0013_current_devices_agent` | Device snapshot tied to its agent |
| `0014_job_lineage` | Re-run lineage |
| `0015_speculative_chunks` | Speculative tail chunks, chunk start time |
| `0016_cloud_instances` | Cloud instances, hashlist sensitivity |
| `0017_job_error_detail` | Per-chunk failure detail, archived job error |
| `0018_settings_version` | Version number on the sitewide settings and directory config |

To upgrade, back up (below), deploy the new binaries and restart; new migrations apply on boot. Migrations are forward-only — to roll back, restore the database backup taken before the upgrade. Agents measure each job's size: one from 2.7.3 or earlier leaves out the job's custom arguments, so a newer server refuses its answer for such jobs and they end in `error`. Upgrade agents along with the server (§19).

**Backup and restore.** Back up the PostgreSQL database (e.g. `pg_dump`) together with the key material in `/etc/flamejob` (`jwt.key`, `plain.key`, `flamejob.toml`) and the server's `data_dir` — which holds the `pki/` CA and uploaded `files/`. Restoring the database without those keys leaves tokens and cracked plaintext unusable.

**Health and readiness.** `GET /healthz` returns `ok` when the process is serving. `GET /metrics`, `GET /agents` and `GET /devices` are useful deeper liveness probes once the system is in use.

**Clearing finished jobs.** **Clear finished** in the dashboard (or `C` in the TUI, or `POST /jobs/clear`, requires `SubmitJobs`) removes finished jobs from the live queue and archives them — name, counts, final state and error — into `job_history`, where the Completed tab and `GET /jobs/history` still show them. Cracked plaintext stays with the hashlist. Per-chunk failure detail is deleted with the live job, so read an errored job's diagnosis before clearing it.

**Scaling and current limits.** flamejob is a single control plane with a single scheduler. It runs several jobs concurrently (`[scheduler].max_concurrent_jobs`, default 8) and spreads every job across its eligible agents; on the local runner, `[scheduler].local_parallelism` sets how many hashcat processes run at once (default 1). Uploaded wordlists and rules live on the control plane's `data_dir` and are distributed to agents on demand. The keyspace probe has a fixed 20-second timeout and runs inside the scheduler pass, so an attack whose keyspace hashcat can't compute in 20 seconds (some very large wordlists) ends in `error` after three tries rather than running. Re-run, history and speed-up work on jobs still in the live queue, not on archived ones.

## 11. Troubleshooting

**Server won't start.** Check the database first: the DSN, that PostgreSQL 16 is running and reachable, that `pg_hba.conf` lets the `flamejob` role in, and that `max_connections` isn't exhausted. Because the server also runs migrations on boot, a schema or permission error shows up here. A migration checksum error means a shipped migration file was modified — restore the original from the release. One specific gotcha: a `local` Postgres whose unix socket path exceeds the 107-byte limit fails to connect — use a short data/socket path.

**An agent won't enroll.** `POST /agent/enroll` returns *invalid or used claim token* when the token was already consumed or never existed — claim tokens are single-use, so mint a fresh one. A CSR error points to a mismatched or broken `fj-agent` build. A TLS error means the agent doesn't trust the control plane's certificate: add the CA with `--ca-bundle`, and check the certificate's SAN covers the host name in `--server`.

**An agent enrolls but won't connect.** On `WS /agent/stream` the server rejects a Hello whose certificate fingerprint isn't in the `agents` table, or whose agent is revoked (*certificate not enrolled*). Also check the URL scheme: the agent derives `ws://` from an `http://` server URL and `wss://` from `https://`, so with a TLS-terminating proxy in front the agent should point at the `https://` address.

**A job failed (`error`).** Click its state in the dashboard (Active or Completed tab, or the job panel) to open the diagnosis: what happened, the likely cause with suggested fixes, and each failed chunk with the agent that ran it, its number of tries and its last error. **Copy details** copies it all for a ticket. The same data is `GET /jobs/{id}/diagnosis` (requires `ViewJobs`). Jobs that failed before 2.7.3, or on agents older than 2.7.3, show "the cause was not recorded" — upgrade the agents and run the job again.

**A job finished `exhausted` too soon.** Up to 2.7.3 a fleet job could be marked `exhausted` after searching only part of its keyspace, or none of it. 2.7.4 fixed that, but jobs already mis-marked are unchanged; §19 says how to find them. Run them again.

**A job stays in `running` with no chunks.** Its pool probably has no connected agent (check `GET /agents`). Since 2.7.4 such a job waits instead of being called `exhausted`, and holds one of the `max_concurrent_jobs` places while it does. Connect an agent, or cancel the job.

**A job stays `queued`.** It is not admitted until an eligible agent has a free slot. Check that agents are online, that the job's owner is granted a pool containing a connected agent (§16), that its hashlist isn't sensitive while only cloud agents are available, and that `max_concurrent_jobs` isn't already reached.

**Submit refused.** `400` with a reason means the hashcat arguments failed the `hcargs` allowlist or the attack is missing an input (for example `-a 1` without a second wordlist, or a rule file with anything but `-a 0`). `403` for a directory user with no granted pool means grant one of their groups a pool. `429` means the group's `max_submit_jobs` cap is reached.

**No devices appear.** If `GET /devices` is empty: confirm `[telemetry].enabled` is true; expect host-only rows (no GPU fields) when NVML/NVIDIA isn't present; and note that right after a fresh start — before the first sample is persisted — the snapshot falls back to an in-memory view.

**Auth failures.** A `401` with *invalid credentials* means a bad username/password or a disabled account. An otherwise-valid token that stops working has usually expired (`token_ttl_hours`) — log in again. If *every* token suddenly fails after a restart, `jwt_secret` changed between runs. For directory sign-in failures see §15.

**Dashboard says "failed to fetch" on Save.** On 2.7.0 and earlier the API's CORS policy blocked `PUT`, so every Save button failed cross-origin. Fixed in 2.7.1; upgrade.

## 12. Reference & appendices

### Command-line reference (all tools)

flamejob ships four executables. `flamejobd` and `flamejob-tui` take no subcommands and are driven by configuration and environment variables; `fj-agent` takes flags plus two platform subcommands (`setup-xorg` on Linux, `service` on Windows); `fj` is the subcommand-based client. Every documented flag and variable below is exhaustive for 2.7.4 — if a capability isn't listed here, it isn't exposed on the CLI. Several newer features (re-run, scaling, pools, sensitivity, the directory) are available only in the dashboard and the API.

#### `flamejobd` — control-plane server

Takes **no arguments or subcommands**. All behaviour comes from configuration (built-in defaults → TOML file → `FJ_` environment overrides; see §5). On start it loads config, connects to Postgres, runs migrations, seeds the superadmin on an empty database, and serves. Run it as `flamejobd` (the systemd unit does this as the `flamejob` user).

| Variable | Purpose |
| --- | --- |
| `FLAMEJOB_CONFIG` | Path to the TOML config. Default `/etc/flamejob/flamejob.toml`. |
| `FJ_<SECTION>__<KEY>` | Override any config key, e.g. `FJ_SCHEDULER__RUNNER=remote` (see §5). |
| `FJ_BOOTSTRAP_PASSWORD` | Password for the `superadmin` seeded on first boot. If unset, a random one is logged once at warn level. |
| `FJ_LOG` | Log level/filter (e.g. `info`, `debug`, `flamejob=debug`). Default `info`. |

#### `fj` — command-line client

**Global flags** (valid on every subcommand): `--server <url>` (env `FJ_SERVER`, default `http://localhost:8443`) and `--json` (emit raw JSON instead of formatted text). The login token is cached at `~/.config/flamejob/token` and reused by later commands and the TUI.

**Identity**

| Command | Required args / flags | Capability | Does |
| --- | --- | --- | --- |
| `fj login` | `--user <name>` `--password <pw>` | none | Authenticate; cache the token; print roles. |
| `fj whoami` | — | authenticated | Print the current username and roles. |
| `fj logout` | — | none | Delete the cached token. |

**Jobs** (`fj job <sub>`)

| Command | Args / flags | Capability | Does |
| --- | --- | --- | --- |
| `fj job ls` | — | `ViewJobs` | List jobs: id, name, state, priority. |
| `fj job show` | `<id>` | `ViewJobs` | Full job detail (always JSON). |
| `fj job submit` | `--hashlist <id>` `--name <n>` `[-a, --attack-mode <int>=0]` `[--wordlist <id\|path>]` `[--rule <id\|path>]…` `[--mask <str>]` `[--priority <int>=100]` | `SubmitJobs` | Create a job; print its id. See flag notes below. |
| `fj job pause` | `<id>` | `SubmitJobs` | Pause a running job (resumable). |
| `fj job resume` | `<id>` | `SubmitJobs` | Return a paused job to the queue. |
| `fj job cancel` | `<id>` | `SubmitJobs` | Cancel a job (terminal). |
| `fj job prio` | `<id> <priority>` | `SubmitJobs` | Re-prioritise a job (lower runs first). |
| `fj job watch` | `<id>` | `ViewJobs` | Follow that job's events over SSE until Ctrl-C. |

`fj job submit` flag notes:
- `--hashlist <id>` *(required)* — the target hashlist's UUID.
- `--name <n>` *(required)* — a human-readable job name.
- `-a, --attack-mode <int>` — hashcat's `-a` value; default `0` (dictionary). `3` is mask; `6` and `7` (hybrid) take both `--wordlist` and `--mask`. `4` is PCFG, `10` PRINCE, `12` a word inside a mask, `13` a token mask.
- `--wordlist <id|path>` — **either** an already-uploaded file id (UUID) **or** a path to a local wordlist file, which `fj` uploads for you (as kind `wordlist`) and then references. A value that is neither a known UUID nor an existing file is rejected.
- `--wordlist2 <id|path>` — the second wordlist of `-a 1` and `-a 12`, or the `?2` token file of `-a 13`.
- `--setting <s>` — a setting of `-a 4` or `-a 10`, e.g. `pw-min=8`. Repeat for several.
- `--mask <str>` — a hashcat mask (e.g. `?a?a?a?a`) for a mask attack (`-a 3`) or the mask side of a hybrid. Masks travel inline to agents.
- `--rule <id|path>` — a rule file for a dictionary attack (`-a 0` only): an uploaded file id (UUID) or a local path, uploaded for you as kind `rule`. Repeatable — rule files apply in order.
- `--priority <int>` — queue order, lower first; default `100`.
- The job runs with the default fan-out (`spread`) and no extra hashcat arguments. Tuning flags, full custom commands, sensitivity and `fanout = single` are set from the dashboard or the API (`POST /jobs`).

**Hashlists** (`fj hashlist <sub>`)

| Command | Args / flags | Capability | Does |
| --- | --- | --- | --- |
| `fj hashlist ls` | — | `ViewJobs` | List hashlists: id, name, `-m` type, cracked/total. |
| `fj hashlist create` | `--name <n>` `-m, --hash-type <int>` | `Ingest` | Create a (non-sensitive) hashlist; print its id. `-m` is hashcat's mode. |
| `fj hashlist import` | `<id> <file>` | `Ingest` | Import hashes from a file, one per line (blank lines skipped); print the new total. |
| `fj hashlist cracked` | `<id>` | `ViewPlaintext` | Print recovered `hash -> plaintext` pairs (decrypted for this call). |

**Files** (`fj file <sub>`)

| Command | Args / flags | Capability | Does |
| --- | --- | --- | --- |
| `fj file add` | `<path>` `[--kind <kind>=other]` | `Ingest` | Upload a file; print its id. `--kind` is one of `wordlist`, `rule`, `mask`, `other` (anything else is stored as `other`). **Set `--kind wordlist` for wordlists** — the default is `other`. |
| `fj file ls` | — | `ViewJobs` | List files: id, name, kind, size. |
| `fj file rm` | `<id>` | `Ingest` | Delete a file (removes it from disk too). |

#### `flamejob-tui` — terminal dashboard

Takes **no arguments or subcommands**. Reads `FJ_SERVER` (default `http://localhost:8443`) and uses `FJ_TOKEN` if set, otherwise the token cached by `fj login`. It polls the API (about once a second) and renders the job queue, per-job chunk breakdown, aggregate keyspace/ETA, and devices and agents panels.

| Key | Action | Capability |
| --- | --- | --- |
| `j` / `k` or ↓ / ↑ | Move the job selection | `ViewJobs` |
| `r` | Refresh now | `ViewJobs` |
| `f` | Hide / show finished jobs | `ViewJobs` |
| `p` | Pause the selected job | `SubmitJobs` |
| `c` | Cancel the selected job | `SubmitJobs` |
| `C` | Clear finished jobs (archive them) | `SubmitJobs` |
| `q` / `Esc` | Quit | — |

`p`, `c` and `C` do nothing for users without `SubmitJobs`.

#### `fj-agent` — GPU worker

Run with no subcommand it is the worker daemon; enrollment and connection are automatic (§7). Flags and their environment equivalents:

| Flag | Env | Default | Meaning |
| --- | --- | --- | --- |
| `--server` | `FJ_AGENT_SERVER` | `http://127.0.0.1:8099` | Control-plane base URL — point at your `flamejobd` (note the port differs from flamejobd's default `8443`). `https://` ⇒ `wss://` task stream. |
| `--ca-bundle` | `FJ_AGENT_CA_BUNDLE` | — | PEM bundle of extra CAs to trust for an `https://` control plane (private / Enterprise CA), on top of the host's native root store. |
| `--insecure-tls` | `FJ_AGENT_INSECURE_TLS` | off | Skip certificate verification (accepts any certificate). Lab/testing only; logged loudly. |
| `--name` | `FJ_AGENT_NAME` | `agent` | Human-readable agent name (and certificate CN). |
| `--claim-token` | `FJ_AGENT_CLAIM_TOKEN` | — | One-time enrollment token; first run only. |
| `--data-dir` | `FJ_AGENT_DATA_DIR` | `/var/lib/flamejob-agent` (Windows `%ProgramData%\flamejob-agent`) | Certificate/key, fetched-file cache (`cache/`), and job scratch (`jobs/`). |
| `--hashcat` | `FJ_AGENT_HASHCAT` | `/usr/bin/hashcat` (Windows `hashcat.exe`) | hashcat binary on the worker. |
| `--workload` | `FJ_AGENT_WORKLOAD` | `3` | hashcat workload profile (1–4). |
| `--metrics-interval-secs` | `FJ_AGENT_METRICS_INTERVAL_SECS` | `5` | How often an idle agent reports device telemetry (minimum 1). While a chunk runs, telemetry streams with progress. |
| `--no-gpu-metrics` | `FJ_AGENT_NO_GPU_METRICS` | off | Disable NVIDIA telemetry collection. By default, when `nvidia-smi` is present the agent reports per-GPU temperature, fan, utilization, P-state, clocks and power alongside its hashrate. |
| `--fan-control` | `FJ_AGENT_FAN_CONTROL` | off | Run the closed-loop fan controller while a chunk runs (Linux only). Requires a reachable X display and a driver that permits fan control (Coolbits). |
| `--fan-target` | `FJ_AGENT_FAN_TARGET` | `75` | Core temperature (°C) the controller holds under load. |
| `--fan-min` | `FJ_AGENT_FAN_MIN` | `30` | Minimum commanded fan speed (%). |
| `--fan-max` | `FJ_AGENT_FAN_MAX` | `100` | Maximum commanded fan speed (%). |
| `--fan-critical` | `FJ_AGENT_FAN_CRITICAL` | per-GPU | Overheat trip (°C); default is just below each GPU's rated slowdown temp. At/above it the chunk is stopped and the agent flagged. |
| `--fan-deadband` | `FJ_AGENT_FAN_DEADBAND` | `2` | Dead band (°C) around the target within which the fan is left unchanged. |
| `--fan-down-step` | `FJ_AGENT_FAN_DOWN_STEP` | `5` | Maximum fan decrease (%) per tick (gentle ramp-down). |
| `--fan-mem-target` | `FJ_AGENT_FAN_MEM_TARGET` | unset | Memory-junction target (°C) for VRAM-aware control. Inert until a GeForce memory-temp sensor is wired in. |
| `--fan-helper` | `FJ_AGENT_FAN_HELPER` | empty | Command prefix to run `nvidia-settings` through, e.g. `sudo -n`, so an **unprivileged** agent can drive fans on a root-owned X server. See "Why fan control needs privilege" below. |

Subcommands: `fj-agent setup-xorg [flags]` (Linux, run as root — below) and, on Windows, `fj-agent service install|uninstall|start|stop|write-env` (`docs/guides/windows-agent.md`). Log verbosity is set with `FJ_LOG`, as for `flamejobd`.

**Reporting why a chunk failed.** An agent from 2.7.3 or later sends hashcat's exit code and its last 25 output lines (hash material redacted) with every failed chunk and failed keyspace probe; the server stores them for the diagnosis view. Older agents still work, but their failures show without detail.

**GPU telemetry and fan control.** When `nvidia-smi` is on the worker's `PATH` the agent auto-detects NVIDIA GPUs at startup and streams each card's temperature, fan speed, utilization, P-state, clocks and power draw to the control plane; those rows appear in the TUI and web Devices panels named `{gpu-name}[{index}]` beside the host's CPU row. Collection is opt-out (`--no-gpu-metrics`). Fan control is opt-*in* (`--fan-control`, off by default) because it needs an X display and a Coolbits-permissive driver; without those it silently does nothing. On CPU-only hosts, or where the NVIDIA binaries are absent, both are harmless no-ops. Fan control is Linux-only; the Windows agent ignores `FJ_AGENT_FAN_CONTROL`.

The fan controller is a **target-temperature closed loop**: it holds each GPU's core at `--fan-target` (default 75 °C). It uses a dead band so it doesn't fidget near the target, trend damping (ramps up quickly, eases down at most `--fan-down-step` %/tick, with an extra boost on a fast rise), and drives every fan on multi-fan cards. If a card reaches its critical temperature (`--fan-critical`, by default just below the rated slowdown temp) the agent maxes its fans, **stops the running chunk, and reports an error** so the scheduler retries that chunk; it resumes accepting work once the card cools. Tune the target for your priorities: lower runs cooler (longer component life) at the cost of more fan noise/wear; the default 75 °C is a middle ground.

**Headless setup, the easy way: `fj-agent setup-xorg`.** Run this once as root on the worker and it does the whole job:

```sh
sudo fj-agent setup-xorg            # add --dry-run first to preview every file it writes
```

It detects the NVIDIA GPUs and their PCI bus ids, writes `/etc/X11/xorg-flamejob.conf` with `Coolbits` and a per-GPU **virtual display** (the `ConnectedMonitor` + explicit `Modes` head GeForce cards require), installs and starts a `flamejob-xorg.service` that runs a dedicated Xorg with a fresh auth cookie group-readable by `flamejob-agent`, wires `DISPLAY`/`XAUTHORITY` into the agent via a drop-in (`/etc/systemd/system/flamejob-agent.service.d/10-flamejob-xorg.conf`), installs the `nvidia-settings` sudoers rule and sets `FJ_AGENT_FAN_HELPER=sudo -n` + `FJ_AGENT_FAN_CONTROL=true`, then restarts the agent and prints verification commands. It refuses to overwrite a hand-written `xorg.conf` (unless `--force`) and is idempotent — re-run it after adding or moving cards. It does **not** stop your display manager: on a box that still boots to a desktop, free the GPU first (manual step 1 below) and re-run.

| `setup-xorg` flag | Default | Meaning |
| --- | --- | --- |
| `--display <n>` | lowest free | X display number for the dedicated server. |
| `--coolbits <n>` | `28` | Coolbits mask (28 = fan + clock + overvolt). |
| `--mode <WxH>` | `1024x768` | Virtual display mode each GPU drives. |
| `--agent-user <u>` | `flamejob-agent` | User the agent runs as (owns the cookie, gets the sudoers rule). |
| `--agent-group <g>` | agent user | Group that may read the X auth cookie. |
| `--xorg-conf <path>` | `/etc/X11/xorg-flamejob.conf` | Generated xorg.conf. |
| `--auth-file <path>` | `/run/flamejob-xorg.auth` | Generated X auth cookie. |
| `--nvidia-settings <path>` | `/usr/bin/nvidia-settings` | Binary named in the sudoers rule. |
| `--xorg-bin <path>` | `/usr/bin/Xorg` | Xorg binary. |
| `--agent-unit <unit>` | `flamejob-agent.service` | Agent unit to drop the display config under. |
| `--no-enable-fan-control` | — | Leave `FJ_AGENT_FAN_CONTROL` off. |
| `--no-fan-helper` | — | Skip the sudoers rule / `FJ_AGENT_FAN_HELPER` (run the agent as root instead). |
| `--no-start` | — | Install and enable units but don't start/restart them. |
| `--force` | — | Overwrite an `xorg.conf` this tool didn't write. |
| `--dry-run` | — | Print every file and command; change nothing. |

**Enabling fan control by hand under systemd.** The packaged agent runs as the `flamejob-agent` user and reads `/etc/flamejob-agent/agent.env` (`EnvironmentFile`). That file ships with a commented fan-control block; uncomment and tune it, then `systemctl restart flamejob-agent`:

```sh
FJ_AGENT_FAN_CONTROL=true
FJ_AGENT_FAN_TARGET=75
# DISPLAY / XAUTHORITY are required on a headless box (see below):
DISPLAY=:0
XAUTHORITY=/path/to/Xorg/auth/file   # find it with the ps command below
```

Because the service is **headless**, `nvidia-settings` has no X server to talk to by default, so with only `FJ_AGENT_FAN_CONTROL=true` the controller **silently no-ops** (telemetry still flows). To move fans you need a running classic **Xorg** server with **Coolbits** enabled, reachable by the `flamejob-agent` user:

- **Wayland won't work.** `nvidia-settings` drives Xorg, not Wayland, and modern distros default to a Wayland session (e.g. GDM on Ubuntu 22.04+/24.04). Either select an "Xorg" login session, or — the robust choice for a headless rig — run a dedicated Xorg for the agent (what `setup-xorg` does).
- **`XAUTHORITY` has no fixed path** (on Wayland it's a random `/run/user/<uid>/.mutter-Xwaylandauth.XXXXXX`). Read the live server's auth file from its command line:

  ```sh
  ps -C Xorg -o args= | grep -o '\-auth[= ][^ ]*'
  ```

  Put that path in `XAUTHORITY`, and let the agent user read it (a shared `XAUTHORITY`, or `xhost +si:localuser:flamejob-agent`).

Verify the plumbing as that user (substitute your real `DISPLAY`/`XAUTHORITY`):

```sh
sudo -u flamejob-agent DISPLAY=:0 XAUTHORITY=/path/to/Xorg/auth/file \
     nvidia-settings -a '[gpu:0]/GPUFanControlState=1'
```

A clean return (no "unable to …" / "no protocol specified") means the agent can drive fans too. Confirm from the agent log (`journalctl -u flamejob-agent`) that it reports `fan_control=true` at startup.

**Why fan control needs privilege.** NVIDIA only permits `GPUFanControlState`/`GPUTargetFanSpeed` writes from a client running **as root, or as the same user the X server runs as**. The packaged agent runs unprivileged (`flamejob-agent`), so against a root-owned X server its fan commands are refused with *"Operation not permitted for the current user"* — the fans stay on the driver's auto curve and the agent logs a warning once. Two ways to resolve it:

- **Run the agent as root** (simplest on a dedicated rig): a drop-in `/etc/systemd/system/flamejob-agent.service.d/20-root.conf` containing `[Service]\nUser=root`, then `systemctl daemon-reload && systemctl restart flamejob-agent`.
- **Keep it unprivileged with `FJ_AGENT_FAN_HELPER`**: grant the agent `sudo` for just `nvidia-settings` (`/etc/sudoers.d/flamejob-fan`: `flamejob-agent ALL=(root) NOPASSWD: /usr/bin/nvidia-settings`, mode 440) and set `FJ_AGENT_FAN_HELPER=sudo -n` in `agent.env`. The agent then runs every fan command as `sudo -n nvidia-settings …`.

**Headless setup (manual): a dedicated Xorg with Coolbits.** If you'd rather wire it by hand — or want to understand exactly what `setup-xorg` does:

1. Free the GPU of the desktop: `systemctl disable --now gdm3 && systemctl set-default multi-user.target`.
2. Generate a Coolbits config and give each headless GPU a **virtual display** — on GeForce cards the driver refuses fan control unless the GPU is driving a display head, so `AllowEmptyInitialConfiguration` alone (which leaves a `NULL` mode) is not enough. Add `Option "ConnectedMonitor" "DFP-0"` plus a `Monitor` (with `HorizSync`/`VertRefresh`) and a real `Modes "1024x768"` per GPU. `nvidia-xconfig --enable-all-gpus --cool-bits=28 --allow-empty-initial-configuration -o /etc/X11/xorg-flamejob.conf` is the starting point; add the ConnectedMonitor/Monitor/Modes bits.
3. Run that Xorg as a service (`Xorg :0 -auth /run/flamejob-xorg.auth -config /etc/X11/xorg-flamejob.conf -nolisten tcp`), generating a cookie in an `ExecStartPre` that is group-readable by `flamejob-agent`.
4. Point `agent.env` at it: `DISPLAY=:0`, `XAUTHORITY=/run/flamejob-xorg.auth` (plus the privilege fix above). Verify the log shows the GPUs set a `1024x768` mode (not `NULL`), and that `nvidia-smi` shows `Disp.A = On` with `Xorg` attached to each GPU.

### REST API

Every route and the capability it requires. The authoritative, always-current contract is the OpenAPI document at `GET /openapi.json`. Errors are RFC 7807 `problem+json`.

| Method & path | Capability |
| --- | --- |
| `GET /healthz` | none |
| `GET /metrics` | none |
| `GET /openapi.json` | none |
| `GET /docs` | none (interactive API reference) |
| `POST /auth/login` | none |
| `GET /auth/me` | any authenticated |
| `POST /auth/api-keys` | any authenticated (own keys) |
| `GET /auth/api-keys` | any authenticated (own keys) |
| `DELETE /auth/api-keys/{id}` | any authenticated (own keys) |
| `GET /jobs` | `ViewJobs` |
| `POST /jobs` | `SubmitJobs` |
| `POST /jobs/args/validate` | `SubmitJobs` |
| `POST /jobs/clear` | `SubmitJobs` |
| `GET /jobs/history` | `ViewJobs` |
| `GET /jobs/{id}` | `ViewJobs` |
| `PATCH /jobs/{id}` (name, priority) | `SubmitJobs` |
| `GET /jobs/{id}/tasks` | `ViewJobs` |
| `GET /jobs/{id}/lineage` | `ViewJobs` |
| `GET /jobs/{id}/diagnosis` | `ViewJobs` |
| `POST /jobs/{id}/rerun` | `SubmitJobs` |
| `POST /jobs/{id}/pause` | `SubmitJobs` |
| `POST /jobs/{id}/resume` | `SubmitJobs` |
| `POST /jobs/{id}/cancel` | `SubmitJobs` |
| `POST` / `DELETE /jobs/{id}/pin` | `ManageAgents` |
| `POST /jobs/{id}/priority` (override) | `ManageScheduling` |
| `POST /jobs/{id}/preempt` | `ManageScheduling` |
| `POST /jobs/{id}/scale` | `ManageScheduling` (+ `ManageCloud` for a `burst` block) |
| `GET /hash-types` | any signed-in user |
| `POST /hash-types/detect` | `Ingest` |
| `GET /hashlists` | `ViewJobs` |
| `POST /hashlists` | `Ingest` |
| `PUT /hashlists/{id}/sensitive` | `Ingest` |
| `POST /hashlists/{id}/hashes` | `Ingest` |
| `GET /hashlists/{id}/cracked` | `ViewPlaintext` |
| `GET /files` | `ViewJobs` |
| `POST /files` | `Ingest` |
| `GET /files/usage` | `Ingest` |
| `DELETE /files/{id}` | `Ingest` |
| `GET /events` | `ViewJobs` |
| `GET /devices` | `ViewStats` |
| `GET /devices/{name}/history` | `ViewStats` |
| `GET /agents` | `ViewStats` or `ManageAgents` |
| `DELETE /agents/{id}` | `ManageAgents` |
| `POST /admin/agent-claims` | `ManageAgents` |
| `GET` / `POST /admin/pools` | `ManageAgents` |
| `DELETE /admin/pools/{id}` | `ManageAgents` |
| `POST /admin/pools/{id}/members` | `ManageAgents` |
| `DELETE /admin/pools/{id}/members/{agent_id}` | `ManageAgents` |
| `GET /cloud/status` | `ManageCloud` |
| `GET` / `PUT /admin/site-settings` | `ManageSettings` |
| `GET /admin/directory/config`, `POST /admin/directory/test` | `ViewDirectoryConfig` |
| `PUT /admin/directory/config`, `POST /admin/directory/enable`, `POST /admin/directory/disable` | `ManageDirectory` |
| `POST /agent/enroll` | none (claim-token gated) |
| `GET /agent/stream` | agent certificate (WebSocket) |
| `GET /agent/files/{id}` | agent certificate (`x-agent-cert` header) |

**Capabilities.** `ManageUsers`, `ManageAgents`, `ManageSettings`, `ManageScheduling`, `ManageCloud`, `ViewDirectoryConfig`, `ManageDirectory`, `SubmitJobs`, `Ingest`, `ViewPlaintext`, `ViewStats`, `ViewJobs` — see the role matrix in §6.

**Job states.** `queued` → `assigned` → `running`, with `paused` (resumable; a preempted-and-requeued job also rides through `paused`), and terminal states `completed`, `exhausted`, `cancelled`, `error`. Task (chunk) states: `pending`, `running`, `paused`, `done`, `failed`.

**Job config** (`POST /jobs` body `config`). `wordlist_file_id`, `wordlist_file_id2` (combinator right-hand / hybrid), `rule_file_ids`, `mask`, `extra_args` (validated by the `hcargs` allowlist), `custom_raw` and `arg_mode` (`structured` / `semi_custom` / `full_custom`), `fanout` (`spread`, the default, or `single` for one chunk at a time), and `burst` (set by `/scale`, not at submit). Flags flamejob manages itself (`--skip`, `--limit`, `--session`, `--outfile` and friends), host-reaching options and unknown options are always rejected.

**Config environment map.** Any key maps to `FJ_<SECTION>__<KEY>` (uppercase, `__` between levels): e.g. `FJ_SERVER__BIND`, `FJ_DATABASE__DSN`, `FJ_AUTH__JWT_SECRET`, `FJ_SCHEDULER__RUNNER`, `FJ_TELEMETRY__ENABLED`, `FJ_CLOUD__ENABLED`. See §5.

## 13. Web dashboard

flamejob ships a browser dashboard alongside the TUI. It is a static single-page app served by `flamejobd` that calls the same API, gated by the signed-in user's capabilities — so each role sees exactly what it is allowed to.

**Where it runs.** A separate listener, configured under `[web]` (default `0.0.0.0:9443`). Set `tls_cert` and `tls_key` to serve it over HTTPS; leave them unset for plain HTTP. The dashboard calls the API on its own port (`[server].bind`, default `:8443`), which sends CORS headers so the browser can reach it cross-origin; bearer-token auth still gates every protected route. Point the browser at the API elsewhere with `[web].api_base` (e.g. behind a reverse proxy), or override it under **API endpoint** on the sign-in screen.

> **Mixed content:** if you serve the dashboard over HTTPS, the API must also be reachable over HTTPS (§7, `tls.md`) — a browser will block an HTTPS page calling an `http://` API.

**Header.** The header holds the theme picker (Design themes Mission Control — the default — Tufte Dense and Workbench; Classic themes Dark, Light and OLED; remembered per browser), a **[sitewide settings]** link for `ManageSettings`, a **[directory]** link for `ViewDirectoryConfig`, and the username, which opens a menu with **API docs** and **API keys**; **Log out** sits beside it, and the running version is shown in the footer. ⌘K / Ctrl-K opens a command palette (navigate, refresh, switch theme, jump to a job) in every theme. Mission Control adds a KPI strip and an **Active alarms** list (hot devices, exhausted jobs, offline agents, queue depth); Tufte Dense adds sparklines and a fleet strip; Workbench adds resizable panes.

**Jobs.** The Jobs panel toggles between **Active** (the live queue) and **Completed** (every finished job, including ones archived by **Clear finished**), and shows the hash type each job is cracking. Selecting a job opens its panel with **Chunks** (per-chunk progress, speed and agent) and, for `ViewPlaintext`, **Cracked** (hash → plaintext). Depending on capability, a selected job also offers:

- **Run this job again** (`SubmitJobs`) — same again, longer passwords (extends a mask to a longer length, optionally covering every length in between, without repeating what the parent searched), or a different attack or inputs, with a preview of the new mask and keyspace before anything is created. Rule files can be added or removed when the new job is a wordlist attack. The clone records its parent.
- **Rename** (`SubmitJobs`) — in any state, including archived jobs; audited as `job.rename`.
- **History** (`ViewJobs`) — the jobs it came from (**Came from**) and the jobs re-run from it.
- **Sensitive** toggle (`Ingest`) — keep the job's hashlist off cloud machines (§9).
- **Priority override and preempt** (`ManageScheduling`) — a priority box (blank clears it) and **preempt → requeue** / **preempt → cancel** buttons, each asking for a reason for the audit log (§17).
- **Speed up** (`ManageScheduling`, running jobs only) — use more of your own machines and/or rent cloud machines in a **Cloud pool** with **Rent at most (machines)** and **Spend no more than** caps (`ManageCloud`); refused for a sensitive hashlist (§17, §18).
- **Pin** (`ManageAgents`) — click the job name to pin it to an agent or set it back to **Auto (any agent)** (§7).
- **Error diagnosis** — an `error` job's state is a link that opens **What happened**, the likely cause and fixes, and each failed chunk; **Copy details** and **Run this job again** are in the popup (§11).

**Submit a job** (`SubmitJobs`). Drop a hash file onto the panel (or click to choose) — the hash type (`-m`) is detected from its first lines and selected if one type stands out; otherwise choose from the types that fit, or search all of hashcat's types by name or number. Choose how to compose the job:

- **Structured** — pick the attack (dictionary, combinator, mask, wordlist + mask, mask + wordlist) and its wordlist(s), mask and optional rule from dropdowns.
- **Semi-custom** — the dropdowns plus **Extra tuning flags**, validated live against the allowlist.
- **Full custom** — type the whole hashcat command; the server parses it, resolves wordlist and rule names to uploaded files (use `@wordlist:<id>` / `@rule:<id>` when a name is ambiguous) and shows the derived settings.

Invalid input is flagged per token and disables **Submit to agents**. A **sensitive** checkbox sets the hashlist's flag at creation. The dashboard creates the hashlist, imports the hashes and queues the job in one step.

**Ingest wordlists & rules** (`Ingest`). Queue many wordlists and rules and **Upload all** in one pass with per-file progress. Two gauges show the **Per-upload capacity** (the fixed 8 GiB per-request limit — files at or over it are flagged and skipped) and **Total upload storage** against `[hashcat].files_quota_bytes`, with the disk volume behind it.

**Agents and Devices** (`ViewStats`). The Agents panel shows each agent with an OS icon (or a status dot) and its status — online, busy, away or error (§7) — with a **Delete** button on offline rows for `ManageAgents`. The Devices panel has one row per GPU and host CPU with temperature, utilisation, fan, P-state, clocks and hashrate; click the **Devices** heading to toggle between a flat list and one tab per host (remembered per browser). Both panels need `ViewStats`, which the admin role doesn't hold, so an admin doesn't see them: an admin deletes an agent with `DELETE /agents/{id}` (or a superadmin does it from the panel).

**Two admins editing the same settings.** The sitewide settings and the directory (AD/LDAP) connection config are each a single shared row, and several admins can have the panel open at once. Each `GET` returns a `version` (and `updated_by`, the last person to change it); the dashboard sends that version back when you save. If a colleague changed the settings after you opened the panel, your save is **refused** (HTTP 409) instead of overwriting theirs: the panel says who changed them and when, and offers **Reload**. Reloading replaces what you typed with the current values, so note your own edits first, then make them again and save. The same check guards the directory panel's **Enable**, so you can't switch on a connection config you haven't seen; **Disable** is never refused. API clients opt in by sending `version` in the `PUT` body (`?version=` on `POST /admin/directory/enable`); a request without it is applied unconditionally, as before. Refused directory saves and enables are audited with outcome `conflict`.

> **Mixed content:** if you serve the dashboard over HTTPS, the API must also be reachable over HTTPS (front it with TLS or a proxy, per §7) — a browser will block an HTTPS page calling an `http://` API.

**Directory (AD/LDAP)** (`ViewDirectoryConfig`). The **[directory]** link opens the directory page: connection settings, **Test connection**, **Test a login**, the group → role map, **agent pools**, group → pool **Grant**s and fair-share quotas. Admins can view it, test the connection and manage pools (`ManageAgents`); only the superadmin (`ManageDirectory`) can **Save**, **Enable**/**Disable**, test a login, and edit the role map, grants and quotas (§15, §16).

**Sitewide settings (runtime TLS).** Roles with `ManageSettings` (superadmin, admin) get a **[sitewide settings]** link. It opens a panel to paste a certificate (full chain) and private key and toggle **HTTPS on tcp/443**; the change applies live — `flamejobd` binds (or drops) a dedicated HTTPS listener on `[web].https_bind` (default `:443`) with no restart. This is purely additive: the dashboard on `[web].bind` (default 9443) is never affected, so you can't lock yourself out. The private key is stored **encrypted at rest** (§9) and is never returned to the browser; the panel shows only that a key is stored, the certificate's fingerprint, and whether the listener is up. The settings live in the singleton `site_settings` row behind `GET`/`PUT /admin/site-settings`. Binding 443 is privileged — the packaged systemd unit grants `CAP_NET_BIND_SERVICE`; if the bind fails the HTTP dashboard keeps serving and the panel reports "not listening". Choose a non-privileged `[web].https_bind` if you'd rather not grant the capability.

**API reference.** The API is browseable at `GET /docs` (served on the API port): an interactive OpenAPI/RapiDoc view of every operation and schema, bound to `GET /openapi.json`. The dashboard links to it ("API docs"). Since 2.7.4 the page is served entirely by flamejob and needs no internet access.

## 14. API keys

Users authenticate to the API with a short-lived JWT from `POST /auth/login`, which is ideal for the dashboard and TUI but awkward for scripts and CI. **API keys** are long-lived, revocable credentials a user mints for themselves to call the API programmatically.

**Minting.** In the web dashboard, click your username (top-right) to open **API keys**, give the key a name, choose a lifetime (default **1 year**; `90 days`, `30 days`, or **No expiry** are also offered), and click **Generate key**. The full secret — `fj_` followed by 40 hex characters — is shown **once**; copy it then, because only its SHA-256 hash is stored and the plaintext can't be recovered. The same operations are available over the API: `POST /auth/api-keys` (`{"name": "...", "expires_in_days": 365}`; `0` means no expiry; keep the value to a realistic number of days — absurdly large values make the request fail), `GET /auth/api-keys` (lists your keys; never returns secrets), and `DELETE /auth/api-keys/{id}` (revokes).

**Using a key.** Send it as a bearer token, exactly where a login JWT would go:

```bash
curl -H "Authorization: Bearer fj_<your-key>" https://control-plane:8443/jobs
```

The server recognises the `fj_` prefix, looks the key up by hash, and authenticates the request **as the owning user with that user's current roles** — so a key is exactly as privileged as the person who created it, and role changes take effect immediately (roles are resolved live, not frozen into the key). Each use stamps the key's `last_used_at`.

**Scope & lifecycle.** Keys are per-user: you can only see, create and revoke your own. A key stops working the instant it is revoked or expires, and — unlike JWTs — keys are **not** invalidated by rotating `[auth].jwt_secret`, since they're validated against the database rather than signed. There is no server-wide key list yet; an admin who needs to cut off a departed user should disable that user (the `users.disabled` flag), which blocks their keys as well as their login. For a directory user, also remove them from the mapped groups in AD — their roles are recomputed at each login.

**Storage.** Keys live in the `api_keys` table (migration `0004`): `user_id`, `name`, a non-secret display `prefix`, the unique `key_hash` (hex SHA-256), `created_at`, nullable `expires_at` and `last_used_at`, and a `revoked` flag. Deleting a user cascades to their keys.

## 15. Directory authentication (AD/LDAP)

flamejob can sign users in against Active Directory or another LDAP directory and give them roles from their **group memberships**. Authorization always matches on a group's immutable **`objectSid`**; group names (CNs) are for display only, so renaming a group doesn't change anyone's access.

**How sign-in works.** `POST /auth/login` tries local accounts first, then the directory: flamejob binds with a service account, searches for the user with the configured filter across the configured login attributes (for example `sAMAccountName`, `userPrincipalName`, `mail`), binds as the user to verify the password, and reads their group SIDs from `tokenGroups` (nested groups and the primary group included). The user's roles are the **union** of the roles mapped to any of their groups, plus the optional **default role**; if that is empty, sign-in is refused (`403`, "your directory groups grant no flamejob role"). On success the user is recorded in `users` (source `directory`) with their roles refreshed, and their group SIDs are cached for pool eligibility (§16). A misconfigured or unreachable directory never locks out local accounts, including the break-glass superadmin.

**Configuring it.** Use the **[directory]** link in the dashboard (`ManageDirectory`, superadmin only, to change anything). The settings, stored encrypted where secret in the `directory_config` row:

| Setting | Meaning |
| --- | --- |
| **Transport** | `ldaps` (implicit TLS, port 636 — recommended), `starttls` (389 upgraded to TLS) or `plaintext` (no TLS; must be explicitly acknowledged before it can be enabled). |
| **Discovery** / servers / domain | `srv` (find domain controllers from DNS SRV records for the domain) or `static` (the servers you list). Optionally use the Global Catalog. |
| **Base DN** | Where user searches start. |
| **Service bind DN** / **password** | The read-only service account. The password is encrypted at rest and never returned. |
| User filter, **login attributes** | How a typed login name is matched. |
| CA bundle, verify hostname, allow insecure TLS | Trust for the directory's certificate. Add your Enterprise CA here rather than disabling verification; `verify_hostname = false` still checks the chain. |
| Default role | Optional role every directory user gets. Leave empty for default-deny. |
| **On directory unreachable** | `fail_closed` (deny directory sign-ins). `cache_only` is accepted but behaves as `fail_closed`. |
| **Cache TTL** · **JWT TTL** | Stored for future use; directory users' tokens use `[auth].token_ttl_hours`. |

**Save → test → enable.** **Save** stores the config (directory stays off). **Test connection** (`POST /admin/directory/test`, also available to admins read-only) runs the bind and search step by step and reports each one; **Test a login** checks a real user's credentials and shows their DN, SID, group SIDs and resulting roles without signing them in. **Enable** requires base DN, service bind DN and password and at least one server, and a passing connection test in the last 30 minutes (`?force=true` overrides that last check via the API). **Disable** turns directory sign-in off immediately; local accounts keep working.

**Mapping groups to roles.** In the directory page's role map, add a group SID and the flamejob role it grants (`POST /admin/directory/role-map`). Roles are recomputed at every sign-in, so removing someone from a group takes effect at their next login — but tokens and API keys already issued keep the roles they resolve until then (an API key resolves roles from the database on each use; those roles were last set at the user's last sign-in).

> **Accounts taken over before 2.7.4.** Up to 2.7.3 a directory sign-in could overwrite a **local** account with the same name, `superadmin` included, turning it into a directory account with the directory's roles. 2.7.4 finds directory accounts by `objectSid` and refuses (403, audited) a login name that belongs to a local account; it also keeps a disabled directory account disabled. Accounts already taken over keep their state. To find them: `SELECT username FROM users WHERE source = 'directory' AND password_hash IS NOT NULL;`. Review each one's roles, and clear its password hash if the local password should no longer work.

Every directory sign-in, refusal and configuration change is audited (`directory.login`, `directory.enable`, …).

## 16. Pools, grants & fair share

**Pools.** A pool is a named set of agents; an agent may be in several pools. Create pools and add or remove agents in the **Agent pools** section of the dashboard's **[directory]** page (`ManageAgents`), or with the `/admin/pools` API. Cloud-backed pools (§18) are ordinary pools that the autoscaler fills.

**Grants.** A directory group is **granted** a pool (`POST /admin/directory/grants`, `ManageDirectory`). A directory user's jobs may run on the members of every pool granted to any of their groups. Eligibility is always worked out on the server from the user's verified, cached group SIDs — never from anything the client sends.

- With **no pools defined**, nothing is restricted: every job may use every agent.
- **Local users** (including the superadmin) are never pool-restricted.
- Once any pool exists, a directory user with groups but **no granted pool** is refused at submit.

**Fair share and quotas.** When several groups compete for agents, the scheduler shares free slots by **weighted max-min fair share** across the owning directory groups. Per-group settings (`PUT /admin/directory/quotas`, `ManageDirectory`; a group without a row uses the defaults):

| Setting | Default | Meaning |
| --- | --- | --- |
| `weight` | `100` | Relative share of contested capacity. |
| `floor_slots` | `0` | Concurrent chunks guaranteed to the group before weighted sharing. |
| `ceil_slots` | none | Most concurrent chunks the group may hold. |
| `max_submit_jobs` | none | Most queued + running jobs for the group; submits beyond it get HTTP `429`. |

A deployment with a single group, or with no directory groups at all, keeps the pre-2.0 behaviour.

## 17. Scheduling controls

These are the "management decree" levers. All need `ManageScheduling` (superadmin, admin), can act against fair share, and are written to the audit log with the reason you give.

- **Priority override** — `POST /jobs/{id}/priority` `{"priority_override": 10, "reason": "…"}` (null clears it). The effective priority is the override if set, else the job's own priority; lower runs first. Operators change their own job's base priority with `fj job prio` / `PATCH /jobs/{id}`.
- **Preempt** — `POST /jobs/{id}/preempt` with `mode` `requeue` (stop the running chunks cleanly, keep the unfinished keyspace and resume later — optionally on another pool via `target_pool_id`) or `cancel` (hard stop). Guards stop you preempting a job that has only just started or is nearly done; `force: true` overrides them.
- **Scale** — `POST /jobs/{id}/scale` (the dashboard's **Speed up**). `add_local: true` pushes the job to draw more aggressively from free eligible local agents (fair share still applies; when its unassigned keyspace runs out, idle agents take speculative slices of its running chunks only if `reslice_enabled` is on). A `burst` block (`pool_id`, `max_instances`, `max_spend`; also needs `ManageCloud`) rents cloud machines for this job, within both caps and the pool's own `max`. Send `max_instances` or `max_spend` of `0` to stop bursting. A sensitive hashlist is refused.

Since 2.7.0 every job spreads across all its eligible agents by default (`config.fanout = "spread"`). A job submitted through the API with `"fanout": "single"` runs one chunk at a time, as before 2.7.0.

## 18. Cloud GPU bursting

flamejob can grow and shrink its fleet on rented cloud GPUs. A launched instance boots an image that contains the NVIDIA driver, hashcat and `fj-agent`, enrolls, and joins a pool like any other agent. The autoscaler sizes each cloud-backed pool to its demand — pending work it is eligible to run, over its live free slots — within `[min, max]`, with a cooldown between actions and a minimum lifetime per instance. Spot/preemptible reclaim is survived by the normal chunk retry. Every scale action is audited, and instances are tracked in the `cloud_instances` table so a restart doesn't lose track of running (paid) machines.

It is **off by default**. Enable it in the config; the agent pool each entry names must already exist (§16):

```toml
[cloud]
enabled   = true
poll_secs = 15

[[cloud.pools]]
name              = "runpod-4090"       # for logs and audit
provider          = "runpod"            # "runpod" or "nebius"
agent_pool        = "cloud-4090"        # existing flamejob pool the instances join
gpu               = "NVIDIA GeForce RTX 4090"   # provider GPU type id
image             = "registry.example/flamejob-agent:2.7.4"
gpus_per_instance = 1
min               = 0                   # warm floor
max               = 4                   # hard ceiling
interruptible     = false               # spot / preemptible tier
cooldown_secs     = 60
min_lifetime_secs = 300
usd_per_hour      = 0.69                # used to turn a job's spend cap into a machine count
api_key_env       = "RUNPOD_API_KEY"    # env var holding the provider API key
server_endpoint   = "https://flamejob.example.com:8443"
enroll_token_env  = "FJ_CLOUD_ENROLL_TOKEN"
# Nebius only: options = { project_id = "…", subnet_id = "…", platform = "…" }
```

Notes:

- `api_key_env` and `enroll_token_env` name **environment variables** read at startup; keep the secrets out of the TOML.
- A launched instance receives `server_endpoint` as `FJ_SERVER` and the enrollment token as `FJ_ENROLL_TOKEN`. `fj-agent` itself reads `FJ_AGENT_SERVER` and `FJ_AGENT_CLAIM_TOKEN`, so the image's entrypoint must map them — and since claim tokens are single-use, plan how each instance gets a fresh token or a baked-in credential.
- `usd_per_hour` = `0` means "unknown": a job's `max_spend` then doesn't limit the machine count; `max_instances` and the pool `max` still do.
- Sensitive hashlists are never sent to cloud pools (§9).
- The RunPod and Nebius drivers are covered by unit tests; validate against your own provider account with a small `max` before relying on them.

**Watching it.** The dashboard's **Cloud burst autoscaler** panel (`ManageCloud`) and `GET /cloud/status` show, per pool, the provider, owned instances (min to max), running instances, demand (needed vs free) and the last action and its time. Per-job bursts are set from **Speed up** or `POST /jobs/{id}/scale` (§17). The dashboard has no figure yet for money spent on a burst.

## 19. Upgrading to 2.7.4

1. **Pick a time when no job is running.** Restarting the server starts running fleet jobs again from the beginning.
2. **Back up** the database and `/etc/flamejob` (§10). Migrations are forward-only: once 2.7.4 has started, an older server refuses this database, so the backup is the only way back.
3. **List the jobs that may not have been searched in full**, before anyone uses **Clear finished** (it deletes the evidence). On 2.7.0 to 2.7.3 that can be any `exhausted` fleet job. The query and what to compare it with are in the *Upgrade note* of 2.7.4 in `CHANGELOG.md`. Also list `exhausted` jobs that used `-S`, or `-O` with a mask or `-a 7`, on any earlier release.
4. **Upgrade every agent** (Linux `.deb`, Windows MSI). 2.7.4 agents work with an older server. The reverse is limited: on an agent up to 2.7.3, a 2.7.4 server ends jobs that have custom arguments in `error`.
5. **Upgrade the server** and restart it. Migration `0018_settings_version` adds a version number to the two settings rows; it is additive.
6. **Restart the agents** and check in `GET /agents` that all are `online`. An agent exits when the server goes away, and neither systemd (`Restart=on-failure`) nor the Windows service starts it again after that clean exit.
7. **Run the jobs from step 3 again.**
8. **If you use AD/LDAP:** check for accounts taken over before the upgrade (§15).
9. **If you are coming from before 2.7.2:** review accounts holding `superadmin` (an admin could create one before 2.7.2).
10. **If you are coming from before 2.7.0:** jobs now spread across the whole eligible fleet by default. Set `"fanout": "single"` on jobs that must stay narrow.
11. **Hardening checks** while you're there: `flamejob.toml` mode 640 (§4), a real `plaintext_key_file` (§9), no `pg_hba` `trust` for the `flamejob` role (§4), agents on `https://` with a verified certificate (§7).

**Further reading.** `CHANGELOG.md` for every release; `docs/guides/tls.md` for TLS; `docs/guides/windows-agent.md` for the Windows worker; `SECURITY.md` for reporting vulnerabilities.
