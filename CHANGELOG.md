# Changelog

All notable changes to flamejob are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

**Migrations 0019, 0020 and 0021.** Upgrade the agents as well, for the lost-results fix
below; older agents keep working. 0021 builds an index over found hashes, which can take a
few minutes on a very large database.

### Added
- **Limited API keys.** A key can be made for one purpose, so an integration holds no
  more than it needs: `scope: "status"` reads job status, `scope: "results"` collects
  found passwords and `scope: "submit"` sends in hashes and files. Every other route
  refuses them. `include_sensitive` decides whether a key sees hashlists marked
  sensitive: by default yes for `results`, no for `status`. Existing keys are unchanged
  (`full`).
- **`POST /intake/hashes` and `POST /intake/files`**, so a data pipeline such as Apache
  NiFi can send work in: hashes and a job in one request, wordlists and rules in another.
  With an `Idempotency-Key` a request can be repeated without a second hashlist or job.
- **`GET /status/jobs`**, for a chat assistant or bot: state, progress, time left and
  counts, with a ready-made sentence. `owner=me`, `name=`, `unfinished=true`. Never
  returns passwords, hashes, commands or file names.
- **`GET /results/feed`**, for a data pipeline such as Apache NiFi: every found password
  once, in the order they were found, a page at a time from a cursor. Each read is
  audited as `results.export`. See `docs/guides/integrations.md`.
- Jobs return `owner`, `started_at` and `finished_at`, and finished jobs `owner`. The
  3.0 interface shows who started a job and can list only yours.
- **A preview of the 3.0 interface**, at `/next/` when `[web].next_ui = true` (off by
  default; the dashboard at `/` is unchanged). It is a redesign, not a skin: jobs
  grouped by what needs attention, a three-step way to start one, every v2.7 job
  action, results with search and export, machines with their GPUs and pools, and
  directory groups with their role, pools and share in one place. Each role sees only
  what it can use. It follows `GET /events` and works from the keyboard and on narrow
  screens, in light or dark.
- With `next_ui` on, the API is also served under `/api` on the dashboard's address, so
  the new interface needs no CORS and no second certificate. `/metrics` and the agent
  endpoints stay on the API port.
- `GET /auth/me` returns `capabilities`, what the user's roles allow; `GET /agents`
  returns `connected`; lineage entries return `mask`.
- `clear_ca_bundle` on `PUT /admin/directory/config` removes the stored CA bundle.
- **Every hashcat hash type in the submit form.** The list of 16 types plus
  "Other" is now a search box over all 473 types of hashcat 6.2.6, by name or
  number. A number that isn't listed still works. `GET /hash-types` returns the
  list.
- **Hash type detection for 417 types**, up from about a dozen patterns. It uses
  the format rules of hashcat's own modules and checks up to 50 lines. If one type
  stands out it is selected; if several fit, they are offered, likeliest first. A
  file that mixes types is reported with the line where it changes.
  `POST /hash-types/detect` does the same for API clients (needs `Ingest`; stores
  nothing). No agent is involved. `tools/hash-types/generate.py` rebuilds the
  tables for a newer hashcat.
- **The hash type of every job.** The Jobs panel (Active and Completed) has a
  **Type** column, and the job panel shows the name with its number, e.g.
  `NTLM (-m 1000)`. Names are hashcat's own (6.2.6); a mode without one shows its
  number. `GET /jobs`, `GET /jobs/{id}` and `GET /jobs/history` return
  `hash_type` and `hash_type_name`; `fj job ls` and the TUI's job panel show it
  too.
- **Add or remove rules when running a job again.** **Run again** lists the rule
  files the new job will use, in order, under **Same again** and under
  **Different attack or inputs**, whenever the new job is a wordlist attack
  (`-a 0`, the only one that takes rule files). `POST /jobs/{id}/rerun` takes
  `rule_file_ids`: omitted keeps the parent's rules, an empty list removes them.
  The response has `effective_rule_file_ids`, and lineage entries have
  `rule_file_ids`.
- **Rename a job** in any state, including while it runs and after **Clear
  finished**: **rename** on the job panel, `fj job rename <id> <name>`, or `name`
  in `PATCH /jobs/{id}`. Needs `SubmitJobs`; audited as `job.rename` with the old
  and new name.
- A re-run preview warns when a rule file the job used has since been deleted.
  The new job would run without it, which used to happen silently.

### Changed
- The submit form no longer starts on MD5: a job needs a hash type that was
  detected or chosen (a full command's `-m` counts).
- `PATCH /jobs/{id}`: `priority` is now optional; send `name`, `priority` or both.
- The job panel's header wraps, so a long job name no longer pushes its buttons
  out of view.

### Fixed
- **Found passwords that were never recorded.** hashcat often prints a hash differently
  from the imported line, and flamejob dropped those without a word. Now matched: hashes
  imported in upper case, NTLM lines in pwdump form, and Wi-Fi (22000) hashes on hashcat
  before 8.0. A crack that still matches nothing is logged and counted in
  `flamejob_unmatched_cracks_total`.
- **Hashes cracked in an earlier job stayed "not found" in a new hashlist**, because
  hashcat skips what is in the agent's potfile without reporting it. Passwords known from
  other hashlists of the same type are now filled in when a hashlist is imported or a job
  starts, and an agent reports the ones it already knows on its first chunk of a job.
- Passwords that end in a space lost it.
- Pausing, resuming or cancelling a job clears a pending **preempt → requeue**. Before,
  the scheduler could start a job again after someone paused it by hand.
- **Saving the directory settings no longer deletes the stored CA bundle.** The
  dashboard has no field for it and sent it empty, so any save from the dashboard
  removed a bundle set through the API, and LDAPS to a domain controller with a
  private CA stopped working. An omitted or blank `ca_bundle_pem` now keeps it, like
  the bind password. If you saved the directory settings in the dashboard, check
  `has_ca_bundle` in `GET /admin/directory/config`.
- **A job's progress and time left are now for the whole job.** They were worked out
  from the chunks handed out so far, so a job could show 100% with most of the search
  still to do, and "soon" as its time left. The same figure guards **preempt →
  requeue**, which could refuse a job that had barely started as "near completion".
  Jobs already running during the upgrade keep the old figure until they start again.
- AES Kerberos tickets (`$krb5tgs$17$`, `$18$`) were detected as 13100, the RC4
  type. They are now 19600 and 19700.
- **Running a full-custom job again with changes ran the original command.** A new
  attack, wordlist, mask or length was ignored, though the preview showed it. The
  new job is now a structured one with the change applied and the original's other
  inputs and flags kept.
- **Longer passwords repeated lengths already searched** when the original job
  used `--increment`: its increment flags were carried over.
- Changing the attack no longer fails on flags the new attack can't take
  (`--increment`, custom charsets, `-j`/`-k`). They are left out, and the preview
  says which.

## [2.7.4] - 2026-12-21

**Upgrade the server and every agent together.** On 2.7.0 to 2.7.3, jobs on the
agent fleet could end `exhausted` without searching their whole keyspace, or fail
with "no reason was reported" (#85). Jobs with `-O` or `-S` were sized wrongly
(#86). See "Upgrade note" for how to find the jobs to run again.

Also: a directory login can no longer take over a local account (#82), two admins
can no longer overwrite each other's settings (#83), agents can be deleted from
the dashboard (#87), and `/docs` works without internet access (#81).
**Migration 0018.**

### Added
- **Optimistic locking on the sitewide settings and the directory config.** Both
  are single rows that several admins can have open at once; a save used to
  replace the whole row, so the last one to save discarded a colleague's change
  without either of them knowing. Each row now has a `version` that goes up by
  one on every change. `GET /admin/site-settings` and
  `GET /admin/directory/config` return it, with `updated_by` (the username of
  whoever changed the row last). Send it back as `version` in the `PUT` body:
  if the row changed in between, the save is refused with **409** and nothing
  is written. The 409 `detail` names who changed the settings and when.
- **`POST /admin/directory/enable?version=N`** refuses (409) to enable a config
  that changed after the caller loaded it, so directory sign-in is never
  switched on for settings the caller has not seen. `POST
  /admin/directory/disable` is never refused.
- **Dashboard:** the sitewide-settings and directory panels send the version
  they were filled from. A refused save or enable shows "Not saved — alice
  changed the directory settings at 14:02 while you had this open" with a
  **Reload** button; the form is left as typed until you reload. The status
  line of both panels now also says who made the last change.
- **Dashboard: deleting an agent asks first, with the details.** The dialog shows
  the entry's status, when it was last seen (or that it never connected), when it
  enrolled and its ID, warns if another entry has the same name, and lists what
  goes with it: pools (and any left empty), unfinished jobs pinned to it, and its
  GPUs in the Devices panel.
- Refused directory saves and enables are audited (`directory.config.update` /
  `directory.enable`, outcome `conflict`).

### Changed
- A save of either settings row is now atomic against the row it was checked
  on, with or without a `version`: if another save lands while the request is
  being handled, the request gets 409 instead of writing back a certificate,
  key or bind password that is no longer the stored one.
- Enabling the directory now applies only to the config that was validated in
  the same request (it used to validate, then enable whatever was stored by
  then).
- **The agent Delete button works.** It did nothing when clicked, for any agent:
  the quotes around the agent's name broke the button's script.
  `DELETE /agents/{id}` was not affected.
- **Deleting an agent from before 2.4.0 also removes its GPUs.** Devices last
  reported before migration 0013 were not linked to their agent and stayed in the
  Devices panel. They are now matched by name, unless an agent that is still
  enrolled could own them.

### Compatibility
- `version` is optional. A `PUT` or enable without it is applied as before (the
  last save wins), so existing scripts and API clients keep working; they can
  only get a 409 if another save lands during their own request.
- Group quotas, the SID→role map, pool grants and pools are unchanged: they are
  per-entry adds and removes, not a shared form.

### Security
- **A directory login can no longer take over a local account.** Directory
  sign-in used to find its account by the typed login name and overwrite any
  row that had it (`ON CONFLICT (username) DO UPDATE`). An AD user whose
  sAMAccountName, UPN or mail matched a local username — including the
  break-glass superadmin — turned that account into a directory account,
  re-enabled it if it was disabled, and replaced its roles with the AD-mapped
  ones, while the local password kept working. A directory login now finds its
  account by objectSid. A login name that belongs to a local account, or to a
  different directory account, is refused with 403 and audited
  (`directory.login` / `denied`, with the reason and the existing user id).
- **Disabled directory accounts stay disabled.** Directory sign-in no longer
  clears `users.disabled`; a disabled account gets 403.
- **An agent's name can no longer add script to the dashboard.** The same quoting
  fault let whoever enrolled an agent (which needs a claim token) pick a name that
  ran script in the browser of an admin viewing the Agents panel.

### Fixed
- **A job is no longer marked `exhausted` while keyspace is left to search.**
  Since 2.7.0 a job's keyspace is handed out chunk by chunk, but a job was still
  finished as soon as none of its chunks was pending or running. It could end
  after one chunk, or without running at all when several jobs were queued, with
  no error. Now the whole keyspace must have been handed out first. A job found
  running after a server restart with no open chunk is sized and run again
  instead of being called `exhausted`.
- **A failing chunk can no longer end its job as `exhausted`.** The chunk was
  briefly stored as `failed` before its retry was queued; a scheduler pass in
  between saw nothing left to do.
- **A long chunk is no longer killed because another agent is idle.** After a
  chunk had run 60 seconds, an idle agent was given its tail (speculative
  re-slice), one of the two was cancelled at once, and the cancel counted as a
  failure. After three the job ended in `error` with "no reason was reported".
  Re-slicing is now off by default (new setting `[scheduler].reslice_enabled`)
  until the cancel is handled properly.
- The same directory user signing in under another of their names (UPN instead
  of sAMAccountName, or different letter case) used to fail with a 500 on the
  `external_sid` unique constraint. It now signs in to the account created at
  their first login, and the token carries that account's stored name.
- **Jobs with custom arguments are now sized with those arguments.** The keyspace
  was measured without them, but `-O`, `-S`, `-t` and custom charsets change it,
  and so do rules under `-S`. With `-O` (many masks, and `-a 7`) or `-S` the job
  searched only the first part of its keyspace and ended `exhausted` with no
  error: about 1% for an 8-character NTLM `?a` mask with `-O`. A mask using `?1`
  to `?4` with its charset in the custom arguments could not be sized at all.
  `-O` with a wordlist (`-a 0`) was not affected.
- `--increment`, which hashcat cannot split into chunks, is now refused when the
  job is sized instead of after three failed runs.
- **The agent Delete button works.** It did nothing when clicked, for any agent:
  the quotes around the agent's name broke the button's script.
  `DELETE /agents/{id}` was not affected.
- **Deleting an agent from before 2.4.0 also removes its GPUs.** Devices last
  reported before migration 0013 were not linked to their agent and stayed in the
  Devices panel. They are now matched by name, unless an agent that is still
  enrolled could own them.

### Upgrade note
- Fleet jobs that ended `exhausted` on 2.7.0 to 2.7.3 may not have been searched
  in full. The server log line "job admitted (reservoir)" has each job's
  `keyspace`; compare it with how far the job got:
  `SELECT j.id, j.name, max(t.keyspace_offset + t.keyspace_len) FILTER (WHERE t.state = 'done') FROM jobs j LEFT JOIN tasks t ON t.job_id = j.id WHERE j.state = 'exhausted' GROUP BY j.id;`
  "Clear finished" deletes these chunk records, so check first.
- A job whose pool has no connected agent now waits in `running` and holds one of
  the `max_concurrent_jobs` places, where it used to end `exhausted` unsearched.
- Accounts already taken over keep their state. To find them:
  `SELECT username FROM users WHERE source = 'directory' AND password_hash IS NOT NULL;`
  A row listed there was local before a directory login took it over; review
  its roles, and its password hash if the local password should no longer work.
- **Upgrade every agent with the server.** Agents measure the keyspace, and those
  up to 2.7.3 still leave custom arguments out. The server refuses their answer
  for such jobs, which then end in `error` and ask for an agent upgrade. Jobs
  without custom arguments keep working with older agents.
- Run jobs that used `-S`, and brute-force, mask and `-a 7` jobs that used `-O`,
  again if they ended `exhausted` on an earlier release: they may not have been
  searched in full.

## [2.7.3] - 2026-12-14

Shows why a job failed, and what to try (#79). Errored jobs used to say only
"chunk failed after retries"; they now carry hashcat's exit code and output, and
the dashboard explains the likely cause. **Migration 0017.**

### Added
- **Error diagnosis on the dashboard.** A job in the `error` state shows its state
  as a link (in the Active and Completed tabs and in the job panel). It opens a
  popup with what happened (the recorded error), the likely cause with
  suggested fixes, and each failed chunk with the agent that ran it, its number of
  tries and its last error. "Copy details" copies it all for a ticket; "Run this
  job again" opens the re-run flow for jobs still in the queue.
- **`GET /jobs/{id}/diagnosis`** (`ViewJobs`): the job's error, its failed chunks
  and a list of likely causes (`code`, `title`, `cause`, `fixes`). Works for
  archived jobs too, with the job-level error only.
- **`flamejob_core::diagnose`**: a pure, tested classifier from error text to
  causes and fixes (hash format, no GPU backend, out of memory, temperature,
  kernel build, self-test, `--skip/--limit` with `--increment` or mask files, bad
  arguments, hashcat not found, file download, disk, permissions, missing inputs,
  job sizing, aborted, killed), with a fallback for unknown and pre-2.7.3 errors.

### Fixed
- **A failed chunk now records why it failed.** The runner discarded hashcat's
  stderr and exit code, so every chunk failure became the bare job error "chunk
  failed after retries". The runner now keeps the exit code and the last 25 lines
  hashcat printed; agents send it with `TaskDone` (new optional `error` field) and
  with keyspace replies (new optional `error` on `Keyspace`), and the server stores
  it on the chunk (`tasks.last_error`, `last_error_agent`, `failures`). The job
  error now reads "chunk failed after retries (N attempts); last error: …".
  An agent disconnect, a chunk that could not start and a failed keyspace probe
  also say so.
- **A hashcat run that exits 0 (cracked) or 1 (exhausted) counts as done** even if
  hashcat printed no final status line; previously such a chunk was treated as
  failed and retried.
- Hash material that hashcat quotes in parse errors (`… on line N (HASH): …`) is
  redacted before an error is stored or shown.
- A job archived by "Clear finished" before this release has no stored error; its
  diagnosis now shows the "cause not recorded" guidance instead of nothing.

### Upgrade notes
- Upgrade the agents as well as the server: only v2.7.3 agents send the reason a
  chunk failed. Older agents keep working; their failures show without detail.
- Jobs that failed before the upgrade keep the bare error and show "the cause was
  not recorded". Run them again to see the cause.
- Protocol changes are additive and optional: old agents still work with a new
  server, and new agents with an old server.
- "Clear finished" now copies a job's error into `job_history`.

## [2.7.2] - 2026-12-13

Puts the v2.7 job features on the dashboard and fills the API gaps they needed
(#75), closes a privilege escalation in user creation (#74), and fixes a
scheduler regression that could mark a job exhausted without running it (#76).
No migration.

### Added
- **Dashboard screens for the v2.7 job features**, which until now were API-only.
  On a selected job: **run again** (same again, longer passwords, or a different
  attack or inputs, with a preview before anything is created), **history** (the
  jobs it came from and the jobs re-run from it), and, for roles that manage
  scheduling, **speed up** on a running job (use more of our own machines and/or
  rent cloud machines with a machine cap and a spend cap). Operators do not see
  speed up.
- **All five attack types in the structured submit form**: two wordlists joined
  (`-a 1`), wordlist then mask (`-a 6`) and mask then wordlist (`-a 7`) join
  wordlist and mask. Previously these needed the full custom command.
- **Hashlist sensitivity can be set and read.** `HashlistView.sensitive`,
  an optional `sensitive` on `POST /hashlists`, and
  `PUT /hashlists/{id}/sensitive`. Anyone who can ingest (superadmin, admin,
  operator; not viewer) may set or clear it at any time, including while a job is
  running; every change is audited (`hashlist.sensitive`, old → new). The submit
  form has a checkbox and a selected job shows a toggle.
- **Lineage lists a job's children.** `GET /jobs/{id}/lineage` now also returns
  `children`: the jobs re-run or extended directly from it.
- **A re-run can name a first wordlist** (`RerunRequest.wordlist_file_id`), so a
  mask job can be re-run as a wordlist, combinator or hybrid attack.

### Changed
- **A sensitive hashlist now stays off cloud machines everywhere, not only on a
  burst request.** Its jobs' chunks are not dispatched to agents in a
  cloud-backed pool (or correlated to a launched cloud instance), and the
  autoscaler no longer counts their demand when sizing a cloud pool. Re-checked at
  every dispatch, so marking a hashlist sensitive mid-job stops further chunks
  going to cloud agents; chunks already running there finish. No effect when no
  cloud pool is configured.
- **Structured and semi-custom submits are checked for the inputs the attack
  needs**, and refused with `400` naming what is missing, instead of being
  accepted and failing later in the scheduler. Rule files are accepted only with
  `-a 0`.
- When a re-run changes the attack, inputs the new attack does not use are
  dropped from the clone's stored config.

### Fixed
- **A fleet job could be marked exhausted within seconds without searching
  anything.** Under the reservoir model a job's keyspace is its whole work list,
  and an *unknown* keyspace was reported as `0`: when no agent had a free slot to
  size the job, when the probe went unanswered for 20 s, or when the agent's own
  probe failed. The job was admitted with nothing to dispatch and finalized as
  `exhausted`. With the default `max_concurrent_jobs = 8` this was reachable by
  submitting a job while the fleet was fully busy. Now a queued job is not
  claimed until an agent has a free slot; an unanswered or zero probe puts the
  job back in the queue and, after three such failures, marks it `error` with the
  reason, never `exhausted`. Jobs already mis-marked are not changed; they can
  be found as `exhausted` jobs with no chunk rows. A regression from v2.7.0.
  (#76)
- **Re-running as mask-then-wordlist (`-a 7`) asked for the wrong inputs.** The
  check required a second wordlist and did not require a mask; `-a 7` takes the
  first wordlist and a mask. A re-run to `-a 3` with no mask is now refused too.

### Security
- **An admin can no longer create a superadmin.** `POST /admin/users` checked
  only `ManageUsers`, so an admin could create an account with the superadmin
  role and so obtain every capability admins are denied (submit jobs, view
  plaintext, manage the directory). The server now refuses any request that
  grants superadmin unless the caller is a superadmin (`403`), before anything is
  written, and records the refused attempt in `audit_events`
  (`user.create` / `denied`). The dashboard's create-user form no longer offers
  the superadmin role to non-superadmins. Existing accounts are not changed.

## [2.7.1] - 2026-12-09

### Fixed
- **Dashboard Save works cross-origin again: `PUT` added to the API CORS policy.**
  The CORS `allow_methods` list omitted `PUT`, so the browser's preflight blocked
  every cross-origin `PUT` and the dashboard surfaced a bare "failed to fetch".
  This broke directory config Save (`PUT /admin/directory/config`), directory
  quotas (`PUT /admin/directory/quotas`), and Sitewide settings Save
  (`PUT /admin/site-settings`) — while `GET`/`POST` operations (including
  directory Enable/Disable/Test) kept working, so only "Save" failed. Added
  `Method::PUT` to the allowlist. (#72)

## [2.7.0] - 2026-12-07

Release cut packaging three feature phases already merged to `main`: Phase 1
re-run/extend (#67), Phase 2 reservoir fan-out (#68) and Phase 3 scale/burst
(#69). This tag carries no code of its own beyond the version bump.

### Added
- **Re-run and extend a finished job (`POST /jobs/{id}/rerun`).** Clones a job
  with overrides into a fresh job rather than mutating the original, and records
  the ancestry: a new `jobs.parent_job_id` links each clone to the job it was
  derived from. `GET /jobs/{id}/lineage` walks that chain so a job's full re-run
  history can be surfaced. (#67)
- **Fleet-wide fan-out at job start.** Dispatch now fills every eligible agent
  through a reservoir model and an event-driven `fill_fleet` pass instead of
  feeding one agent at a time. A speculative tail re-slice re-dispatches the
  straggling chunks of a nearly-finished job to idle agents so the last chunk no
  longer gates completion. (#68)
- **Mid-flight scaling and elastic cloud burst (`POST /jobs/{id}/scale`).** Widen
  a running job across more local agents, or burst on demand onto cloud GPU
  instances. Cloud instances are tracked durably in a new `cloud_instances`
  table with instance↔agent correlation; a per-job burst spend cap bounds cost;
  and the `hashlists.sensitive` gate keeps flagged hashlists from ever bursting
  off-prem. (#69)
- **`config.fanout` dispatch mode (`spread` | `single`).** Selects whether a job
  spreads across the eligible fleet (default) or pins to a single agent. (#68)

### Changed
- **Default job dispatch now spreads across the whole eligible fleet.** Jobs
  previously under-subscribed the fleet, leaving eligible agents idle; dispatch
  now fans out by default. Set `config.fanout = single` to opt back in to the
  pre-v2.7.0 one-chunk-at-a-time behaviour. This is the only default-behaviour
  change in the release. (#68)

### Fixed
- **`MIN_RUN_SECS` scheduler guard now measures real run time.** The guard
  compared against `tasks.updated_at`, which every telemetry frame bumped, so the
  minimum-runtime check was effectively dead. It now measures a new
  `tasks.started_at`, stamped once on the → `running` transition. (#68)

### Database
- New migrations `0014_job_lineage` (`jobs.parent_job_id` + lineage index),
  `0015_speculative_chunks` (speculative tail chunks and `tasks.started_at`) and
  `0016_cloud_instances` (durable cloud-burst instance tracking and the
  `hashlists.sensitive` gate).

## [2.6.0] - 2026-12-06

### Added
- **Agent control-plane TLS (`wss://` + `https://`).** `fj-agent` can now connect
  to a TLS control plane. An `https://` `--server`/`FJ_AGENT_SERVER` makes the
  task-stream WebSocket use `wss://` and the enroll/file-download calls use
  `https://`. Trust is the host's native root store plus an optional
  `--ca-bundle` (`FJ_AGENT_CA_BUNDLE`) PEM for a private/Enterprise CA; a
  `--insecure-tls` (`FJ_AGENT_INSECURE_TLS`) escape hatch skips verification for
  lab use (logged loudly). rustls is pinned to the `ring` provider to match the
  server (OpenSSL-free), and one `ClientConfig` is shared by the WebSocket
  connector and the reqwest clients. Closes the FJ-018 gap where the agent could
  only speak plain `ws://`/`http://` and trusted public (webpki) roots only.

### Fixed
- **Dashboard work regions no longer collapse.** The Jobs/Detail and
  Submit/Devices regions grew from a zero basis, so for a superadmin at 1080p the
  full-width Ingest/Agents/Admin panels took the whole viewport and squeezed them
  to nothing. Both regions now carry a min-height and Ingest/Cloud are capped at
  30vh like Agents/Admin, so `<main>` scrolls instead. Also resolves undefined
  `--line`/`--fg`/`--acc` tokens in the custom-args panel and the Directory modal
  dividers.

### Changed
- **Dashboard accessibility & polish pass (all six themes).** Dim, status and
  field-edge colours raised to WCAG 4.5:1 / 3:1; added a `:focus-visible` ring,
  `:active` and disabled states, 32px header buttons, a reduced-motion fallback,
  a minimum 11px text size and normal-case labels; progress fills no longer
  animate width; colour literals consolidated into theme tokens; a page meta
  description added. Themes and wiring are otherwise unchanged.

## [2.5.2] - 2026-12-03

### Fixed
- **AD/LDAP directory connections now honor `ca_bundle_pem` and
  `verify_hostname`.** The directory client handed `ldap3` default connection
  settings, so its rustls stack trusted only the host's native root store and
  silently ignored both settings. Connecting to a domain controller that
  presents an internal Enterprise-CA certificate, or addressing it by IP or
  short name, failed at the TLS handshake — and because enabling directory auth
  is gated on a passing connection test, that blocked the feature entirely. The
  client now builds its own rustls `ClientConfig`: trust anchors are the native
  roots plus any certificates parsed from `ca_bundle_pem`; `verify_hostname =
  false` verifies the chain but tolerates a hostname mismatch;
  `allow_insecure_tls` is unchanged. Pinned to the `ring` crypto provider (no
  OpenSSL/native-tls, matching the project's TLS posture). The connection test
  also no longer mislabels a non-credential service-bind failure as "invalid
  credentials". No migration; no API/schema change. (#63)

## [2.5.1] - 2026-12-02

### Added
- **Combinator and hybrid attacks in full-custom mode.** The full-custom command
  field now accepts `-a 1` (combinator: two wordlists), `-a 6` (hybrid
  wordlist + mask), and `-a 7` (hybrid mask + wordlist), alongside `-a 0` and
  `-a 3`. The typed command's two positionals are parsed, resolved against the
  ingested files, and ordered for the attack. `JobConfig` gains
  `wordlist_file_id2` (the combinator right-hand dictionary; serde-default, no
  migration). Positional ordering lives in one shared helper
  (`order_positionals`) used by both the control plane and the remote agent, so
  they can't diverge. `-r` rule files stay wordlist-only (`-a 0`); combinator
  rule-left/right (`-j`/`-k`) now validate since `-a 1` is reachable. The submit
  form's derived summary shows the second wordlist.

## [2.5.0] - 2026-12-02

A security-hardening and feature release: it closes the FJ-004 hashcat argument
injection on the job-submit path and, on the same validator, adds the "custom
cracking method" submit option in two modes.

The "custom cracking method" submit option: compose a job's hashcat arguments
beyond the dropdowns, two ways. **Semi-custom** keeps the structured dropdowns
authoritative and lets you add vetted tuning flags; **full-custom** lets you type
the whole hashcat command, which the server parses and resolves back to the
structured job (attack mode, ingested wordlist/rule files, mask). One shared,
allowlist-first `hcargs` validator is the authoritative submit-time check and
also backs a live-validation endpoint for the dashboard. See
`claude/custom-cracking-args-design.md`.

### Added
- **Custom-args in the dashboard submit panel.** A three-way **Structured /
  Semi-custom / Full custom** selector. Semi-custom adds a monospace tuning-flags
  field; full-custom adds a command field with read-only derived values
  (attack mode, resolved resources, mask). Both validate live (debounced) against
  the endpoint with per-token error chips and an effective-command preview, and
  disable submit while anything is invalid. Editing a custom field lifts the
  submit panel into focus (expand-in-place), dimming the rest of the dashboard.
- **Full-custom command mode.** The typed command is re-parsed authoritatively on
  the server: `-a` sets the attack mode (`-a 0`/`-a 3` supported), a typed `-m` is
  checked against the selected hashlist's hash type, and positional/`-r` resource
  **names are resolved to ingested file ids** by kind. Names aren't unique, so an
  ambiguous name is rejected — disambiguate with `@wordlist:<id>` / `@rule:<id>`.
  Downstream job execution is unchanged: resolution populates the existing
  `JobConfig` fields.
- **`POST /jobs/args/validate`** (gated on `SubmitJobs`, no side effects):
  live-validates a custom hashcat argument string and returns per-token
  diagnostics plus a preview of the effective command. In full-custom mode it also
  resolves resources and returns the derived config for the UI's read-only
  dropdowns. Backed by the pure `hcargs` validator (option catalogue + shell-free
  tokenizer + full-command parser + value/type and attack-mode cross-checks),
  unit-tested including abuse cases.
- **`JobConfig.arg_mode` + `custom_raw`** (back-compat, no migration — they ride in
  the config JSON and default to `structured`): provenance for how a job's config
  was composed, and the command as typed, for audit and re-editing.

### Security
- **FJ-004 — argument injection into hashcat via `JobConfig.extra_args`.** The
  free-form `extra_args` channel is now validated on **every** job submission
  (UI or raw API) by the shared `hcargs` allowlist before it is stored, closing
  the gap where a `SubmitJobs` client could override flamejob-managed flags
  (`--session`, `--outfile`, `--skip`/`--limit`) — breaking status parsing,
  result collection, or keyspace handoff — or point hashcat at arbitrary agent
  files (`--outfile=…`, `--debug-file=…`, `--markov-hcstat2=…`). Unknown,
  managed, host-reaching, informational, and resource options, and bare
  positionals, are all rejected with a clear per-token reason.

## [2.4.0] - 2026-11-30

Cloud GPU bursting. flamejob can now grow and shrink its fleet on public-cloud
GPUs automatically. A flamejob agent is already an ideal burst worker — ephemeral,
outbound-dialing over WebSocket, identified by its client-cert fingerprint, needing
no inbound ports — so a GPU instance that boots the agent image and enrolls its cert
simply becomes another agent. A provider-agnostic autoscaler sizes a pool to its
queue demand, launching instances when work is waiting and releasing them when it
drains, and spot/preemptible reclaim is survived by the existing keyspace handoff —
so the cheapest interruptible GPUs are safe for long cracks. Off by default; enable
it per pool under `[cloud]`. This release also adds **agent lifecycle management** —
retiring an enrolled agent that has been replaced or is no longer in use.

### Added
- **Cloud burst autoscaler** (`[cloud]` config, off by default). Each
  `[[cloud.pools]]` ties a flamejob agent pool to a cloud provider account and GPU
  type, with a warm floor (`min`) and a cost ceiling (`max`). A background loop sizes
  owned instances to the pool's unmet demand — pending chunks the pool is eligible to
  run, over its live free GPU slots — launching instances (which boot the agent image
  and dial back in) to cover a shortfall and releasing idle ones back toward `min`.
  Guard rails: a per-pool **cooldown** between scaling actions and a per-instance
  **minimum lifetime** before termination, so a spin-up is never paid only to be
  killed. Every scale action is written to the audit log.
- **Provider drivers** behind a common `CloudDriver` trait: **RunPod** (cheapest
  on-demand consumer GPUs — RTX 4090/5090/A6000) and **Nebius** (cheapest
  preemptible datacenter GPUs). Adding a provider is a new driver `impl`, not a
  scheduler change. A per-pool `options` map carries provider-specific placement
  (Nebius: `project_id` / `subnet_id` / `platform`).
- **Cloud status in the dashboard.** A new **`ManageCloud`** capability (superadmin +
  admin) gates `GET /cloud/status` and a "Cloud burst autoscaler" panel that shows,
  per pool, owned (min–max), running, demand (needed vs free), and the last scale
  action with its time — polled live on the dashboard's refresh tick, and themed to
  match every dashboard theme.
- **Delete/retire an agent.** `DELETE /agents/{id}` (`ManageAgents`, audited) removes
  an enrolled agent that is no longer in use — a replaced or superseded hashcat box —
  from the available-agents list, surfaced as a **Delete** button on offline rows in
  the Agents panel. An online agent is refused (409) so a live session is never cut;
  foreign keys clear the agent's pool memberships and null out any job pins.
- **Retired agents leave the fleet view too.** `current_devices` now carries the
  reporting agent (migration 0013, `ON DELETE CASCADE`), so deleting an agent also
  drops its GPUs from the current-device snapshot / fleet grid — not just the agents
  list. The server's own local GPUs are unaffected; device history (`metric_samples`)
  is retained.

### Changed
- `AppState` carries a cloud-status snapshot the autoscaler refreshes each tick (the
  source for `GET /cloud/status`), and the agent hub exposes per-agent free GPU slots
  so the autoscaler can size a pool's live spare capacity.

## [2.3.0] - 2026-11-25

One-command fan-control X server. Active NVIDIA fan control needs a classic Xorg
with `Coolbits` and — on GeForce cards — a per-GPU **virtual display**, which
until now every operator stood up by hand (write `xorg.conf`, run a dedicated
Xorg service with an agent-readable auth cookie, wire `DISPLAY`/`XAUTHORITY` and
a `nvidia-settings` sudoers rule). That whole headless recipe is now a single
command.

### Added
- **`fj-agent setup-xorg`** (Linux): provisions the dedicated fan-control Xorg
  end to end. It detects the NVIDIA GPUs and their PCI bus ids, generates
  `/etc/X11/xorg-flamejob.conf` with `Coolbits` and a forced virtual head per GPU
  (`ConnectedMonitor` + explicit `Modes`, which GeForce requires to permit fan
  control), installs and starts a `flamejob-xorg.service` that runs Xorg with a
  fresh MIT-MAGIC-COOKIE auth file group-readable by the agent, drops
  `DISPLAY`/`XAUTHORITY` (and, by default, `FJ_AGENT_FAN_CONTROL=true` +
  `FJ_AGENT_FAN_HELPER=sudo -n`) into a `flamejob-agent.service.d` override,
  installs a scoped `nvidia-settings` sudoers rule, then reloads and restarts the
  agent. Auto-picks a free display (`--display` to override), is idempotent,
  refuses to clobber a hand-written `xorg.conf` without `--force`, and `--dry-run`
  previews every file and command. `--no-fan-helper` (run the agent as root
  instead) and `--no-enable-fan-control` opt out of those pieces. The equivalent
  manual recipe remains documented in the admin guide.

## [2.2.0] - 2026-11-24

Per-theme dashboard **structure**. v2.1 made the three design themes a recolor;
v2.2 gives each one the layout behaviour its design calls for, while the classic
Dark, Light, and OLED themes keep the plain dashboard exactly as before. All new
behaviour is gated on `html[data-theme=…]` (CSS) and a `curTheme()` check (JS),
so switching themes rearranges structure live with no reload.

### Added
- **Mission Control — exception strip.** A six-tile KPI header (running, queued,
  fleet + hottest device, total hashrate, cracked, agents online) with the fleet
  tile bordered amber/red past 75°/85°C, above a derived alarm list that promotes
  over-temp devices, exhausted jobs, offline agents, and queue depth, sorted by
  priority. Nominal state shows a single "all nominal" line.
- **Tufte Dense — sparklines & small multiples.** Client-side history ring
  buffers (48 samples, filled from the 3 s poll) drive word-sized sparklines in
  each job's progress cell and each device's temp/util cells, plus a
  small-multiples fleet strip (large current temperature + trend per GPU) above
  the device table. Denser row padding throughout.
- **Workbench — tiling & command palette.** Two-pane regions gain a draggable
  gutter (widths persisted to `localStorage`); double-clicking a panel head zooms
  it solo and back. A ⌘K / Ctrl-K command palette (available in every theme)
  offers fuzzy nav, refresh, group-by-host toggle, theme switches, and jump-to-job
  with arrow/enter navigation.

### Changed
- `applyTheme()` now re-runs the structural renderers on every theme switch, so
  Mission/Tufte/Workbench structure appears and disappears without a reload.

## [2.1.0] - 2026-11-24

Selectable dashboard themes. The dashboard now ships three design themes —
**Mission Control** (the new default), **Tufte Dense**, and **Workbench** —
alongside the existing Dark, Light, and OLED looks. Each theme is a set of CSS
variable overrides on `html[data-theme=…]` over the same layout, keeping the
muted-neutral base with the warm flame accent reserved for action and heat
(Mission Control is calm cool-grey; Tufte Dense is neutral near-black with
hairline borders and brighter ink; Workbench is purple-tinted with a
pinstripe-cyan focus ring). The header "theme" button now opens a grouped
picker (Design / Classic) instead of only cycling; the choice persists per
browser in `localStorage.fj_theme`. The server default theme (`WebCfg.theme`)
is now `mission`; unknown values fall back to `mission` client-side.

## [2.0.0] - 2026-11-23

First v2.x release: multi-tenant scheduling. Flamejob can now authenticate users
against Active Directory / LDAP, scope agents to directory groups via pools,
share the fleet fairly across groups, and let an operator preempt and re-route
in-flight work — the "management decree" capability, built natively (no Slurm
dependency).

### Added
- **Active Directory / LDAP(S) authentication with SID-based role mapping.**
  Search-then-bind against AD/LDAP over plaintext, StartTLS, or LDAPS; group
  membership resolved via `tokenGroups` (nested + primary group), and authorization
  keyed on the immutable `objectSid`. A runtime-editable connection config
  (`directory_config`) with a **save → test → enable** flow, and a
  `directory_role_map` that maps directory group SIDs to flamejob roles. Login is a
  provider chain: **local/break-glass users are always tried first**, then the
  directory. New `ViewDirectoryConfig` capability (admin + superadmin may view and
  test; writing/enabling stays on `ManageDirectory`, superadmin only).
- **Agent pools with directory-group access control.** Agents can be grouped into
  pools, and directory groups granted access to specific pools. A job runs only on
  agents in the pools its owner's groups are granted — eligibility is derived on the
  server from verified, cached group SIDs. Back-compatible: with no pools, or for
  local users, scheduling is unrestricted as before.
- **Weighted fair-share scheduling with per-group quotas.** The scheduler fills free
  GPU slots by weighted max-min fair-share across the owning directory groups
  (per-group `weight`, `floor_slots`, `ceil_slots`), instead of plain per-job
  round-robin. A per-group `max_submit_jobs` applies submit backpressure (HTTP 429).
  A single ungrouped tenant keeps the prior behavior.
- **Preemption, priority override, and keyspace handoff.** A new `ManageScheduling`
  capability (admin + superadmin) can override a job's effective priority
  (`COALESCE(priority_override, priority)` across admission, fair-share, and queue
  order) and preempt a running job — either requeued or cancelled. Requeue stops the
  in-flight chunk cleanly (no GPU-resident suspend), splits it at its last durable
  keyspace offset, and re-dispatches the remainder — optionally to a different
  (slower) pool — via hashcat `--skip`/`--limit`, without re-planning the job.

### Security
- Directory bind password is stored AES-GCM encrypted and is never returned to the
  browser.
- A misconfigured or unreachable directory can never lock out the local superadmin;
  local/break-glass authentication always takes precedence.
- Pool and group eligibility is always server-derived from verified cached group
  SIDs, never from a client-supplied field.
- Every priority-override and preemption action is written to the audit log.

### Database
- New migrations `0009_directory`, `0010_agent_pools`, `0011_group_quota`,
  `0012_preemption`. (`0008_agent_os` shipped in 1.7.0.)

## [1.7.0] - 2026-11-23

Bulk ingest of wordlists and rules from the dashboard, and OS-aware agent status
icons.

### Added
- **Bulk wordlist & rule ingest in the dashboard.** A new **Ingest wordlists &
  rules** panel (below *Submit a job*) lets you queue many files per category and
  upload them in a single pass, with a per-file progress bar and done/failed
  status. Each file still streams to the server one request at a time (the
  `POST /files` contract is unchanged), so multi-gigabyte wordlists never sit in
  memory. Uploaded files appear immediately in the *Submit a job* wordlist/rule
  pickers. Visible to **superadmin, admin, and operator** (the `Ingest`
  capability).
- **Per-upload capacity gauge.** The ingest panel shows a horizontal gauge of the
  remaining capacity of the `/files` route's per-request limit (its
  `DefaultBodyLimit`, 8 GiB). Because each file uploads in its own request, the
  gauge plots the largest queued file against the ceiling and reports the
  headroom, colour-shifting amber past 75% and red at/over the limit. A file at or
  over the limit is flagged **too big** the moment it's queued and skipped on
  upload (it would 413). The limit is surfaced to the dashboard from a single
  source of truth (`MAX_FILE_UPLOAD_BYTES`, injected as `uploadLimit`), so the
  gauge always matches the route. Purely client-side — no extra endpoint.
- **Total-storage quota + gauge.** A second ingest-pane gauge shows the
  cumulative size of all uploaded files against a new configurable quota
  (`[hashcat].files_quota_bytes`, `0` = unlimited), with the physical disk volume
  behind `data_dir/files` as a secondary context bar. When a quota is set, an
  upload that would push the stored total past it is rejected with HTTP 507
  (`insufficient_storage`); the quota bar colour-shifts amber past 75% and red at
  the cap. New `GET /files/usage` → `StorageUsageView` (files total/count, quota,
  disk total/free; `Ingest` capability). This is the cumulative-corpus cap,
  distinct from the fixed 8 GiB per-request upload limit.
- **OS-aware agent status icons.** Agents now report their operating system
  (`std::env::consts::OS`) on the WebSocket `Hello` frame. The Agents panel shows
  a Linux penguin (Tux) or a four-pane Windows glyph in place of the plain status
  dot, faded and desaturated when the host is offline. Agents that enrolled
  before this (OS not yet reported) fall back to the classic coloured dot until
  they next reconnect. New `agents.os` column (migration `0008`); `os` added to
  `AgentInfo` and the `Hello` message.

### Changed
- **Admin gains the `Ingest` capability.** So that the bulk-ingest panel works
  for admins as well as superadmins and operators, the `Admin` role now holds
  `Ingest` (on both the server capability model and the dashboard role map).
  Admins still cannot submit jobs. No other role changes.

## [1.6.0] - 2026-11-23

TLS: native HTTPS for the API and a Caddy option for automatic certificates.

### Added
- **Native HTTPS on the API listener.** `[server].tls_cert` / `[server].tls_key`
  (PEM) make `flamejobd` serve the API over rustls directly — intended for a
  pre-created certificate from an enterprise CA, with no proxy in the path. Both
  must be set together; with neither, the API stays on plain HTTP. Mirrors the
  dashboard's existing `[web]` TLS option.
- **Caddy reverse-proxy deployment.** `deploy/caddy/Caddyfile` +
  `deploy/docker-compose.caddy.yml` front `flamejobd` with
  [Caddy](https://caddyserver.com): automatic Let's Encrypt (ACME) by default,
  or a `tls <cert> <key>` enterprise certificate / internal ACME issuer. The
  `/agent/stream` WebSocket proxies through transparently.
- **Sitewide settings in the dashboard (runtime TLS).** A superadmin/admin can
  paste a certificate + private key and toggle **HTTPS on tcp/443** from a new
  **[sitewide settings]** panel (next to the username). The change applies live —
  the server binds or drops a dedicated :443 HTTPS listener without a restart —
  and the plain HTTP dashboard port (default 9443) is never affected. The private
  key is stored encrypted at rest (same AES-256-GCM cipher as cracked plaintext).
  New `site_settings` table (migration `0007`), `ManageSettings` capability
  (superadmin + admin), and `GET`/`PUT /admin/site-settings`. The HTTPS bind
  address is `[web].https_bind` (default `0.0.0.0:443`); the systemd unit grants
  `CAP_NET_BIND_SERVICE` so the privileged port binds without root.
- **TLS guide** at `docs/guides/tls.md` covering all four paths.

### Notes
- Agent authentication is unchanged and independent of transport TLS: an agent
  presents its CA-signed certificate in the WebSocket `Hello` frame and is
  matched by fingerprint, so terminating TLS at a proxy does not affect it.
- `flamejobd` deliberately does not embed an ACME client; certificate automation
  is delegated to Caddy so an expiry/challenge failure is isolated from the
  control plane.

## [1.5.0] - 2026-11-22

Dashboard: completed-jobs history, device grouping, and header cleanup.

### Added
- **"Completed" tab in the Jobs panel.** The Jobs panel now toggles between
  **Active** (the live queue, as before) and **Completed** (every finished job).
  Selecting a completed job opens its cracked hashes in the detail panel, so the
  recovered plaintext stays reachable.
- **Finished jobs are archived before they are cleared.** A new durable
  `job_history` table (migration `0006`) records each finished job when
  "Clear finished" runs. The cracked plaintext already survived a clear (it lives
  in `hashes`, cascaded from `hashlists`, not from `jobs`), but the only UI path
  to it died with the live job row — now the Completed tab keeps that path alive
  via the preserved `hashlist_id`. New `GET /jobs/history` (requires `ViewJobs`;
  the plaintext itself still requires `ViewPlaintext`).
- **Group devices by host.** Clicking the **Devices** panel heading toggles
  between the flat list (all devices) and a tabbed view with one tab per host
  (derived from the `agent-name/device` telemetry naming; local devices group
  under "this server"). Useful for hosts with several GPUs/CPUs. The choice is
  remembered per browser.

### Changed
- **The "API docs" link moved under the username menu** (top-right). Clicking the
  username now opens a small menu with "API docs ↗" and "API keys…" rather than
  jumping straight to the keys dialog, decluttering the header bar.
- **The flames behind the "flamejob" wordmark were removed.** They reduced the
  legibility of the text; the wordmark now stands on its own.

## [1.4.0] - 2026-11-22

Windows GPU worker agent.

### Added
- **The `fj-agent` worker now runs on Windows (NVIDIA)**, with the same
  enrollment, WebSocket task protocol, chunked hashcat execution and device
  telemetry as the Linux agent. One cross-platform binary; no protocol or
  control-plane changes.
  - **Native Windows service.** `fj-agent service run` is the Service Control
    Manager entry point; `fj-agent service install|uninstall|start|stop` manage
    the `flamejob-agent` service from the command line. The service stops
    gracefully on SCM stop/shutdown and logs to
    `%ProgramData%\flamejob-agent\logs\agent.log`.
  - **MSI installer** (`deploy/windows`, built with the open-source WiX
    Toolset). Installs the binary to `%ProgramFiles%\flamejob`, lays down an
    editable `agent.env` template under `%ProgramData%\flamejob-agent` (never
    overwritten on upgrade/repair), and registers the auto-start service. The
    service is installed but not started by the MSI (the admin fills in the
    server URL + claim token first), mirroring the Linux package's
    enable-but-don't-start behavior. Uninstall leaves the enrolled certificate
    in place. For unattended / Group Policy / Intune deployment, install
    silently then bake the config with `fj-agent service write-env --server …
    --claim-token … --force` and `sc start flamejob-agent`.
  - **Config via an env file on Windows.** The agent loads
    `%ProgramData%\flamejob-agent\agent.env` (the same `FJ_AGENT_*` keys as the
    Linux systemd `EnvironmentFile`) before reading its environment, so the
    service and a foreground run share one configuration source. Explicit
    environment variables still win.
  - Platform-aware defaults: data dir `%ProgramData%\flamejob-agent`, hashcat
    `hashcat.exe` (on `PATH`).
  - The release workflow now builds and attaches the Windows MSI alongside the
    Debian packages.

### Changed
- GPU telemetry (`nvidia-smi`) is unchanged and works on Windows. The
  closed-loop **fan controller remains Linux-only** — it drives
  `nvidia-settings`, which needs an Xorg server with Coolbits and has no Windows
  equivalent. `--fan-control` on Windows logs a one-time warning and leaves the
  fans on the driver's automatic control; all other telemetry still flows.

## [1.3.4] - 2026-11-22

### Fixed
- **Job ETA still showed "soon" for real running jobs (follow-up to 1.3.3).**
  The server estimated completion as *remaining keyspace ÷ reported speed*, which
  is wildly optimistic for small/fast jobs: a ~23 GH/s agent "finishes" an 81M
  keyspace in milliseconds even while the run visibly takes minutes, so
  `est_completion` was always ~now and rendered as "soon". hashcat's own
  `estimated_stop` is the same ratio and no better here. ETA is now computed from
  **observed job progress over wall-clock time** — the rate at which the overall
  percentage actually climbs, smoothed and projected to 100% — so it reflects
  real throughput regardless of reported speed, keyspace size, chunking, or a
  throttled/virtual agent. hashcat's estimate is kept only as a fallback, and a
  past timestamp is never stored. Long gaps (pause/resume) re-baseline the rate.

## [1.3.3] - 2026-11-22

Job-ETA fixes and direct agent pinning.

### Fixed
- **Job ETA now shows a real countdown instead of "soon".** Three separate
  causes are addressed:
  - The agent dropped hashcat's estimate at the agent→server boundary
    (`AgentMsg::Progress` had no `eta` field). Progress now carries hashcat's
    `estimated_stop`, so the server can show an ETA even for an unknown-keyspace
    chunk it can't estimate from keyspace/speed itself.
  - `estimated_stop: 0` (hashcat's "no estimate yet") was mapped to the Unix
    epoch (1970) and rendered as a bogus past time. Non-positive values are now
    treated as "no estimate".
  - A finished/paused/cancelled job kept its last ETA, which was now in the past.
    `est_completion` is cleared whenever a job leaves the running state.
- ETA is now formatted as **HH:MM:SS** in both the Jobs list and the job detail.

### Added
- **Pin a job to a specific agent.** Superadmin/Admin can left-click a job name
  in the Jobs list to open a menu and pin the job to an agent (or set it back to
  "Auto / any agent"); the scheduler then runs that job's chunks only on the
  pinned agent (a pinned chunk waits for its agent rather than running elsewhere).
  - New column `jobs.pinned_agent_id` (migration `0005`, `ON DELETE SET NULL`).
  - `POST /jobs/{id}/pin` (body `{agent_id}`) and `DELETE /jobs/{id}/pin`, gated
    to the **ManageAgents** capability.
  - New config `scheduler.local_agent_name` (defaults to the machine hostname)
    names local-runner work in the agent display.
- **"Agent" column** in the Jobs list and an agent line in the job detail, for
  Superadmin/Admin/Operator — shows the pinned agent, or the agent(s)/local host
  currently running the job (single-agent and local-host fallbacks included).

### Changed
- **Admin** role now also holds the **ViewJobs** capability, so admins can see
  the job queue they pin to agents (an admin still cannot submit jobs). `/agents`
  now accepts ViewStats **or** ManageAgents so admins can list agents to pin to.



A dashboard reliability and layout release. It also rolls up two changes that
merged after v1.3.1 without a version bump of their own: the inline Ember "fj"
favicon (#32) and the Active Directory / LDAP integration design doc (#33).

### Fixed
- **Agent device metrics now stay live between jobs.** Agent-reported GPU
  telemetry (temperature, fan, P-state, clocks, hashrate) only streamed while a
  task was running, so after a job completed, paused, or was cancelled the
  dashboard left the agent's cards frozen on their last in-job sample. The agent
  now emits an idle telemetry heartbeat on a fixed interval whenever no task is
  running, mirroring the server's local collector, so agent-connected hardware
  tracks live the same way local hardware already did. Hashrate reads 0 while
  idle; under load, telemetry still streams alongside task progress (carrying
  per-card hashrate and driving fan control) and the heartbeat yields to it.
- **Submit panel no longer shows its own scrollbars at 100% in a windowed
  1080p browser.** The "Submit a job" and "Devices" regions were a touch too
  short in a normal (non-fullscreen) viewport; a fixed slice of height (about
  one select-field tall) now shifts from the "Jobs"/"Job detail" regions into
  them so the form fits without scrolling.

### Changed
- **Submit panel layout.** The hash-file drop zone now spans the full width at
  the top of the form, and the "Submit to agents" button sits beside the field
  grid with its top aligned to the "Job name" field, rather than running the
  full height of the panel alongside the drop zone.

### Added
- **`--metrics-interval-secs` / `FJ_AGENT_METRICS_INTERVAL_SECS`** (default 5) —
  how often the agent reports device telemetry while idle.
- Inline **Ember "fj" favicon** for the dashboard (#32): a scalable SVG with
  font-independent vector glyphs over the ember-gradient tile, plus 16×16 and
  32×32 PNG fallbacks, all inlined as data URIs (no external requests).

### Docs
- **Active Directory / LDAP integration design** (#33) — `docs/design/ad-ldap-integration.md`:
  LDAPS/StartTLS search-then-bind, objectSID-keyed group→role mapping,
  server-enforced per-agent pools/grants, and per-group fairness, framed as the
  Phase 5 rollout onto the current auth/scheduler code.

## [1.3.1] - 2026-11-22

Makes the v1.3.0 fan controller usable from an unprivileged agent, and stops it
failing silently.

### Added
- **`--fan-helper` / `FJ_AGENT_FAN_HELPER`** — a command prefix (e.g. `sudo -n`)
  that the agent runs `nvidia-settings` through, so an unprivileged agent can
  drive fans on a root-owned X server without running the whole agent as root.

### Changed
- When the driver refuses a fan command (*"Operation not permitted"* — which
  happens when the agent is neither root nor the X server's user), the agent now
  **logs a one-time warning** explaining the fix, instead of swallowing the error
  and leaving the fans on auto with no indication why.

### Docs
- Administrator guide §7: why fan control needs root or the X-server user, the
  two ways to grant it (run as root, or `sudo` + `FJ_AGENT_FAN_HELPER`), and a
  headless dedicated-Xorg recipe (Coolbits + per-GPU **virtual display**, needed
  because GeForce cards refuse fan control without an active display head).
- The packaged `agent.env` documents the privilege requirement and the helper.

## [1.3.0] - 2026-11-21

Replaces the agent's fan curve with a target-temperature closed-loop controller
and an overheat fail-safe.

### Changed
- **Closed-loop fan control.** With `--fan-control`, the agent now holds each
  GPU's core at a configurable target (default 75 °C) instead of chasing the old
  85–95 %-of-rated band. The controller adds a dead band, trend damping (ramp up
  fast, coast down slowly, boost on a fast rise), and an asymmetric slew limit —
  adapted clean-room from the HiveOS autofan approach. New agent flags:
  `--fan-target`, `--fan-min`, `--fan-max`, `--fan-critical`, `--fan-deadband`,
  `--fan-down-step`, and `--fan-mem-target` (with matching `FJ_AGENT_FAN_*`
  env vars).
- Multi-fan cards now have **every** fan driven, not just `[fan:<gpu-index>]`.

### Added
- **Overheat protection.** If a GPU reaches its critical temperature (default
  just below the rated slowdown temp), the agent maxes the fans, stops the task,
  and reports an error so the scheduler requeues the chunk elsewhere; it recovers
  once the card cools.
- A VRAM-aware control hook (`--fan-mem-target`) is wired into the controller but
  **inert** for now — `nvidia-smi` doesn't expose memory-junction temperature on
  most GeForce cards, which is exactly where it would matter.

## [1.2.0] - 2026-11-21

Adds revocable API keys for programmatic access, fixes per-GPU hashrate
attribution, ties the API's reported version to the release, and refines the
submit panel.

### Added
- **API keys.** Signed-in users can mint long-lived, revocable API keys from the
  web dashboard (click your username). Keys authenticate any request as
  `Authorization: Bearer fj_…` with the user's current roles, default to a
  1-year lifetime (selectable, including no-expiry), and are stored only as a
  SHA-256 hash — the secret is shown once at creation. New endpoints:
  `POST /auth/api-keys`, `GET /auth/api-keys`, `DELETE /auth/api-keys/{id}`
  (each scoped to the calling user). Revocation and expiry take effect
  immediately, and keys survive a JWT-secret rotation.

### Changed
- **Per-card hashrate.** hashcat's per-device speeds are now attributed to each
  GPU's device row instead of being summed onto the agent's CPU row. GPU rows
  show their own hashrate; the CPU row shows a hashrate only on CPU-only agents.
- **Submit panel.** "Submit to agents" is now a tall square button on the right
  of the panel, with the fields reflowed into the freed space to cut scrolling.
- **API version.** The OpenAPI document served at `/openapi.json` now reports the
  live crate version (so it tracks the release automatically) instead of a
  hand-maintained `1.0.0` literal that had drifted.

### Fixed
- Per-GPU hashrate previously showed `—` on every GPU row while the combined rate
  appeared on the remote agent's CPU row.

## [1.1.0] - 2026-11-21

Brings NVIDIA GPU telemetry and optional fan control to the agents, and reworks
the browser dashboard: hash-mode autodetection, clearer errors, a denser layout,
and an OLED-black theme with a themed flame wordmark.

### Added
- **NVIDIA GPU telemetry.** When `nvidia-smi` is on an agent's `PATH`, the agent
  now auto-detects its GPUs at startup and reports per-card temperature, fan
  speed, utilization, P-state, SM/memory clocks and power draw alongside its
  hashrate. Each GPU appears as its own device row named `{gpu-name}[{index}]`
  beside the host CPU, in both the TUI and web Devices panels. Opt out with
  `--no-gpu-metrics` (env `FJ_AGENT_NO_GPU_METRICS`).
- **GPU fan control (opt-in).** `--fan-control` (env `FJ_AGENT_FAN_CONTROL`,
  off by default) uses `nvidia-settings` to disable the driver's automatic fan
  control while a task runs and ramp each fan to hold the GPU inside 85–95 % of
  its rated (slowdown) temperature, handing control back to the driver when the
  task finishes. Best-effort: needs an X display and a Coolbits-permissive
  driver, and is a silent no-op where unsupported.
- **Fan column** in the TUI and web Devices tables.
- **Hash-mode autodetection.** Dropping a hash file into the web "Submit a job"
  panel now guesses the hashcat `-m` mode from the file's first line (bcrypt,
  sha-crypt variants, phpass, Kerberos, NetNTLMv2, NTLM pwdump, and bare hex by
  length) and preselects it, instead of leaving a wrong default to fail later.
- **OLED-black theme.** A third dashboard theme (true-black background, orange-
  fade text) joins dark and light; the theme button cycles all three and the
  choice persists. A theme-aware flame graphic sits behind the "flamejob"
  wordmark — orange-red on the dark/OLED themes, blue-to-purple on light.

### Changed
- **Denser submit + layout rework.** The "Submit a job" panel is now a compact
  two-column grid at half width; the Devices panel moves up beside it; and the
  job-detail ("Job — …") region is given roughly twice its former height.
- Clearer web submit/import errors: the dashboard now surfaces the server's
  problem detail (mapped to a short human message, full text on hover) and names
  the step that failed, rather than showing a generic error.

### Fixed
- GPU metrics other than CPU temperature/load and hashrate were never collected
  on the agent side; NVIDIA temperature, fan, and P-state (and the rest) now
  populate as intended.

## [1.0.6] - 2026-11-21

Runs many jobs across the agent fleet at once, adds browser job submission, live
agent status, and a cracked-password view, and raises the hash-import limit to
8 GiB.

### Added
- **Many jobs × many agents.** The scheduler now admits up to
  `[scheduler].max_concurrent_jobs` jobs (default 8) at once and distributes the
  whole fleet's chunk capacity across them — each tick it takes one pending
  chunk from every running job in priority order, round-robin, so several jobs
  run at once while a single job still fans across every agent. Each job is
  finalized independently.
- `[scheduler].max_concurrent_jobs` config key (and
  `FJ_SCHEDULER__MAX_CONCURRENT_JOBS`).
- **Web job submission.** Superadmin/Operator dashboards gain a "Submit a job"
  panel: drop a hash file, choose a hash-mode (`-m`) and a mask or wordlist
  attack, and it is queued to the agent pool (hashlist + import + job in one
  step).
- **Agent status taxonomy.** `GET /agents` now reports a live `status` —
  `online` (connected/usable), `away` (enrolled, not connected), `error`
  (reported an error, or revoked), or `busy` (a multi-slot agent that is fully
  loaded / near overloaded). The web dashboards and the TUI render it as a
  coloured dot with styled name: green bold, gray italic, red bold-underline,
  orange bold.
- **Cracked-password view.** The web job-detail panel gains a "Cracked" tab (for
  roles with `ViewPlaintext`) showing a scrollable hash → plaintext list.
- **TUI agents panel** showing connected agents with the status dots above.
- `JobView.hashlist_id` so clients can fetch a job's cracked results.

### Changed
- **Hash import limit raised to 8 GiB** (was axum's ~2 MB body default).
  `POST /hashlists/{id}/hashes` now streams the request body line-by-line and
  inserts in batched transactions, so large hashlists import without buffering
  the whole upload in memory — mirroring the wordlist upload change in 1.0.3.

## [1.0.5] - 2026-11-21

Adds a browser dashboard and a browseable OpenAPI reference, parallelises a
single job's chunks across the agent fleet, and adds a "clear finished jobs"
action with scrollable TUI tables.

### Added
- **Multi-agent job parallelism.** The scheduler now fans a single job's chunks
  across the whole fleet instead of running one chunk at a time. It keeps as many
  chunks in flight as there is capacity — the sum of agents' advertised free
  slots for the remote runner, or `[scheduler].local_parallelism` (default 1)
  hashcat processes for the local runner — via a new `Runner::capacity` method.
  Per-job progress and ETA aggregate across the running chunks, so adding agents
  speeds up a single job. One job still runs at a time.
- `[scheduler].local_parallelism` config key (and `FJ_SCHEDULER__LOCAL_PARALLELISM`).
- **Web dashboard.** A browser UI on its own listener (`[web]`, default `:9443`,
  plain HTTP or rustls TLS) mirroring the TUI: jobs, chunk breakdown, devices and
  agents, with the signed-in username, a log-out button and a light/dark theme
  toggle. Panels are capability-gated so each role sees the same metrics it can
  access. The API port now sends CORS headers so the browser can call it.
- **Browseable API reference** at `GET /docs` (RapiDoc) bound to `GET /openapi.json`;
  the OpenAPI document now describes every operation (paths + bearer security),
  not just the DTO schemas.
- **Clear finished jobs**: `POST /jobs/clear` (requires `SubmitJobs`) removes
  completed/exhausted/cancelled/error jobs and their tasks (cracked hashes kept).
  Exposed in the TUI (`C`) and the web dashboard; `ClearedJobs` DTO and
  `client.clear_finished_jobs()`.
- **TUI scrolling**: the jobs and chunk tables now scroll with a scrollbar when
  they overflow the pane, keeping the selection (and active chunks) in view. New
  keys: `f` hide/show finished jobs, `C` clear finished (operators/superadmin).

### Changed
- Job finalization is now idempotent (a guarded state transition), so concurrent
  chunk completions can't double-finalize or double-publish a job event.
- The TUI gates job controls by the signed-in user's capabilities (via `/auth/me`).

## [1.0.4] - 2026-11-21

Makes a plain `flamejob-agent` install produce a working worker (mirroring the
server packaging fix from 1.0.2), and exposes rule files on the CLI.

### Added
- **`fj job submit --rule <id|path>`** applies a rule file to a dictionary
  attack. Repeat the flag to apply several rule files in order; each value is an
  already-uploaded file id (UUID) or a path to a local rule file, which is
  uploaded for you (as kind `rule`). Rules are distributed to remote agents the
  same way wordlists are (see 1.0.3). Brute-force attacks are the mask attack
  (`-a 3`), already exposed as `--mask` since 1.0.3.

### Fixed
- **Agent `.deb` now sets up the worker, not just the binary.** It creates a
  `flamejob-agent` system user, creates `/var/lib/flamejob-agent` (with the
  `pki`, `jobs` and `cache` subdirs) owned by that user, writes a default
  `/etc/flamejob-agent/agent.env`, and installs and enables a systemd unit that
  runs the agent as the `flamejob-agent` user. Previously the data dir's
  ownership was left to chance, so an agent enrolled as root but run as another
  user hit `Permission denied` writing its hash/cache files (surfacing as
  `write hash file: Permission denied` and `keyspace file fetch failed`).
- **The agent fails fast with a clear message** when its data dir isn't writable,
  creating `pki`/`jobs`/`cache` up front and probing writability at startup
  instead of swallowing the error and failing later mid-job.

## [1.0.3] - 2026-11-21

Makes wordlist jobs work end to end, including in distributed mode.

### Added
- **Wordlist/rule distribution to agents.** In remote (distributed) mode the
  agent now fetches the wordlist and rule files a task needs from the control
  plane (`GET /agent/files/{id}`, authenticated by the agent's client
  certificate) and caches them under its data dir, then runs hashcat against the
  local copies. Wordlist attacks no longer require pre-staging files on each
  agent.
- `fj job submit --mask <mask>` submits a mask attack (`-a 3`). Masks travel
  inline to agents, so they need no file distribution.

### Fixed
- Uploading a real wordlist no longer fails with a broken pipe: the `/files`
  endpoint's request-body limit is lifted to 8 GiB and the upload is streamed to
  disk, so large wordlists (e.g. rockyou.txt) upload without being buffered in
  memory.

### Changed
- `fj job submit --wordlist` now accepts either an existing file id (UUID) or a
  path to a local wordlist file (which it uploads for you), instead of only a
  UUID; a value that is neither is rejected with a clear message.

### Documentation
- Synced the Administrator, Operator and Viewer guides to 1.0.3: removed the
  obsolete "wordlists must already be present on the agent" caveat and documented
  on-demand file distribution and the `GET /agent/files/{id}` endpoint; documented
  `fj job submit --mask` and the `--wordlist` id-or-path behaviour; and added a
  complete command/subcommand reference for every binary (`flamejobd`, `fj`,
  `flamejob-tui`, `fj-agent`) to the Administrator and Operator guides.

## [1.0.2] - 2026-11-20

Packaging fix so a plain install produces a working server.

### Fixed
- The `flamejob-server` `.deb` now installs a complete server, not just the
  binary: it ships the systemd unit and runs maintainer scripts that create the
  `flamejob` system user, generate the JWT and plaintext keys, write a default
  local config (only if absent, so upgrades and edits are preserved), and enable
  the service. `apt purge` removes the generated config and keys.
- `deploy/install.sh` now installs the binaries (building them if `cargo` is
  present, or exiting with guidance if not), creates the `flamejob` user, and
  installs and enables the systemd unit — previously it wrote config for a
  binary it never installed.
- The systemd unit's `ExecStart` now points at `/usr/bin/flamejobd`, matching
  where both the package and the installer place the binary (was
  `/usr/local/bin/flamejobd`).

### Changed
- The `flamejob-server` package now depends on `openssl` (used by the postinst
  to generate keys).

## [1.0.1] - 2026-11-20

Documentation and packaging release. No changes to the server, agent, CLI or TUI
runtime behavior.

### Added
- Role-based guides under `docs/guides/`: Administrator, Operator, and Viewer,
  including an end-to-end "Distributed quick start" (control plane → agent → TUI).

### Changed
- Release `.deb` packages are now built on Ubuntu 22.04 (glibc 2.35), so they
  install and run on Ubuntu 22.04 as well as newer releases (glibc is
  forward-compatible); `cargo-deb` stamps `libc6 (>= 2.35)`.
- `deploy/install.sh` now checks for PostgreSQL 16 after the database choice: it
  verifies an external DSN's server version or a local PG 16 install, and stops
  with guidance if 16 is not detected (override: `FLAMEJOB_SKIP_PG_CHECK=1`).

## [1.0.0] - 2026-11-19

First stable release: a single-control-plane hashcat job queue with server-side
chunking, a dashboard, GPU/host telemetry, and an optional distributed worker
fleet, all over one OpenAPI-described API.

### Added

#### Phase 1 — single-box core
- Cargo workspace: `flamejob-core` (domain model, job/task state machines, the
  `Runner` trait, Role/Capability), `flamejob-api` (OpenAPI DTOs), `flamejob-db`
  (Postgres pool + migrations), `flamejob-runner` (hashcat subprocess driver and
  `--status-json` parser), `flamejob-server` (`flamejobd`), `flamejob-client`,
  and `flamejob-cli` (`fj`).
- Postgres schema and migrations; JWT + Argon2 auth with capability-based RBAC
  (superadmin / admin / operator / viewer).
- Scheduler with runner process control and encryption of cracked plaintext.
- Server-side keyspace chunking: a job's `hashcat --keyspace` is split into
  `--skip`/`--limit` chunk tasks, with early finish once every hash is cracked.
- Ingest: SSE `GET /events`, multipart file upload, and hashlist hash-import.

#### Phase 2 — dashboard & telemetry
- `flamejob-tui`: a ratatui dashboard (jobs queue, per-job chunk breakdown,
  keyspace/ETA aggregate, devices panel) driven by the live API.
- Per-job ETA computed from remaining keyspace and current speed.
- Local device telemetry: GPU metrics via NVML (temperature, utilization,
  memory, P-state, power, fan, core and memory clocks; degrades gracefully with
  no NVIDIA/NVML present) and host CPU/RAM via `sysinfo`, on a configurable
  interval. Samples persist to `metric_samples`, the latest per device to
  `current_devices`; exposed at `GET /devices`, `GET /devices/{name}/history`,
  and as Prometheus gauges on `/metrics`.

#### Phase 3 — distributed agents
- `flamejob-agent` (`fj-agent`): a GPU worker node.
- mTLS-oriented enrollment: a persisted CA signs an agent CSR on
  `POST /agent/enroll` (gated by a one-time claim token minted via
  `POST /admin/agent-claims`; new `ManageAgents` capability).
- WebSocket task protocol (`WS /agent/stream`): agents authenticate with their
  issued certificate, pull chunk tasks, and push progress, cracked hashes and
  device telemetry.
- `RemoteRunner` implementing the core `Runner` trait, selected by
  `scheduler.runner = "remote"`, so the scheduler dispatches chunks to the agent
  fleet; `GET /agents` lists enrolled workers.

### Notes / known limitations
- Transport TLS for the agent socket is expected to be terminated by the
  deployment (rustls acceptor or reverse proxy); in-process the agent connection
  authenticates at the application layer by certificate fingerprint.
- The scheduler runs one job and one chunk at a time; multi-agent parallelism is
  not yet exploited.
- Wordlist/rule distribution to agents is not implemented — mask attacks are
  self-contained over the wire, while wordlist attacks assume the file is
  present on the agent.

[1.3.1]: https://github.com/nc-intezra/flamejob/releases/tag/v1.3.1
[1.3.0]: https://github.com/nc-intezra/flamejob/releases/tag/v1.3.0
[1.2.0]: https://github.com/nc-intezra/flamejob/releases/tag/v1.2.0
[1.1.0]: https://github.com/nc-intezra/flamejob/releases/tag/v1.1.0
[1.0.6]: https://github.com/nc-intezra/flamejob/releases/tag/v1.0.6
[1.0.5]: https://github.com/nc-intezra/flamejob/releases/tag/v1.0.5
[1.0.4]: https://github.com/nc-intezra/flamejob/releases/tag/v1.0.4
[1.0.3]: https://github.com/nc-intezra/flamejob/releases/tag/v1.0.3
[1.0.2]: https://github.com/nc-intezra/flamejob/releases/tag/v1.0.2
[1.0.1]: https://github.com/nc-intezra/flamejob/releases/tag/v1.0.1
[1.0.0]: https://github.com/nc-intezra/flamejob/releases/tag/v1.0.0
