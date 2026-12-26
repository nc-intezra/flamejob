# flamejob Operator Guide

## 1. Introduction & audience

This guide is for **operators** — the people who load hashes, submit cracking jobs, and watch them run. As an operator you can do everything involved in getting work through flamejob: create hashlists and import hashes, upload wordlists / rules / masks, submit, control and re-run jobs, read recovered plaintext, and watch job and device stats. You cannot manage user accounts, agents, scheduling overrides or cloud machines — those are admin tasks (see the **Administrator Guide**), and strictly read-only users have their own **Viewer Guide**.

This guide documents flamejob **2.7.4**. You'll mostly work in the **browser dashboard** (ask your admin for its URL), with the `fj` command-line client and the `flamejob-tui` terminal dashboard for scripting and quick checks. All three talk to a `flamejobd` control plane an admin has already deployed.

What's new for operators since the 1.x guides:

- Submit jobs in three ways — **Structured**, **Semi-custom** (extra tuning flags) and **Full custom** (type the whole hashcat command) — with nine attack types, from wordlists and masks to PCFG and PRINCE (§6).
- **Run again** a job (same again, longer passwords, or a different attack), and see its **history** (§7).
- Mark a hashlist **sensitive** so it is never sent to rented cloud machines (§4).
- An `error` job explains **why it failed** and what to try (§8).
- Bulk-upload wordlists and rules from the dashboard (§5).

## 2. Concepts primer

A few terms you'll use constantly:

- **Hashlist** — a named collection of hashes of one type; it tracks how many of its hashes are cracked out of the total. A hashlist can be marked **sensitive** (§4).
- **Hash type** — hashcat's numeric mode (`-m`), e.g. `0` = MD5, `1000` = NTLM, `22000` = WPA. You set it when you create a hashlist; the dashboard guesses it from the first line of a hash file.
- **File** — a wordlist, rule or mask file you upload for attacks (kind `wordlist`, `rule`, `mask`, or `other`).
- **Job** — a cracking run against one hashlist with one attack. It has a name, an attack mode, and a priority (lower runs first; default 100).
- **Attack mode** — hashcat's `-a` value: `0` dictionary, `1` combinator, `3` mask, `6` wordlist + mask, `7` mask + wordlist (§13).
- **Chunk / task** — the control plane splits a job's keyspace into chunks and runs them on agents; you'll see per-chunk progress in the dashboard. This is automatic — you submit a job, not chunks. A job spreads across every agent it may use as soon as it starts.
- **Keyspace** — the total number of candidates an attack will try; it drives progress and ETA.
- **Pool** — a named set of agents. If you sign in with a directory (AD/LDAP) account, your jobs run only on the pools your groups are granted.

**Job lifecycle.** A job starts `queued`, becomes `assigned` then `running`, and may be `paused` and resumed. It ends `completed` (keyspace fully processed), `exhausted`, `cancelled`, or `error` — and finishes early as soon as every hash in the list is cracked.

## 3. Getting started

**Get access.** Ask an admin to create you an account with the `operator` role — or, if your organisation uses Active Directory / LDAP sign-in, to map one of your groups to the operator role. Directory users sign in with their usual directory username and password, in the dashboard and with `fj login` alike.

**The dashboard.** Open the URL your admin gave you and sign in. If the dashboard can't reach the API (for example behind a proxy), open **API endpoint** on the sign-in screen and set the address your admin gives you.

**Point `fj` at the server.** Every command takes `--server`, or reads the `FJ_SERVER` environment variable (default `http://localhost:8443`). Set it once:

```
export FJ_SERVER=https://flamejob.example.com:8443
```

**Log in.**

```
fj login --user alice --password '...'
```

This caches a token at `~/.config/flamejob/token` and prints your roles; later commands reuse it. Check who you are with `fj whoami`, and clear the token with `fj logout`. Tokens expire (the lifetime is set server-side — 1 hour by default), so log in again if commands start returning auth errors.

**Scripting and CI?** A login token is short-lived. For scripts, CI, or your own tooling, mint a long-lived **API key** instead: in the dashboard, click your username (top-right) → **API keys**, and generate one (default 1 year, revocable at any time). Send it as `Authorization: Bearer fj_…` — it authenticates as you with your current roles. The secret is shown only once, so copy it when it's created. See the Administrator Guide §14 for details.

Add `--json` to any `fj` command to get raw JSON instead of the formatted output.

## 4. Working with hashlists & hashes

*Requires the `Ingest` capability (operators have it).*

**In the dashboard**, dropping a hash file onto **Submit a job** creates the hashlist and imports the hashes as part of submitting (§6).

**With `fj`**, create a hashlist with a name and hash type (`-m`, hashcat's mode number):

```
fj hashlist create --name corp-ntlm -m 1000
```

It prints the new hashlist's id. **Import hashes** from a file, one hash per line:

```
fj hashlist import <hashlist-id> hashes.txt
```

Blank lines are skipped, and the command reports the new total. **List hashlists** and their progress (cracked / total) with `fj hashlist ls`.

**Sensitive hashlists.** Some of your organisation's flamejob agents may be rented cloud machines. A hashlist marked **sensitive** never goes to them: its chunks run only on your own hardware, and nobody can rent cloud machines for its jobs. Tick **sensitive** when you submit in the dashboard, or use the **sensitive hashlist** toggle on a selected job at any time — even while it runs (chunks already on cloud machines finish; no new ones go there). Every change is recorded in the audit log. Hashlists created with `fj hashlist create` are not sensitive; set the flag from the dashboard or with `PUT /hashlists/{id}/sensitive` `{"sensitive": true}`. Use it for client data that must stay on-premises.

## 5. Managing files

*Requires the `Ingest` capability.*

**In the dashboard**, the **Ingest wordlists & rules** panel lets you queue many wordlists and rules and **Upload all** in one pass, with progress for each file. Two gauges show the per-upload limit (8 GiB per file — larger files are flagged and skipped) and the total storage used against your deployment's quota. Uploaded files appear straight away in the submit form's pickers.

**With `fj`**, upload one file at a time. Set `--kind` to `wordlist`, `rule`, or `mask` (anything else is stored as `other`):

```
fj file add rockyou.txt --kind wordlist
```

It prints the file's id. The default `--kind` is `other`, so **remember `--kind wordlist`** for a wordlist (likewise `rule` or `mask`); the kind is how the control plane and agents know what the file is. You can pass the printed id to `fj job submit --wordlist`, or skip this step entirely and give `fj job submit --wordlist` a local path — it uploads the file for you (see §6). List and remove files with `fj file ls` and `fj file rm <file-id>`.

Agents fetch the wordlists and rules a job needs from the control plane the first time they run one of its chunks, and cache them. There is nothing to pre-stage.

## 6. Submitting & running jobs

*Requires the `SubmitJobs` capability.*

### In the dashboard

Open **Submit a job**:

1. **Drop a hash file** (or click to choose). flamejob compares up to 50 lines with the hash formats hashcat knows.
   - If one **hash type** stands out, it is selected. Other types that fit are listed under the field; click one to switch.
   - If several fit equally well, you have to choose. A bare 32-character hash can be MD5, NTLM, MD4 or others, and nothing in it says which, so go by where it came from.
   - If a line doesn't match the ones before it, split the file: a job cracks one type.

   To choose yourself, type part of a name or a hashcat `-m` number. A number that isn't in the list (a type from a newer hashcat) works too, if your agents' hashcat supports it.
2. Give the job a **Job name**, and tick **sensitive** if the hashes must stay off cloud machines (§4).
3. Choose how to compose the attack:
   - **Structured** — pick the **Attack** and fill in what it needs from dropdowns: dictionary (wordlist, optional **Rule**), combinator (wordlist + **Second wordlist**), mask (**Mask**), wordlist + mask, mask + wordlist, or one of the four in *Choosing one of the newer attacks* below.
   - **Semi-custom** — the same dropdowns plus **Extra tuning flags** (for example `-O`). Flags are checked as you type; anything not allowed is marked with the reason.
   - **Full custom** — type the whole hashcat command in **Full hashcat command**, e.g. `-m 1000 -a 0 rockyou.txt -r best64.rule`. The server reads the attack mode, checks `-m` against the hash file, and matches wordlist and rule **names** to your uploaded files. If two files share a name, use `@wordlist:<id>` or `@rule:<id>` instead. The derived settings are shown read-only.
4. Click **Submit to agents**. The dashboard creates the hashlist, imports the hashes and queues the job in one step.

Submit stays disabled while anything is invalid. Some hashcat options are never allowed, because flamejob manages them itself or because they would reach outside the job: `--skip`, `--limit`, `--session`, `--outfile`, `--potfile-path`, `--debug-file` and similar. Rule files work only with a dictionary attack (`-a 0`).

### Choosing one of the newer attacks

| Attack | What you give it | Good for |
| --- | --- | --- |
| **PCFG** (`-a 4`) | Nothing, or a mask to limit the shape, and settings | A first try with no wordlist: guesses come from a model of real passwords, likeliest first |
| **PRINCE** (`-a 10`) | One wordlist | Passwords made of several words, such as `mycat2019` |
| **Word inside a mask** (`-a 12`) | A mask with `?w`, one or two wordlists | Characters on both sides of a word: `?d?w?d?d`. `?q`, after `?w`, takes a word from the second list |
| **Token mask** (`-a 13`) | A mask with `?1`, one or two token files | Positions that hold a whole word, an emoji or a non-Latin letter |

- **Settings** (PCFG and PRINCE) are separated by spaces. PCFG: `pwmin=8 pwmax=12` for the length, `contains=1987` for a known piece, `hints hintwords=tom,sarah` to build on known words, or a keyboard layout such as `default-passwords keyboard-walks-russian`. PRINCE: `pw-min=8 pw-max=16 elem-cnt-max=3`.
- A **token file** is a text file with one token per line, uploaded as a wordlist. hashcat ships ready-made ones for emoji, Greek, Cyrillic and others in its `tokensets/` folder. In a full command, name it after `-1`: `-a 13 ?1?1?d -1 greek.txt`.
- PCFG with no mask has far more guesses than any fleet can finish. Cancel it when new passwords stop coming.
- PRINCE works best with a few thousand words. On fast hash types a long list runs much slower, because the guesses are then built on the CPU.

### With `fj`

**Submit a wordlist job** against a hashlist:

```
fj job submit --hashlist <hashlist-id> --name corp-run-1 \
              --attack-mode 0 --wordlist rockyou.txt --priority 100
```

**Submit a mask (brute-force) job** with `--mask` and `-a 3`:

```
fj job submit --hashlist <hashlist-id> --name corp-mask-1 \
              --attack-mode 3 --mask '?a?a?a?a?a?a'
```

**Submit a hybrid job** (wordlist + mask, `-a 6`; or mask + wordlist, `-a 7`) with both flags:

```
fj job submit --hashlist <hashlist-id> --name corp-hybrid-1 \
              --attack-mode 6 --wordlist rockyou.txt --mask '?d?d?d?d'
```

- `--attack-mode` / `-a` is hashcat's attack number (`0` wordlist, `1` two wordlists, `3` mask, `4` PCFG, `6`/`7`/`12` hybrid, `10` PRINCE, `13` token mask; default `0`).
- `--wordlist2` is the second wordlist of `-a 1` and `-a 12`, or the `?2` token file of `-a 13`.
- `--setting` is a setting of `-a 4` or `-a 10`; repeat it for several, e.g. `-a 10 --wordlist words.txt --setting pw-min=8`.
- `--wordlist` takes **either** a file id (from `fj file add`) **or** a path to a local wordlist, which `fj` uploads for you before submitting. A value that's neither a known id nor an existing file is rejected.
- `--mask` takes a hashcat mask string (e.g. `?a?a?a?a`) for a mask attack or the mask side of a hybrid.
- `--rule` applies a rule file to a dictionary attack (`-a 0` only): a file id **or** a local path, uploaded for you as kind `rule`. Repeat `--rule` to apply several rule files in order, e.g. `--wordlist rockyou.txt --rule best64.rule`.
- `--priority` orders the queue — lower runs first; default `100`.

The command prints the new job id and the job enters the queue. Extra hashcat flags and full custom commands are dashboard (or API) features; `fj` doesn't expose them.

**If a submit is refused:** `400` means an argument isn't allowed or the attack is missing an input (the message says which); `403` with a directory account usually means none of your groups is granted a pool — ask your admin; `429` means your group has reached its limit of queued and running jobs — wait for some to finish.

### Controlling jobs

In the dashboard, select a job and use **pause**, **resume** and **cancel**; **Clear finished** removes finished jobs from the Active list (they stay in **Completed**). From the CLI:

```
fj job pause <id>
fj job resume <id>
fj job cancel <id>
fj job prio <id> <priority>
```

**Watch progress live** over the event stream with `fj job watch <id>` — it follows job and task events until you stop it with Ctrl-C. `fj job ls` and `fj job show <id>` give point-in-time status.

Admins can additionally override a job's priority, preempt it, pin it to one agent, or speed it up with more machines. If your job's priority, pin or speed changes unexpectedly, that's why — ask your admin.

## 7. Running a job again & job history

*Requires `SubmitJobs` (run again) or `ViewJobs` (history). Dashboard only.*

Select a job and click **run again** to create a new job from it. Three choices:

- **Same again** — the same attack and inputs (useful after adding hashes or fixing an agent). For a wordlist job you can also add or remove rules.
- **Longer passwords** — for a mask job, try longer lengths without repeating what the original already searched. Set **Longest length to try** and choose whether to cover every length in between or **Only that length**.
- **Different attack or inputs** — change the attack mode, mask, wordlists or rules.

**Rules** appears whenever the new job is a wordlist attack (`-a 0`), the only attack that takes rule files. It lists the files the new job will use, starting with the original's. **Remove** takes one out; **Add a rule file…** puts one at the end. They are applied in the order shown, and every rule in one file is combined with every rule in the next, so each file you add multiplies the work. Upload rule files in the Ingest panel first.

A preview shows the resulting mask or rules, keyspace and any warnings before anything is created; then the new job is queued, named "*original* (re-run)". Use **rename** to change that. If the original was a full custom command and you change something, the new job becomes a structured one with your change and the original's other inputs. Inputs and flags the new attack doesn't use are dropped.

**history** shows where a job came from (**Came from**) and which jobs were re-run from it. Re-run and history work for jobs still in the live queue, not for archived ones in the Completed tab.

**rename** on the job panel changes a job's name at any time: queued, running, paused or finished, including archived jobs in the Completed tab. It doesn't affect the run or its results. It needs `SubmitJobs`; the old and new names go in the audit log.

## 8. When a job fails

A job in the `error` state shows its state as a link — in the Active and Completed lists and in the job panel. Click it to see:

- **What happened** — the recorded error, which since 2.7.3 includes hashcat's exit code and last output (hash material is redacted).
- **Likely cause and fixes** — for example a wrong hash mode, no GPU backend, out of memory, an overheated GPU, a missing file, or an option hashcat rejected.
- **Failed chunks** — each with the agent that ran it, its number of tries and its last error.

**Copy details** copies it all for a ticket to your admin, and **Run this job again** opens the re-run flow. A job that failed before the 2.7.3 upgrade, or on an agent your admin hasn't upgraded yet, says the cause was not recorded — run it again to find out. Read the diagnosis before **Clear finished**: archived jobs keep only the job-level error, not the per-chunk detail.

## 9. Viewing results & plaintext

*Requires the `ViewPlaintext` capability (operators have it; viewers do not).*

In the dashboard, select a job and open its **Cracked** tab for a hash → plaintext list. The Jobs panel's **Completed** tab lists every finished job — including ones removed from the live queue with **Clear finished** — and selecting one re-opens its cracked passwords; cracked plaintext belongs to the hashlist, so clearing the queue never loses it.

From the CLI, read the recovered plaintext for a hashlist:

```
fj hashlist cracked <hashlist-id>
```

Each line shows a hash and its cracked plaintext. The control plane stores plaintext encrypted and decrypts it only for this call. Treat the output as sensitive — it is real recovered credentials.

## 10. Monitoring

*Requires `ViewStats` (devices, agents) and `ViewJobs` (jobs).*

**Dashboard.** The Jobs panel shows each job's hash type, state, progress, speed and the agents running it; the Agents panel shows each agent with a Linux or Windows icon (or a dot) and its status — online, busy, away or error; the Devices panel has a row per GPU (`{gpu-name}[{index}]`) and host CPU with temperature, utilisation, fan, P-state, clocks and hashrate (`—` means not reported). Click the **Devices** heading to switch between a flat list and one tab per host. The theme button (top-right) offers Mission Control (the default), Tufte Dense, Workbench, Dark, Light and OLED; ⌘K / Ctrl-K opens a command palette to jump to a job or switch views.

**TUI.** `flamejob-tui` reads the same server and token as the CLI: set `FJ_SERVER` (or it defaults to `http://localhost:8443`) and it uses your cached login token (or `FJ_TOKEN`). It shows the jobs queue, a per-job chunk breakdown, the aggregate keyspace / ETA, and devices and agents panels, refreshing about once a second.

| Key | Action |
| --- | --- |
| `j` / `k` (or ↓ / ↑) | Move between jobs |
| `r` | Refresh now |
| `f` | Hide / show finished jobs |
| `p` | Pause the selected job |
| `c` | Cancel the selected job |
| `C` | Clear finished jobs |
| `q` or Esc | Quit |

**API.** `GET /devices` (current snapshot) and `GET /devices/{name}/history` (recent samples). For persistent dashboards, your admin can wire Grafana to the server's Prometheus metrics.

## 11. CLI command reference

This is the complete `fj` surface for an operator. **Global flags**, valid on every command: `--server <url>` (or the `FJ_SERVER` environment variable; default `http://localhost:8443`) and `--json` for raw JSON output instead of the formatted text. The login token is cached at `~/.config/flamejob/token` and reused by later commands and the TUI.

**Identity**

| Command | Purpose |
| --- | --- |
| `fj login --user <u> --password <p>` | Authenticate; cache the token; print your roles. Both flags required. |
| `fj whoami` | Show the current identity and roles. |
| `fj logout` | Forget the cached token. |

**Jobs** (`fj job …`)

| Command | Purpose |
| --- | --- |
| `fj job ls` | List jobs with id, name, state and priority. |
| `fj job show <id>` | Full job detail (always JSON). |
| `fj job submit --hashlist <id> --name <n> [-a <mode>] [--wordlist <id\|path>] [--rule <id\|path>]… [--mask <str>] [--priority <n>]` | Submit a job (see §6). `--hashlist` and `--name` are required; `-a` defaults to `0`, `--priority` to `100`; `--rule` repeats. |
| `fj job pause <id>` | Pause a running job (resumable). |
| `fj job resume <id>` | Return a paused job to the queue. |
| `fj job cancel <id>` | Cancel a job (terminal). |
| `fj job prio <id> <priority>` | Re-prioritise a job; lower runs first. |
| `fj job rename <id> <name>` | Rename a job, in any state. |
| `fj job watch <id>` | Follow that job's events over SSE until Ctrl-C. |

**Hashlists** (`fj hashlist …`)

| Command | Purpose |
| --- | --- |
| `fj hashlist ls` | List hashlists with cracked / total. |
| `fj hashlist create --name <n> -m <type>` | Create a hashlist; `-m` is hashcat's hash-type number. Prints the new id. |
| `fj hashlist import <id> <file>` | Import hashes from a file, one per line (blank lines skipped); reports the new total. |
| `fj hashlist cracked <id>` | Show recovered `hash -> plaintext` (needs `ViewPlaintext`). |

**Files** (`fj file …`)

| Command | Purpose |
| --- | --- |
| `fj file add <path> [--kind {wordlist,rule,mask,other}]` | Upload a file; prints its id. `--kind` defaults to `other` — set `wordlist` / `rule` / `mask` explicitly. |
| `fj file ls` | List files with id, name, kind and size. |
| `fj file rm <id>` | Delete a file. |

Re-run, history, sensitivity, diagnosis, custom arguments and combinator attacks have no `fj` commands; use the dashboard or the API (§13). Admin-only tools (`flamejobd`, `fj-agent`) are in the **Administrator Guide**.

## 12. Troubleshooting

- **`missing capability` / `403`** — your role doesn't permit that action. Reading cracked plaintext needs `ViewPlaintext`; submitting, controlling or re-running jobs needs `SubmitJobs`; uploading, importing or changing sensitivity needs `Ingest`. With a directory account, a `403` at submit usually means none of your groups is granted a pool. Ask an admin.
- **`429` at submit** — your group has reached its limit of queued and running jobs.
- **`400` at submit** — an argument isn't allowed, or the attack is missing an input (e.g. `-a 6` without a mask, a rule file with anything but `-a 0`). The message names the problem.
- **Auth errors after a while** — your token expired (default 1 hour). Run `fj login` again, or use an API key for scripts.
- **A job sits in `queued`** — it starts when an agent it may use has a free slot. Other jobs may be using every agent, your pools may have no connected agents, or — for a sensitive hashlist — the only free agents may be cloud machines. Check with your admin if it never starts.
- **A job ends in `error`** — open its diagnosis (§8).
- **A job ended `exhausted` sooner than it should have** — up to 2.7.3 a job could end before its whole keyspace was searched. Run it again on 2.7.4.
- **A job stays `running` but nothing happens** — no agent it may use is connected. It starts when one is; ask your admin.
- **No cracked results yet** — cracking may simply not have reached them. Watch progress in the dashboard or with `fj job watch <id>`; the `cracked / total` column in `fj hashlist ls` shows how far along the list is.
- **A job errors with a file problem** — agents fetch wordlists and rules from the control plane on demand. Confirm the file still exists (`fj file ls`) and that the agents can reach the control plane; a deleted or unreachable file is the usual cause.

## 13. Reference & appendices

**Attack modes** (hashcat `-a`):

| `-a` | Attack | Inputs | `fj` | Dashboard |
| --- | --- | --- | :---: | :---: |
| `0` | Dictionary | wordlist, optional rule files | ✓ | ✓ |
| `1` | Combinator | two wordlists | | ✓ |
| `3` | Mask (brute force) | mask | ✓ | ✓ |
| `6` | Hybrid: wordlist + mask | wordlist, mask | ✓ | ✓ |
| `7` | Hybrid: mask + wordlist | wordlist, mask | ✓ | ✓ |

**Job states.** `queued` → `assigned` → `running`; `paused` is resumable; terminal states are `completed`, `exhausted`, `cancelled`, `error`. A job finishes early once every hash is cracked. Task (chunk) states: `pending`, `running`, `paused`, `done`, `failed`.

**The API.** Everything `fj` and the dashboard do is HTTP against the control plane; the full contract is at `GET /openapi.json`, browseable at `GET /docs` ("API docs" in the username menu). Operator-relevant endpoints and the capability each needs:

| Method & path | Capability |
| --- | --- |
| `POST /auth/login`, `GET /auth/me` | none / any |
| `POST /auth/api-keys`, `GET /auth/api-keys`, `DELETE /auth/api-keys/{id}` | any (your own keys) |
| `GET /jobs`, `GET /jobs/{id}`, `GET /jobs/{id}/tasks`, `GET /jobs/history` | `ViewJobs` |
| `GET /jobs/{id}/lineage`, `GET /jobs/{id}/diagnosis` | `ViewJobs` |
| `POST /jobs`, `PATCH /jobs/{id}`, `POST /jobs/{id}/{pause,resume,cancel}`, `POST /jobs/clear` | `SubmitJobs` |
| `POST /jobs/{id}/rerun` (`"preview": true` to preview only), `POST /jobs/args/validate` | `SubmitJobs` |
| `GET /hashlists` | `ViewJobs` |
| `POST /hashlists`, `POST /hashlists/{id}/hashes`, `PUT /hashlists/{id}/sensitive` | `Ingest` |
| `GET /hashlists/{id}/cracked` | `ViewPlaintext` |
| `GET /files` | `ViewJobs` |
| `POST /files`, `DELETE /files/{id}`, `GET /files/usage` | `Ingest` |
| `GET /events` | `ViewJobs` |
| `GET /devices`, `GET /devices/{name}/history`, `GET /agents` | `ViewStats` |

For deployment, roles and the full API, see the **Administrator Guide**.
