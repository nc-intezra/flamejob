# Connecting other systems

These endpoints are made for other systems. Each purpose has its own kind of API key that
can do nothing else, so a leaked key exposes only that.

| For | Endpoint | Key scope | The key's owner needs |
|---|---|---|---|
| Asking how a job is going (chat assistant, bot) | `GET /status/jobs` | `status` | any role |
| Collecting found passwords (Apache NiFi, scripts) | `GET /results/feed` | `results` | operator or superadmin |
| Sending in hashes, wordlists and rules (Apache NiFi, scripts) | `POST /intake/hashes`, `POST /intake/files` | `submit` | operator or superadmin |

NiFi can use flamejob both ways: as a destination, as a source, or in one flow that sends
hashes in and collects their passwords. Give it one key for each direction.

**Make a key** in the 3.0 interface under **Settings → You → API keys**, or:

```sh
curl -X POST https://flamejob.example:8443/auth/api-keys \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"name": "NiFi", "scope": "results", "expires_in_days": 365}'
```

Send it as `Authorization: Bearer fj_…`. A key stops working when its owner loses the
role it needs. For a system that must outlive a person, use an account made for it.

**Sensitive hashlists.** A `results` key includes them unless it was made with
`"include_sensitive": false`. A `status` key leaves them out, without saying so, unless it
was made with `"include_sensitive": true`: do that for an assistant whose AI model runs on
your own hardware, not for one that uses an outside model.

## Job status

```
GET /status/jobs?owner=me&unfinished=true
```

| Parameter | Meaning |
|---|---|
| `owner` | One person's jobs. `me` is the key's owner. |
| `name` | Jobs whose name contains this |
| `unfinished` | `true` leaves out jobs that have ended |
| `limit` | 1 to 100, default 20 |

Unfinished jobs come first. Each has a `summary` to repeat as it is:

> Finance server accounts is running: 62% searched, about 2 hours left. 2 of 38 passwords found so far.

The found count belongs to the hashlist: it includes passwords found by other jobs on it.
Job names are typed by people. Treat them as text, and escape them for the chat system
so that a job called `@channel` alerts nobody.

## Results feed

```
GET /results/feed?limit=1000&cursor=<next_cursor from the last page>
```

```json
{
  "items": [{
    "id": 81723, "hashlist_id": "…", "hashlist_name": "intranet.txt", "hash_type": 1000,
    "sensitive": false, "hash": "…", "salt": null,
    "password": "Autumn!24", "encoding": "text", "found_at": "2026-12-25T21:47:03.120Z"
  }],
  "next_cursor": "1798235223120000-81723",
  "has_more": false
}
```

- **Start** without `cursor` to read everything found so far. **Then** send the last
  `next_cursor`. Ask again at once while `has_more` is true, otherwise after your interval.
- **Save the cursor only after storing the page.** If something fails, ask again with the
  old one and drop repeats by `id`.
- `encoding` is `text`, `hex` (the password's bytes in hexadecimal) or `unreadable` (the
  server's key can't decrypt it; `password` is null).
- Passwords appear a few seconds after they are found. A long-running transaction on the
  database, such as a backup made as the `flamejob` user, holds newer ones back until it
  ends. Nothing is skipped.
- If a hashlist stops being sensitive, read it once with `?hashlist_id=…` and no cursor.
- Every read that returns passwords is in `audit_events` as `results.export`.

> **Update the agents too.** Up to v2.7.4 some passwords were found but never recorded:
> hashes imported in upper case, NTLM lines in pwdump form, Wi-Fi hashes on hashcat before
> 8.0, and hashes an agent had cracked in an earlier job. The server now records all of
> these. For the last kind the agent must be updated as well. To recover ones already
> lost, run the job again. If a crack still matches no line, the server logs a warning and
> counts it in `flamejob_unmatched_cracks_total`.

## Sending hashes in

```
POST /intake/hashes?name=intranet.txt&command=-m 1000 -a 0 rockyou.txt -r best64.rule
Idempotency-Key: 7f0c…

8846f7eaee8fb117ad06bdd830b7586c
…
```

The body is the hashes, one per line, up to 8 GiB. The request makes a hashlist and, with
`command`, starts a job on it.

| Parameter | Meaning |
|---|---|
| `name` | What to call the hashlist, and the job unless `job_name` is given |
| `hash_type` | hashcat's `-m` number. Not needed when the command has `-m`, or when the hashes leave no doubt. Many do: 32 hex characters can be MD5 or NTLM, so say which. |
| `command` | The hashcat command without the hash file. Name uploaded files by file name. Left out: the hashes are only stored. |
| `sensitive` | `true` keeps the hashlist off cloud machines |
| `job_name`, `priority` | Optional. Lower priority numbers run first (default 100). |

```json
{ "hashlist_id": "…", "hashlist_name": "intranet.txt", "hash_type": 1000,
  "total": 38, "found": 2, "job_id": "…", "repeated": false }
```

- `hashlist_id` is on every password in the results feed: use it to match answers to what
  you sent.
- `found` counts passwords flamejob already knew from other hashlists of the same type.
- **Send an `Idempotency-Key`** and repeating a request is safe: the same key returns the
  same hashlist and job, with `repeated: true`. Keys are remembered for 30 days, per user.
  Without one, a repeat makes a second hashlist.

| Answer | Do |
|---|---|
| 201, 200 | Done |
| 409 | The same key is being handled right now. Repeat in a moment. |
| 429 | The owner's job limit is reached. The hashes are stored; repeat to start the job. |
| 5xx, or no answer | Repeat |
| 400, 401, 403 | Repeating won't help. `detail` says why. |

**Wordlists and rules:** `POST /intake/files?name=rockyou.txt&kind=wordlist` (or
`kind=rule`), with the file as the body. Sending the same file again changes nothing. A
different file under a name that is taken gets 409, because commands find files by name.

A `submit` key can add hashes and files and start jobs on the hashes it adds. It reads
nothing back except the answers above.

## Apache NiFi

### flamejob as a source

A flow that keeps the cursor in the processor's state:

1. **InvokeHTTP** on a timer (for example every minute), *run on the primary node only*,
   concurrent tasks 1. URL
   `https://flamejob.example:8443/results/feed?limit=1000&cursor=${cursor}`. Put the key in
   a sensitive parameter and send `Authorization: Bearer #{flamejob.key}`. Use an
   SSLContextService that trusts flamejob's certificate.
2. **EvaluateJsonPath** (to attributes): `next_cursor` ← `$.next_cursor`,
   `has_more` ← `$.has_more`. Never copy a password to an attribute: attributes show in
   provenance and logs.
3. **SplitRecord** or a record-based writer on `$.items`, then your destination, as an
   upsert on `id`.
4. After the destination succeeds, store `next_cursor` (**PutDistributedMapCache**, read
   back with **FetchDistributedMapCache** before step 1).

### flamejob as a destination

1. Any source that ends in one FlowFile per hashlist, with one hash per line as content.
2. **InvokeHTTP**:
   - *HTTP Method* `POST`, *Request Content-Type* `text/plain`
   - *HTTP URL*
     `https://flamejob.example:8443/intake/hashes?name=${filename:urlEncode()}&command=${flamejob.command:urlEncode()}`
   - Dynamic properties, which become headers:
     `Authorization` = `Bearer #{flamejob.submit.key}` and `Idempotency-Key` = `${uuid}`
   - *Socket Read Timeout* of a few minutes for large lists
3. Relationships: **Response** carries the JSON above. Send **Retry** (5xx) and **Failure**
   (no answer) back to the processor. **No Retry** holds every 4xx, including 409 and 429:
   put **RouteOnAttribute** after it, and send
   `${invokehttp.status.code:equals(409):or(${invokehttp.status.code:equals(429)})}` back as
   well, with a penalty.
4. If you split or merge after a failure the FlowFile gets a new `uuid`. Then set your own
   attribute once, before step 2, and use that as the key.

To follow one batch to its end, keep `hashlist_id` from the response and collect with
`/results/feed?hashlist_id=…`, or match it in the general feed.

### Before you go live

FlowFile content holds hashes and passwords and NiFi writes it to disk. Encrypt the content
repository and turn off content archiving for this flow's NiFi. These steps have not been
run against a real NiFi. The endpoints were tested with a client that sends what
InvokeHTTP sends, including lost answers and repeats.
