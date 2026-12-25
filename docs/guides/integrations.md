# Connecting other systems

Two endpoints are made for other systems. Each has its own kind of API key that can do
nothing else, so a leaked key exposes only that.

| For | Endpoint | Key scope | The key's owner needs |
|---|---|---|---|
| Asking how a job is going (chat assistant, bot) | `GET /status/jobs` | `status` | any role |
| Collecting found passwords (Apache NiFi, scripts) | `GET /results/feed` | `results` | operator or superadmin |

**Make a key** in the 3.0 interface under **Settings → You → API keys**, or:

```sh
curl -X POST https://flamejob.example:8443/auth/api-keys \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"name": "NiFi", "scope": "results", "expires_in_days": 365}'
```

Send it as `Authorization: Bearer fj_…`. A key stops working when its owner loses the
role it needs. For a system that must outlive a person, use an account made for it.

**Sensitive hashlists** are left out of both, without saying so. To include them, make
the key with `"include_sensitive": true`. Do that only for systems that stay on your
network.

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

> **Not every crack reaches flamejob yet.** On hashcat before 8.0, Wi-Fi (22000) results
> and hashes imported in upper case are found but not recorded, because hashcat prints
> the hash differently from the imported line. The feed can only return what is recorded.

### Apache NiFi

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

FlowFile content holds the passwords and NiFi writes it to disk. Encrypt the content
repository and turn off content archiving for this flow's NiFi. These steps have not been
run against a real NiFi; the endpoint has been tested with a polling client.

**NiFi sending hashes to flamejob** needs no new endpoint: `POST /hashlists`,
`POST /hashlists/{id}/hashes`, then `POST /jobs`. It needs a `full` key of an operator
account today.
