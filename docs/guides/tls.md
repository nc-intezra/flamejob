# TLS for flamejob

flamejob speaks plain HTTP by default and expects transport TLS to be provided
by the deployment. As of **2.7.4** there are four supported ways to get it for
the API and dashboard, and you can mix them (e.g. a proxy in front of the API,
native TLS on the dashboard). Agents and the AD/LDAP directory connection have
their own trust settings, covered at the end.

Agent authentication does **not** depend on transport TLS: an agent proves its
identity at the application layer by sending its CA-signed certificate in the
WebSocket `Hello` frame, which the server matches by fingerprint against the
`agents` table. So terminating TLS at a reverse proxy is safe — it does not
break mutual authentication, and the `/agent/stream` WebSocket proxies through
transparently. TLS still matters for agents, though: it is what lets an agent
know it is talking to *your* control plane (see "Agents over TLS" below).

## Option 1 — Caddy reverse proxy with automatic Let's Encrypt (recommended)

Best when the control plane has a public DNS name. [Caddy](https://caddyserver.com)
obtains and renews a certificate automatically (ACME / Let's Encrypt or ZeroSSL),
redirects HTTP→HTTPS, and staples OCSP — no cron, no renewal scripts.

```bash
docker compose -f deploy/docker-compose.yml -f deploy/docker-compose.caddy.yml up --build
```

Edit [`deploy/caddy/Caddyfile`](../../deploy/caddy/Caddyfile) to set your domain.
A minimal site block is all it takes:

```caddyfile
flamejob.example.com {
    reverse_proxy flamejobd:8443
}
```

Requires a public DNS record pointing at the host and reachable ports 80 and 443
for the ACME challenge.

## Option 2 — Caddy with an enterprise / pre-created certificate

When your organization's CA issues the certificate, point Caddy at the PEM files
instead of letting it talk to Let's Encrypt:

```caddyfile
flamejob.example.com {
    tls /etc/flamejob/tls/api.crt /etc/flamejob/tls/api.key
    reverse_proxy flamejobd:8443
}
```

If you run an internal ACME CA (e.g. [smallstep](https://smallstep.com)), keep
automation but change the issuer:

```caddyfile
flamejob.example.com {
    tls { issuer acme { ca https://ca.internal/acme/acme/directory } }
    reverse_proxy flamejobd:8443
}
```

For a private network with no public names, `tls internal` uses Caddy's own CA.

## Option 3 — Native rustls on flamejobd (no proxy)

flamejobd can serve the API over HTTPS directly from a pre-created certificate —
useful when you already have an enterprise cert and do not want a proxy in the
path. Set both `tls_cert` and `tls_key` under `[server]` (the web dashboard has
the same option under `[web]`):

```toml
[server]
bind     = "0.0.0.0:8443"
tls_cert = "/etc/flamejob/api.crt"
tls_key  = "/etc/flamejob/api.key"

[web]
bind     = "0.0.0.0:9443"
tls_cert = "/etc/flamejob/web.crt"
tls_key  = "/etc/flamejob/web.key"
```

Both `tls_cert` and `tls_key` must be set together; with neither, the listener
stays on plain HTTP. flamejobd does not itself run an ACME client — for automatic
Let's Encrypt use Option 1. This keeps certificate automation out of the control
plane, where an expiry or challenge failure would be a single point of failure;
a dedicated proxy renews independently of the application.

## Option 4 — Sitewide settings in the dashboard (runtime, no restart)

A superadmin or admin can paste a certificate and private key straight into the
dashboard — **[sitewide settings]** (top bar, next to the username) — and toggle
**HTTPS on tcp/443** with a checkbox. The change takes effect live: the server
binds (or drops) a dedicated :443 HTTPS listener on the spot. The existing plain
HTTP dashboard port (default 9443) is never affected, so you never lock yourself
out.

- The private key is stored **encrypted at rest** (AES-256-GCM, the same cipher
  that protects cracked plaintext) and is never shown again.
- Binding 443 is privileged. Running under systemd, the provided unit grants
  `CAP_NET_BIND_SERVICE`; otherwise run with that capability or choose a
  non-privileged `[web].https_bind`. If the bind fails, the HTTP dashboard keeps
  running and the settings panel shows "not listening".
- Because this serves the dashboard over HTTPS, make the API reachable over HTTPS
  too (Option 1–3) — a browser blocks an HTTPS page calling an HTTP API.
- This option covers the dashboard only; agents and API clients still need one of
  Options 1–3.

## Which to choose

| Situation | Use |
| --- | --- |
| Public domain, want zero-maintenance certs | Option 1 (Caddy + Let's Encrypt) |
| Certs issued by your corporate/enterprise CA | Option 2 or Option 3 |
| Internal ACME server (smallstep, etc.) | Option 2 (`issuer acme`) |
| No proxy allowed in the path | Option 3 (native rustls) |
| Air-gapped / private network, self-signed | Option 2 (`tls internal`) or Option 3 |
| Want to add/rotate the dashboard cert from the UI, live | Option 4 (Sitewide settings) |

## Agents over TLS (wss://)

The worker agent (`fj-agent`) connects to the control plane for two things: the
task-stream WebSocket (`/agent/stream`) and the enroll / wordlist-download HTTP
calls. Both follow the scheme of `--server` (`FJ_AGENT_SERVER`): an `https://`
base URL makes the agent use `wss://` for the stream and `https://` for the HTTP
calls automatically.

Trust: the agent trusts the host's **native root store** plus any certificates
in an optional `--ca-bundle` PEM (`FJ_AGENT_CA_BUNDLE`), so a certificate from a
public CA works out of the box, and one from a private / Enterprise CA works once
that CA is in the agent host's trust store **or** passed with `--ca-bundle`. The
cert's SAN must cover the hostname in `--server`.

```ini
# Agent → control plane over TLS
FJ_AGENT_SERVER=https://flamejob.example.com:8443
# Private/Enterprise CA not in the host trust store (optional):
FJ_AGENT_CA_BUNDLE=/etc/flamejob-agent/tls/enterprise-ca.pem
```

`--insecure-tls` (`FJ_AGENT_INSECURE_TLS=1`) disables verification entirely — it
accepts any certificate and is for lab/testing only; it is logged loudly at
startup. An agent that doesn't verify the server will take work from anyone who
can intercept its connection — including the hashcat arguments it runs and the
hash files it writes — so never use it, or plain `ws://`, outside an isolated
lab. Prefer `--ca-bundle` for a private CA.

The same settings work on the Windows agent: put `FJ_AGENT_CA_BUNDLE` (or, for
a lab, `FJ_AGENT_INSECURE_TLS`) in `C:\ProgramData\flamejob-agent\agent.env`.

If you terminate TLS at a reverse proxy for the browser (Options 1–2) but cannot
rebuild/redeploy agents, point agents straight at the plain backend
(`FJ_AGENT_SERVER=http://backend-host:8443`) on a trusted network instead — the
agent then speaks `ws://`. Note that this leaves the agent↔server traffic (the
inline hash lines, cracked results and job arguments) in cleartext and
unauthenticated on that network, which is why `wss://` is preferred for anything
beyond a trusted, isolated LAN.

## Directory (AD/LDAP) connections

The directory connection (Administrator Guide §15) has its own TLS settings, set
in the dashboard's **[directory]** page:

- **Transport** — `ldaps` (implicit TLS on 636, recommended), `starttls` (389
  upgraded to TLS) or `plaintext`. Plaintext sends the service-account and user
  passwords in the clear; it must be explicitly acknowledged before it can be
  enabled, and is for labs only.
- **CA bundle** — paste the PEM of your Enterprise CA (root and any
  intermediates) when the domain controllers' certificates aren't from a CA in
  the server host's trust store. Since 2.5.2 the directory client honours it.
- **Verify hostname** — leave on. Turning it off still verifies the chain but
  accepts a certificate whose name doesn't match (useful when you must address a
  DC by IP or short name).
- **Allow insecure TLS** — skips verification entirely; lab only.

Run **Test connection** after any change — enabling the directory requires a
passing test in the last 30 minutes.
