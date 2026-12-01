# Sec Every Day

A security control plane for people who have a handful of servers and repos,
not a security team.

> **Status: pre-alpha.** No releases and no published binaries yet, and it has
> not run against anyone's real infrastructure for longer than an afternoon.
>
> v0.1 and v0.2 are feature complete. `secday scan` scans, remembers what it
> found, ranks by real exploitation evidence, and fails only on what a change
> introduced. `secday serve` adds scheduled scans, a dashboard, and triage
> buttons in Telegram. Build from source if you want to try it — but it has
> had no release, no outside users, and no week in production.

## The problem

If you have five VPSes and eight repositories, every existing option is wrong
for you:

| Tool | Why it does not fit |
|---|---|
| Wazuh | Needs an indexer and roughly 4 GB of RAM |
| DefectDojo | Built for AppSec teams; has no concept of a server |
| Dependency-Track | Components only — never looks at your hosts |
| GitLab Ultimate, GitHub Advanced Security | Expensive, and locked to one platform |

So most people in that position run nothing at all, or run `gitleaks` in CI
with no aggregation, no lifecycle, and no notification anybody reads.

## What this will be

One binary. It scans, it remembers what it found, and it tells you in Telegram
when something matters.

```
secday scan              # run locally or in CI; exits non-zero on new findings
secday serve             # store findings, track their lifecycle, notify
secday pentest <target>  # on-demand, explicitly scoped, never scheduled
```

The scanners themselves are not the point. Trivy, gitleaks, nuclei, and
osv-scanner already exist and are maintained by larger teams than this one. The
value is the layer above them:

- **Findings have an identity that survives** line shifts, file moves, scanner
  upgrades, and dependency bumps — so a CI gate can fail on *new* problems
  only, and "fixed, then came back" becomes something the system can say.
- **Deduplication is structural.** Trivy and osv-scanner reporting the same CVE
  produce one finding, not two alerts.
- **Correlation across layers.** A leaked credential in a repo, the same
  credential in use on a host, and that host's database port open to the world
  are not three medium findings. They are one critical attack path.
- **Noise control is the product.** Systems like this die because week one
  ships 400 alerts and week three nobody reads them.

## What this will not be

Stated plainly so nobody is disappointed later:

- Not an agent-based runtime monitor. No eBPF, no file integrity monitoring,
  no process anomaly detection. That is Wazuh's job.
- Not a SIEM. We are not ingesting all your logs.
- Not an automated attack tool. Active testing is user-triggered, scoped to
  targets you have proven you own, and capped at non-intrusive checks against
  anything flagged as production. Post-exploitation will never be automated
  here.
- Not a hosted service. Self-hosted is the product.

## Design commitments

- **Runs on a 1 GB VPS.** SQLite by default. No Elasticsearch, no broker, no
  mandatory orchestrator.
- **Never phones home.** No telemetry, no account, no undocumented outbound
  request.
- **The CLI works without the server.** `secday scan` on a laptop is the
  cheapest possible way to try this.
- **Portable in and out.** SARIF and CycloneDX, both directions. Users who
  know they can leave are the ones willing to arrive.
- **Ten minutes** from `docker compose up` to a real finding in Telegram.

## Where things stand

| Milestone | Scope | Status |
|---|---|---|
| v0.1 | Secret and dependency scanning, finding lifecycle, CI gate with baseline diff, Telegram | **feature complete** — needs real-world use, a release, and documentation |
| v0.2 | Server, store, scheduler, kill switch, TLS/DNS/HTTP/port checks, dashboard, Telegram triage | **feature complete** |
| v0.3 | Containers, IaC, agentless host audit, backups | not started |
| v0.4 | On-demand pentest | not started |
| v0.5 | Asset graph, attack paths, canary tokens | not started |
| v0.6 | Reporting and compliance | not started |

[ROADMAP.md](ROADMAP.md) has the reasoning, and Appendix A lists every planned
capability with its target release — 161 of them, so that nothing gets quietly
dropped.

## Trying it

Requires Go 1.26 or later, and whichever scanner you point it at.

The Go requirement comes from `modernc.org/sqlite`, the pure-Go SQLite driver
(ADR-0004). It is the only hard floor; nothing in this project's own code
needs it.

```sh
git clone https://github.com/sigitriawan11/sec-every-day
cd sec-every-day
make build          # produces bin/secday
```

A project is described by one file. The paths inside it resolve against the
file itself, so the same config behaves the same wherever it is run from:

```yaml
# secday.yaml
version: 1

targets:
  - id: repo:payments-api
    kind: repo
    ref: .
    internet: true
    labels:
      env: prod
      team: payments
      criticality: high

scanners:
  - configs/scanners/gitleaks.yaml

gate:
  fail_on: high

baseline: .secday/baseline.json
waivers: .secday/waivers.yaml
store: .secday/secday.db
```

Findings and their history, scan outcomes, snapshots, target state and the
audit trail live in that one SQLite file, which the CLI and the server both
open directly — one format, one truth. The baseline is the deliberate
exception: it stays a JSON file because its whole purpose is to be read by a
person in a pull request, and in a database it cannot be.

An installation upgrading from the earlier `state.json` and `snapshots.json`
has them imported on first run. The files are left where they are.

```sh
secday scan                     # report and exit non-zero on new findings
secday scan --verbose           # evidence, remediation, and why each priority
secday scan --format json       # for piping somewhere else
secday scan --update-baseline   # accept the current state as the baseline
```

Exit codes carry the verdict, and they are deliberately distinct:

| Code | Meaning |
|---|---|
| 0 | no new findings above the threshold |
| 1 | new findings above the threshold |
| 2 | a scan did not complete — the result is **unknown**, not clean |

The second and third are separate because they are different problems with
different fixes, and conflating "we found something" with "we could not look"
is how people learn to ignore both.

### Adding a scanner without writing Go

A scanner is a YAML file describing a command and how to read its output —
SARIF, or any JSON located by dotted paths. The examples in
[configs/scanners](configs/scanners) cover gitleaks, trivy, semgrep, checkov,
and govulncheck, and are loaded and validated by a test so a broken one cannot
ship.

The `govulncheck` one is worth reading as an example, because its severity map
is not a severity map. govulncheck encodes reachability in the SARIF level —
`error` when your code calls a vulnerable function, `warning` when it imports
the package without calling it, `note` when the module is merely in the graph.
Mapping those to critical, medium, and low is what turns a dependency scan
from a list into a queue.

### Credentials

A config file refers to a credential and never contains one. The loader
refuses a literal:

```yaml
notifiers:
  - id: telegram
    type: telegram
    token: env:TELEGRAM_BOT_TOKEN       # the native form in CI and systemd
    # token: file:/run/secrets/tg_token # Docker and Kubernetes secrets
    # token: store:telegram.bot_token   # the server's encrypted store (v0.2)
```

This tool reports committed credentials as findings. If it invited you to
paste a token into a file that goes into git, its own scanner would flag that
file — correctly.

### Built-in checks

Some checks ship in the binary rather than wrapping an external tool:

```yaml
targets:
  - id: site:api
    kind: site
    ref: api.example.com
    internet: true

scanners:
  - builtin:tls
  - builtin:http
```

| Scanner | Tier | What it does |
|---|---|---|
| `builtin:tls` | passive | Certificate expiry with the actual dates, hostname mismatches, untrusted and self-signed chains, missing intermediates, obsolete protocols, weak signatures |
| `builtin:http` | passive | Security headers, cookie flags per cookie, CORS wildcard with credentials, version banners |
| `builtin:http-paths` | **active** | Asks for `/.env`, `/.git/HEAD`, `/backup.sql` and similar |
| `builtin:dns` | passive | SPF, DMARC, dangling CNAMEs, and DKIM selectors you name |
| `builtin:ports` | **active** | Records which TCP ports answer, and reports what changed |

`builtin:http-paths` is tier 1, so the default passive ceiling will not run
it. Probing should be switched on deliberately, not inherited:

```yaml
max_tier: 1
```

It establishes what the endpoint does with a path that cannot exist before
trusting any status code, and every candidate has a content check — plenty of
applications answer 200 with their own error page, and a check that trusts the
status reports every path as exposed.

`builtin:dns` will not guess DKIM selectors, because a selector cannot be
discovered from the domain and guessing the common ones reports "no DKIM" for
every domain using one you did not guess. Name them and they get checked:

```yaml
targets:
  - id: site:example
    kind: site
    ref: example.com
    labels:
      dkim_selectors: "default,google"
```

The project's rule is to orchestrate scanners rather than write them, because
scanner authors maintain vulnerability data a small project cannot. These sit
outside that rule deliberately: there is no catalogue to keep current, only
protocol inspection the standard library already does, and wrapping an
external tool would add a dependency to learn an expiry date the runtime hands
us for free.

### Change as a signal

An open port is not a finding. An open port that was not there last week, and
that nobody deployed, is.

That shape fits more than ports — DNS records, certificate fingerprints,
package sets, `authorized_keys`, cron entries are all lists that should only
change when somebody changed them. So the comparison lives in the core rather
than being written once per check: an observer reports what it sees, and
`.secday/snapshots.json` remembers what it saw last time.

```yaml
max_tier: 1          # probing ports is active, and must be switched on
targets:
  - id: host:web01
    kind: host
    ref: web01.internal
    labels:
      ports: "9000,9001"   # added to the default list
scanners:
  - builtin:ports
```

A first observation never raises findings. Everything looks new the first
time, and a tool that greets a new installation with a hundred "this changed"
alerts gets switched off that afternoon.

**The blind spot, stated plainly:** a host with Redis open to the world on the
day it is first observed is not reported here, because nothing changed.
Absolute checks on exposed data services are a different job and belong to
v0.3.

### The server

```yaml
server:
  listen: 127.0.0.1:7777     # the default
  # token: env:SECDAY_TOKEN  # required to bind anywhere else

schedule:
  rules:
    - targets: ["repo:*"]
      every: 6h
    - targets: ["site:*"]
      every: 1h
      window: "01:00-05:00"   # optional, wraps around midnight
```

```sh
secday serve                 # scheduled scans and the API
secday serve -no-schedule    # API only
secday serve -no-http        # scheduled scans only
```

**It refuses to bind anywhere but loopback without a token**, and that is a
startup failure rather than a warning. This process holds credentials for
every host it watches and a database that is an organised map of their
weaknesses; an unauthenticated instance on a public address hands over both.
Warnings get read after the incident.

Normally that means a reverse proxy or an SSH tunnel in front. The built-in
token exists so that somebody who does expose it directly is not unprotected,
not to encourage it.

The API is JSON: `/healthz` needs no token and reports nothing about the
estate, `/api/findings`, `/api/outcomes`, and `/api/halt` do.

The dashboard is at `/`: open findings with regressions first, recent scans,
and banners for a halt, a failed scan, or a target that stopped reporting.

It is Go templates and htmx, both embedded in the binary. No build step, no
`node_modules`, and htmx is vendored rather than loaded from a CDN — a tool
that promises never to phone home cannot fetch its own script from somebody
else's server. The page is served with `default-src 'none'`: a dashboard
listing your weaknesses should not be able to send them anywhere.

An estate that has never been scanned says so, rather than showing an empty
list. No findings is what a healthy estate and an unexamined one both look
like, and only one of them is good news.

### The kill switch

```sh
touch .secday/HALT          # stop scanning
secday halt "incident 42"   # the same file, with a reason and a timestamp
secday halt -status
secday resume
```

Checked before every scan begins, by the scheduler and by `secday scan` alike,
so the same gesture stops a CI run.

It is a file because a kill switch is needed exactly when things are going
wrong, which is when an API endpoint is least likely to answer. A file works
from a shell, from a configuration management tool, and from somebody's phone
over SSH. If the file cannot be read at all, scanning stops: when we cannot
tell whether somebody asked us to stop, stopping is the answer that cannot
cause harm.

A halted run exits 2 — the same code as a scan that did not complete, for the
same reason. Nothing was examined, so the result is unknown rather than clean.

### Prioritisation

Severity alone is a poor queue. A CVSS 9.8 in a library nobody calls, on a
service with no route from the internet, is not today's most urgent work. Two
public feeds change that:

```yaml
enrich:
  cache_dir: .secday/cache
  ttl: 24h
  # offline: true    # air-gapped runners: cache only, never the network
```

- **CISA KEV** — vulnerabilities known to be exploited in the wild. Evidence,
  not prediction, and the strongest free re-ranking signal there is.
- **EPSS** — the probability of exploitation in the next thirty days.

Both are downloaded whole and matched locally. The per-CVE lookup APIs would
be smaller and simpler, and would tell a third party exactly which
vulnerabilities you have — not a trade worth making for a tool whose database
is already a map of your weaknesses.

A feed being unreachable never stops a scan; the findings are still real. It
does change how they rank, so the report says so rather than leaving you to
infer it from a number.

### The dead man's switch

```yaml
stale_after: 48h
gate:
  fail_on_stale: true   # off by default — see the caveat
```

A target that stops reporting produces no findings, and no findings is what a
healthy estate also produces. The only way to tell them apart is to track the
absence. A host removed from the config, an expired credential, a scanner
quietly failing for a week — all of them look like success until something
counts the silence.

**The caveat:** this needs `.secday/state.json` to survive between runs. On a
host running scheduled scans it does. In CI it does not, unless you cache or
commit it — and without persistence every run looks like the first, so nothing
is ever stale. This check belongs properly to `secday serve`; what is here is
the part that works today, which is why it does not fail a build by default.

### Telegram

```yaml
notifiers:
  - id: telegram
    type: telegram
    token: env:TELEGRAM_BOT_TOKEN
    chat_id: "-1001234567890"
    routes:
      - min_severity: critical
        chat_id: "-1009876543210"   # on-call group
        thread_id: "7"              # a topic inside a forum group
```

```sh
export TELEGRAM_BOT_TOKEN=...     # never in the config file
secday notify-test                # prove the path works before relying on it
secday scan                       # sends what it finds
secday scan --no-notify           # stay quiet
```

Acknowledge, Snooze and False positive arrive as buttons under single-finding
messages when `secday serve` is running. They are callbacks — Telegram has to
reach back into something still running — so from the CLI notifications stay
one-way.

Taps are accepted **only from the chats you configured**. Anybody who finds
the bot can message it, and a callback is just a message; without that check
the triage interface is an unauthenticated write endpoint for anybody who
knows the bot's name. Every chat the notifier already writes to is allowed
automatically, and `allowed_chats` adds any others.

They arrive by long polling rather than a webhook. A webhook needs a publicly
reachable HTTPS endpoint with a certificate, which means exposing the server
that stays on loopback by default, on a host that often has no public name at
all.

A tap is the one place this system knows a person's name, so the audit trail
records `telegram:@someone` rather than the "token-holder" a shared server
token has to settle for.

A failed scan is sent as its own message, never folded into a findings
summary — "we could not look" must not be read as "we found nothing".

### Waivers

An exception needs a reason and an expiry, and a file missing either fails to
load rather than defaulting:

```yaml
# .secday/waivers.yaml
version: 1
waivers:
  - rule: CVE-2024-1234
    target: repo:payments-api
    reason: no upstream patch; mitigated by a proxy rule
    until: 2027-01-15T00:00:00Z
    by: sigit
```

A lapsed waiver suppresses nothing and is reported. One that matches nothing is
reported too, so dead exceptions can be deleted rather than accumulating.

## Decisions

Things that are expensive to reverse are settled in writing before they are
built:

- [ADR-0001](docs/adr/0001-finding-model.md) — finding identity, lifecycle,
  and deduplication
- [ADR-0002](docs/adr/0002-plugin-interfaces.md) — the Scanner, Notifier, and
  Target contracts
- [ADR-0003](docs/adr/0003-configuration-and-credentials.md) — configuration
  layering, and why a credential is never written in a config file
- [ADR-0004](docs/adr/0004-the-server.md) — the server: one store, why it
  refuses to leave loopback unauthenticated, and why Telegram arrives by long
  polling

Disagreeing with one of these is welcome. Open an issue referencing its number.

## Contributing

Too early for a process document. The most useful thing right now is telling us
where the plan is wrong — particularly ADR-0001, since everything else is built
on it.

When code starts landing, the order of value is: finding management first
(the part that cannot be borrowed from any existing tool), then scanner
adapters, then documentation.

## Security

This tool holds credentials for every server it watches, and its database is a
map of your weaknesses. That is taken seriously — see [SECURITY.md](SECURITY.md)
for the threat model and how to report a vulnerability.

## Licence

[Apache 2.0](LICENSE). Chosen over AGPL because this is software meant to be
installed inside other people's infrastructure, and over MIT for its explicit
patent grant.
