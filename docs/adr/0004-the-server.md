# ADR-0004: The server

- **Status**: Accepted
- **Date**: 2026-12-01
- **Supersedes**: none

## Context

`secday serve` turns a command that runs and exits into a process that stays
up. That changes several things at once, and each of them is expensive to
reverse once there is data in it and installations depending on it.

Four constraints shape every decision below.

**The CLI must keep working without the server.** It is the cheapest way for
somebody to try this, and anything that makes a server mandatory loses most
prospective users at step one. Whatever the server stores, a laptop with no
server must still be able to scan.

**This process is the highest-value target in the estate.** It holds
credentials for every host it watches and a database that is an organised map
of their weaknesses. Design decisions that would be merely untidy elsewhere are
dangerous here.

**It runs on a 1 GB VPS**, often behind NAT, usually without a public
hostname or a certificate.

**Nobody is watching a terminal.** On the CLI, a failed notification hides
nothing because the report is already on stdout. Here, a notification that
fails silently is the whole failure.

## Decision

### One store, with the baseline as a stated exception

Everything the system remembers — findings and their history, scan outcomes,
snapshots, events, the audit trail — moves into **SQLite**, at
`.secday/secday.db`. The CLI opens the same file directly. There is one format
and one truth, and a project scanned by both a laptop and a server does not
end up with two.

**The baseline stays a JSON file in the repository.** It is the one piece of
state whose whole purpose is to be read by a person in a pull request: "these
findings are accepted, and this change adds one." Moving it into a database
would make that review impossible, and the review is the point.

SQLite rather than Postgres because the target installation is five VPSes and
one maintainer, and a second service to run, back up and upgrade is a real
cost against no benefit at that size. `modernc.org/sqlite` rather than
`mattn/go-sqlite3` because it is pure Go: cross-compilation stays one command
and the binary keeps having no C dependency.

Postgres remains possible later behind the same interface. It is not promised.

Migrations are numbered, forward-only, and run on open from the first release.
A user who is forced to drop their database on upgrade does not upgrade again.

### serve is one process with four jobs

The scheduler, the HTTP API, the web UI, and the Telegram poller run in one
binary and one process. Splitting them would mean a second thing to deploy and
supervise, on hardware that was chosen for being small.

`--no-schedule` runs the API and UI alone, for an installation that drives
scans from CI and wants the server only for history and triage.

### It binds to loopback, and refuses to leave it without authentication

```
listen: 127.0.0.1:7777     # the default
```

Binding to any other address **fails to start** unless authentication is
configured. Not a warning, not a log line — a refusal.

This is the same shape as the tier ceiling in ADR-0002: the dangerous thing is
structurally unavailable rather than merely discouraged. An unauthenticated
instance of this server on a public address hands over every credential it
holds and a complete map of what is weak. That is not a mistake anybody should
be able to make by leaving a field blank.

Exposure beyond loopback should normally be a reverse proxy or an SSH tunnel.
The built-in authentication exists so that an operator who does expose it
directly is not unprotected, not to encourage it.

### Authentication: one token, one session cookie

A single shared token, supplied as a credential reference exactly like every
other (ADR-0003):

```yaml
server:
  listen: 0.0.0.0:7777
  token: env:SECDAY_TOKEN
```

The API accepts it as a bearer token. The UI exchanges it once for a session
in an `HttpOnly`, `SameSite=Lax`, `Secure`-when-TLS cookie.

Per-user accounts and RBAC are deferred to v1.0, as ADR-0003 already states.
A three-person team sharing one token is a real and common arrangement; a
half-built user system is worse than an honest shared secret.

### Telegram arrives by long polling, not a webhook

Buttons need Telegram to reach back into something that is running. The two
ways are a webhook and long polling.

A webhook needs a publicly reachable HTTPS endpoint with a valid certificate —
which means exposing this server, the thing the previous decision is built to
avoid, and acquiring a certificate on a host that may have no public name at
all. Long polling works from behind NAT, needs no inbound connection, no
certificate, and no public hostname.

So: long polling, with a webhook available later for installations that want
it.

**Actions are accepted only from configured chats.** Anybody who finds the bot
can message it, and a callback is just a message. A tap that does not come
from a chat the configuration names is discarded, and the attempt is recorded.
Without this, the triage interface is an unauthenticated write endpoint for
anybody who knows the bot's name.

### Scheduling: an interval, jitter, and a window

```yaml
schedule:
  - targets: ["repo:*"]
    every: 6h
  - targets: ["site:*"]
    every: 1h
    window: "01:00-05:00"   # optional
```

Durations rather than cron expressions. Cron buys precision this does not need
and brings a syntax everybody gets wrong at least once. Every interval carries
jitter, so an installation watching forty targets does not start forty scans on
the same second after a restart.

### The kill switch is a file

```
.secday/HALT
```

Checked before every scan starts. Present means no scan begins, whatever the
scheduler thinks and whatever the API is doing.

A file, because a kill switch is needed exactly when things are going wrong,
and an API endpoint is useless if the process is wedged or the database is
locked. `secday halt` writes it and the API can write it too, but neither is
required: `touch .secday/HALT` works from a shell, from a config management
tool, and from somebody's phone over SSH.

A running scan is cancelled through the context; one that ignores cancellation
is a bug in that scanner, which the conformance suite already tests for.

### A failed notification is an event

On the CLI, delivery failures print to stderr and do not change the exit code,
because the full report is already on stdout.

Here nobody is watching. So a notification that fails is recorded as an event,
retried with backoff, and — if every sink has been failing for longer than a
threshold — written to the log at error level and surfaced on the dashboard as
a banner. The system has to be able to say "I have been unable to tell you
anything for six hours", because the alternative is indistinguishable from
there being nothing to say.

The scheduled self-test from v0.1 keeps running for the same reason.

### The web UI

Go `html/template` and htmx, with assets embedded in the binary. No build
step, no `node_modules`.

A security tool with a dependency tree of twelve hundred packages undermines
its own argument, and a single maintainer cannot also maintain a front-end
build chain. The UI's job is browsing history and triage; the decisions people
make most often happen in Telegram and in CI.

## Consequences

**Positive**

- One store format, so the laptop and the server agree.
- The baseline stays reviewable, which is what makes the gate adoptable.
- The worst configuration mistake available — an exposed, unauthenticated
  server — is impossible rather than discouraged.
- Long polling means the common deployment needs no inbound connectivity, no
  certificate, and no public name.
- The kill switch works when nothing else does.

**Negative**

- SQLite means one writer. A busy installation will see contention between a
  scheduled scan and an interactive request; the write path has to be short
  and batched. This is the cost of not running a second service.
- A shared token is a shared token. It cannot say who acknowledged a finding,
  which the audit trail will therefore record as "the token holder" until
  v1.0.
- Long polling holds an outbound connection open continuously, which a
  restrictive egress policy may notice.
- Moving state and snapshots out of their JSON files is a migration, and one
  that has to run correctly the first time.

**Risks**

- The database becomes a credential vault with a map of weaknesses beside it.
  This is already the central entry in the threat model; the mitigations there
  — a separate encryption key, no read-back, per-host scoping — carry over
  unchanged and become more important, not less.
- "One process, four jobs" invites the scheduler to starve the API under load.
  Scans run in bounded workers; the HTTP server must never wait on them.

## Alternatives considered

| Alternative | Rejected because |
|---|---|
| Keep the JSON files and have the server read them | Findings history and events do not fit, and concurrent writes from a scheduler and an API need a database. |
| Move the baseline into the database too | Its purpose is to be reviewed in a pull request. In a database it cannot be. |
| Postgres as the default | A second service to run, back up and upgrade, at an installation size where SQLite is not the constraint. |
| mattn/go-sqlite3 | CGO, which costs the single-command cross-compile and the C-free binary. |
| Bind to 0.0.0.0 by default with a warning | Warnings are read after the incident. The refusal is the feature. |
| No built-in authentication, proxy only | Correct for most installations, but it leaves the one who exposes it directly with nothing at all. |
| Telegram webhook | Needs a public HTTPS endpoint with a certificate, which means exposing the server we just decided to keep on loopback. |
| Accept callbacks from any chat | The triage interface becomes an unauthenticated write endpoint for anybody who knows the bot's name. |
| Cron expressions for scheduling | Precision this does not need, and a syntax everybody gets wrong at least once. |
| An API-only kill switch | Useless exactly when it is needed: when the process is wedged. |

## Implementation notes

- `pkg/store` holds the SQLite schema, the migration runner, and the
  repository types. `pkg/state` and `pkg/snapshot` move behind it, keeping
  their current interfaces so nothing above them changes.
- The first migration imports an existing `state.json` and `snapshots.json`
  when it finds them, then leaves them alone rather than deleting them.
- `cmd/secday/serve.go` wires the scheduler, the HTTP server, and the Telegram
  poller, each cancellable through one context.
- `telegram.Notifier` gains `Actions(ctx)` and becomes an
  `InteractiveNotifier` only when constructed with the chat allowlist.
- The halt file is checked in the scheduler loop and in `cmd/secday/scan.go`,
  so `touch .secday/HALT` stops a CI run too.
