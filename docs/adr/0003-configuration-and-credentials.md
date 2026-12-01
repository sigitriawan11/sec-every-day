# ADR-0003: Configuration layering and credential storage

- **Status**: Accepted
- **Date**: 2026-12-01
- **Supersedes**: none

## Context

Three different things need configuring, and they have almost nothing in
common:

| | Examples | Secret? | Changes | Belongs in review? |
|---|---|---|---|---|
| **Credentials** | Telegram bot token, SSH keys, registry logins | Yes | Rarely | No |
| **Operational preferences** | Which chat gets which severity, quiet hours, digest schedule | No | Often | Rarely |
| **Project definition** | Targets, scanners, gate policy | No | With the project | Yes |

Today there is one mechanism — `secday.yaml` — and one consumer, the CLI. That
works because there is nowhere else for configuration to live.

v0.2 introduces `secday serve` and a web UI, and at that moment there are two
possible sources of truth for the same settings. Deciding which wins *after*
both exist means a migration and a period where nobody can answer "why is it
behaving like that?". So it is decided now.

Two constraints shape the answer.

**The CLI must keep working without the server.** It is the cheapest way for
someone to try this, and anything that makes a server mandatory loses most
prospective users at step one.

**This tool reports committed credentials as findings.** If it encouraged
putting a bot token into a YAML file that goes into git, its own scanner would
flag that file — correctly. A product cannot recommend the thing it reports.

## Decision

### Credentials are never written in the config file

A config file refers to a credential; it never contains one. Three reference
forms, covering the three places credentials actually live:

```yaml
notifiers:
  - id: telegram
    token: env:TELEGRAM_BOT_TOKEN       # the native form in CI and systemd
    # token: file:/run/secrets/tg_token # Docker and Kubernetes secrets
    # token: store:telegram.bot_token   # the server's encrypted store
```

**The loader rejects a literal.** A field declared as a credential must hold a
reference; anything else fails to load, with an error saying which field and
what to use instead. This is cheap to implement and removes the most common
way a secret reaches a repository — not by malice, but by someone pasting a
token to "just test it" and forgetting.

### Precedence

From strongest:

1. **Environment variables** — credentials, and emergency overrides
2. **The runtime settings store** — operational preferences, written by the UI
   or the API
3. **The config file** — the project definition, and defaults for preferences
4. **Built-in defaults**

Credentials resolve only through layer 1, or through the encrypted store at
layer 2. They never come from layer 3.

### What the UI may change, and what it may not

**May**: notifier connections and their credentials, routing by severity and
project, quiet hours, digest schedules, runtime severity thresholds, enabling
and disabling a notifier.

**May not**: targets, scanners, the gate policy.

The project definition stays in the file because it is the thing a reviewer
needs to see in a pull request. Split it across a file and a database and the
question "what are we actually scanning?" stops having one answer — which is a
bad property for a security tool and a worse one during an incident.

This is scoped, not permanent. If people genuinely want to add hosts from the
UI, that is a later decision with its own record.

### Every setting shows where its value came from

The UI displays the provenance of each effective value: from the config file,
overridden here, or a built-in default.

This is not polish. A tool with two sources of truth that does not show which
one is winning will cost more support time than the feature ever saved, and
the person paying that cost is a solo maintainer.

### File-only mode

```yaml
settings_source: file   # default: "store"
```

With this set, the UI renders settings read-only and the store is ignored.
Some teams will choose this project *because* its configuration is reviewable
in a pull request, and that choice should survive the arrival of a UI.

### Credentials are write-only

Once stored, a credential is never returned by the API or displayed again. The
UI shows the last four characters, the same redaction discipline applied to
findings — a value a human can recognise without being able to exfiltrate.

A "send a test message" action exists precisely so that nobody needs to read a
token back to check it was entered correctly.

### The CLI resolves what it can, and says so when it cannot

`env:` and `file:` references work with no server. A `store:` reference does
not, and the CLI fails with a message naming the credential and offering the
environment variable to set instead — rather than silently sending nothing,
which would look exactly like an estate with no problems.

### Interactive notifiers require the server

Acknowledge and Snooze buttons are callbacks: Telegram has to reach back into
something that is still running.

| | Sends notifications | Triage buttons |
|---|---|---|
| `secday scan` | yes, one-way | no |
| `secday serve` | yes | yes |

This follows from `InteractiveNotifier` in ADR-0002 rather than being a new
constraint, but it is written down here because it is the first question
anybody asks about Telegram.

## Consequences

**Positive**

- A credential cannot reach a repository through this tool's own config, and
  the loader enforces it rather than the documentation asking nicely.
- Chat-id discovery and test-send become possible, which is most of what makes
  Telegram setup painful.
- Config-as-code survives: a team can run file-only and review every change.
- The CLI keeps working with nothing but environment variables, which is also
  exactly what CI provides.

**Negative**

- Two stores to reason about, and a provenance display that must be built
  alongside the UI rather than after it. If it slips, the layering becomes the
  confusing thing it was meant to prevent.
- Someone who configures a notifier in the UI and later wants file-only has a
  migration. An export command should land with the UI.
- `store:` references do not work from the CLI, which will surprise someone.
  The error message is the mitigation and needs to be good.

**Risks**

- Scope creep towards "manage everything in the UI". The line is drawn at the
  project definition, and moving it requires a new record, not a pull request.
- The encrypted store becomes a credential vault, which raises the value of
  compromising the server. This is already the central entry in the threat
  model, and the mitigations there — a separate key, no read-back, per-host
  scoping — apply unchanged.

## Alternatives considered

| Alternative | Rejected because |
|---|---|
| The UI is the only source of truth | Breaks the CLI-without-a-server principle, and configuration stops being reviewable — which is one of the reasons to choose this over a hosted product. |
| The file is the only source of truth | Chat-id discovery and test-send cannot be done well, and editing YAML to change quiet hours is hostile for the preference-shaped settings that change most often. |
| Allow credentials inline in the config file | The tool's own scanner would flag it, correctly. Recommending what you report is incoherent. |
| Credentials only in the encrypted store | Breaks CI and air-gapped use, where environment variables and mounted secret files are the native mechanism. |
| Two-way sync between file and store | Conflict resolution nobody understands, and a well-known way to lose someone's settings. One direction, with explicit precedence, is comprehensible. |
| No precedence rule, last writer wins | Unanswerable support questions, and behaviour that depends on the order of two edits nobody remembers making. |

## Implementation notes

Lands in `pkg/secret` and extends `pkg/config`.

```go
// Ref is a credential reference. It never holds the value.
type Ref string            // "env:NAME" | "file:/path" | "store:key"

type Resolver interface {
    Resolve(ctx context.Context, r Ref) (string, error)
}
```

- The config loader rejects a credential field whose value is not a `Ref`, and
  the error names the field and lists the accepted forms.
- Resolved values are never logged, never placed in a finding, and never
  returned by the API. The existing conformance canary check extends to cover
  configured credentials.
- `secday config show` prints the effective configuration with provenance per
  key and credentials redacted, so the CLI can answer the same question the UI
  does.
