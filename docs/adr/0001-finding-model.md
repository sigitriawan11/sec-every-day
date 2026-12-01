# ADR-0001: Finding identity, lifecycle, and deduplication

- **Status**: Accepted, amended 2026-12-01 (Amendment 1)
- **Date**: 2026-12-01
- **Supersedes**: none

## Context

Finding management is the part of this project that cannot be borrowed from
anywhere else. Scanners are a commodity; the layer that gives a finding an
identity, a history, and a state is the product.

Three things in v0.1 fail outright if this model is wrong:

1. **The CI gate.** It fails the build only on findings the change introduced.
   That requires comparing against a baseline, which requires an identity that
   survives between scans. If a fingerprint shifts when a line number shifts,
   the gate goes red on noise, somebody sets `continue-on-error: true`, and the
   tool becomes decoration.
2. **Deduplication.** Trivy and osv-scanner will report the same CVE in the
   same package. Two alerts for one problem is how alert fatigue begins.
3. **Lifecycle.** "Fixed then came back" is a far stronger signal than "new".
   It cannot be expressed at all without stable identity.

The identity must survive line shifts, file moves, scanner version upgrades,
dependency version bumps, and image rebuilds. It must not survive an actual
change in the underlying issue.

## Decision

### Two keys, not three

An early sketch had three keys — fingerprint, dedup key, group key. That was
wrong. Deduplication is not a separate concern: **if two scanners describe the
same issue in the same place, they should produce the same fingerprint.**
Merging then happens by construction.

So there are two:

| Key | Answers | Used by |
|---|---|---|
| `Fingerprint` | "Is this the same issue in the same place as before?" | baseline diff, lifecycle, dedup |
| `GroupKey` | "Do these belong in one notification?" | notification collapsing, reporting |

Example — `CVE-2024-1234` in `lodash` across 50 container images:

- 50 distinct `Fingerprint`s, each with its own lifecycle, because fixing it in
  one image does not fix the other 49.
- 1 `GroupKey`, so Telegram receives one message about one CVE affecting 50
  images, not 50 messages.

### Fingerprints are computed by the core, never by adapters

An adapter returns a `FindingIdentity` — normalised, structured fields. The
core hashes it.

This is deliberate. If adapters computed their own hashes they would each
invent a scheme, two scanners would never agree on the same issue, and
deduplication would be impossible. It also means the hash function can be
changed in one place.

```go
type FindingIdentity struct {
    Class      FindingClass // secret | dependency | host | web | iac | container
    RuleID     string       // normalised rule or vulnerability id, e.g. "CVE-2024-1234"
    TargetID   string       // stable id of the repo, host, image, or site
    Locator    string       // class-specific; see table below
    Qualifier  string       // optional second axis, e.g. a parameter name
}

func (i FindingIdentity) Fingerprint() string // sha256, hex, first 32 chars
```

### What goes into the hash, per class

The exclusions matter more than the inclusions.

| Class | `Locator` | Deliberately excluded | Why |
|---|---|---|---|
| `secret` | `sha256(secret value)` + file path | line number, commit, branch | Reformatting must not create a new finding. The raw secret is never stored. |
| `dependency` | ecosystem + package name | **package version** | A bump from 4.17.20 to 4.17.21 that does not fix the CVE is the same unresolved issue. If it does fix it, the finding disappears from the scan and is marked fixed by the normal path. |
| `container` | image repository + package | tag, digest | A rebuild of the same image is not a new finding. |
| `host` | check id + host id | observed value, timestamp | The check either passes or it does not. |
| `web` | normalised path (`/user/123` → `/user/{id}`) | query values, scheme, default ports | Path parameters are not distinct findings. |
| `iac` | file path + resource address | line number | Resource address is stable under reordering; line numbers are not. |
| `code` | file path + enclosing symbol | line number, snippet | Added by Amendment 1 below. |

Path normalisation for the `web` class is the one piece of real logic here:
numeric and UUID-shaped segments collapse to placeholders, otherwise a scan of
a site with 10,000 user pages produces 10,000 findings.

### Lifecycle

```
                   ┌──────────────┐
      new  ────────▶     open     ◀──────── accepted expired
                   └──────┬───────┘
          ┌───────────────┼────────────────┐
          ▼               ▼                ▼
   ┌────────────┐  ┌────────────┐   ┌──────────────┐
   │  accepted  │  │   fixed    │   │false_positive│
   │ (until N)  │  │            │   │              │
   └────────────┘  └──────┬─────┘   └──────────────┘
                          │ seen again
                          ▼
                   ┌────────────┐
                   │ regressed  │
                   └────────────┘
```

| State | Meaning |
|---|---|
| `open` | Present in the latest successful scan, not acted on |
| `accepted` | Risk accepted by a human. **`until` is mandatory.** |
| `false_positive` | Not a real issue. Carries a reason and the evidence hash. |
| `fixed` | Absent from the latest successful scan of the same target |
| `regressed` | Was `fixed`, then seen again |

Rules:

- `regressed` notifies at one severity level **above** the finding's own.
  Something that was fixed and came back means a control failed, and that is
  worth more attention than a newly discovered issue.
- An `accepted` finding whose `until` date passes returns to `open` and
  notifies. Acceptance without an expiry becomes permanent, and nobody
  remembers why — so there is no way to express it.
- A `false_positive` is suppressed, but the suppression is keyed to the
  evidence hash. If the evidence changes materially, it resurfaces.

### The rule that prevents the worst failure

> **A finding may only be marked `fixed` if the scan that failed to observe it
> completed successfully on that target.**

A scanner that crashes, times out, or cannot authenticate reports nothing.
Without this rule, one broken SSH key silently marks every finding on that host
as fixed, and the system reports total success at the exact moment it has gone
blind. A failed scan marks the target `stale` and notifies; it never advances
any lifecycle state.

This is the same principle as the dead man's switch: silence is not safety.

### Severity is reported; priority is computed

```go
Severity  string  // critical | high | medium | low | info — as reported, never mutated
Priority  int     // 0-100, derived, recomputed on every ingest and feed update
```

`Priority` is a function of severity, KEV membership, EPSS score, whether the
asset is internet-facing, and asset criticality. The inputs are stored
alongside the result so that a priority can always be explained — "critical
because KEV and internet-facing" is actionable; an unexplained 94 is not.

Severity is never overwritten by this calculation. An operator override is a
third, separate field.

### Evidence is mandatory and redacted

Every finding carries evidence: a code excerpt, a command's output, an HTTP
request and response pair. A finding without evidence is rejected at ingest by
the adapter conformance test.

Secret values are **never** stored in plaintext — only `sha256` plus a
four-character prefix, enough for a human to recognise which credential is
meant. The database of this tool is a map of its users' weaknesses; it must not
also be a credential store.

### Baseline format

A baseline is a sorted list of fingerprints plus the scan context that produced
them. The CI gate fails when a fingerprint is present that the baseline does
not contain **and** its priority meets the configured threshold.

Baselines live in the repository or are fetched from the server. They are
intentionally dumb and diffable — a reviewer should be able to read a baseline
change in a pull request.

## Consequences

**Positive**

- Deduplication is structural rather than a heuristic applied afterwards.
- The CI gate is stable under refactoring, which is what makes it survivable.
- "Fixed then regressed" becomes expressible, and it is the highest-signal
  state in the system.
- Changing the hash function is a one-place change.

**Negative**

- Adapters carry the normalisation burden: ecosystem names, package names, and
  paths must be canonical before they reach the core. This is enforced by the
  conformance suite rather than by review.
- Excluding version from dependency fingerprints means a finding persists
  across a bump that does not fix it. This is intended, but it will surprise
  people who expect a new version to mean a new finding.
- Excluding the tag from container fingerprints collapses `api:v3` and
  `api:v4`. Teams that promote by tag may want these separated; if that demand
  appears, it becomes a per-target configuration option, not a change to the
  scheme.

**Risks**

- If `web` path normalisation is too aggressive, genuinely distinct endpoints
  merge and a real finding is hidden. The normaliser needs its own test corpus.
- A fingerprint scheme change invalidates every stored baseline. Any future
  change must be versioned, with the version carried in the fingerprint prefix
  so that old and new can coexist during migration.

## Alternatives considered

| Alternative | Rejected because |
|---|---|
| A UUID per finding per scan | No identity between scans, so no lifecycle and no baseline. |
| Use the scanner's native finding ID | Unstable across scanner versions, and not comparable between scanners — which defeats deduplication entirely. |
| Hash the complete finding content | Every cosmetic change in scanner output — a reworded title, a new field — creates a phantom "new" finding. |
| Three keys: fingerprint, dedup key, group key | Deduplication is not a separate concern. One correctly-scoped fingerprint does the job, and three keys means three chances to get it wrong. |
| Let adapters compute fingerprints | Guarantees that no two scanners ever agree on the same issue. |

## Amendment 1 — the `code` class (2026-12-01)

Found while writing the `exec` adapter, which is the right time to find it.

The six original classes had nowhere to put a static-analysis finding. Semgrep
reports SQL injection in application code: that is not a vulnerable dependency,
not a leaked credential, and not a misconfigured manifest. Forcing it into
`iac` — which the first adapter test did — makes that class mean nothing, and a
class that means nothing cannot be used to route, filter, or prioritise.

So `code` is added, with this fingerprint rule:

| Class | `Locator` | `Qualifier` | Excluded |
|---|---|---|---|
| `code` | normalised file path | enclosing symbol | line number, snippet text |

The symbol is the function or class the tool reports, through SARIF's
`logicalLocations`. The line number is excluded for the usual reason: it moves
on every edit above it, and identity that moves produces phantom findings in
the CI gate.

**The trade, stated plainly.** Two occurrences of the same rule inside the same
function collapse into one finding. That is intended — one bad pattern in one
function is one thing for a person to go and fix — but it is a real loss of
granularity and should be known rather than discovered. The alternatives were
worse: including the line makes every reformat look like a fresh problem, and
hashing the snippet means any edit to the surrounding code resurfaces a finding
that was already triaged.

A tool that reports no symbol falls back to rule plus file, which merges more
aggressively still. Configs should prefer tools that emit logical locations,
and `configs/scanners/semgrep.yaml` does.

**Why now rather than at v0.3**, where the roadmap places SAST: the cost of
adding a class is near zero today — nothing is stored, no third-party adapter
exists — and it rises with every one of those. Deferring would have meant
shipping an adapter whose own example config was wrong.

## Implementation notes

Lands in `pkg/finding/`. The adapter conformance suite must assert:

1. The same input scanned twice produces identical fingerprints.
2. A whitespace-only change to a source file does not change any fingerprint.
3. Two different adapters reporting the same CVE in the same package of the
   same target produce one merged finding carrying two sources.
4. No finding is emitted without evidence.
5. No raw secret value appears anywhere in a serialised finding.
