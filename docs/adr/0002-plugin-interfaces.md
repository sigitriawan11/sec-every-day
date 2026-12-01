# ADR-0002: Plugin interfaces

- **Status**: Accepted
- **Date**: 2026-12-01
- **Supersedes**: the interface sketch in `ROADMAP.md`, which was wrong in one
  respect — see "Target is data, not behaviour".

## Context

"Use what you need" means modular, and modular means a contract. These
interfaces are the most expensive decisions in the project: changing them after
v0.4 means rewriting every adapter and breaking every third-party plugin. They
are frozen at v1.0 with a compatibility guarantee, so they should be settled
before the first adapter is written, not discovered through it.

The contract has to serve two different kinds of scanner at once:

- **In-tree Go adapters** that import trivy, gitleaks, or osv-scanner as
  libraries and run in-process.
- **External tools** that are a binary producing JSON on stdout.

And two different kinds of notifier:

- **Fire-and-forget** sinks: a webhook, an email.
- **Interactive** sinks: Telegram, where a message carries Acknowledge and
  Snooze buttons and a human's tap has to find its way back into the system.

## Decision

### Target is data, not behaviour

The roadmap sketched `Target` as an interface. That was a mistake. A target is
a value that gets stored, serialised, sent over the wire, and compared — an
interface for a pure data type is an anti-pattern in Go and would have made
persistence awkward for no benefit.

```go
type TargetKind string

const (
    TargetRepo      TargetKind = "repo"
    TargetHost      TargetKind = "host"
    TargetImage     TargetKind = "image"
    TargetSite      TargetKind = "site"
    TargetManifest  TargetKind = "manifest" // IaC files
)

type Target struct {
    ID       string            // stable; feeds FindingIdentity.TargetID
    Kind     TargetKind
    Ref      string            // path, hostname, image ref, URL
    Labels   map[string]string // env=prod, team=api, criticality=high
    Internet bool              // reachable from the public internet
}
```

`Labels` and `Internet` are the inputs to priority calculation in ADR-0001.
They live on the target rather than the finding because they describe the
asset, and a finding should never have to re-derive them.

### Scanner

```go
const APIVersion = 1

type Tier int // see ROADMAP "On-demand pentest"; 0 passive … 3 never

type ScannerMeta struct {
    ID          string       // "gitleaks", "trivy-image", "exec"
    APIVersion  int
    Classes     []FindingClass // what it can emit
    Kinds       []TargetKind   // what it can scan
    Tier        Tier           // intrusiveness
    NeedsNet    bool
    Typical     time.Duration  // for scheduling, not a timeout
}

type Scanner interface {
    Meta() ScannerMeta
    Supports(t Target) bool
    Scan(ctx context.Context, t Target, emit func(RawFinding) error) error
}
```

Three things worth calling out:

**Findings stream through a callback, not a returned slice.** A container image
scan can produce tens of thousands of findings; materialising all of them
before the core sees any is needless memory pressure and delays the first
result. A callback streams without the lifecycle bugs that channels invite in
an interface this simple.

**`ScannerMeta.Tier` is how `--production` is enforced.** The core refuses to
run any scanner above the permitted tier. Intrusiveness is declared by the
adapter and policed by the core, so safety is not something each adapter has to
remember to implement.

**Adapters emit `RawFinding`, not `Finding`.** `RawFinding` carries the
`FindingIdentity` fields plus evidence and a remediation hint. The core computes
the fingerprint, the priority, and the state. This is ADR-0001's rule made
structural: an adapter is physically unable to invent its own identity scheme.

### Notifier

```go
type EventKind string

const (
    EventFinding       EventKind = "finding"        // new, or regressed
    EventScanFailed    EventKind = "scan_failed"
    EventTargetStale   EventKind = "target_stale"   // dead man's switch
    EventAcceptExpired EventKind = "accept_expired"
    EventDigest        EventKind = "digest"
)

type Notifier interface {
    Meta() NotifierMeta
    Notify(ctx context.Context, ev Event) error
}
```

A notifier receives an `Event`, not a `[]Finding`. Several of the most
important things this system says are not findings at all: a scanner failed, a
host stopped reporting, an accepted risk expired. Typing the interface to
findings would have forced those into a shape that does not fit, or into a side
channel that every notifier reimplements.

**Notifiers are dumb transports.** Routing, deduplication, rate limiting,
digest batching, and quiet hours live in the core. A notifier formats and
delivers, nothing more. Otherwise the second notifier reimplements all of it,
slightly differently, and users get different behaviour depending on where
their alerts go.

### Interactive notifiers are an optional upgrade

```go
type Action struct {
    Kind        ActionKind // ack | snooze | false_positive
    Fingerprint string
    Actor       string
    Until       *time.Time // snooze
    Reason      string
}

type InteractiveNotifier interface {
    Notifier
    Actions(ctx context.Context) (<-chan Action, error)
}
```

Telegram implements both; a webhook sink implements only `Notifier`. The core
type-asserts for the upgrade. This is ordinary Go, and it keeps the base
interface small enough that writing a simple sink stays a twenty-line job.

### Third-party scanners: no plugin ABI before v1.0

Go's `plugin` package demands an identical compiler version and identical
dependency versions between host and plugin, and is effectively Linux-only. It
is not a foundation to build an ecosystem on.

Instead, v1.0 ships:

1. **In-tree adapters**, contributed by pull request and covered by the
   conformance suite.
2. **A generic `exec` adapter** that runs any command and maps its output —
   SARIF, CycloneDX, or a JSON shape described in config — into `RawFinding`.

The `exec` adapter covers nearly every "I want to plug in my own scanner" case
without committing the project to a binary ABI it would then have to support
forever. WASM is the likely answer later; it is explicitly deferred past 1.0.

### Versioning

`APIVersion` is a compile-time constant. Before v1.0 the interfaces may change,
and every change must appear in the changelog. From v1.0 they are frozen:
additions happen through new optional interfaces, in the manner of
`InteractiveNotifier`, never by changing an existing method.

## Consequences

**Positive**

- A new notifier is roughly twenty lines, because everything hard lives in the
  core.
- Safety tiering is enforced centrally and cannot be forgotten by an adapter.
- The `exec` adapter means contributors do not need to write Go to extend the
  tool, which widens the contributor pool considerably for a project with one
  maintainer.
- Streaming keeps memory flat regardless of scan size.

**Negative**

- The `emit` callback makes adapter code marginally less natural to write than
  returning a slice. The conformance suite absorbs most of that cost.
- No binary plugin ABI means a third-party scanner written in Rust must either
  be wrapped by `exec` or be upstreamed. This is a deliberate trade of
  flexibility for a surface the maintainer can actually support.
- `Target.Labels` being a free-form map invites inconsistency. Mitigated by
  reserving and documenting the keys the core interprets: `env`, `team`,
  `criticality`.

**Risks**

- The core becomes the place where all complexity accumulates, since notifiers
  and scanners are deliberately thin. That is the correct trade here — it is
  one codebase to get right rather than N — but it must be watched.

## Alternatives considered

| Alternative | Rejected because |
|---|---|
| `Target` as an interface | It is data. An interface makes persistence and comparison awkward and buys nothing. |
| `Scan` returns `[]Finding` | Memory pressure on large scans, and no result is visible until the scan ends. |
| Channels instead of a callback | More lifecycle to get wrong — closing, cancellation, goroutine leaks — in exchange for nothing at this interface's complexity. |
| `Notify(ctx, []Finding)` | Cannot express scan failure, staleness, or expiry, which are among the most important things the system says. |
| Dedup and rate limiting inside notifiers | Every notifier reimplements it, inconsistently, and behaviour varies by destination. |
| Go `plugin` package | Identical compiler and dependency versions required; effectively Linux-only. |
| WASM plugins at v1.0 | The right long-term answer, but too much to carry while the core is still unstable. Deferred, not rejected. |

## Implementation notes

Lands in `pkg/plugin/`. The conformance suite in `pkg/plugin/conformance` must
assert, for every registered adapter:

1. `Meta().APIVersion == APIVersion`.
2. `Supports` is consistent with `Meta().Kinds`.
3. Every emitted `RawFinding` carries non-empty evidence.
4. No raw secret value appears in any emitted field.
5. `Scan` respects context cancellation within one second.
6. Two runs over identical input emit identical identities — the stability
   requirement from ADR-0001.
