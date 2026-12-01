# Roadmap

> Status: pre-alpha. Nothing here is released yet. This document is the plan,
> and it is deliberately opinionated so that contributors can disagree with
> something concrete.

## What this is

A security control plane for people who have a handful of servers and repos,
not a security team.

The tools that already exist are either too heavy (Wazuh needs an indexer and
~4 GB of RAM), too narrow (Dependency-Track only understands components), too
enterprise (DefectDojo is built for AppSec teams and has no concept of a
server), or paid and locked to one platform (GitLab Ultimate, GitHub Advanced
Security).

So the solo developer with five VPSes and eight repositories runs nothing at
all, or runs `gitleaks` in CI with no aggregation, no lifecycle, and no
notification that anyone reads.

This project targets exactly that gap.

## Who it is for

- Solo developers and teams of two to five
- Self-hosted infrastructure: VPS, bare metal, small cloud footprints
- People who deploy with SSH, Docker Compose, or a simple CI pipeline

## Who it is not for

- Organisations that already run a SIEM — use that instead
- Kubernetes-first platforms — Trivy Operator fits better
- Teams needing a certified compliance product

---

## Design principles

**1. Noise is the enemy, not missed detections.**
Detection is the easy part; the scanners are free and already written. Systems
like this die because week one ships 400 alerts, week two someone writes a
Slack filter, and week three nobody reads them. Every feature is judged by
whether it raises or lowers the signal-to-noise ratio.

**2. Orchestrate scanners, do not write them.**
Trivy, gitleaks, nuclei, osv-scanner, syft, and checkov are maintained by
larger teams with daily-updated vulnerability data. The value of this project
is the layer above them: normalisation, correlation, lifecycle, and noise
control. A pull request that adds a hand-written CVE parser will be declined.

**3. Not everything is real-time.**
Three tiers, with different machinery behind each:

| Tier | Latency | Examples |
|---|---|---|
| Event-driven | < 1s | secret pushed, webhook from CI |
| Near-real-time | seconds to minutes | scan on deploy, heartbeat, config drift |
| Periodic | hours to days | full host audit, DAST, certificate expiry |

**4. The CLI must be useful without the server.**
`secd scan` on a laptop is the cheapest possible entry point. Requiring a
server on day one loses most prospective users at step one.

**5. Must run on a 1 GB VPS.**
SQLite by default, Postgres optional. No Elasticsearch, no message broker, no
mandatory container orchestrator. If a feature cannot fit in that budget, it
belongs in a different project.

**6. Never phone home.**
No telemetry, no mandatory account, no outbound request that is not documented.
The users of a security tool are paranoid, and they are right to be.

**7. Portable in and out.**
SARIF for code findings, CycloneDX for SBOMs, both directions. Users who know
they can leave are the ones willing to arrive.

---

## Non-goals

Stated explicitly so that scope creep has something to collide with.

- **Runtime host monitoring with an agent.** eBPF, file integrity monitoring,
  and process anomaly detection are a multi-year project and put us head to
  head with Wazuh. Possibly post-1.0, as a separate optional component.
- **Automated exploitation of production.** See the pentest section.
- **Post-exploitation tooling.** Privilege escalation chains and lateral
  movement will not be automated here, in any release.
- **Being a SIEM.** We are not ingesting all logs from everywhere.
- **A hosted SaaS.** Self-hosted is the product.

---

## Architecture

```
secd (CLI)          Runs in CI, in a pre-commit hook, or by hand.
                    Scans, diffs against a baseline, exits non-zero.
                    Works completely standalone.

secd serve          Receives results, stores them, deduplicates, tracks
                    lifecycle, notifies, and runs scheduled agentless checks
                    against configured targets.
```

The CLI is a single static binary. The server is the same binary with a
different subcommand.

### The three plugin interfaces

These are the most expensive decisions in the project: changing them after v0.4
means rewriting every adapter and breaking every third-party plugin. They are
frozen at v1.0 with a compatibility guarantee.

- `Scanner` — produces findings from a target, streamed through a callback.
  Declares its intrusiveness tier, which the core enforces.
- `Notifier` — delivers an `Event` (not just findings: scan failures, stale
  targets, and expired acceptances matter too). Dumb transport; routing,
  deduplication, and batching live in the core. Interactive sinks such as
  Telegram add an optional `Actions` channel for inline button taps.
- `Target` — a plain struct, not an interface: a repo, host, image, site, or
  manifest, with labels and an internet-facing flag that feed prioritisation.

Third-party scanners plug in through a generic `exec` adapter rather than a
binary ABI. Go's `plugin` package is not a viable foundation; WASM is deferred
past 1.0.

**See [ADR-0002](docs/adr/0002-plugin-interfaces.md) for the full signatures
and the reasoning.** Finding identity, deduplication, and lifecycle are settled
separately in [ADR-0001](docs/adr/0001-finding-model.md).

### Tech decisions

| Decision | Choice | Why |
|---|---|---|
| Language | **Go** | The entire security tooling ecosystem is Go. Trivy, gitleaks, nuclei, osv-scanner, syft, and cosign can be imported as libraries rather than shelled out to. Fast compiles and simple concurrency matter when the maintainer count is one. |
| Database | **SQLite** (`modernc.org/sqlite`, pure Go) | No CGO, so cross-compilation stays a single command. Postgres as an opt-in for larger installs. |
| Web UI | **Go templates + htmx** | A single maintainer cannot also maintain a SPA. |
| Config | YAML with environment overrides | Sane zero-config defaults; YAML only for people who want depth. |
| Migrations | From v0.1 | Users who are forced to drop their database on upgrade do not upgrade again. |

Rust was considered and rejected for the core: the leverage from importing the
Go security ecosystem outweighs the memory footprint difference, which is
roughly 30 MB versus 10 MB and irrelevant on the target hardware. If an
optional runtime agent is ever built, Rust is the right language for that
component specifically.

---

## Milestones

### v0.1 — Foundation

The smallest thing that is genuinely useful. Ships when a user can go from
`docker compose up` to a real finding in Telegram in under ten minutes.

**Scanning**
- Secret scanning across the working tree and full git history
- Dependency vulnerability scanning (SCA)
- Detection of committed `.env` files, private keys, and `.git` directories

**Finding management — the core of the product**
- Stable fingerprints that survive across scans
- Lifecycle: `new → triaged → accepted → fixed → regressed`
- Deduplication across scanners (the same CVE from two tools is one finding)
- Grouping (one CVE across 50 images is one issue, not 50 alerts)

**CI/CD gate**
- **Baseline diff: the gate only fails on findings the change introduced.**
  Without this, a team with 300 pre-existing findings will never enable the
  gate — they will set `continue-on-error: true` and the tool becomes
  decoration.
- Severity threshold policy
- Waiver file with mandatory expiry date and reason
- Offline mode with a cached vulnerability database
- Ready-made GitHub Action and GitLab CI example

**Notification**
- Telegram with routing by severity and project
- Inline buttons: Acknowledge / Snooze / False positive
- Deduplication window and rate limiting
- Actionable payloads: what, where, evidence, and the fix

**Prioritisation**
- CISA KEV feed (CVEs known to be exploited in the wild)
- EPSS scores
- Internet-facing flag

**Integrity**
- Dead man's switch: a check that stops reporting raises a high-severity alert
- "Scanner failed to run" is distinguished from "scanner found nothing"
- Scheduled synthetic finding to prove the notification path still works

### v0.2 — Server and scheduled checks

- `secd serve`: SQLite store, finding lifecycle, minimal web UI
- Asset inventory and discovery
- TLS: expiry, protocol version, weak ciphers, incomplete chains
- Open port diffing against a baseline
- HTTP security headers and cookie flags
- DNS: SPF, DKIM, DMARC, CAA
- Subdomain takeover detection
- Exposed file detection: `.env`, `.git/`, `backup.sql`, directory listings
- Kill switch: one command halts every scan
- **Diff as a universal primitive** — ports, config hashes, DNS records,
  certificate fingerprints, dependency sets, `authorized_keys`, users, and cron
  are all snapshots compared over time. One mechanism, many detections. The
  rule is simply: changed without a deploy is suspicious.

### v0.3 — Infrastructure and containers

- Container image scanning (OS packages and application dependencies)
- Dockerfile linting: running as root, `latest` tags, secrets in layers
- Secret scanning inside image layers
- SBOM generation (CycloneDX)
- IaC scanning: Terraform, Docker Compose, Kubernetes manifests
- Agentless host audit over SSH:
  - SSH configuration (`PermitRootLogin`, `PasswordAuthentication`, port)
  - OS package vulnerabilities and unattended-upgrade status
  - Account audit: duplicate UID 0, passwordless accounts, service shells
  - `authorized_keys` inventory across all hosts
  - sudoers audit
  - EOL distribution and kernel
  - NTP synchronisation and disk capacity
- Exposed data services: Postgres, MySQL, MongoDB, Elasticsearch, and the
  perennial unauthenticated Redis

**Backup and recovery** — the least-built, most-saving category. Detection is
not the answer to ransomware; a backup proven to restore is.
- Backup ran on schedule
- Backup size sanity check (alert on a sudden shrink, not just on failure)
- Backups are encrypted
- An offsite copy exists

### v0.4 — On-demand pentest

**User-triggered only. There is no scheduled active scanning in any release.**

The operator points the tool at one specific application and starts the run.
This is an explicit, deliberate act, not a background job — which removes an
entire category of accident and makes the authorisation story honest.

**Tiers**

| Tier | What | Default |
|---|---|---|
| 0 — Passive | Read config, headers, versions, manifests | Always on |
| 1 — Active, non-intrusive | Version detection, detection-mode nuclei templates, endpoint discovery | Enabled for a triggered run |
| 2 — Active, intrusive | Real exploit PoCs, SQLi payloads, auth bypass attempts | Explicit opt-in per run |
| 3 — Post-exploitation | Privilege escalation, lateral movement | **Never** |

**The framing is verification, not attack.**
The point is not to break into your own server. It is to turn findings from
*possible* into *confirmed*. A scanner reports CVE-2024-XXXX in a library;
running the proof of concept once answers whether it is actually exploitable in
this configuration, and attaches the request and response as evidence. This
attacks the noise problem at its root — not by filtering, but by proving.

**Grey box is the advantage.**
Conventional pentest tooling is blind and fires thousands of templates at a
target. We already have an inventory: we know it is Laravel 10 on PHP 8.2 with
Redis behind it. So we run the forty templates that matter instead of eight
thousand. Faster, far fewer false positives, and far politer to the server.

**Host-side enumeration** (read-only, therefore safe on production):
- SUID/SGID binaries, world-writable paths, writable cron entries
- sudo misconfigurations, services running as root
- Credentials sitting in application config files
- Audit of deployed scripts in web roots: wrong permissions, hardcoded
  secrets, files writable by the web server
- Whether any of the above is reachable over HTTP — the bridge between host
  findings and web findings

**Mandatory safety controls, shipped before the first offensive line of code:**
1. A scope file listing permitted targets. Anything outside it is **refused**,
   not warned about. Opt-in, never opt-out.
2. Ownership verification for external targets via DNS TXT record or a file in
   the web root.
3. Safe mode by default: no destructive payloads, no writes, no brute forcing
   of real accounts.
4. Rate limiting, concurrency caps, and maintenance windows.
5. `--dry-run` that prints the exact payloads before any are sent.
6. Full request and response logging as evidence.
7. A `--production` flag that caps the run at Tier 1 regardless of other
   configuration.

Controls 1 and 2 are not paperwork. Without them this project gets forked into
an attack tool within a week.

### v0.5 — Correlation

This is where the project stops being a collection of scanners.

- **Assets stored as a graph** — server, service, dependency, domain,
  certificate, secret — rather than a flat table
- **Attack path queries** over that graph:

  > `DB_PASSWORD` leaked in repo A → the same credential is in use on server B
  > → port 5432 on server B is bound to `0.0.0.0`
  >
  > That is not three medium findings. It is one critical attack path.

- Asset criticality weighting (`severity × asset criticality`)
- External exposure validation: confirm a finding is reachable from the
  internet before labelling it critical, since many are already behind a cloud
  firewall or NAT
- **Canary tokens** — plant credible fake credentials in dummy `.env` files,
  buckets, and database tables. If one is ever used, you have been breached,
  with zero false positives. Roughly 200 lines of code for the
  highest-quality signal in the entire system.
- Secret rotation integrations: detecting a leaked token is half the job;
  revoking it is the other half

### v0.6 — Reporting and compliance

- Trend summaries and mean time to remediation
- Mapping to CIS, ISO 27001 Annex A, and OWASP Top 10
- PDF, CSV, and JSON export
- Audit evidence collection
- Incident cases: related findings grouped onto a timeline
- Offline update bundles for air-gapped environments
- Importers from DefectDojo and generic SARIF, so nobody loses history by
  migrating

### v1.0 — Stability

- Plugin interfaces frozen with a compatibility guarantee
- Migration path tested across every prior release
- Documentation: quickstart, recipe per use case, published threat model
- Third-party security review of this tool
- Signed releases

---

## Security of this tool

This system holds credentials to every server it watches, and its database is a
complete map of your weaknesses. If it is compromised, the attacker does not
need to hunt for anything — we have compiled the list for them.

- Per-host, short-lived credentials. Never one key for the whole fleet.
- **Agents, if they ever exist, send upward only and never accept commands.**
  An agent that executes instructions from the server is remote code execution
  as a service across the entire fleet.
- Encrypted secret storage (age/SOPS).
- Scanners run sandboxed. They parse untrusted input by design; that is an
  attack surface.
- No standing root. Read-only access wherever the check allows it.
- Signed releases, and `SECURITY.md` with a disclosure policy from day one.
- A published threat model. For a tool that asks to be installed next to
  production, this is what earns the install.

---

## Open questions

Input welcome — opening an issue is the right place.

- **Licence.** Apache 2.0 maximises adoption. AGPL prevents someone else
  running it as a SaaS. This must be settled before the first outside
  contribution lands, because changing it afterwards is a legal ordeal.
- **Project and binary name.** `secd` is a working placeholder.
- **Postgres timing** — at what install size does SQLite stop being enough?
- **Plugin distribution** — Go plugins are painful. Subprocess with a JSON
  contract, or WASM?
- **Does the web UI belong in v0.2, or is Telegram plus CLI enough until
  v0.5?**

---

## How to help

The most valuable contributions, roughly in order:

1. Finding management: fingerprinting, deduplication, grouping, lifecycle.
   This is the part that cannot be borrowed from any existing tool, and it is
   what will make people choose this over wiring five scripts together
   themselves.
2. Scanner adapters that conform to the `Scanner` interface.
3. Documentation and recipes for real setups.
4. Telling us where this plan is wrong.

Scanners are a commodity. The layer above them is the product.

---

# Appendix A — Capability matrix

The milestone sections above explain *why*. This matrix exists so that nothing
is quietly dropped. Every capability has a target release; `post-1.0` means it
is wanted but not committed.

A capability landing earlier than its tag is fine. A capability shipping
without a row here is not — add the row in the same pull request.

## A1. Code and repository

| Capability | Target |
|---|---|
| Secret scanning across working tree and full git history | v0.1 |
| Dependency vulnerabilities (SCA) | v0.1 |
| Committed `.env` files, private keys, `.git` directories | v0.1 |
| Lockfile missing or out of sync with its manifest | v0.2 |
| SAST: injection, XSS, path traversal, unsafe deserialisation | v0.3 |
| SBOM generation (CycloneDX) | v0.3 |
| CI workflow audit: unpinned actions, `pull_request_target` misuse | v0.3 |
| Outdated dependencies (debt, not a vulnerability) | v0.3 |
| Branch protection settings via platform API | v0.6 |
| Commit signature verification | v0.6 |
| Licence compliance (copyleft inside proprietary code) | v0.6 |
| Dependency confusion and typosquatting | post-1.0 |

## A2. Containers and supply chain

| Capability | Target |
|---|---|
| Image scan: OS packages and application dependencies | v0.3 |
| Dockerfile lint: root user, `latest` tag, secrets in layers | v0.3 |
| Secret scanning inside image layers | v0.3 |
| Base image EOL and staleness | v0.3 |
| Image unexpectedly public in a registry | v0.6 |
| Artifact signing and verification (cosign) | v0.6 |
| SLSA provenance attestation | post-1.0 |

## A3. Infrastructure as code

| Capability | Target |
|---|---|
| Terraform/Pulumi: public buckets, open security groups, unencrypted volumes | v0.3 |
| Docker Compose: `0.0.0.0` binds, dangerous mounts, `privileged` | v0.3 |
| Kubernetes manifests: privileged, hostNetwork, no securityContext, no limits | v0.3 |
| Helm chart values | v0.6 |
| Drift between declared IaC and observed reality | v0.5 |
| Ansible playbooks | post-1.0 |

## A4. CI/CD gate

| Capability | Target |
|---|---|
| Baseline diff — fail only on findings the change introduced | v0.1 |
| Severity threshold policy | v0.1 |
| Waiver file with mandatory expiry and reason | v0.1 |
| Offline mode with a cached vulnerability database | v0.1 |
| GitHub Action and GitLab CI templates | v0.1 |
| Findings posted as a pull request comment | v0.2 |
| Per-environment policy (staging lenient, production strict) | v0.2 |
| Change attribution: finding to commit to pull request to author | v0.2 |
| Post-deploy verification | v0.5 |
| Policy as code (OPA/Rego) | v0.6 |
| Deploy freeze windows | v0.6 |
| Automatic rollback on security regression | post-1.0 |

## A5. Host, agentless over SSH

| Capability | Target |
|---|---|
| Open port diff against a baseline | v0.2 |
| SSH configuration audit | v0.3 |
| OS package vulnerabilities and unattended-upgrade status | v0.3 |
| Account audit: duplicate UID 0, passwordless accounts, service shells | v0.3 |
| `authorized_keys` inventory across the fleet | v0.3 |
| sudoers audit | v0.3 |
| EOL distribution and kernel | v0.3 |
| NTP synchronisation status | v0.3 |
| Disk capacity — a full disk stops logging, which blinds everything else | v0.3 |
| World-writable files, SUID/SGID binaries | v0.4 |
| Firewall rule audit (ufw, iptables, nftables) | v0.5 |
| Cron and systemd timer audit | v0.5 |
| CIS benchmark / lynis score | v0.6 |
| Disk encryption status | v0.6 |

## A6. Network and perimeter

| Capability | Target |
|---|---|
| TLS: expiry, protocol version, weak ciphers, incomplete chain | v0.2 |
| HTTP security headers | v0.2 |
| Cookie flags: Secure, HttpOnly, SameSite | v0.2 |
| DNS: SPF, DKIM, DMARC, CAA | v0.2 |
| Subdomain takeover via dangling CNAME | v0.2 |
| Exposed files: `.env`, `.git/`, `backup.sql`, directory listings | v0.2 |
| CORS misconfiguration (wildcard origin with credentials) | v0.2 |
| Server banner and version disclosure | v0.4 |
| Exposed admin panels | v0.4 |
| Default credentials on detected services | v0.4 |
| Certificate Transparency log monitoring — certificates issued for your domains without your knowledge | v0.5 |
| DNSSEC | v0.6 |

## A7. Data exposure

| Capability | Target |
|---|---|
| Backup files reachable over HTTP | v0.2 |
| Publicly reachable Postgres, MySQL, MongoDB, Elasticsearch | v0.3 |
| Unauthenticated Redis | v0.3 |
| Public object storage buckets | v0.3 |
| Connection strings without TLS | v0.5 |
| Database user privilege audit | v0.6 |
| PII in application logs | post-1.0 |

## A8. Identity and access

| Capability | Target |
|---|---|
| SSH key inventory across all hosts | v0.3 |
| sudo privilege review | v0.3 |
| Orphan accounts — the person has left | v0.5 |
| Over-privileged service accounts | v0.5 |
| API token age and overdue rotation | v0.5 |
| Password policy | v0.6 |
| MFA status where the platform exposes it | post-1.0 |

## A9. Backup and recovery

| Capability | Target |
|---|---|
| Backup ran on schedule | v0.3 |
| Backup size sanity — alert on a sudden shrink | v0.3 |
| Backups are encrypted | v0.3 |
| An offsite copy exists | v0.3 |
| Automated periodic test restore | v0.6 |
| Backups not deletable from the production host (anti-ransomware) | v0.6 |
| RPO and RTO tracking | post-1.0 |

## A10. On-demand pentest — user-triggered only

| Capability | Tier | Target |
|---|---|---|
| Nuclei, verification-mode templates | 1 | v0.4 |
| Endpoint and parameter fuzzing | 1 | v0.4 |
| Default credential testing | 1 | v0.4 |
| JWT weaknesses: `alg: none`, weak secret, no expiry | 1 | v0.4 |
| Host privilege-escalation enumeration (read-only) | 0 | v0.4 |
| Deployed script audit in web roots | 0 | v0.4 |
| Bridge: is a host finding reachable over HTTP | 1 | v0.4 |
| Exploit verification producing a CONFIRMED label with evidence | 2 | v0.4 |
| Scope file, ownership verification, safe mode, dry run, `--production` cap | — | v0.4 |
| SSRF with an out-of-band callback server | 2 | v0.5 |
| XSS verified in a headless browser | 2 | v0.5 |
| IDOR and cross-account authorisation testing | 2 | v0.5 |
| GraphQL introspection exposed | 1 | v0.5 |
| Session fixation | 2 | v0.6 |
| SQL injection via sqlmap | 2 | v0.6 |
| ZAP baseline integration | 1 | v0.6 |
| Container escape indicators | 0 | post-1.0 |
| Anything in tier 3 | 3 | never |

## A11. Prioritisation and threat intelligence

| Capability | Target |
|---|---|
| CISA KEV feed | v0.1 |
| EPSS scores | v0.1 |
| Internet-facing flag | v0.1 |
| Public exploit availability | v0.3 |
| Asset criticality weighting | v0.5 |
| External exposure validation before labelling anything critical | v0.5 |
| Reachability analysis — is the vulnerable function actually called | post-1.0 |

## A12. Finding management

| Capability | Target |
|---|---|
| Stable fingerprints across scans | v0.1 |
| Lifecycle: new, triaged, accepted, fixed, regressed | v0.1 |
| Cross-scanner deduplication | v0.1 |
| Grouping — one CVE across 50 images is one issue | v0.1 |
| Manual severity override | v0.2 |
| False-positive learning | v0.3 |
| SLA per severity and an aging report | v0.3 |
| Assignment to a person | v0.6 |
| Incident cases with a timeline | v0.6 |

## A13. Notification

| Capability | Target |
|---|---|
| Telegram routing by severity and project | v0.1 |
| Inline Acknowledge / Snooze / False positive | v0.1 |
| Deduplication window and rate limiting | v0.1 |
| Actionable payload: what, where, evidence, fix | v0.1 |
| Daily digest for low-severity findings | v0.2 |
| Quiet hours | v0.2 |
| Generic webhook for Discord, Slack, and custom sinks | v0.2 |
| Email fallback | v0.6 |
| Escalation chains | post-1.0 |

## A14. Correlation

| Capability | Target |
|---|---|
| Diff as a universal primitive across every snapshot type | v0.2 |
| Assets stored as a graph rather than a flat table | v0.5 |
| Attack path queries over that graph | v0.5 |
| Canary tokens | v0.5 |
| Secret rotation and revocation integrations | v0.5 |

## A15. Integrity of this system

| Capability | Target |
|---|---|
| Dead man's switch — a check that stops reporting raises an alert | v0.1 |
| "Scanner failed" distinguished from "nothing found" | v0.1 |
| Scheduled synthetic finding to prove the notification path works | v0.1 |
| Internal audit trail of every action | v0.2 |
| Self-update signature verification | v0.6 |
| Log tamper detection | post-1.0 |

## A16. Reporting and compliance

| Capability | Target |
|---|---|
| Security score badge for a README | v0.2 |
| Trend summaries and mean time to remediation | v0.6 |
| Mapping to CIS, ISO 27001 Annex A, OWASP Top 10 | v0.6 |
| PDF, CSV, and JSON export | v0.6 |
| Audit evidence collection | v0.6 |
| Offline update bundles for air-gapped environments | v0.6 |
| DefectDojo and generic SARIF importers | v0.6 |

## A17. Security of this tool

| Capability | Target |
|---|---|
| Encrypted secret storage (age/SOPS) | v0.1 |
| Per-host, short-lived credentials | v0.1 |
| Signed releases | v0.1 |
| Sandboxed scanner execution | v0.1 |
| API rate limiting | v0.2 |
| No standing root; read-only access wherever the check allows | v0.3 |
| mTLS between components | v1.0 |
| RBAC for multi-user installs | v1.0 |
| Published threat model | v1.0 |

## A18. Operations and UX

| Capability | Target |
|---|---|
| Zero-config sane defaults | v0.1 |
| Per-check timeout and retry with backoff | v0.1 |
| Concurrency caps — never DDoS your own servers | v0.1 |
| `--dry-run` | v0.1 |
| Schema migrations | v0.1 |
| Kill switch halting every scan | v0.2 |
| Scan scheduling windows — avoid business hours | v0.2 |
| Per-scan resource limits | v0.3 |

## A19. Deliberately excluded

These were considered and rejected. Reopening one requires a case in an issue,
not a pull request.

| Capability | Reason |
|---|---|
| File integrity monitoring | Requires an agent; see Non-goals |
| Process and network anomaly detection | Requires an agent |
| eBPF runtime instrumentation (Falco, Tetragon) | Requires an agent |
| Auth log analysis, brute force detection | Requires log shipping; this is SIEM territory |
| Rootkit detection | Requires an agent |
| Reverse shell detection | Requires an agent |
| Post-exploitation: privilege escalation chains, lateral movement | Will not be automated, in any release |
