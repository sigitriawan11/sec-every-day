# Security Policy

This project is a security tool. It asks to be installed next to production
systems, it holds credentials for every server it watches, and its database is
an organised map of its user's weaknesses. Those properties make the security
of this software more consequential than most, and this document exists
because asking for that trust requires saying how it is handled.

## Status

**Pre-alpha. There are no releases, so there are no supported versions.**

| Version | Supported |
|---|---|
| unreleased `main` | best effort |

Once releases begin, the most recent minor version will receive security fixes.

## Reporting a vulnerability

Use GitHub's **private vulnerability reporting** on this repository:
*Security → Report a vulnerability*. That keeps the report confidential until
a fix exists.

Please do not open a public issue for a security problem, and please do not
disclose it publicly before a fix is available.

**What to expect.** This project has a single maintainer. Acknowledgement
within 7 days, an assessment within 14, and a fix timeline communicated
honestly once the issue is understood — including the honest answer when
something will take a while. No bounty programme exists.

Credit is given in the advisory unless the reporter prefers otherwise.

## Threat model

The summary; the full document is a v1.0 deliverable.

### What an attacker gains by compromising an installation

1. **Credentials to every monitored host.** This is the worst case and it
   drives most design decisions below.
2. **A complete inventory of known weaknesses.** An attacker who reads the
   database does not need to search for a way in — we compiled the list.
3. **A position of trust.** The tool runs regularly, reaches many hosts, and
   its traffic is expected.

### Principal threats

| Threat | Mitigation |
|---|---|
| Credential theft from the datastore | Secrets encrypted at rest with a key held separately. Per-host, short-lived credentials — never one key for the whole fleet. |
| The tool used as a lateral movement path | Read-only access wherever a check allows it. No standing root. Scope limited to explicitly configured targets. |
| Malicious scanner input | Scanners parse untrusted data by design — a hostile container image, a crafted HTTP response. Every scanner runs sandboxed with a resource and time limit. |
| A compromised server commanding its agents | Agents, should they ever exist, send upward only. An agent that executes instructions from the server is remote code execution as a service across the fleet. |
| Supply chain attack on this project | Signed releases. Pinned, reviewed dependencies. This repository is scanned by its own CI on every commit. |
| Secrets leaking through findings | Secret values are never stored in plaintext — only a hash and a four-character prefix. Enforced by the adapter conformance suite, not by review. |
| The tool becoming an attack tool | Active testing requires an explicit scope file and proof of target ownership. Out-of-scope targets are refused, not warned about. |

### Explicitly out of scope for the threat model

- An attacker who already has root on the host running this software
- Compromise of the upstream scanners we orchestrate — report those upstream
- Physical access

## Reporting scope

**In scope**

- Anything allowing credential extraction from an installation
- Authentication or authorisation bypass in the server or API
- Remote code execution through scanner input, configuration, or plugin loading
- Injection into generated reports or notifications
- A way to make the active-testing module target something outside its
  configured scope
- Secret values appearing in logs, findings, notifications, or exports
- Anything causing a finding to be silently marked fixed when it is not —
  silence is this system's most dangerous failure mode

**Not in scope**

- Findings produced by the tool about *your* infrastructure — that is the tool
  working; fix them in your own systems
- False positives and false negatives from upstream scanners
- Missing hardening in example configurations clearly labelled as examples
- Denial of service through deliberately absurd configuration
- Reports produced solely by an automated scanner, with no analysis and no
  demonstrated impact

## Safe harbour

Good-faith research is welcome. We will not pursue action against anyone who:

- Tests only against their own installation
- Avoids privacy violations, data destruction, and service disruption
- Gives reasonable time for a fix before public disclosure

Testing this tool against infrastructure you do not own is not research, and
nothing here authorises it.

## For users of this software

Two things matter more than any configuration option:

1. **Treat the server as production-critical.** It is one of the highest-value
   targets in your estate. It deserves at least the hardening of the systems
   it watches.
2. **Give it the least access that still works.** Read-only credentials for
   checks that only read. Separate credentials per host. Short expiry.

If a default in this software works against either point, that is a bug worth
reporting.
