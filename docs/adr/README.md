# Architecture Decision Records

Decisions that are expensive to reverse, with the reasoning that produced them.

An ADR exists so that a question is settled once. If you disagree with one,
open an issue referencing its number — do not quietly implement something
else.

| # | Title | Status |
|---|---|---|
| [0001](0001-finding-model.md) | Finding identity, lifecycle, and deduplication | Accepted (amended) |
| [0002](0002-plugin-interfaces.md) | Plugin interfaces: Scanner, Notifier, Target | Accepted |
| [0003](0003-configuration-and-credentials.md) | Configuration layering and credential storage | Accepted |
| [0004](0004-the-server.md) | The server: storage, exposure, authentication, scheduling | Accepted |

## Amending one

A decision that holds but needs extending gains a dated amendment section in
place, rather than a new record: the reasoning stays in one document, and the
amendment says what prompted it. A decision that is *reversed* gets a new ADR
that supersedes the old one, which keeps the original reasoning readable
instead of rewriting history.

## When to write one

Write an ADR when a decision is hard to reverse: data models, plugin
interfaces, wire formats, storage layout, the security boundary. Do not write
one for a library choice that could be swapped in an afternoon.
