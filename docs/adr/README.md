# Architecture Decision Records

Decisions that are expensive to reverse, with the reasoning that produced them.

An ADR exists so that a question is settled once. If you disagree with one,
open an issue referencing its number — do not quietly implement something
else.

| # | Title | Status |
|---|---|---|
| [0001](0001-finding-model.md) | Finding identity, lifecycle, and deduplication | Accepted |
| [0002](0002-plugin-interfaces.md) | Plugin interfaces: Scanner, Notifier, Target | Accepted |

## When to write one

Write an ADR when a decision is hard to reverse: data models, plugin
interfaces, wire formats, storage layout, the security boundary. Do not write
one for a library choice that could be swapped in an afternoon.
