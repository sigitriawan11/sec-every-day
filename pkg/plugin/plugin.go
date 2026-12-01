// Package plugin defines the three contracts the rest of the system is built
// on: Scanner, Notifier, and Target.
//
// These are the most expensive decisions in the project — changing them means
// rewriting every adapter — so they are settled in docs/adr/0002-plugin-interfaces.md
// before adapters are written rather than discovered through writing them.
//
// Two properties are worth knowing before implementing either interface:
//
//   - Adapters are thin. Routing, deduplication, rate limiting, digesting and
//     quiet hours all live in the core, so a notifier is roughly twenty lines
//     and every destination behaves the same way.
//   - Intrusiveness is declared, not remembered. A Scanner states its Tier and
//     the Registry refuses to run anything above the permitted level, so
//     safety is not something each adapter has to implement correctly.
package plugin

// APIVersion is the contract version an adapter compiles against. Before v1.0
// these interfaces may change and every change appears in the changelog. From
// v1.0 they are frozen: additions happen through new optional interfaces, in
// the manner of InteractiveNotifier, never by changing an existing method.
const APIVersion = 1
