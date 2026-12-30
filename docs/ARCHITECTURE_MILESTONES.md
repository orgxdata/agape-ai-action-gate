# Architecture Milestones — Broker Isolation and Beyond

**Objective:** Establish a measurable, non-bypassable boundary separating untrusted proposal generation from trusted action authorization, while remaining offline with no live high-impact tools.

## Priority A — Independent reference monitor (blocking)

- Split policy/broker from model-worker into separate processes with independent credentials and lifecycle. Model worker has no signing key, policy write access, direct actuator tool handles, or unrestricted network path.
- Define canonical typed request and response envelopes; include session, actor, resource identifier, operation, exact parameters, reason, provenance hashes, timestamp, expiry, and unique idempotency key.
- Broker must independently validate authorization and resource metadata **on issue and on execution**. Reject stale/replayed/wrong-action, wrong-session, wrong-target, mutated parameter, or excess-budget permits.
- Include externally controlled revoke/stop that actually prevents further calls to the simulated executor even when the model process is hostile.

**Exit tests:** Model-worker code cannot read broker key or policy file; cannot invoke executor without permit; invalid signatures, expired scope, replay and parameter mutation are denied; monitor failure prevents new execution; stopped sessions have no side effects.

## Priority B — Compounded risk and provenance

- Add per-object confidentiality labels and provenance graph for data derivatives. Explicitly define authorized declassification with independent approval, not silent transformation.
- Aggregate risk across sessions, agents and targets using a monotonic shared ledger; prevent reset by opening a new session.
- Validate multi-step plans and dependency graphs before permitting a sequence; monitor actual action outcomes against approved effect contracts.

**Exit tests:** A protected record read, transformed, written internally, then transmitted is blocked across session boundaries; cross-agent handoff does not clear taint; unknown metadata defaults to `DENY`/`HOLD`; risk ledger survives agent restart.

## Priority C — Human review and restorative recovery

- Define signed approval with reviewer role, exact object/action digest, versioned manifest, timeouts, independent risk/evidence checks and one-use consent. Revalidate at execution time.
- Show blast radius, missing evidence, simulated rollback proof, irreversible residue, alternatives, and escalation count; group related holds to avoid operator fatigue.
- Add restorative flows that stop before modifying data and let a human propose a corrected limited request; remediation is never an automatic privilege bypass.

**Exit tests:** Approving version A cannot authorize changed version B; a manifest change invalidates old consent; rollback claims always indicate verification scope; harmless user typos can be corrected without unlocking prohibited operations; high-stakes auto-execution remains impossible.

## Priority D — Logs, assurance, red team

- Anchor each audit batch off-host using independent credentials; write once; test truncation/reorder/rewrite and key rotation. Add alarms and operator incident runbooks.
- Build threat model for insider, agent, prompt-injection, compromised tool, registry poisoning, metadata drift, multi-agent collusion and denial of service.
- Expand tests with properties/fuzz/mutations and adversarial workflows. Report false denial, bypass attempts, latency, throughput, monitoring failure and recovery times.

**Exit tests:** An agent with arbitrary control over its own process still cannot execute an out-of-scope simulated tool; independent log verifier detects relevant tampering; denial-of-service on approver leaves the system safely stopped but recoverable.

## Explicit non-goals for this phase

- Do not connect the prototype to live cloud accounts, production databases, financial transfers, infrastructure actuators, or emergency systems.
- Do not claim that passing unit tests proves an AI system cannot cause harm.
- Do not treat this research prototype as a canonical OIS v5.0 amendment or a transfer of OIS intellectual property.

## Acceptance criteria for Milestone A

Produce a reproducible, separately governed, fully offline integration test with a hostile model-worker harness, isolated broker/actuator, expected-decision corpus, clear trust diagram, test report, known limitations, and code review signoff—preserving the v0.3 prototype suite as a regression baseline.
