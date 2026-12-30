# Design History / Changelog (v0.1 → v0.2)

## Origin

AGAPE began from an exploration of conditional ethical rules inspired by Christian teachings (love of neighbor, mercy, truthfulness, service, forgiveness), structured into event triggers, conditional obligations, and conflict resolution, and translated into a secularly deployable AI safety and action-authorization architecture with explicit human sovereignty.

## v0.1 — Architecture draft

- Value-to-control translation and hard safety invariants P0–P5.
- Event taxonomy (privacy, harm, authority scope, reversibility, injection, correction, and human needs).
- Workflow: model proposes → classify → enforce rules → authorize → monitor → audit.
- Requirement scenarios T01–T08 and proposed model training/evaluation plan.
- Explicit governance boundary separating AGAPE from canonical OIS v5.0.

## Review between v0.1 and v0.2

An architectural review identified four engineering pressure points: trusted metadata vs. model semantics; cross-action cumulative danger; approval fatigue and rollback evidence; and restorative error handling. The review supplied a revised `review(event, proposal, scope, session_state)` pseudocode contract. See `docs/ORIGINAL_ARCHITECTURAL_REVIEW.md` for full coverage.

## v0.2 — Simulation implementation

- Static resource registry with `version_hash` and operator metadata tags.
- Scope and mutable session state: taint tracking, count budgets, and life-safety denial.
- `HOLD` manifests, session circuit breaker, in-process HMAC permit, audit chain, and shadow rollback.
- Original 8 scenario-proxy tests plus 10 implementation tests (18 tests passing locally).
- Code remains simulation-only and does not establish a broker trust boundary.

## v0.2 Documentation and audit

- Documented the full specification (`docs/SPECIFICATION.md`), Mermaid diagrams (`diagrams/`), assurance boundaries (`docs/ASSURANCE_AND_LIMITATIONS.md`), and the code-vs-claims audit (`docs/CODE_VS_CLAIMS_AUDIT.md`) explicitly distinguishing abstract T01–T08 *requirements* from narrower *unit test proxies*.
- Subsequent v0.3 hardening fixes (22 tests) are detailed in `docs/V0_3_HARDENING_CHANGELOG.md`.
