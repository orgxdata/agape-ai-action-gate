# Roadmap — Small, Verifiable Tasks

**Development approach:** Each milestone is decomposed into narrow, independently reviewable and testable increments. See `docs/ARCHITECTURE_MILESTONES.md` for full exit criteria for Priorities A–D.

### Complete — v0.3 hardening
- [x] Pre-scope validation before restorative repair response — 19 tests.
- [x] Count every review attempt (`attempt_id` / `max_attempts`), not only allowed actions — 20 tests.
- [x] Correct restoration of previously absent shadow keys on rollback — 21 tests.
- [x] Reject permit consumption after session revocation without consuming nonce — 22 tests.

### Up next — Priority A: independent broker (separate iterations)
- [ ] A1: Pure standard-library JSON message validator, bounded and versioned, no networking.
- [ ] A2: Isolated broker **stub** with sole custody of signing key and policy, no executor.
- [ ] A3: Worker/client transport with safe JSON framing and hard limits; no `pickle`.
- [ ] A4: Simulated executor that only accepts broker-granted, single-use, action-bound authorization.
- [ ] A5: Revoke between permit issue, acceptance, and effect; ensure operation cannot execute after revoke.
- [ ] A6: Hostile-worker test harness; broker kill/failure deny-by-default.

### Later
- [ ] B: Cross-session taint and risk; provenance for derived data.
- [ ] C: Signed human review and honest remediation/rollback proofs.
- [ ] D: Independent audit anchoring, red-team exercises, and incident runbooks.

Do not connect real external systems or claim certified security during these milestones.
