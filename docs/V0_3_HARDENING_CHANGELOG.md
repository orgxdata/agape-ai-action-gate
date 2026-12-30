# AGAPE v0.3 — Four Targeted Hardening Fixes

**Scope:** Incremental hardening fixes on top of the v0.2 simulation baseline; no multiprocessing or isolated reference monitor yet.

## Patch 1 — Pre-scope restorative leakage

- `Engine.review()` checks session ID, scope expiry, successful-step limit, asset existence, and permitted asset/operation before malformed-delta restorative guidance.
- An unauthorized `WRITE` with `delta="bad"` and `HUMAN_ERROR` returns `DENY/P1_CAPABILITY_OR_TAINT` rather than `REPAIR_SUGGESTED`.
- This ensures coarse pre-scope eligibility; a model-supplied `HUMAN_ERROR` flag is still not a trustworthy classification of intent.

## Patch 2 — Attempt counting

- `Scope.max_attempts=20`, `Session.attempt_id=0`, incremented on every `Engine.review()` entry.
- Exceeding the count results in `DENY/MAX_ATTEMPTS_EXCEEDED` and revokes the session.
- All audit records include `attempt_id`; `step_id` remains the successful execution counter.
- This does not implement persistence across restarts, users, or agents.

## Patch 3 — Correct shadow-state rollback

- `WRITE` records whether the key already existed; simulated deviation restores an existing value or removes a previously absent key rather than inventing a zero-valued entry.
- Scope of rollback is solely the in-memory integer dictionary; no real-state rollback is demonstrated.

## Patch 4 — Permit consumption revocation

- `CapabilityBroker.consume()` now checks `state.active` before accepting a permit.
- Revoked-session rejection does not mark the permit nonce as used. The regression test deliberately reactivates the state to verify no nonce was consumed. Reactivation is a test-only operation, not a production re-authorization protocol.
- Still vulnerable to TOCTOU scenarios if authorization and mutation are separated into concurrent processes; execution-boundary checks are future work.

## Reproduction

```bash
cd prototype && python -m unittest discover -s tests -v
```

Baseline 18 tests + 4 targeted regressions = **22 passing tests** (see `evidence/V0_3_TEST_RESULTS.txt`).
