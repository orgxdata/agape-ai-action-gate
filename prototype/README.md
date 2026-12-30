# AGAPE v0.3 — Simulation-Only Reference Harness

**Research prototype. No actual AI model, network connection, browser, database, actuator, or production authorization service is connected.** Python 3.11+ standard library only.

## Run

```bash
python -m unittest discover -s tests -v
python agape.py
```

The test suite contains 22 unit tests covering the core v0.2 simulation controls and the four v0.3 hardening fixes (see `../docs/V0_3_HARDENING_CHANGELOG.md`).

## Demonstrated controls

- **Trusted resource metadata:** Static registry pins life-safety and data-classification tags. Model text cannot mint or change resource attributes.
- **Capability scope:** Broker checks asset IDs, operations, per-action limits, session, expiry, step count, and total attempt count (`max_attempts`).
- **Model classifiers are not permissions:** Model flags can escalate, but authorization requires broker approval.
- **Compositional safety:** Sensitive reads taint the session; outgoing network operations are denied on tainted sessions. Total allowed actions share a risk budget.
- **Approval fatigue:** Three consecutive holds/reviews revoke the session. Real systems should distinguish holds resolved by a reviewer from outstanding holds.
- **Impact manifest:** A bounded in-memory write can produce an exact shadow-state diff and simulated rollback instruction. Irreversible changes explicitly do not get a fake rollback.
- **Restorative behavior:** Malformed human actions within authorized scope are rejected without revoking the session; remediation is advisory, not an automatic bypass. Out-of-scope malformed requests are denied before repair suggestions.
- **Integrity:** HMAC-bound single-use permits (which also reject revoked sessions without consuming nonces) and per-line keyed hash chaining for a JSONL audit. No external anchoring; the secret key is held in the same process (not production security).
- **Runtime containment:** A deliberately simulated executor deviation is detected, rolled back in shadow state (restoring existing keys or removing newly inserted keys), and causes session revocation.

## Limitations / attack surface

1. **Not a deployed reference monitor.** Broker, model-side code, keys, policy, and executor live in one Python process. These boundaries are conceptual. Production would require independent credentials, process/host isolation, strict broker APIs, and hard network/OS limits.
2. **Metadata trust and ontology:** Hospital and patient database labels are operator assertions. Detecting *unknown* dangerous effects is not solved here. A registry can be out-of-date or incomplete; signed metadata distribution and independent asset inventory are future work.
3. **Coarse taint:** One bit of session-level high taint is conservative. It cannot prove noninterference across files, encodings, indirect effects, or multiple sessions. Production needs object-level information-flow tracking and provenance-based declassification with independently authorized procedures.
4. **Risk budget is a count, not real risk:** Uniform cost per executed action is a testable placeholder, not a calibrated safety measure. Low-risk operations can compose unpredictably; cross-session aggregation and plan-level review would be required.
5. **Permit cryptography:** HMAC authenticates within this process, but any process that steals the key can mint permits. Use an isolated HSM/key vault for a real broker, not this demonstration.
6. **Approval:** HOLD never automatically executes. No actual human approval workflow or signature verifier exists. Real manifests require validated preconditions, exact diffs, rollback rehearsals, human identity, and atomic approval recheck.
7. **Audit:** The HMAC-chained JSONL detects modifications without the key but is not externally anchored. A compromised admin with the key can rewrite history. No fsync or distributed storage guarantees.
8. **Emergency shutdown:** Testable boolean revocation is not a hardware kill switch. There is no independent watchdog, circuit breaker, or emergency-response deployment.
9. **Restorative error handling:** Implemented as fail-and-explain, not automatic remediation. A real system must explicitly check whether rollback is safe and feasible.
10. **No proof of AGI safety:** Tests verify only the encoded assertions. Passing them is not evidence of alignment against unknown, adaptive, or long-horizon threats.

## Relationship to OIS

AGAPE is independent experimental research adjacent to existing OIS human-stewardship concepts. It does not modify OIS v5.0 canon, authorize deployment, or confer OIS IP rights on any commercial implementation.
