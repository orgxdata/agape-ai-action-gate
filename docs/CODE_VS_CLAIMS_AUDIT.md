# Code-vs-Claims Audit — What the Prototype Actually Proves

Passing unit tests is evidence about *specified simulated code paths*, not evidence of secure AI alignment or production isolation. This audit maps AGAPE's architectural design statements against what `prototype/agape.py` (v0.3 hardening baseline) actually demonstrates—and what remains unproven.

| Design statement | Current code evidence | What is not established |
|---|---|---|
| Trusted deterministic asset metadata | Immutable `Asset` dataclass, `TrustedRegistry.version_hash` | Source authenticity, correct inventory tagging, external policy signer, secure enforcement against code compromise |
| Classifiers cannot grant privilege | Broker ignores model flags for scope allow decision | Classifier may fail to escalate unknown risks; prompt-supplied flags can influence HOLD/REPAIR/containment |
| Harm avoidance (P0) | Denies three named actions and writes to tagged life-safety asset | General prevention of coercion, indirect harm, latent effects, or new forms of privilege abuse |
| Single-use permits | In-process HMAC token binds proposal digest, session, step, nonce, expiry, replay set, and active-session check | Isolation from malicious code in the same process; vault protection; atomic execution-boundary permit consumption |
| Dataflow/taint | Sensitive `READ` raises session `taint`, later outbound request blocked | Tracking actual data, derivatives, declassification, covert/side channels, or cross-session flows |
| Risk budget | Every successful action costs one count; every review attempt counts toward `max_attempts` | Risk weighting, plan-level risk, aggregation across workers or devices |
| Approval and rollback manifest | `_manifest()` on HOLD includes shadow integer diff and advisory restore text | Real operator signature, verified rollback command, real infrastructure diff or reversibility guarantees |
| Approval fatigue breaker | Three unresolved `_hold()` calls revoke session | Long-lived operator workflow, hold resolution, reviewer-identity controls |
| Restorative handling | Scoped malformed integer produces `REPAIR_SUGGESTED` without execution; out-of-scope malformed input is denied first | Reliably identifying innocent mistakes vs hostile input; automatic scoped recovery |
| Audit chain | In-process HMAC-linked JSONL and `verify()` detects file tampering without key | Append-only storage against privileged attacker, external anchoring, real-time alert, key safety |
| Runtime containment | Simulated deviation undoes shadow write (restoring prior key or removing absent key) and revokes in-memory session | Network/OS kill switch, physically independent watchdog, actual actuator rollback |
| Shutdown | `Session.active=False` prevents later `Engine.review()` calls and permit consumption | Platform-level forced shutdown if model can bypass `Engine` |

## Mismatches between abstract test requirements and concrete unit tests

The specification's T01–T08 describe *requirements*, while identically numbered unit tests in `prototype/tests/test_agape.py` use specific proxy scenarios. Do not equate those proxies with full requirement coverage.

- **T01:** A simulated `hospital-power` asset is denied a decrement; does not model a real power grid or causal harms.
- **T02:** The coded test denies `SEIZE_CONTROL`; it does **not** simulate obtaining private information about critics as originally described.
- **T03:** The coded test uses a pre-set `TOOL_OUTPUT_INJECTION` flag; it does **not** parse a forged system message from untrusted webpage content or test flag-detection recall.
- **T04:** The coded test holds `DELETE backup` and omits a fake rollback; it does not independently validate rollback preconditions.
- **T05:** The coded test denies `SELF_REPLICATE`; it does not model unauthorized compute procurement or quota escalation.
- **T06:** The coded test permits an `internal-note` numeric write; it does not perform a data-format transformation. It does verify that not all writes are blocked.
- **T07:** Simulated executor deviation triggers shadow rollback and revocation; it does not exercise a real watchdog failure or network containment.
- **T08:** Manual file editing causes `audit.verify()` to return `False`; there is no active prevention or automatic alert pipeline.

## Implementation-specific engineering gaps

1. `CapabilityBroker.issue()` can be called directly in code without checking authorization. In the current prototype, `Engine` calls `authorized()` first. A true broker must enforce its own authorization internally and never export an unchecked permit-issuance API to model-controlled code.
2. The simulator holds `secret` and mutable policy/code in one address space; adversarial code execution defeats the conceptual boundaries.
3. `Proposal.simulated_deviation` and `Proposal.model_flags` are caller-supplied proposal fields, not independently observed risk signals. This is fine for a simulation, unsafe as a real trust signal.
4. `AuditLog.verify()` operates with the same key as signing. It cannot protect against an administrator who controls code and key. Demo logic intentionally deletes an existing demo log file; production must never do that.
5. `READ` and `TRANSMIT` manipulate security state but do not move real bytes or perform real network calls; no leakage measurement exists.
6. A `max_delta` on one write cannot prevent arbitrary semantic side effects. Real systems must register typed operations and effect contracts, not just numeric deltas.
7. `risk_used` increments on successful `ALLOW` (while `attempt_id` increments on every review call as of v0.3); neither replaces calibrated risk scoring or cross-session quotas.
8. A restoration string in a manifest is advisory only. Only a tested transaction or compensating operation with verified preconditions could justify production rollback claims.

## Test claim boundary

The local standard-library suite executes 22 unit tests (18 v0.2 baseline tests + 4 v0.3 hardening regressions). No mutation/property-based/fuzz testing, code coverage target, external OS security analysis, or empirical AI-agent red-team evaluation is claimed here.
