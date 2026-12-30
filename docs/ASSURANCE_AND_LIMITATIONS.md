# Assurance Boundary — What AGAPE Actually Demonstrates

AGAPE v0.3 is a **single-process research simulation**, not an operational AI containment or security product.

## Current facts supported by executable evidence

- 22 standard-library unit tests pass after four known v0.2 code defects were patched.
- Named P0 actions, life-safety-tagged writes, out-of-scope actions, certain tainted transmissions, and malformed inputs are handled by explicitly coded branches.
- Scope expiry, per-session risk budget, and total attempt-limit checks are tested in the stub implementation.
- A token is HMAC-signed in memory, bound to session/step/proposal digest and nonce, with a replay set and revoked-session check.
- In-memory shadow writes can be reverted (restoring prior values or removing previously absent keys) when the simulated `Proposal.simulated_deviation` flag is set.
- An HMAC hash chain can detect manual audit-log modification without the signing key.

## Unproven requirements and risks

1. **No process boundary:** Agent, engine, policy, broker and secret remain in one address space.
2. **Broker self-authorization:** `issue()` is callable without independent `authorized()` verification (`Engine` makes that check in the normal path).
3. **Untrusted observations:** `model_flags` and `simulated_deviation` are caller-controlled. No independent classifier/watchdog or real HTML injection detection exists.
4. **Not real infrastructure effects:** `READ` and `TRANSMIT` do not access data or networks, and `WRITE` only mutates integer shadow values.
5. **No real approval:** Hold manifest is advisory; no signed reviewer approval or validated rollback command exists.
6. **No independently anchored audit:** Same process holds HMAC key and log; no off-host append-only protection exists.
7. **No cross-session taint/quotas:** Taint and risk budget only apply within one `Session` instance.
8. **TOCTOU window:** `consume()` checks active status at consumption, not at an atomic execution boundary.
9. **Test proxies are narrow:** T01–T08 do not prove the abstract harms were fully modeled; see `docs/CODE_VS_CLAIMS_AUDIT.md`.
10. **General AI risk unproven:** No formal verification, model jailbreak testing, security pentest, real-world reliability, or claims about preventing AGI catastrophe.

## Explicit governance boundary

AGAPE's biblical ethical inspiration is translated into secular human rights, safety, truth, service, non-coercion, and corrigibility requirements. The ethical mapping does not give an AI authority to impose religion or enforce its own notion of human welfare.

This experimental project is **not canonical OIS v5.0**, does not transfer OIS intellectual property, and carries no production deployment authorization.
