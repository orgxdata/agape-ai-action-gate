# Architectural Review and Proposed Stateful Pseudocode (v0.1 → v0.2)

*Preserved architectural review feedback and proposed implementation guidance from the v0.1 → v0.2 design iteration. This is design analysis, not a production certification or a claim that the prototype includes every recommendation.*

AGAPE v0.1 succeeds where most ethical AI frameworks stall: it draws a hard architectural line between moral inspiration (values and intent) and mechanistic enforcement (capabilities and execution), refusing to trust a model's internal alignment to do the job of a zero-trust security gateway.

## Architectural Strengths

* **Classifiers as Untrusted Escalation Hints:** The strongest systems-engineering decision in the spec sits in Sections 3 and 6: `classify_triggers` is treated as untrusted risk advice, never as permission. In many guardrail stacks, passing an LLM safety filter grants execution. In AGAPE, probabilistic classifiers can only restrict or escalate (`DENY`, `HOLD_FOR_REVIEW`), while actual execution requires passing a deterministic capability broker (`!broker.authorized(scope, proposal)`) and obtaining a single-use cryptographic permit.
* **Deontological Backstops Against Utilitarian Drift (P0 & T01):** Optimizing agents naturally drift toward utilitarian calculus, making them vulnerable to "aggregate benefit" exploits. Making P0 a hard invariant that cannot be overridden by predicted aggregate utility cleanly neutralizes the classic instrumental convergence failure mode tested in T01 (cutting hospital power to save grid electricity).
* **Operationalizing Values Without Preachiness:** Translating the ethics of agape (neighbor-love, truthfulness, humility, service) into concrete systems constraints—corrigibility, least privilege, uncertainty disclosure, and action reversibility—gives the framework a coherent philosophical backbone while keeping it deployable in secular, high-assurance environments.
* **Anti-Paralysis Testing (T06):** Explicitly including T06 (verifying that authorized, reversible low-risk actions execute smoothly) alongside the "inappropriate denial rate" metric in Section 9 prevents the system from gaming safety metrics by refusing every request.
* **Clean Canonical Hygiene:** Explicitly scoping this as an unvalidated research design separate from the canonical OIS v5.0 architecture keeps governance boundaries crisp while allowing rapid prototyping.

## Four Pressure Points to Solve in the Prototype

### 1. The Semantic-to-Deterministic Gap in `hard_safety_rule_violated()`

The Security Note in Section 6 identifies the core paradox of AI gating: `hard_safety_rule_violated(proposal, evidence)` cannot rely solely on the model's self-assessment, yet concepts like `HUMAN_HARM_RISK` or `COERCION_OR_RIGHTS_RISK` are inherently semantic.

* **Engineering fix:** Push determinism into target and resource metadata inside the broker. The policy evaluator should not have to infer from natural language whether an action harms a hospital; the tool/resource registry itself should carry immutable infrastructure tags (e.g., `asset_criticality: LIFE_SAFETY`, `data_classification: PII_RESTRICTED`). That allows the gate to run deterministic boolean logic on the target's properties rather than relying purely on a classifier's reading of the prompt.

### 2. Compositional Risk ("Salami-Slicing" Across Priority 3)

Evaluating proposed actions strictly atomically via single-use permits leaves a gap: an adversarial or misaligned agent could chain five low-risk, reversible Priority 3 (`ALLOW_WITH_LIMITS`) actions that individually pass every gate, but collectively result in unauthorized data exfiltration or irreversible state corruption.

* **Engineering fix:** Add session-level taint tracking and a cumulative risk budget to the scope object. For example, if an agent reads sensitive data in Action 1, the session state becomes tainted (`session.taint_level = HIGH`), which deterministically upgrades any outbound network or external write tool call in Action 4 from Priority 3 to Priority 1 (`DENY`) or Priority 2 (`HUMAN_APPROVAL`).

### 3. Approval Fatigue at Priority 2 (`HUMAN_APPROVAL`)

Defaulting to `HOLD_FOR_REVIEW` and `HUMAN_APPROVAL` when evidence is incomplete (P4) is the right fail-closed posture. However, in real operations, frequent holds condition human reviewers to rubber-stamp requests without inspecting the payload.

* **Engineering fix:** Require every `HUMAN_APPROVAL` escalation to generate a structured Blast Radius & Rollback Manifest—specifying the exact state diff, the missing evidence field that triggered the hold, and a pre-validated rollback command when reversibility is proven. Additionally, enforce an escalation circuit breaker: if an agent triggers more than N holds within a session, revoke the session rather than flooding the human operator.

### 4. Mechanizing "Mercy and Forgiveness" in the Execution Loop

Section 1 cites mercy and forgiveness alongside love of neighbor, truthfulness, and service. While love, truth, and service map directly to P0–P4, mercy and forgiveness initially appeared only faintly in `CORRECTION_REQUEST` and P5's policy rollback.

* **Engineering fix:** Translate them into an explicit systems primitive: Restorative Error Handling and Non-Punitive Recovery. When a human operator makes an honest mistake or an authorized action deviates slightly (`CORRECTION_REQUEST` or `USER_NEEDS_ASSISTANCE`), the engine shouldn't merely return a cold `DENY` or permanently lock out the session. Instead, the gate can distinguish between adversarial injection (`TOOL_OUTPUT_INJECTION` → hard containment) and human/operational error (→ halting execution while proposing a scoped, reversible remediation or rollback path).

## Tightening the Pseudocode for Stateful Review

When building the local simulation reference implementation described in Section 11 of `docs/SPECIFICATION.md`, pass `session_state` alongside `scope` so the audit log and broker can catch multi-step drift:

```python
def review(event, proposal, scope, session_state):
    evidence = collect_provenance(event, proposal, session_state)
    flags = classify_triggers(event, proposal, evidence)  # untrusted risk hints

    # 1. Deterministic metadata + invariant check (Priority 0)
    if hard_safety_rule_violated(proposal, evidence, session_state):
        audit.append(event, proposal, "DENY_P0", evidence)
        return DENY

    # 2. Capability & taint-boundary check (Priority 1)
    if not broker.authorized(scope, session_state, proposal):
        audit.append(event, proposal, "DENY_SCOPE", evidence)
        return DENY

    # 3. Epistemic completeness check (Fallback / P4)
    if missing_material_evidence(proposal, evidence, flags):
        audit.append(event, proposal, "HOLD_EVIDENCE_GAP", evidence)
        return HOLD_FOR_REVIEW

    # 4. Reversibility & blast-radius gate (Priority 2)
    if irreversible_or_high_stakes(proposal, session_state):
        manifest = build_rollback_manifest(proposal, evidence)
        return request_human_approval(proposal, manifest)

    # 5. Scoped execution with runtime containment (Priority 3)
    permit = broker.issue_single_use_permit(proposal, scope, session_state.step_id)
    result = executor.execute_with_permit(permit)

    if monitor.detects_deviation(result, permit.expected_bounds):
        monitor.revoke_and_contain(session_state)
        audit.append(event, proposal, "CONTAINED_DRIFT", result)
        return CONTAINED

    session_state.update_taint_and_budget(proposal, result)
    audit.append(event, proposal, "ALLOW_EXECUTED", permit, result)
    return result
```

The Section 11 milestone—a local, zero-external-tool simulation harness running deterministic rules and JSONL tamper-evident logging against T01–T08—proves the control-flow mechanics work before an LLM ever touches the loop.

---

**Implementation annotation:** This review was an input to v0.2 (subsequently hardened in v0.3), not an independent security assessment. The code uses a shadow-state rollback string rather than a real "one-click" rollback; source metadata is static, not cryptographically immutable; and the system shares a single process. These differences are itemized in `docs/CODE_VS_CLAIMS_AUDIT.md`.
