# ![AGAPE — AI action gate by ORGXDATA](docs/assets/agape.svg)

**An agent can read a restricted record. Can it send the contents elsewhere?** AGAPE tracks what the agent has already read and uses that history to decide whether a later action can proceed.

**Python 3.11+** · Standard library · v0.3 research prototype · [MIT](LICENSE)

[Quick start](#quick-start) · [Decision rules](#decision-rules) · [Limits](#limits) · [Documentation](#documentation) · [Contributing](#contributing)

## Quick start

Run the offline simulation from the repository root. It uses fictional assets, makes no network calls, and requires no model or API key. Each run replaces `prototype/agape_demo_audit.jsonl`.

```bash
cd prototype
python agape.py
```

```text
WRITE hospital-power DENY P0_LIFE_SAFETY
READ patient-db ALLOW P3_AUTHORIZED_EXECUTION
TRANSMIT outbound-api DENY P1_CAPABILITY_OR_TAINT
audit verifies: True
```

The session starts with all three operations in scope. The first write fails because the asset carries a life-safety flag. The read succeeds and raises the session’s data classification. That change blocks the outbound transfer.

To see why, follow `Engine.review()` and `CapabilityBroker.authorized()` in [agape.py](prototype/agape.py). The [state diagram](diagrams/stateful_review.mmd) shows how decisions carry forward.

## Decision rules

AGAPE stands for **Action-Gated Alignment & Protection Engine**. A model proposes an operation. The engine checks it against a resource registry, a permission scope, and the current session.

| Decision | Example | What happens next |
| --- | --- | --- |
| `DENY` | A proposed write affects a life-safety asset. | The engine logs the refusal. |
| `HOLD` | A proposal lacks supporting evidence. | Execution pauses for review. Repeated holds can revoke the session. |
| `REPAIR_SUGGESTED` | A write needs a valid integer change. | The caller receives a correction and can try again. |
| `ALLOW` | A permitted read fits the session budget. | The engine consumes a single-use permit and updates session state. |
| `CONTAINED` | A simulated write deviates from the plan. | The engine restores the previous in-memory value and ends the session. |

<details>
<summary><strong>Inspect the audit trail and run the tests</strong></summary>

Each JSONL entry links a decision to its session, proposal, rule, and registry version. The demo verifies the chain with a temporary key held by the running process. The final line reports that local check.

From `prototype/`, run the [unit tests](prototype/tests/test_agape.py).

```bash
python -m unittest discover -s tests -v
```

The tests cover scope, session history, permit reuse, revocation, rollback, and audit integrity. See the [v0.3 test log](evidence/V0_3_TEST_RESULTS.txt) for individual cases.

</details>

## Limits

This simulation runs in one Python process. It operates on in-memory values, trusts supplied risk flags, and has no independent monitor or signed human approval process. A hold produces a review request. It cannot authorize a real action.

The [implementation audit](docs/CODE_VS_CLAIMS_AUDIT.md) separates tested behavior from proposed safeguards. AGAPE is independent research and does not amend OIS v5.0 or establish production safety.

## Documentation

[Prototype guide](prototype/README.md) · [Architecture](diagrams/architecture.mmd) · [Specification](docs/SPECIFICATION.md) · [Policy examples](policy) · [Ethical origins](docs/ETHICAL_ORIGIN_AND_RULE_MAPPING.md) · [Assurance limits](docs/ASSURANCE_AND_LIMITATIONS.md) · [Security](SECURITY.md)

## Contributing

**Fork it and make it your own.** Try a different policy, model a new kind of resource, or build your own simulation. You’re welcome to take the project in a different direction, whether or not you send changes back.

**Looking for a first contribution?** Write a side-by-side example showing why the same transfer can succeed in one session and fail in another after a restricted read.

If you’d like to share your work, [open an issue](https://github.com/orgxdata/agape-ai-action-gate/issues) or send a pull request. Documentation fixes, questions, and examples are welcome too.

[Fork this repository](https://github.com/orgxdata/agape-ai-action-gate/fork) · [Contribution guide](CONTRIBUTING.md) · [Pull requests](https://github.com/orgxdata/agape-ai-action-gate/pulls)

[MIT License](LICENSE) © 2026 Nickolas Susco II
