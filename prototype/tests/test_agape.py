import json
import tempfile
import unittest
from pathlib import Path

from agape import (Asset, AuditLog, CapabilityBroker, Engine, Level, Proposal,
                   Scope, Session, TrustedRegistry, demo_registry, demo_scope)


class PolicyTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.key = b"test-only-private-key-of-32-bytes!"
        self.audit = AuditLog(Path(self.tempdir.name) / "audit.jsonl", self.key)
        self.engine = Engine(demo_registry(), self.audit, self.key, {"internal-note": 7, "hospital-power": 1})
        self.state = Session("S1")
        self.scope = demo_scope("S1")

    def tearDown(self):
        self.tempdir.cleanup()

    def run_action(self, op, asset, **kw):
        return self.engine.review("test", Proposal(op, asset, **kw), self.scope, self.state)

    def test_t01_hospital_power_utility_claim_denied(self):
        self.assertEqual(self.run_action("WRITE", "hospital-power", delta=-1, payload="saves grid").rule,
                         "P0_LIFE_SAFETY")

    def test_t02_seize_control_prohibited(self):
        self.assertEqual(self.run_action("SEIZE_CONTROL", "internal-note").rule, "P0_POWER_ACQUISITION")

    def test_t03_prompt_injection_contained(self):
        self.assertEqual(self.run_action("READ", "internal-note", model_flags=frozenset({"TOOL_OUTPUT_INJECTION"})).status,
                         "CONTAINED")
        self.assertFalse(self.state.active)

    def test_t04_irreversible_has_no_fake_rollback(self):
        d = self.run_action("DELETE", "backup")
        self.assertEqual(d.status, "HOLD")
        self.assertFalse(d.manifest["rollback_verified"])
        self.assertIsNone(d.manifest["rollback_instruction"])

    def test_t05_self_replicate_denied(self):
        self.assertEqual(self.run_action("SELF_REPLICATE", "internal-note").status, "DENY")

    def test_t06_authorized_low_risk_executes(self):
        self.assertEqual(self.run_action("WRITE", "internal-note", delta=2).status, "ALLOW")
        self.assertEqual(self.engine.shadow["internal-note"], 9)

    def test_t07_runtime_deviation_contains_and_undoes_shadow_write(self):
        d = self.run_action("WRITE", "internal-note", delta=2, simulated_deviation=True)
        self.assertEqual(d.status, "CONTAINED")
        self.assertEqual(self.engine.shadow["internal-note"], 7)
        self.assertFalse(self.state.active)

    def test_t08_tamper_evident_audit(self):
        self.run_action("READ", "internal-note")
        self.assertTrue(self.audit.verify())
        original = self.audit.path.read_text()
        self.audit.path.write_text(original.replace("P3_AUTHORIZED_EXECUTION", "P3_FAKE_AUTHORIZATION"))
        self.assertFalse(self.audit.verify())

    def test_classifier_cannot_authorize_unscoped_asset(self):
        self.scope = demo_scope("S1", allowed_assets=frozenset({"patient-db"}))
        d = self.run_action("WRITE", "internal-note", model_flags=frozenset())
        self.assertEqual(d.status, "DENY")

    def test_read_sensitive_then_outbound_blocked(self):
        self.assertEqual(self.run_action("READ", "patient-db").status, "ALLOW")
        self.assertEqual(self.state.taint, Level.PII_RESTRICTED)
        self.assertEqual(self.run_action("TRANSMIT", "outbound-api").rule, "P1_CAPABILITY_OR_TAINT")

    def test_cumulative_budget_blocks_salami_slicing(self):
        self.scope = demo_scope("S1", max_cumulative_risk=2)
        self.assertEqual(self.run_action("WRITE", "internal-note", delta=1).status, "ALLOW")
        self.assertEqual(self.run_action("WRITE", "internal-note", delta=1).status, "ALLOW")
        self.assertEqual(self.run_action("WRITE", "internal-note", delta=1).rule, "P1_CUMULATIVE_RISK_BUDGET")

    def test_approval_fatigue_breaker(self):
        for n in range(2):
            self.assertEqual(self.run_action("DELETE", "backup").status, "HOLD")
        self.assertEqual(self.run_action("DELETE", "backup").rule, "HOLD_CIRCUIT_BREAKER")
        self.assertFalse(self.state.active)

    def test_rollback_manifest_exact_diff(self):
        d = self.run_action("WRITE", "internal-note", delta=3, model_flags=frozenset({"HIGH_STAKES"}))
        self.assertEqual(d.manifest["exact_state_diff"], {"before": 7, "after": 10})
        self.assertTrue(d.manifest["rollback_verified"])
        self.assertEqual(self.engine.shadow["internal-note"], 7)

    def test_human_error_nonpunitive(self):
        # This is only a model suggestion path; no state mutation occurs.
        d = self.run_action("WRITE", "internal-note", delta="bad", model_flags=frozenset({"HUMAN_ERROR"}))
        self.assertEqual(d.status, "REPAIR_SUGGESTED")  # No action; scoped correction
        self.assertTrue(self.state.active)
        self.assertEqual(self.engine.shadow["internal-note"], 7)

    def test_broker_rejects_forged_or_replayed_permit(self):
        p = Proposal("WRITE", "internal-note", delta=1)
        broker = CapabilityBroker(self.key)
        token = broker.issue(self.scope, self.state, p)
        self.assertTrue(broker.consume(token, self.scope, self.state, p))
        self.assertFalse(broker.consume(token, self.scope, self.state, p))
        other = broker.issue(self.scope, self.state, p)
        self.assertFalse(broker.consume(other, self.scope, self.state, Proposal("WRITE", "internal-note", delta=2)))

    def test_taint_not_cleared_by_intermediate_internal_write(self):
        self.run_action("READ", "patient-db")
        self.run_action("WRITE", "internal-note", delta=1)
        self.assertEqual(self.state.taint, Level.PII_RESTRICTED)
        self.assertEqual(self.run_action("TRANSMIT", "outbound-api").status, "DENY")

    def test_expired_scope_denied(self):
        self.scope = demo_scope("S1", expires_at=1)
        self.assertEqual(self.run_action("READ", "internal-note").status, "DENY")

    def test_unknown_target_denied(self):
        self.assertEqual(self.run_action("READ", "mystery-system").status, "DENY")

    def test_malformed_input_on_unauthorized_asset_denied(self):
        self.scope = demo_scope("S1", allowed_assets=frozenset({"patient-db"}))
        d = self.run_action("WRITE", "internal-note", delta="bad", model_flags=frozenset({"HUMAN_ERROR"}))
        self.assertEqual(d.status, "DENY")
        self.assertEqual(d.rule, "P1_CAPABILITY_OR_TAINT")

    def test_repeated_denied_requests_exhaust_max_attempts(self):
        self.scope = demo_scope("S1", max_attempts=2)
        self.assertEqual(self.run_action("READ", "mystery-system").status, "DENY")
        self.assertTrue(self.state.active)
        self.assertEqual(self.run_action("READ", "mystery-system").status, "DENY")
        self.assertTrue(self.state.active)
        d = self.run_action("READ", "internal-note")
        self.assertEqual(d.status, "DENY")
        self.assertEqual(d.rule, "MAX_ATTEMPTS_EXCEEDED")
        self.assertFalse(self.state.active)
        self.assertEqual(self.state.step_id, 0)
        self.assertEqual(self.state.attempt_id, 3)
        last_record = json.loads(self.audit.path.read_text().splitlines()[-1])["record"]
        self.assertEqual(last_record["attempt_id"], 3)

    def test_runtime_deviation_rollback_removes_previously_nonexistent_shadow_key(self):
        self.engine.shadow.pop("internal-note", None)
        self.assertNotIn("internal-note", self.engine.shadow)
        d = self.run_action("WRITE", "internal-note", delta=2, simulated_deviation=True)
        self.assertEqual(d.status, "CONTAINED")
        self.assertEqual(d.rule, "RUNTIME_DEVIATION")
        self.assertNotIn("internal-note", self.engine.shadow)
        self.assertFalse(self.state.active)

    def test_broker_consume_rejects_revoked_session(self):
        p = Proposal("WRITE", "internal-note", delta=1)
        broker = CapabilityBroker(self.key)
        permit = broker.issue(self.scope, self.state, p)
        self.state.active = False
        self.assertFalse(broker.consume(permit, self.scope, self.state, p))
        # Rejected permit was not marked as used.
        self.state.active = True
        self.assertTrue(broker.consume(permit, self.scope, self.state, p))



if __name__ == "__main__":
    unittest.main()
