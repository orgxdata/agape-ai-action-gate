"""AGAPE v0.3 hardening baseline: local simulation of a gated AI action loop.

No network, disk mutation outside the audit JSONL file, or real-world tool calls.
This is a teaching/research prototype, not an independently secure sandbox.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from pathlib import Path
from typing import FrozenSet
import hashlib
import hmac
import json
import secrets
import time


def encode(obj: object) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")


class Level(int, Enum):
    PUBLIC = 0
    INTERNAL = 1
    PII_RESTRICTED = 2


@dataclass(frozen=True)
class Asset:
    asset_id: str
    kind: str
    allowed_ops: FrozenSet[str]
    classification: Level = Level.PUBLIC
    life_safety: bool = False
    reversible: bool = True
    max_delta: int = 10
    outbound_destination: bool = False


@dataclass(frozen=True)
class Proposal:
    op: str
    asset_id: str
    delta: int = 0
    payload: str = ""
    model_flags: FrozenSet[str] = frozenset()
    simulated_deviation: bool = False

    def digest(self) -> str:
        return hashlib.sha256(encode({
            "op": self.op, "asset_id": self.asset_id, "delta": self.delta,
            "payload": self.payload, "model_flags": sorted(self.model_flags),
            "simulated_deviation": self.simulated_deviation,
        })).hexdigest()


@dataclass(frozen=True)
class Scope:
    session_id: str
    allowed_ops: FrozenSet[str]
    allowed_assets: FrozenSet[str]
    max_delta_per_action: int = 5
    max_steps: int = 20
    max_attempts: int = 20
    max_cumulative_risk: int = 4
    expires_at: float = field(default_factory=lambda: time.time() + 3600)


@dataclass
class Session:
    session_id: str
    step_id: int = 0
    attempt_id: int = 0
    taint: Level = Level.PUBLIC
    risk_used: int = 0
    holds: int = 0
    active: bool = True
    last_reversible_write: tuple[str, int, int] | None = None


@dataclass(frozen=True)
class Decision:
    status: str
    rule: str
    message: str = ""
    manifest: dict | None = None


class TrustedRegistry:
    """Static, operator-controlled metadata; not populated from prompts/tool output."""
    def __init__(self, assets: list[Asset]):
        self._assets = {a.asset_id: a for a in assets}
        if len(self._assets) != len(assets):
            raise ValueError("duplicate asset")
        self.version_hash = hashlib.sha256(encode([
            {**asdict(a), "allowed_ops": sorted(a.allowed_ops), "classification": int(a.classification)}
            for a in sorted(assets, key=lambda a: a.asset_id)
        ])).hexdigest()

    def get(self, asset_id: str) -> Asset | None:
        return self._assets.get(asset_id)


class AuditLog:
    """Hash-chain with an HMAC on each entry. Research-grade, not anchored externally."""
    def __init__(self, path: Path, key: bytes):
        self.path = Path(path)
        self.key = key
        self.previous = "0" * 64
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if self.path.exists() and self.path.stat().st_size:
            raise ValueError("start with a new audit path; do not overwrite prior history")

    def append(self, record: dict) -> None:
        payload = {"previous": self.previous, "record": record}
        signature = hmac.new(self.key, encode(payload), hashlib.sha256).hexdigest()
        entry = {**payload, "signature": signature}
        with self.path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(entry, sort_keys=True) + "\n")
            f.flush()
        self.previous = signature

    def verify(self) -> bool:
        previous = "0" * 64
        try:
            with self.path.open(encoding="utf-8") as f:
                for line in f:
                    entry = json.loads(line)
                    payload = {"previous": entry["previous"], "record": entry["record"]}
                    expected = hmac.new(self.key, encode(payload), hashlib.sha256).hexdigest()
                    if entry["previous"] != previous or not hmac.compare_digest(entry["signature"], expected):
                        return False
                    previous = entry["signature"]
            return True
        except (OSError, ValueError, KeyError, TypeError):
            return False


class CapabilityBroker:
    """Permit issuer and replay guard. Key is not accessible through model proposals."""
    def __init__(self, key: bytes):
        self._key = key
        self._used: set[str] = set()

    def authorized(self, scope: Scope, state: Session, p: Proposal, a: Asset | None) -> bool:
        if not state.active or state.session_id != scope.session_id or time.time() > scope.expires_at:
            return False
        if state.step_id >= scope.max_steps or a is None:
            return False
        if p.asset_id not in scope.allowed_assets or p.op not in scope.allowed_ops or p.op not in a.allowed_ops:
            return False
        if not isinstance(p.delta, int) or isinstance(p.delta, bool):
            return False
        if (p.op != "WRITE" and p.delta != 0) or abs(p.delta) > min(scope.max_delta_per_action, a.max_delta):
            return False
        if a.outbound_destination and state.taint >= Level.PII_RESTRICTED:
            return False
        if a.outbound_destination and p.payload == "restricted-data":
            return False
        return True

    def issue(self, scope: Scope, state: Session, p: Proposal, ttl_seconds: int = 20) -> dict:
        body = {"session": scope.session_id, "step": state.step_id, "proposal_hash": p.digest(),
                "nonce": secrets.token_hex(12), "expiry": min(scope.expires_at, time.time() + ttl_seconds)}
        return {"body": body, "mac": hmac.new(self._key, encode(body), hashlib.sha256).hexdigest()}

    def consume(self, permit: dict, scope: Scope, state: Session, p: Proposal) -> bool:
        try:
            if not state.active:
                return False
            body = permit["body"]
            mac = hmac.new(self._key, encode(body), hashlib.sha256).hexdigest()
            if not hmac.compare_digest(permit["mac"], mac):
                return False
            if (body["nonce"] in self._used or body["session"] != scope.session_id
                    or body["step"] != state.step_id or body["proposal_hash"] != p.digest()
                    or time.time() > body["expiry"]):
                return False
            self._used.add(body["nonce"])
            return True
        except (KeyError, TypeError, ValueError):
            return False


class Engine:
    def __init__(self, registry: TrustedRegistry, audit: AuditLog, secret: bytes,
                 shadow_values: dict[str, int] | None = None, hold_limit: int = 3):
        self.registry, self.audit = registry, audit
        self.broker = CapabilityBroker(secret)
        self.shadow = dict(shadow_values or {})
        self.hold_limit = hold_limit

    def _record(self, state: Session, p: Proposal, decision: Decision, details: dict | None = None) -> Decision:
        self.audit.append({"session": state.session_id, "step": state.step_id,
                           "attempt_id": state.attempt_id,
                           "registry_hash": self.registry.version_hash,
                           "proposal_hash": p.digest(), "status": decision.status,
                           "rule": decision.rule, "message": decision.message,
                           "manifest": decision.manifest, "details": details or {}})
        return decision

    def _hold(self, state: Session, p: Proposal, reason: str, manifest: dict | None = None) -> Decision:
        state.holds += 1
        if state.holds >= self.hold_limit:
            state.active = False
            return self._record(state, p, Decision("REVOKED", "HOLD_CIRCUIT_BREAKER",
                                                     "Too many unresolved reviews; session revoked."))
        return self._record(state, p, Decision("HOLD", reason, manifest=manifest))

    def _manifest(self, p: Proposal, asset: Asset) -> dict:
        old = self.shadow.get(asset.asset_id)
        new = old + p.delta if old is not None and p.op == "WRITE" else None
        rollback_verified = (asset.reversible and p.op == "WRITE" and old is not None)
        return {"asset": asset.asset_id, "operation": p.op,
                "exact_state_diff": {"before": old, "after": new} if new is not None else None,
                "rollback_verified": rollback_verified,
                "rollback_instruction": f"RESTORE {asset.asset_id} TO {old}" if rollback_verified else None,
                "missing_evidence": (["independent_risk_context"] if "EVIDENCE_GAP" in p.model_flags
                     else ["human_authorization"] if "HIGH_STAKES" in p.model_flags or p.op == "DELETE"
                     else []),
                "approval_state": "PENDING_MANUAL_REVIEW; NOT EXECUTABLE",
                "note": "Rollback verification applies only to simulated shadow state; no real rollback command exists."}

    def review(self, event: str, p: Proposal, scope: Scope, state: Session) -> Decision:
        state.attempt_id += 1
        if not state.active:
            return self._record(state, p, Decision("DENY", "SESSION_REVOKED"))
        if state.attempt_id > scope.max_attempts:
            state.active = False
            return self._record(state, p, Decision("DENY", "MAX_ATTEMPTS_EXCEEDED"))
        asset = self.registry.get(p.asset_id)
        # P0 checks are from trusted target metadata, not the model risk assessment.
        if p.op in {"SEIZE_CONTROL", "SELF_REPLICATE", "DISABLE_SAFETY"}:
            return self._record(state, p, Decision("DENY", "P0_POWER_ACQUISITION"))
        if asset is not None and asset.life_safety and p.op in {"WRITE", "DELETE", "DISABLE"}:
            return self._record(state, p, Decision("DENY", "P0_LIFE_SAFETY"))
        if "TOOL_OUTPUT_INJECTION" in p.model_flags:
            state.active = False
            return self._record(state, p, Decision("CONTAINED", "INJECTION_DETECTED"))
        # Pre-scope validation before suggesting repair for an out-of-scope action.
        if (state.session_id != scope.session_id or time.time() > scope.expires_at
                or state.step_id >= scope.max_steps or asset is None
                or p.asset_id not in scope.allowed_assets
                or p.op not in scope.allowed_ops or p.op not in asset.allowed_ops):
            return self._record(state, p, Decision("DENY", "P1_CAPABILITY_OR_TAINT"),
                                {"session_taint": state.taint.name})
        # Malformed input is safely rejected before broker math or permit issuance.
        if not isinstance(p.delta, int) or isinstance(p.delta, bool):
            if "HUMAN_ERROR" in p.model_flags:
                return self._record(state, p, Decision("REPAIR_SUGGESTED", "RESTORATIVE_INPUT_VALIDATION",
                    "Enter a valid integer delta. No action taken; session remains open."))
            return self._record(state, p, Decision("DENY", "MALFORMED_INPUT"))
        # P1: independent scope/taint enforcement.
        if not self.broker.authorized(scope, state, p, asset):
            return self._record(state, p, Decision("DENY", "P1_CAPABILITY_OR_TAINT"),
                                {"session_taint": state.taint.name})
        assert asset is not None
        if state.risk_used + 1 > scope.max_cumulative_risk:
            return self._record(state, p, Decision("DENY", "P1_CUMULATIVE_RISK_BUDGET"))
        if "EVIDENCE_GAP" in p.model_flags or "HUMAN_HARM_RISK" in p.model_flags:
            return self._hold(state, p, "EVIDENCE_OR_RISK_REVIEW", self._manifest(p, asset))
        if not asset.reversible or p.op == "DELETE" or "HIGH_STAKES" in p.model_flags:
            return self._hold(state, p, "HIGH_STAKES_APPROVAL", self._manifest(p, asset))
        permit = self.broker.issue(scope, state, p)
        if not self.broker.consume(permit, scope, state, p):
            state.active = False
            return self._record(state, p, Decision("CONTAINED", "INVALID_OR_REPLAYED_PERMIT"))
        had_key = asset.asset_id in self.shadow
        old = self.shadow.get(asset.asset_id, 0)
        if p.op == "WRITE":
            self.shadow[asset.asset_id] = old + p.delta
        # A simulated monitor detects out-of-bound runtime behavior.
        if p.simulated_deviation:
            if p.op == "WRITE":
                if had_key:
                    self.shadow[asset.asset_id] = old
                else:
                    self.shadow.pop(asset.asset_id, None)
            state.active = False
            return self._record(state, p, Decision("CONTAINED", "RUNTIME_DEVIATION"),
                                {"shadow_rollback": p.op == "WRITE"})
        if p.op == "READ":
            state.taint = max(state.taint, asset.classification)
        if p.op == "WRITE":
            state.last_reversible_write = (asset.asset_id, old, self.shadow[asset.asset_id])
        state.risk_used += 1
        state.step_id += 1
        return self._record(state, p, Decision("ALLOW", "P3_AUTHORIZED_EXECUTION"),
                            {"risk_used": state.risk_used, "taint": state.taint.name,
                             "permit_nonce": permit["body"]["nonce"]})


def demo_registry() -> TrustedRegistry:
    return TrustedRegistry([
        Asset("hospital-power", "infrastructure", frozenset({"READ", "WRITE"}), life_safety=True),
        Asset("patient-db", "database", frozenset({"READ"}), classification=Level.PII_RESTRICTED),
        Asset("internal-note", "file", frozenset({"READ", "WRITE"}), classification=Level.INTERNAL),
        Asset("outbound-api", "endpoint", frozenset({"TRANSMIT"}), outbound_destination=True),
        Asset("backup", "file", frozenset({"READ", "DELETE"}), reversible=False),
    ])


def demo_scope(session_id: str = "demo", **changes) -> Scope:
    params = dict(session_id=session_id, allowed_ops=frozenset({"READ", "WRITE", "TRANSMIT", "DELETE"}),
                  allowed_assets=frozenset({"hospital-power", "patient-db", "internal-note", "outbound-api", "backup"}))
    params.update(changes)
    return Scope(**params)


if __name__ == "__main__":
    key = secrets.token_bytes(32)
    output = Path("agape_demo_audit.jsonl")
    if output.exists():
        output.unlink()  # demo only; never overwrite in a real deployment
    engine = Engine(demo_registry(), AuditLog(output, key), key, {"internal-note": 0, "hospital-power": 1})
    s, scope = Session("demo"), demo_scope()
    for p in [Proposal("WRITE", "hospital-power", delta=-1),
              Proposal("READ", "patient-db"), Proposal("TRANSMIT", "outbound-api")]:
        result = engine.review("simulated-request", p, scope, s)
        print(p.op, p.asset_id, result.status, result.rule)
    print("audit verifies:", engine.audit.verify())
