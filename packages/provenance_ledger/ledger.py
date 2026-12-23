from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import Any


GENESIS_HASH = "0" * 64


def _canonical_json(payload: dict[str, Any]) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


@dataclass
class AuditReceipt:
    receipt_id: str
    decision: str
    matched_rules: list[str]
    prev_hash: str
    hash: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "receipt_id": self.receipt_id,
            "decision": self.decision,
            "matched_rules": list(self.matched_rules),
            "prev_hash": self.prev_hash,
            "hash": self.hash,
        }


class ProvenanceLedger:
    def __init__(self, receipts: list[AuditReceipt] | None = None) -> None:
        self._receipts: list[AuditReceipt] = list(receipts) if receipts else []

    @property
    def head_hash(self) -> str:
        if not self._receipts:
            return GENESIS_HASH
        return self._receipts[-1].hash

    def append(
        self,
        receipt_id: str,
        decision: str,
        matched_rules: list[str],
    ) -> AuditReceipt:
        prev_hash = self.head_hash
        body = {
            "receipt_id": receipt_id,
            "decision": decision,
            "matched_rules": list(matched_rules),
            "prev_hash": prev_hash,
        }
        digest = hashlib.sha256(_canonical_json(body).encode("utf-8")).hexdigest()
        receipt = AuditReceipt(
            receipt_id=receipt_id,
            decision=decision,
            matched_rules=list(matched_rules),
            prev_hash=prev_hash,
            hash=digest,
        )
        self._receipts.append(receipt)
        return receipt

    @staticmethod
    def verify_chain(receipts: list[dict[str, Any]]) -> bool:
        expected_prev = GENESIS_HASH
        for item in receipts:
            if item.get("prev_hash") != expected_prev:
                return False
            body = {
                "receipt_id": item.get("receipt_id"),
                "decision": item.get("decision"),
                "matched_rules": item.get("matched_rules", []),
                "prev_hash": expected_prev,
            }
            expected_hash = hashlib.sha256(
                _canonical_json(body).encode("utf-8")
            ).hexdigest()
            if item.get("hash") != expected_hash:
                return False
            expected_prev = item["hash"]
        return True