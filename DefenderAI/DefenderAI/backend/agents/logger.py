"""
Logger Agent  v2
----------------
Stores all security events as an immutable, blockchain-simulated log chain.
Added support for agent_messages.
"""

import hashlib
import json
import time
from threading import Lock

GENESIS_HASH = "0" * 64

class LoggerAgent:
    def __init__(self):
        self._chain: list[dict] = []
        self._lock  = Lock()

    def log(
        self,
        ip: str,
        features: dict,
        threat_type: str,
        confidence: float,
        action_taken: str,
        risk_score: int,
        reason: str = "",
        decision_explanation: str = "",
        agent_messages: list = None,
        timestamp: float | None = None,
    ) -> dict:
        timestamp = timestamp or time.time()
        agent_messages = agent_messages or []

        with self._lock:
            prev_hash   = self._chain[-1]["hash"] if self._chain else GENESIS_HASH
            block_index = len(self._chain)

            payload = {
                "index":                block_index,
                "timestamp":            timestamp,
                "ip":                   ip,
                "features":             features, # includes count, burst, var, ratio
                "request_count":        features.get("request_count", 0), # kept for backwards compat with UI
                "burst_rate":           features.get("burst_rate", 0), # kept for backwards compat
                "threat_type":          threat_type,
                "confidence":           confidence,
                "action_taken":         action_taken,
                "risk_score":           risk_score,
                "reason":               reason,
                "decision_explanation": decision_explanation,
                "agent_messages":       agent_messages,
                "prev_hash":            prev_hash,
            }

            block_hash = self._compute_hash(payload)
            entry      = {**payload, "hash": block_hash}
            self._chain.append(entry)

        return entry

    def get_logs(self) -> list[dict]:
        with self._lock:
            return list(reversed(self._chain))

    def verify_chain(self) -> bool:
        with self._lock:
            for i, block in enumerate(self._chain):
                payload = {k: v for k, v in block.items() if k != "hash"}
                if block["hash"] != self._compute_hash(payload):
                    return False
                if i > 0 and block["prev_hash"] != self._chain[i - 1]["hash"]:
                    return False
        return True

    def reset(self):
        with self._lock:
            self._chain.clear()

    @staticmethod
    def _compute_hash(data: dict) -> str:
        raw = json.dumps(data, sort_keys=True).encode()
        return hashlib.sha256(raw).hexdigest()
