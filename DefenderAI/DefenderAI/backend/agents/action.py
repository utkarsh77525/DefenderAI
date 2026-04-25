"""
Action Agent  v2
----------------
Executes recommended actions and maintains state sets for multi-stage escalation.
"""

from threading import Lock
import time

TEMP_BLOCK_DURATION = 60 # seconds

class ActionAgent:
    def __init__(self):
        self._states: dict[str, dict] = {}
        self._lock = Lock()

    def execute(self, ip: str, recommended_action: str) -> dict:
        now = time.time()
        with self._lock:
            state = self._states.get(ip, {"action": "allow", "expiry": 0})
            
            if state["action"] == "temp_block":
                if now > state["expiry"]:
                    state = {"action": "monitor", "expiry": 0}
                else:
                    return {
                        "action": "temp_block",
                        "status": f"IP temporarily blocked. Expires in {int(state['expiry'] - now)}s.",
                        "already_blocked": True,
                    }
                    
            if state["action"] == "perm_block":
                return {
                    "action": "perm_block",
                    "status": "Request rejected — IP is on permanent blocklist",
                    "already_blocked": True,
                }
                
            # Apply new action
            if recommended_action == "perm_block":
                self._states[ip] = {"action": "perm_block", "expiry": 0}
                return {
                    "action": "perm_block",
                    "status": "IP permanently banned.",
                    "already_blocked": False,
                }
                
            elif recommended_action == "temp_block":
                self._states[ip] = {"action": "temp_block", "expiry": now + TEMP_BLOCK_DURATION}
                return {
                    "action": "temp_block",
                    "status": f"IP temporarily blocked for {TEMP_BLOCK_DURATION}s.",
                    "already_blocked": False,
                }
                
            elif recommended_action == "captcha":
                self._states[ip] = {"action": "captcha", "expiry": 0}
                return {
                    "action": "captcha",
                    "status": "CAPTCHA challenge required to proceed.",
                    "already_blocked": False,
                }
                
            elif recommended_action == "rate_limit":
                self._states[ip] = {"action": "rate_limit", "expiry": 0}
                return {
                    "action": "rate_limit",
                    "status": "Traffic rate-limited. Slow down.",
                    "already_blocked": False,
                }
                
            elif recommended_action == "monitor":
                self._states[ip] = {"action": "monitor", "expiry": 0}
                return {
                    "action": "monitor",
                    "status": "IP under active monitoring.",
                    "already_blocked": False,
                }
                
            else:
                self._states[ip] = {"action": "allow", "expiry": 0}
                return {
                    "action": "allow",
                    "status": "Request served normally.",
                    "already_blocked": False,
                }

    def get_blocked_ips(self) -> list[str]:
        with self._lock:
            return [ip for ip, s in self._states.items() if s["action"] in ("perm_block", "temp_block")]

    def get_monitored_ips(self) -> list[str]:
        with self._lock:
            return [ip for ip, s in self._states.items() if s["action"] in ("monitor", "rate_limit", "captcha")]

    def reset(self):
        with self._lock:
            self._states.clear()
