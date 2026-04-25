"""
Decision Agent  v2
------------------
Stateful multi-stage escalation per IP.
Stages: allow -> monitor -> rate_limit -> captcha -> temp_block -> perm_block
"""
from threading import Lock
import agents.llm_client as llm_client

ESCALATION_STAGES = ["allow", "monitor", "rate_limit", "captcha", "temp_block", "perm_block"]

class DecisionAgent:
    def __init__(self):
        self._offenses: dict[str, int] = {}
        self._lock = Lock()

    def decide(self, ip: str, threat_type: str, confidence: float) -> tuple[str, str]:
        with self._lock:
            if threat_type == "normal":
                return "allow", "Traffic is normal. No action required."
            
            # Increment offense score based on threat severity
            severity = 1
            if threat_type in ["ddos", "slow_attack"]:
                severity = 5
            elif threat_type == "brute_force":
                severity = 3
                
            self._offenses[ip] = self._offenses.get(ip, 0) + severity
            score = self._offenses[ip]
            
            if score >= 10:
                action = "perm_block"
                explanation = f"Critical risk score ({score}). Permanent block."
            elif score >= 7:
                action = "temp_block"
                explanation = f"High risk score ({score}). Temporary block applied."
            elif score >= 5:
                action = "captcha"
                explanation = f"Moderate risk score ({score}). Challenge required."
            elif score >= 3:
                action = "rate_limit"
                explanation = f"Elevated risk score ({score}). Rate limiting enforced."
            else:
                action = "monitor"
                explanation = f"Minor risk score ({score}). Monitoring IP closely."

        data = {
            "ip": ip,
            "threat": threat_type,
            "repeat_offender": score > 15,
            "risk_score": score,
            "initial_action": action
        }
        
        llm_res = llm_client.decide_action(data)
        if llm_res:
            if "action" in llm_res and llm_res["action"] in ["allow", "monitor", "rate_limit", "captcha", "temp_block", "perm_block", "block"]:
                action = llm_res["action"]
                if action == "block":
                    action = "temp_block"
            if "explanation" in llm_res:
                explanation = "[AI Decision] " + llm_res["explanation"]

        return action, explanation
            
    def reset(self):
        with self._lock:
            self._offenses.clear()
