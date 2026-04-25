"""
Analyst Agent  v2
-----------------
Classifies threats using a configurable mode: manual, adaptive, or ml (Machine Learning).
"""

import os
import joblib
import numpy as np
import agents.llm_client as llm_client

MODEL_PATH = os.path.join(os.path.dirname(__file__), "..", "ml", "model.pkl")

class AnalystAgent:
    def __init__(self):
        self.model = None
        if os.path.exists(MODEL_PATH):
            try:
                self.model = joblib.load(MODEL_PATH)
            except Exception as e:
                print(f"Failed to load ML model: {e}")

    def classify(self, features: dict, config: dict) -> tuple[str, float, str]:
        """
        features: dict with keys:
          - ip
          - request_count
          - burst_rate
          - time_variance
          - endpoint_repeat_ratio
          - baseline
        config: dict with keys:
          - mode ("manual", "adaptive", "ml")
          - brute_threshold
          - ddos_threshold
        """
        cnt = features.get("request_count", 0)
        br = features.get("burst_rate", 0.0)
        var = features.get("time_variance", 0.0)
        ratio = features.get("endpoint_repeat_ratio", 0.0)
        baseline = features.get("baseline", 1.0)
        
        mode = config.get("mode", "ml")
        brute_thr = config.get("brute_threshold", 30)
        ddos_thr = config.get("ddos_threshold", 60)

        if mode == "manual":
            if br > ddos_thr:
                threat_type = "ddos"
                confidence = 0.95
                reason = f"Burst rate ({br}) exceeded manual DDoS threshold ({ddos_thr})."
            elif br > brute_thr:
                threat_type = "brute_force"
                confidence = 0.85
                reason = f"Burst rate ({br}) exceeded manual brute-force threshold ({brute_thr})."
            elif br > brute_thr * 0.5:
                threat_type = "suspicious"
                confidence = 0.65
                reason = f"Burst rate ({br}) elevated, placed under monitoring."
            else:
                threat_type = "normal"
                confidence = 0.99
                reason = f"Burst rate ({br}) is within normal manual limits."

        elif mode == "adaptive":
            if baseline < 1.0:
                baseline = 1.0
                
            if br > baseline * 3 and br > 15:
                threat_type = "ddos"
                confidence = 0.90
                reason = f"Detected >3x spike ({br} req/s) vs historical baseline ({baseline:.1f} req/s)."
            elif br > baseline * 1.5 and br > 10:
                threat_type = "brute_force"
                confidence = 0.80
                reason = f"Detected >1.5x spike ({br} req/s) vs historical baseline ({baseline:.1f} req/s)."
            elif br > baseline * 1.2 and br > 5:
                threat_type = "suspicious"
                confidence = 0.60
                reason = f"Slight elevation above baseline ({br} vs {baseline:.1f})."
            else:
                threat_type = "normal"
                confidence = 0.99
                reason = f"Traffic follows normal baseline ({baseline:.1f})."

        else:
            if self.model:
                X = np.array([[cnt, br, var, ratio]])
                threat_type = self.model.predict(X)[0]
                probas = self.model.predict_proba(X)[0]
                confidence = float(np.max(probas))
            else:
                confidence = 0.85
                if cnt > 30 or br > 10:
                    threat_type = "ddos"
                elif cnt > 15 or br > 5:
                    threat_type = "brute_force"
                elif cnt > 5 or br > 2:
                    threat_type = "suspicious"
                else:
                    threat_type = "normal"
            reason = self._generate_ml_explanation(threat_type, confidence, cnt, br, var, ratio)

        if threat_type != "normal":
            data = {
                "ip": features.get("ip", "unknown"),
                "request_count": cnt,
                "baseline": baseline,
                "burst_rate": br,
                "initial_threat": threat_type
            }
            llm_res = llm_client.analyze_threat(data)
            if llm_res:
                if "reason" in llm_res:
                    reason = "[AI Analyst] " + llm_res["reason"]
                if "threat" in llm_res and llm_res["threat"] in ["brute_force", "ddos", "suspicious", "normal"]:
                    threat_type = llm_res["threat"]

        return threat_type, confidence, reason

    def _generate_ml_explanation(self, threat_type, conf, cnt, br, var, ratio):
        conf_pct = int(conf * 100)
        base = f"[{conf_pct}% confidence] "
        
        if threat_type == "ddos":
            return base + f"Volumetric attack detected: {cnt} total requests, burst rate of {br:.1f}/10s."
        elif threat_type == "brute_force":
            return base + f"Credential stuffing pattern: {cnt} requests with {ratio*100:.0f}% hitting the same endpoint."
        elif threat_type == "slow_attack":
            return base + f"Stealth slow-attack: {cnt} requests with extremely low time variance ({var:.3f})."
        elif threat_type == "suspicious":
            return base + f"Elevated traffic: {cnt} requests. Placed under monitoring."
        else:
            return base + f"Traffic normal. Count: {cnt}, Variance: {var:.2f}."
