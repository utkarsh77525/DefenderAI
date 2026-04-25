"""
DefenderAI: Autonomous Cyber Defense System
Backend v2 — FastAPI Application
"""

from fastapi import FastAPI, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
import time
import httpx
import json
import os

from agents.watcher  import WatcherAgent
from agents.analyst  import AnalystAgent
from agents.decision import DecisionAgent
from agents.action   import ActionAgent
from agents.logger   import LoggerAgent

app = FastAPI(
    title="DefenderAI",
    description="Advanced Agentic AI Cyber Defense System",
    version="2.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

watcher  = WatcherAgent()
analyst  = AnalystAgent()
decision = DecisionAgent()
action   = ActionAgent()
logger   = LoggerAgent()

SYSTEM_CONFIG = {
    "mode": "ml", # "manual", "adaptive", "ml"
    "brute_threshold": 30,
    "ddos_threshold": 60
}

class ConfigUpdate(BaseModel):
    mode: str
    brute_threshold: int
    ddos_threshold: int

class Feedback(BaseModel):
    ip: str
    correct_label: str

@app.get("/")
def health_check():
    return {
        "status":    "online",
        "service":   "DefenderAI",
        "version":   "2.0.0",
        "message":   "Agentic AI Cyber Defense System is active 🛡️",
        "timestamp": time.time(),
    }

@app.get("/login")
def simulate_request(ip: str = "127.0.0.1"):
    return process_pipeline(ip, "/login")

@app.get("/logs")
def get_logs():
    logs = logger.get_logs()
    return {
        "logs":     logs,
        "total":    len(logs),
        "verified": logger.verify_chain(),
    }

@app.get("/verify-chain")
def verify_chain():
    is_valid = logger.verify_chain()
    return {"verified": is_valid, "message": "Chain is intact" if is_valid else "TAMPERING DETECTED"}

@app.get("/blocked")
def get_blocked():
    blocked   = action.get_blocked_ips()
    monitored = action.get_monitored_ips()
    return {
        "blocked_ips":   blocked,
        "monitored_ips": monitored,
        "total_blocked": len(blocked),
    }

@app.get("/stats")
def get_stats():
    counts      = watcher.get_all_counts()
    burst_rates = watcher.get_burst_rates()
    baselines   = watcher.get_baselines()
    blocked     = action.get_blocked_ips()
    monitored   = action.get_monitored_ips()
    logs        = logger.get_logs()

    risk_map = {ip: watcher.risk_score(ip) for ip in counts}
    
    confidence_map = {}
    for log in logs:
        if log["ip"] not in confidence_map:
            confidence_map[log["ip"]] = log["confidence"]

    return {
        "request_counts":  counts,
        "burst_rates":     burst_rates,
        "baselines":       baselines,
        "risk_scores":     risk_map,
        "confidence_scores": confidence_map,
        "blocked_ips":     blocked,
        "monitored_ips":   monitored,
        "total_logs":      len(logs),
        "total_requests":  sum(counts.values()),
        "config":          SYSTEM_CONFIG,
    }

@app.post("/config")
def update_config(conf: ConfigUpdate):
    SYSTEM_CONFIG["mode"] = conf.mode
    SYSTEM_CONFIG["brute_threshold"] = conf.brute_threshold
    SYSTEM_CONFIG["ddos_threshold"] = conf.ddos_threshold
    return {"message": "Config updated", "config": SYSTEM_CONFIG}

@app.post("/feedback")
def submit_feedback(fb: Feedback):
    logs = logger.get_logs()
    target = next((l for l in logs if l["ip"] == fb.ip), None)
    if not target:
        return {"error": "No logs found for IP"}
        
    fb_entry = {
        "features": [
            target["features"].get("request_count", 0),
            target["features"].get("burst_rate", 0),
            target["features"].get("time_variance", 0),
            target["features"].get("endpoint_repeat_ratio", 0)
        ],
        "label": fb.correct_label
    }
    
    fb_path = os.path.join(os.path.dirname(__file__), "ml", "feedback.json")
    try:
        if os.path.exists(fb_path):
            with open(fb_path, "r") as f:
                data = json.load(f)
        else:
            data = []
        data.append(fb_entry)
        with open(fb_path, "w") as f:
            json.dump(data, f)
        return {"message": "Feedback recorded. Model will be retrained with this data."}
    except Exception as e:
        return {"error": str(e)}

@app.post("/reset")
def reset_system():
    watcher.reset()
    decision.reset()
    action.reset()
    logger.reset()
    return {"message": "System reset successfully ✅"}

def process_pipeline(ip: str, endpoint: str):
    timestamp = time.time()
    agent_msgs = []

    # STEP 1 — Watcher
    features = watcher.track(ip, endpoint)
    agent_msgs.append(f"[Watcher -> Analyst]: Extracted {features['request_count']} reqs, burst {features['burst_rate']}/10s, var {features['time_variance']:.2f}")

    # STEP 2 — Analyst
    threat_type, confidence, reason = analyst.classify(features, SYSTEM_CONFIG)
    agent_msgs.append(f"[Analyst -> Decision]: Classified as {threat_type.upper()} via {SYSTEM_CONFIG['mode'].upper()} (conf: {confidence:.2f})")

    # STEP 3 — Decision
    recommended_action, decision_explanation = decision.decide(ip, threat_type, confidence)
    agent_msgs.append(f"[Decision -> Action]: Escalated IP state to {recommended_action.upper()}")

    # STEP 4 — Action
    result = action.execute(ip, recommended_action)
    agent_msgs.append(f"[Action -> Logger]: Executed {result['action'].upper()}. Status: {result['status']}")

    # STEP 5 — Logger
    risk_score = int(max(watcher.risk_score(ip), confidence * 100 if threat_type != "normal" else 0))
    
    log_entry = logger.log(
        ip = ip,
        features = features,
        threat_type = threat_type,
        confidence = confidence,
        action_taken = result["action"],
        risk_score = risk_score,
        reason = reason,
        decision_explanation = decision_explanation,
        agent_messages = agent_msgs,
        timestamp = timestamp,
    )

    return {
        "ip":                   ip,
        "request_count":        features["request_count"],
        "burst_rate":           features["burst_rate"],
        "threat_type":          threat_type,
        "confidence":           confidence,
        "action_taken":         result["action"],
        "status":               result["status"],
        "risk_score":           risk_score,
        "reason":               reason,
        "decision_explanation": decision_explanation,
        "agent_messages":       agent_msgs,
        "log_hash":             log_entry["hash"],
        "timestamp":            timestamp,
    }

@app.api_route("/{path:path}", methods=["GET", "POST", "PUT", "DELETE", "PATCH"])
async def proxy(request: Request, path: str):
    ip = request.client.host
    
    result = process_pipeline(ip, f"/{path}")
    
    if result["action_taken"] in ["perm_block", "temp_block", "rate_limit", "captcha"]:
        return Response(content=f"Access Denied: {result['status']}", status_code=403)

    upstream_url = "http://localhost:8001"
    async with httpx.AsyncClient() as client:
        try:
            upstream_req = client.build_request(
                request.method,
                f"{upstream_url}/{path}",
                headers=request.headers.raw,
                content=await request.body()
            )
            upstream_res = await client.send(upstream_req)
            return Response(
                content=upstream_res.content,
                status_code=upstream_res.status_code,
                headers=dict(upstream_res.headers)
            )
        except httpx.RequestError:
            return result
