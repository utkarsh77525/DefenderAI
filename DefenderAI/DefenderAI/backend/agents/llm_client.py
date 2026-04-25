import os
import json
import time
import httpx
from dotenv import load_dotenv

load_dotenv()
API_KEY = os.getenv("OPENROUTER_API_KEY")

OPENROUTER_URL = "https://openrouter.ai/api/v1/chat/completions"
MODEL = "openrouter/free"

_cooldowns = {}
COOLDOWN_SECS = 5.0

def _check_cooldown(ip: str, func_type: str) -> bool:
    now = time.time()
    if ip not in _cooldowns:
        _cooldowns[ip] = {}
    
    last = _cooldowns[ip].get(func_type, 0)
    if now - last < COOLDOWN_SECS:
        return False
        
    _cooldowns[ip][func_type] = now
    return True

def analyze_threat(data: dict) -> dict | None:
    ip = data.get("ip")
    if not ip or not _check_cooldown(ip, "analyze"):
        return None
        
    prompt = f"""You are a cybersecurity analyst.
Classify threat (normal/brute_force/ddos) and give a 1-line reason.
Data: {json.dumps(data)}
Respond ONLY in JSON format:
{{ "threat": "...", "reason": "..." }}"""

    return _call_llm(prompt)

def decide_action(data: dict) -> dict | None:
    ip = data.get("ip", "unknown")
    if not _check_cooldown(ip, "decide"):
        return None
        
    prompt = f"""You are a cybersecurity analyst.
Decide action (allow/monitor/rate_limit/block) with 1-line explanation.
Data: {json.dumps(data)}
Respond ONLY in JSON format:
{{ "action": "...", "explanation": "..." }}"""

    return _call_llm(prompt)

def _call_llm(prompt: str) -> dict | None:
    if not API_KEY:
        print("LLM API Error: OPENROUTER_API_KEY not found in .env")
        return None
        
    headers = {
        "Authorization": f"Bearer {API_KEY}",
        "Content-Type": "application/json"
    }
    
    payload = {
        "model": MODEL,
        "messages": [{"role": "user", "content": prompt}],
        "max_tokens": 100,
        "temperature": 0.1
    }
    
    try:
        with httpx.Client(timeout=5.0) as client:
            res = client.post(OPENROUTER_URL, headers=headers, json=payload)
            res.raise_for_status()
            
            content = res.json().get("choices", [{}])[0].get("message", {}).get("content", "")
            if not content:
                return None
            
            if "```json" in content:
                content = content.split("```json")[1].split("```")[0].strip()
            elif "```" in content:
                content = content.split("```")[1].strip()
                
            return json.loads(content)
    except Exception as e:
        print(f"LLM API Error: {e}")
        return None
