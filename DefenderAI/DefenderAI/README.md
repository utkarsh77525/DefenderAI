# 🛡️ DefenderAI — Autonomous Cyber Defense System

> A hackathon-ready, full-stack prototype of an AI-driven cybersecurity system.  
> Detects, classifies, and neutralizes threats in real-time using an **Agentic AI pipeline**.

---

## 📐 Architecture

## 🤖 Advanced Agentic Pipeline

1. **Watcher Agent**: Monitors requests, calculates burst rates, and tracks moving average baselines.
2. **Analyst Agent**: Identifies anomalies using configurable engines (ML, Adaptive, Manual) and consults an **Expert LLM Analyst (OpenRouter)** to generate explainable AI reasoning.
3. **Decision Agent**: Maintains a stateful offense history per IP, consulting the LLM to map threats to contextual, escalated responses.
4. **Action Agent**: Executes the decision (Monitor → Rate Limit → CAPTCHA → Temp Block → Perm Block).
5. **Logger Agent**: Stores the entire agentic communication chain (including LLM responses) with blockchain-style hashing.
                │
                ▼
          Dashboard (HTML/CSS/JS)
          Auto-refreshes every 3s

---

## 📁 Project Structure

```
defender-ai/
├── backend/
│   ├── main.py                 # FastAPI app & routes
│   ├── requirements.txt
│   └── agents/
│       ├── __init__.py
│       ├── watcher.py          # Anomaly detection
│       ├── analyst.py          # Threat classification
│       ├── decision.py         # Action mapping
│       ├── action.py           # Block / rate-limit execution
│       └── logger.py           # SHA-256 blockchain log chain
├── frontend/
│   ├── index.html              # Dashboard UI
│   ├── style.css               # Dark cyberpunk theme
│   └── app.js                  # Live data, charts, pipeline animation
├── simulator/
│   └── attack.py               # Brute-force / DDoS simulator
└── README.md
```

---

## 🚀 Quick Start

### 1. Install backend dependencies

```bash
cd defender-ai/backend
pip install -r requirements.txt
```

### 2. Start the backend

```bash
# from defender-ai/backend/
uvicorn main:app --reload --port 8000
```

Backend will be available at → `http://localhost:8000`

### 3. Open the dashboard

Open `defender-ai/frontend/index.html` directly in your browser:

```bash
open defender-ai/frontend/index.html   # macOS
# or just double-click the file
```

### 4. Run the attack simulator

```bash
# from project root
pip install requests   # if not already installed
python defender-ai/simulator/attack.py
```

**Simulator options:**

```bash
python defender-ai/simulator/attack.py --ip 192.168.1.1 --count 100 --url http://localhost:8000
```

---

## 🌐 API Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| `GET`  | `/`             | Health check |
| `GET`  | `/login?ip=xxx` | Simulate request, run full agent pipeline |
| `GET`  | `/logs`         | Fetch all blockchain-simulated logs |
| `GET`  | `/blocked`      | Fetch list of blocked IPs |
| `GET`  | `/stats`        | Aggregated stats for dashboard |
| `POST` | `/reset`        | Reset all agent state |

---

## 🧠 Threat Classification Logic

The system utilizes a multi-mode dynamic threat classification engine rather than static if-else statements:
1. **Machine Learning Model**: A `scikit-learn` RandomForest model trained on synthetic attack traffic.
2. **Adaptive Baselines**: Tracks exponential moving averages of requests per IP to detect volumetric anomalies.
3. **Manual Thresholds**: Fallback static thresholds.
4. **LLM Expert Reasoning**: If a threat is detected by the primary engines, an OpenRouter LLM dynamically evaluates the context and prescribes the escalation path along with natural language reasoning.

---

## 🔗 Blockchain Log Chain

Each log entry is SHA-256 hashed and linked to the previous entry's hash, forming a tamper-evident chain:

```
Block 0: { ip, threat, action, ... } → hash_0  (prev: 000...0)
Block 1: { ip, threat, action, ... } → hash_1  (prev: hash_0)
Block 2: { ip, threat, action, ... } → hash_2  (prev: hash_1)
...
```

---

## 🎬 Demo Flow

1. `uvicorn main:app --reload --port 8000` — start backend
2. Open `frontend/index.html` in browser
3. `python simulator/attack.py` — launch attack
4. Watch the dashboard:
   - Request spike visible in bar chart
   - IP gets classified as `brute_force` → `ddos`
   - IP appears in **Blocked IPs** list
   - Logs table fills with hash-linked entries
   - Alert banner fires on threat detection
   - Agent pipeline animates on each event

---

## 💡 Bonus Features Implemented

- ✅ **Risk Score** (0-100) per IP, shown as colored progress bars
- ✅ **Timestamps** in all log entries
- ✅ **Auto-refresh dashboard** every 3 seconds
- ✅ **Pipeline animation** — agents light up in sequence on each event
- ✅ **Manual tester** — send 1, 30, or 80 requests from the dashboard
- ✅ **System reset** button
- ✅ **Chain integrity verification** (via `LoggerAgent.verify_chain()`)
