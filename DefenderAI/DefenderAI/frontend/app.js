/* ════════════════════════════════════════════════════════
   DefenderAI v2 — Dashboard App Logic
   ════════════════════════════════════════════════════════ */

const API        = "http://localhost:8000";
const REFRESH_MS = 3000;

// Threat thresholds (must match backend)
const SUSPICIOUS_THR  = 10;
const BRUTE_THR       = 20;
const DDOS_THR        = 50;

// ── State ─────────────────────────────────────────────────────────────────────
let prevTotReq      = 0;
let prevTotBlocked  = 0;
let prevTotMonitor  = 0;
let prevThreatCount = 0;
let knownHashes     = new Set();
let lastEvent       = null;    // last non-normal event for explain panel
let trafficChartInstance = null;

// ── Utils ─────────────────────────────────────────────────────────────────────
const $ = id => document.getElementById(id);

function fmt(ts) {
  return new Date(ts * 1000).toLocaleTimeString("en-US", { hour12: false });
}

function riskColor(s) {
  if (s < 30) return "var(--green)";
  if (s < 55) return "var(--yellow)";
  if (s < 75) return "var(--orange)";
  return "var(--red)";
}

function threatClass(threat, isBlocked) {
  if (isBlocked) return "blocked";
  switch (threat) {
    case "ddos":       return "ddos";
    case "brute_force": return "brute_force";
    case "suspicious": return "suspicious";
    case "slow_attack": return "suspicious";
    default:           return "safe";
  }
}

function flashCard(id) {
  const el = $(id);
  if (!el) return;
  el.classList.remove("updated");
  void el.offsetWidth;
  el.classList.add("updated");
}

// ── Clock ─────────────────────────────────────────────────────────────────────
function updateClock() {
  $("headerTime").textContent = new Date().toLocaleTimeString("en-US", { hour12: false });
}
setInterval(updateClock, 1000);
updateClock();

// ── Threat Level Meter ────────────────────────────────────────────────────────
function setThreatLevel(level) {
  const badge = $("threatLevelBadge");
  const text  = $("threatLevelText");
  badge.className = "threat-level";

  const map = {
    low:      ["LOW",      ""],
    medium:   ["MEDIUM",   "medium"],
    high:     ["HIGH",     "high"],
    critical: ["CRITICAL", "critical"],
  };

  const [label, cls] = map[level] || map.low;
  text.textContent = label;
  if (cls) badge.classList.add(cls);
}

function calcThreatLevel(stats) {
  const burstRates = Object.values(stats.burst_rates || {});
  const maxBurst = Math.max(...burstRates, 0);
  
  const ddosThr = stats.config ? stats.config.ddos_threshold : DDOS_THR;
  const bruteThr = stats.config ? stats.config.brute_threshold : BRUTE_THR;

  if (maxBurst >= ddosThr) return "critical";
  if (maxBurst >= bruteThr) return "high";
  if (maxBurst >= SUSPICIOUS_THR) return "medium";
  return "low";
}

// ── Pipeline Animator ─────────────────────────────────────────────────────────
const PIPE_IDS = ["pWatcher","pAnalyst","pDecision","pAction","pLogger"];
const ARR_IDS  = ["arr1","arr2","arr3","arr4"];

function animatePipeline(event = null) {
  PIPE_IDS.forEach(id => {
    const el = $(id);
    el.classList.remove("fired", "threat");
  });
  ARR_IDS.forEach(id => $(id).classList.remove("lit"));

  PIPE_IDS.forEach((id, i) => {
    setTimeout(() => {
      const el = $(id);
      const isThreat = event && event.threat_type !== "normal";
      el.classList.add(isThreat && i >= 1 ? "threat" : "fired");
      setTimeout(() => {
        el.classList.remove("fired", "threat");
      }, 700);
      if (i < ARR_IDS.length) {
        setTimeout(() => {
          $(ARR_IDS[i]).classList.add("lit");
          setTimeout(() => $(ARR_IDS[i]).classList.remove("lit"), 500);
        }, 60);
      }
    }, i * 200);
  });

  if (event) {
    const watchMsg = `${event.request_count} reqs | burst ${event.burst_rate}/10s`;
    const analysMsg = event.threat_type.replace("_", " ").toUpperCase();
    const deciMsg  = event.action_taken.toUpperCase();
    const actMsg   = event.status ? event.status.split("—")[0].trim() : deciMsg;

    setTimeout(() => $("pwStatus").textContent   = watchMsg,  0);
    setTimeout(() => $("paStatus").textContent   = analysMsg, 200);
    setTimeout(() => $("pdStatus").textContent   = deciMsg,   400);
    setTimeout(() => $("pactStatus").textContent = actMsg,    600);
    setTimeout(() => $("plStatus").textContent   = "Logged ✓",800);

    setTimeout(() => {
      $("pwStatus").textContent   = "Monitoring…";
      $("paStatus").textContent   = "Idle";
      $("pdStatus").textContent   = "Idle";
      $("pactStatus").textContent = "Idle";
      $("plStatus").textContent   = "Idle";
    }, 5000);
  }
}

// ── Agent Explanation Panel ───────────────────────────────────────────────────
function updateExplainPanel(event) {
  if (!event || event.threat_type === "normal") {
    $("agentExplain").style.display = "none";
    return;
  }

  $("agentExplain").style.display = "block";
  $("aeIp").textContent       = event.ip || "—";
  
  const confScore = event.confidence ? Math.round(event.confidence * 100) : 0;
  const burst = event.burst_rate !== undefined ? Number(event.burst_rate).toFixed(1) : "?";
  
  $("aeWatcher").textContent  = `Features: ${event.request_count} reqs, burst ${burst}/10s.`;
  $("aeAnalyst").textContent  = event.reason || `Model confidence: ${confScore}%`;
  $("aeDecision").textContent = event.decision_explanation || "—";
  $("aeAction").textContent   = event.status || "—";
}

// ── Alert Banner ─────────────────────────────────────────────────────────────
function showAlert(event) {
  const icons = { ddos: "🔴", brute_force: "⚠️", suspicious: "🟡", slow_attack: "🟣", normal: "🟢" };
  $("alertIcon").textContent = icons[event.threat_type] || "⚠️";
  
  const titles = {
      ddos: "DDoS Attack Detected",
      brute_force: "Brute-Force Attack Detected",
      suspicious: "Suspicious Activity Detected",
      slow_attack: "Stealth Slow-Attack Detected",
      normal: "Security Event"
  };
  
  $("alertTitle").textContent = titles[event.threat_type] || titles.normal;
  $("alertText").textContent = `IP ${event.ip} — ${event.reason}`;
  $("alertBanner").style.display = "flex";

  const badge = $("systemStatus");
  badge.classList.add("danger");
  badge.querySelector("span:last-child").textContent = "⚠️ Threat Active";
  setTimeout(() => {
    badge.classList.remove("danger");
    badge.querySelector("span:last-child").textContent = "System Online";
  }, 5000);
}

// ── Inter-Agent Comms ─────────────────────────────────────────────────────────
function renderAgentComms(messages, ts) {
  if (!messages || messages.length === 0) return;
  const log = $("agentCommsLog");
  if (log.querySelector(".empty-state")) log.innerHTML = "";
  
  const timeStr = fmt(ts || (Date.now()/1000));
  
  messages.forEach(msg => {
    let cls = "";
    if (msg.includes("[Analyst")) cls = "analyst";
    else if (msg.includes("[Decision")) cls = "decision";
    else if (msg.includes("[Action")) cls = "action";
    
    const div = document.createElement("div");
    div.className = `comm-msg ${cls}`;
    div.innerHTML = `<span class="comm-msg-time">${timeStr}</span> ${msg}`;
    log.prepend(div);
  });
  
  while (log.children.length > 50) log.removeChild(log.lastChild);
}

// ── Chart.js ──────────────────────────────────────────────────────────────────
function initChart() {
  const ctx = document.getElementById('trafficChart').getContext('2d');
  
  Chart.defaults.color = 'rgba(255, 255, 255, 0.6)';
  Chart.defaults.font.family = 'Inter, sans-serif';
  
  trafficChartInstance = new Chart(ctx, {
    type: 'bar',
    data: {
      labels: [],
      datasets: [{
        label: 'Requests',
        data: [],
        backgroundColor: [],
        borderRadius: 4,
        borderWidth: 1,
        borderColor: 'rgba(255, 255, 255, 0.1)'
      }]
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      scales: {
        y: { 
          beginAtZero: true, 
          grid: { color: 'rgba(255, 255, 255, 0.05)' },
          title: { display: true, text: 'Total Requests' }
        },
        x: { 
          grid: { display: false }
        }
      },
      plugins: {
        legend: { display: false },
        tooltip: {
          backgroundColor: 'rgba(15, 23, 42, 0.9)',
          titleColor: '#fff',
          bodyColor: '#e2e8f0',
          borderColor: 'rgba(255,255,255,0.1)',
          borderWidth: 1
        }
      }
    }
  });
}

function updateChart(counts, blockedSet, monSet, riskScores) {
  if (!trafficChartInstance) initChart();
  
  const sorted = Object.entries(counts).sort((a, b) => b[1] - a[1]).slice(0, 10);
  
  const labels = [];
  const data = [];
  const colors = [];
  
  sorted.forEach(([ip, count]) => {
    labels.push(ip);
    data.push(count);
    
    const isBlocked = blockedSet.has(ip);
    const isMon = monSet.has(ip);
    
    if (isBlocked) colors.push('rgba(239, 68, 68, 0.8)'); // Red
    else if (count > DDOS_THR) colors.push('rgba(239, 68, 68, 0.6)');
    else if (count > BRUTE_THR) colors.push('rgba(245, 158, 11, 0.8)'); // Orange
    else if (count > SUSPICIOUS_THR || isMon) colors.push('rgba(234, 179, 8, 0.8)'); // Yellow
    else colors.push('rgba(16, 185, 129, 0.8)'); // Green
  });
  
  trafficChartInstance.data.labels = labels;
  trafficChartInstance.data.datasets[0].data = data;
  trafficChartInstance.data.datasets[0].backgroundColor = colors;
  trafficChartInstance.update();
}

// ── IP Status Panel ───────────────────────────────────────────────────────────
function renderIpStatus(counts, blockedSet, monitoredSet, riskScores, baselines) {
  const list = $("ipStatusList");
  const total = Object.keys(counts || {}).length;
  $("ipCount").textContent = `${total} IP${total !== 1 ? "s" : ""}`;

  if (total === 0) {
    list.innerHTML = '<div class="empty-state">No IPs seen yet</div>';
    return;
  }

  const sorted = Object.entries(counts).sort((a, b) => b[1] - a[1]);

  list.innerHTML = sorted.map(([ip, count]) => {
    const isBlocked = blockedSet.has(ip);
    const isMon     = monitoredSet.has(ip);
    const risk      = (riskScores || {})[ip] || 0;
    const base      = (baselines || {})[ip] || 0;

    let cls, label;
    if (isBlocked) {
      cls = "blocked"; label = "Blocked";
    } else if (count > DDOS_THR) {
      cls = "ddos";        label = "DDoS";
    } else if (count > BRUTE_THR) {
      cls = "brute_force"; label = "Brute Force";
    } else if (count > SUSPICIOUS_THR || isMon) {
      cls = "suspicious";  label = "Monitoring";
    } else {
      cls = "safe";        label = "Normal";
    }

    const rCol = riskColor(risk);
    return `
      <div class="ip-row ${cls}">
        <div class="ip-addr">${ip}</div>
        <div class="ip-count">${count} req${count !== 1 ? "s" : ""}</div>
        <div class="ip-count" style="color:var(--cyan); font-size:0.65rem;">Base: ${Number(base).toFixed(1)}</div>
        <span class="ip-badge ${cls}">${label}</span>
        <div class="ip-risk-num" style="color:${rCol}">${risk}</div>
      </div>`;
  }).join("");
}

// ── Logs Table ────────────────────────────────────────────────────────────────
function renderLogs(logs, chainVerified) {
  const tbody = $("logsBody");
  $("logsCount").textContent = logs.length;

  const ci = $("chainIntegrity");
  ci.className = `chain-integrity ${chainVerified ? "" : "invalid"}`;
  ci.innerHTML = `<span class="ci-dot"></span><span>${chainVerified ? "Chain Verified ✓" : "⚠ Chain Tampered!"}</span>`;

  if (logs.length === 0) {
    tbody.innerHTML = '<tr><td colspan="10" class="empty-cell">Waiting for events…</td></tr>';
    return;
  }

  const risk = (score, id) => {
    const col = riskColor(score);
    return `
      <div class="risk-wrap">
        <div class="risk-bar"><div class="risk-fill" style="width:${score}%;background:${col}"></div></div>
        <span class="risk-num" style="color:${col}">${score}</span>
      </div>`;
  };

  tbody.innerHTML = logs.slice(0, 100).map((log) => {
    const isNew = !knownHashes.has(log.hash);
    
    if (isNew && log.agent_messages) {
        renderAgentComms(log.agent_messages, log.timestamp);
    }
    
    knownHashes.add(log.hash);
    const threat = log.threat_type || "normal";
    const act    = log.action_taken || "allow";
    const br     = log.burst_rate !== undefined ? Number(log.burst_rate).toFixed(1) : "—";
    const conf   = log.confidence ? Math.round(log.confidence * 100) + "%" : "—";
    const reason = log.reason || "—";

    return `
      <tr class="${isNew ? "new-row" : ""}">
        <td class="mono" style="color:var(--text-3)">${log.index}</td>
        <td class="mono" style="color:var(--text-3);white-space:nowrap">${fmt(log.timestamp)}</td>
        <td class="mono">${log.ip}</td>
        <td class="mono" style="text-align:center">${conf}</td>
        <td><span class="badge ${threat}">${threat.replace("_"," ")}</span></td>
        <td><span class="badge ${act}">${act}</span></td>
        <td>${risk(log.risk_score)}</td>
        <td><div class="reason-cell" title="${reason}">${reason}</div></td>
        <td><div class="hash-cell" title="${log.hash}">${log.hash.slice(0,14)}…</div></td>
      </tr>`;
  }).join("");
}

// ── Main Fetch Loop ───────────────────────────────────────────────────────────
async function fetchStats() {
  try {
    const [sRes, lRes, bRes] = await Promise.all([
      fetch(`${API}/stats`, { cache: 'no-store' }),
      fetch(`${API}/logs`, { cache: 'no-store' }),
      fetch(`${API}/blocked`, { cache: 'no-store' }),
    ]);

    if (!sRes.ok || !lRes.ok || !bRes.ok) return;

    const stats   = await sRes.json();
    const logData = await lRes.json();
    const blkData = await bRes.json();

    const blockedIps  = blkData.blocked_ips   || [];
    const monIps      = blkData.monitored_ips  || [];
    const logs        = logData.logs           || [];
    const chainOk     = logData.verified       !== false;
    const riskScores  = stats.risk_scores      || {};

    const blockedSet  = new Set(blockedIps);
    const monSet      = new Set(monIps);

    const totalReq    = stats.total_requests || 0;
    const threats     = logs.filter(l => l.threat_type !== "normal").length;

    $("totalRequests").textContent = totalReq;
    $("totalBlocked").textContent  = blockedIps.length;
    $("totalMonitored").textContent = monIps.length;
    $("totalThreats").textContent  = threats;

    if (totalReq         !== prevTotReq)      { flashCard("cardTotalReq");  prevTotReq     = totalReq; }
    if (blockedIps.length !== prevTotBlocked) { flashCard("cardBlocked");   prevTotBlocked = blockedIps.length; }
    if (monIps.length     !== prevTotMonitor) { flashCard("cardMonitored"); prevTotMonitor = monIps.length; }

    if (threats !== prevThreatCount) {
      flashCard("cardThreats");
      prevThreatCount = threats;
      const latestThreat = logs.find(l => l.threat_type !== "normal");
      if (latestThreat) {
        lastEvent = latestThreat;
        showAlert(latestThreat);
        animatePipeline(latestThreat);
        updateExplainPanel(latestThreat);
      }
    }

    setThreatLevel(calcThreatLevel(stats, blockedIps));

    updateChart(stats.request_counts || {}, blockedSet, monSet, riskScores);
    renderIpStatus(stats.request_counts || {}, blockedSet, monSet, riskScores, stats.baselines);
    renderLogs(logs, chainOk);

    // Config Sync (only sync to UI if not currently focused)
    if (stats.config) {
      const modeNames = {"ml": "ML Mode", "adaptive": "Adaptive Baseline", "manual": "Manual Thresholds"};
      $("currentModeBadge").textContent = modeNames[stats.config.mode] || stats.config.mode;
      
      if (document.activeElement !== $("configBrute") && document.activeElement !== $("configDdos") && document.activeElement !== $("configMode")) {
        $("configMode").value = stats.config.mode;
        $("configBrute").value = stats.config.brute_threshold;
        $("configDdos").value = stats.config.ddos_threshold;
        $("manualSettings").style.display = stats.config.mode === "manual" ? "flex" : "none";
      }
    }

  } catch (err) {
    console.warn("Backend not reachable:", err.message);
  }
}

fetchStats();
setInterval(fetchStats, REFRESH_MS);

// ── Manual Tester ─────────────────────────────────────────────────────────────
function tlog(msg, cls = "") {
  const d = $("testLog");
  const line = document.createElement("div");
  line.className = `log-line ${cls}`;
  line.textContent = `[${new Date().toLocaleTimeString("en-US",{hour12:false})}] ${msg}`;
  d.prepend(line);
  while (d.children.length > 60) d.removeChild(d.lastChild);
}

async function sendOne(ip) {
  try {
    const res  = await fetch(`${API}/login?ip=${encodeURIComponent(ip)}`, { cache: 'no-store' });
    const data = await res.json();
    animatePipeline(data);
    updateExplainPanel(data);
    if (data.agent_messages) renderAgentComms(data.agent_messages, data.timestamp);

    const cls =
      data.threat_type === "ddos"        ? "c-danger" :
      data.threat_type === "brute_force" ? "c-orange"  :
      data.threat_type === "suspicious"  ? "c-warn"    :
      data.threat_type === "slow_attack" ? "c-purple"  :
                                           "c-ok";

    tlog(
      `IP: ${data.ip} | cnt:${data.request_count} burst:${data.burst_rate} | ` +
      `${data.threat_type} → ${data.action_taken} | risk:${data.risk_score}`,
      cls
    );
    return data;
  } catch (e) {
    tlog(`ERROR: ${e.message}`, "c-danger");
  }
}

async function sendBurst(ip, n, delayMs = 80) {
  for (let i = 0; i < n; i++) {
    await sendOne(ip);
    if (delayMs > 0) await new Promise(r => setTimeout(r, delayMs));
  }
  await fetchStats();
}

$("sendNormal").addEventListener("click", async () => {
  const ip = $("normalIp").value.trim() || "203.0.113.42";
  $("sendNormal").disabled = true;
  tlog(`🟢 Sending 5 normal requests from ${ip}…`, "c-info");
  await sendBurst(ip, 5, 600);
  tlog("✓ Normal traffic sent", "c-ok");
  $("sendNormal").disabled = false;
});

$("sendBurst").addEventListener("click", async () => {
  const ip = $("burstIp").value.trim() || "192.168.1.101";
  $("sendBurst").disabled = true;
  tlog(`🟡 Brute-force burst from ${ip} — 35 requests…`, "c-warn");
  await sendBurst(ip, 35, 50);
  tlog("✓ Burst complete", "c-orange");
  $("sendBurst").disabled = false;
});

$("sendDdos").addEventListener("click", async () => {
  const ips = ["192.168.1.101", "192.168.1.102", "192.168.1.103"];
  $("sendDdos").disabled = true;
  tlog(`🔴 DDoS simulation — ${ips.length} IPs × 30 requests…`, "c-danger");

  const tasks = [];
  ips.forEach(ip => {
    for (let i = 0; i < 30; i++) tasks.push(ip);
  });
  for (let i = tasks.length - 1; i > 0; i--) {
    const j = Math.random() * (i + 1) | 0;
    [tasks[i], tasks[j]] = [tasks[j], tasks[i]];
  }

  for (const ip of tasks) {
    await sendOne(ip);
    await new Promise(r => setTimeout(r, 35));
  }

  tlog("✓ DDoS simulation complete", "c-ok");
  await fetchStats();
  $("sendDdos").disabled = false;
});

$("sendSlow").addEventListener("click", async () => {
  const ip = $("slowIp").value.trim() || "10.10.0.55";
  $("sendSlow").disabled = true;
  tlog(`🟣 Stealth slow attack from ${ip} — 15 requests…`, "c-info");
  await sendBurst(ip, 15, 2000); // Wait 2s between reqs
  tlog("✓ Slow attack complete", "c-purple");
  $("sendSlow").disabled = false;
});

$("sendBotnet").addEventListener("click", async () => {
  $("sendBotnet").disabled = true;
  tlog(`🥷 Botnet simulation — 10 IPs × 3 requests…`, "c-danger");
  const ips = Array.from({length: 10}, () => `10.0.${Math.floor(Math.random()*255)}.${Math.floor(Math.random()*255)}`);
  
  const tasks = [];
  ips.forEach(ip => {
    for (let i = 0; i < 3; i++) tasks.push(ip);
  });
  for (let i = tasks.length - 1; i > 0; i--) {
    const j = Math.random() * (i + 1) | 0;
    [tasks[i], tasks[j]] = [tasks[j], tasks[i]];
  }

  for (const ip of tasks) {
    await sendOne(ip);
    await new Promise(r => setTimeout(r, 80));
  }
  
  tlog("✓ Botnet simulation complete", "c-ok");
  await fetchStats();
  $("sendBotnet").disabled = false;
});

// ── Configuration Controls ───────────────────────────────────────────────────
$("configMode").addEventListener("change", (e) => {
  $("manualSettings").style.display = e.target.value === "manual" ? "flex" : "none";
});

$("saveConfigBtn").addEventListener("click", async () => {
  const mode = $("configMode").value;
  const bThr = parseInt($("configBrute").value, 10);
  const dThr = parseInt($("configDdos").value, 10);
  
  try {
    const res = await fetch(`${API}/config`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ mode: mode, brute_threshold: bThr, ddos_threshold: dThr })
    });
    if (res.ok) {
      tlog(`Config updated: ${mode.toUpperCase()} mode`, "c-info");
      await fetchStats();
    }
  } catch (e) {
    tlog(`Config error: ${e.message}`, "c-danger");
  }
});

$("resetBtn").addEventListener("click", async () => {
  if (!confirm("Reset all system state? Logs, blocked IPs, and request counts will be cleared.")) return;
  try {
    await fetch(`${API}/reset`, { method: "POST" });
    knownHashes.clear();
    prevTotReq = prevTotBlocked = prevTotMonitor = prevThreatCount = 0;
    lastEvent  = null;
    $("alertBanner").style.display   = "none";
    $("agentExplain").style.display  = "none";
    $("testLog").innerHTML = "";
    if (trafficChartInstance) {
      trafficChartInstance.data.labels = [];
      trafficChartInstance.data.datasets[0].data = [];
      trafficChartInstance.update();
    }
    $("agentCommsLog").innerHTML = '<div class="empty-state">Awaiting events...</div>';
    tlog("System reset ✅", "c-ok");
    setThreatLevel("low");
    PIPE_IDS.forEach(id => {
      $("p" + id.slice(1) + "Status") && ($("p" + id.slice(1) + "Status").textContent = "Idle");
    });
    $("pwStatus").textContent   = "Monitoring…";
    $("paStatus").textContent   = "Idle";
    $("pdStatus").textContent   = "Idle";
    $("pactStatus").textContent = "Idle";
    $("plStatus").textContent   = "Idle";
    fetchStats();
  } catch (e) {
    tlog(`Reset failed: ${e.message}`, "c-danger");
  }
});
