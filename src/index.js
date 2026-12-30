const SECURITY_HEADERS = {
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "Referrer-Policy": "strict-origin-when-cross-origin",
  "Content-Security-Policy": "default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src 'self' data:;"
};

function jsonResponse(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      ...SECURITY_HEADERS
    }
  });
}

function clampNum(val, min, max, fallback) {
  const n = Number(val);
  if (!Number.isFinite(n)) return fallback;
  return Math.min(max, Math.max(min, n));
}

function simulateDrain(input) {
  const rps = clampNum(input.rps, 1, 500000, 2888);
  const p95Ms = clampNum(input.p95Ms, 0.1, 60000, 2.8);
  const maxMs = clampNum(input.maxMs, p95Ms, 300000, 450);
  const lbDelaySec = clampNum(input.lbDelaySec, 0, 120, 5);
  const preStopSec = clampNum(input.preStopSec, 0, 120, 6);
  const graceSec = clampNum(input.graceSec, 1, 600, 30);
  const keepAliveSec = clampNum(input.keepAliveSec, 0, 300, 60);

  const avgLatencySec = (p95Ms * 0.65) / 1000;
  const maxLatencySec = maxMs / 1000;
  const inFlightAvg = Math.max(1, Math.round(rps * avgLatencySec));
  const inFlightPeak = Math.max(1, Math.round(rps * (p95Ms / 1000) * 1.5));

  const lbGapSec = Math.max(0, lbDelaySec - preStopSec);
  const leakedRequests = Math.round(lbGapSec * rps);

  const drainStartSec = preStopSec;
  const drainEndSec = drainStartSec + maxLatencySec;
  const headroomSec = Number((graceSec - drainEndSec).toFixed(2));

  const issues = [];
  let status = "PASS";

  if (lbGapSec > 0) {
    status = "FAIL";
    issues.push({
      severity: "FAIL",
      code: "LB_RACE_CONDITION",
      message: `preStop (${preStopSec}s) is shorter than LB/EndpointSlice propagation (${lbDelaySec}s). ~${leakedRequests.toLocaleString()} requests may hit a closed listener.`
    });
  }

  if (headroomSec < 0) {
    status = "FAIL";
    issues.push({
      severity: "FAIL",
      code: "SIGKILL_TRUNCATION",
      message: `SIGKILL fires ${Math.abs(headroomSec)}s before worst-case in-flight requests (${maxMs}ms) finish draining.`
    });
  } else if (headroomSec < 3) {
    if (status !== "FAIL") status = "WARN";
    issues.push({
      severity: "WARN",
      code: "TIGHT_HEADROOM",
      message: `Only ${headroomSec}s of safety headroom before SIGKILL. Recommend at least 5s buffer.`
    });
  }

  if (keepAliveSec > graceSec) {
    if (status === "PASS") status = "WARN";
    issues.push({
      severity: "WARN",
      code: "KEEPALIVE_RESET",
      message: `Idle keep-alive (${keepAliveSec}s) exceeds grace period (${graceSec}s). Ensure server sends Connection: close on shutdown.`
    });
  }

  if (issues.length === 0) {
    issues.push({
      severity: "PASS",
      code: "ZERO_LOSS_INVARIANT",
      message: "All zero-loss shutdown invariants satisfied with safe SIGKILL headroom."
    });
  }

  const recommendedPreStop = Math.ceil(lbDelaySec + 2);
  const recommendedGrace = Math.ceil(recommendedPreStop + maxLatencySec + 5);

  const timeline = [
    { t: 0, label: "SIGTERM received & EndpointSlice removal triggered", phase: "start" },
    { t: Number(lbDelaySec.toFixed(2)), label: "Load balancer stops routing new traffic", phase: "lb" },
    { t: Number(preStopSec.toFixed(2)), label: "preStop completes; app enters Server.Shutdown()", phase: "drain" },
    { t: Number(drainEndSec.toFixed(2)), label: "Worst-case in-flight request completes", phase: "done" },
    { t: Number(graceSec.toFixed(2)), label: "SIGKILL deadline (terminationGracePeriodSeconds)", phase: "kill" }
  ].sort((a, b) => a.t - b.t);

  const k8sYaml = `lifecycle:\n  preStop:\n    exec:\n      command: ["/bin/sh", "-c", "sleep ${recommendedPreStop}"]\nterminationGracePeriodSeconds: ${recommendedGrace}`;

  return {
    status,
    metrics: {
      rps,
      inFlightAvg,
      inFlightPeak,
      lbGapSec: Number(lbGapSec.toFixed(2)),
      leakedRequests,
      drainEndSec: Number(drainEndSec.toFixed(2)),
      headroomSec,
      recommendedPreStop,
      recommendedGrace
    },
    issues,
    timeline,
    k8sYaml
  };
}

const HTML = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Drain Budget — HTTP Transport Draining & SIGTERM Calculator</title>
  <style>
    :root {
      --bg: #0b0f17;
      --surface: #131a26;
      --surface-2: #1b2436;
      --border: #263248;
      --text: #e6edf7;
      --muted: #8ea0bc;
      --accent: #38bdf8;
      --pass: #22c55e;
      --warn: #f59e0b;
      --fail: #ef4444;
    }
    [data-theme="light"] {
      --bg: #f4f7fb;
      --surface: #ffffff;
      --surface-2: #eef2f7;
      --border: #d5dfec;
      --text: #0f172a;
      --muted: #52637a;
      --accent: #0284c7;
      --pass: #16a34a;
      --warn: #d97706;
      --fail: #dc2626;
    }
    * { box-sizing: border-box; max-width: 100%; }
    html, body { margin: 0; padding: 0; overflow-x: hidden; background: var(--bg); color: var(--text); font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; line-height: 1.5; }
    .wrap { width: 100%; max-width: 980px; margin: 0 auto; padding: 20px 16px 48px; }
    header { display: flex; justify-content: space-between; align-items: flex-start; gap: 12px; margin-bottom: 20px; flex-wrap: wrap; }
    h1 { margin: 0; font-size: 1.5rem; letter-spacing: -0.02em; }
    .sub { margin: 4px 0 0; color: var(--muted); font-size: 0.92rem; }
    .btn { background: var(--surface-2); color: var(--text); border: 1px solid var(--border); padding: 8px 12px; border-radius: 8px; cursor: pointer; font-size: 0.85rem; font-weight: 600; }
    .btn:hover { border-color: var(--accent); }
    .btn-primary { background: var(--accent); color: #06121d; border-color: var(--accent); }
    .presets { display: flex; gap: 8px; flex-wrap: wrap; margin-bottom: 16px; }
    .grid { display: grid; grid-template-columns: 1fr; gap: 16px; }
    @media (min-width: 760px) { .grid { grid-template-columns: 340px 1fr; } }
    .card { background: var(--surface); border: 1px solid var(--border); border-radius: 12px; padding: 16px; }
    .field { margin-bottom: 12px; }
    label { display: flex; justify-content: space-between; font-size: 0.84rem; color: var(--muted); margin-bottom: 4px; }
    input[type="number"] { width: 100%; padding: 9px 10px; border-radius: 8px; border: 1px solid var(--border); background: var(--surface-2); color: var(--text); font-size: 0.95rem; }
    .badge { display: inline-block; padding: 4px 10px; border-radius: 999px; font-size: 0.78rem; font-weight: 700; letter-spacing: 0.04em; }
    .badge-PASS { background: rgba(34,197,94,0.16); color: var(--pass); border: 1px solid var(--pass); }
    .badge-WARN { background: rgba(245,158,11,0.16); color: var(--warn); border: 1px solid var(--warn); }
    .badge-FAIL { background: rgba(239,68,68,0.16); color: var(--fail); border: 1px solid var(--fail); }
    .kpis { display: grid; grid-template-columns: repeat(2, 1fr); gap: 10px; margin: 14px 0; }
    @media (min-width: 520px) { .kpis { grid-template-columns: repeat(4, 1fr); } }
    .kpi { background: var(--surface-2); border: 1px solid var(--border); border-radius: 8px; padding: 10px; }
    .kpi-label { font-size: 0.75rem; color: var(--muted); }
    .kpi-val { font-size: 1.1rem; font-weight: 700; margin-top: 2px; word-break: break-word; }
    .issue { padding: 10px 12px; border-radius: 8px; background: var(--surface-2); border-left: 3px solid var(--accent); margin-bottom: 8px; font-size: 0.88rem; }
    .issue-FAIL { border-left-color: var(--fail); }
    .issue-WARN { border-left-color: var(--warn); }
    .issue-PASS { border-left-color: var(--pass); }
    .timeline { list-style: none; padding: 0; margin: 12px 0; }
    .timeline li { display: flex; gap: 10px; padding: 6px 0; border-bottom: 1px dashed var(--border); font-size: 0.86rem; }
    .t-sec { min-width: 54px; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; color: var(--accent); font-weight: 600; }
    pre { margin: 10px 0 0; padding: 12px; background: var(--surface-2); border: 1px solid var(--border); border-radius: 8px; overflow-x: auto; font-size: 0.82rem; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
    h2 { margin: 0 0 10px; font-size: 1.05rem; }
  </style>
</head>
<body>
  <div class="wrap">
    <header>
      <div>
        <h1>Drain Budget</h1>
        <p class="sub">HTTP transport draining &amp; zero-loss SIGTERM shutdown invariant calculator</p>
      </div>
      <button class="btn" id="themeBtn" type="button">Toggle Theme</button>
    </header>

    <div class="presets">
      <button class="btn" type="button" data-preset="go">Go High-RPS (2888 RPS)</button>
      <button class="btn" type="button" data-preset="broken">Broken Default K8s</button>
      <button class="btn" type="button" data-preset="slow">Slow Batch API</button>
    </div>

    <div class="grid">
      <form class="card" id="simForm">
        <h2>Traffic &amp; Shutdown Parameters</h2>
        <div class="field"><label for="rps">Sustained RPS</label><input id="rps" type="number" step="1" value="2888"></div>
        <div class="field"><label for="p95Ms">P95 Latency (ms)</label><input id="p95Ms" type="number" step="0.1" value="2.8"></div>
        <div class="field"><label for="maxMs">Worst-Case Request (ms)</label><input id="maxMs" type="number" step="1" value="450"></div>
        <div class="field"><label for="lbDelaySec">LB / EndpointSlice Lag (s)</label><input id="lbDelaySec" type="number" step="0.5" value="5"></div>
        <div class="field"><label for="preStopSec">preStop Sleep (s)</label><input id="preStopSec" type="number" step="0.5" value="6"></div>
        <div class="field"><label for="graceSec">terminationGracePeriodSeconds (s)</label><input id="graceSec" type="number" step="1" value="30"></div>
        <div class="field"><label for="keepAliveSec">HTTP Keep-Alive Idle (s)</label><input id="keepAliveSec" type="number" step="1" value="60"></div>
        <button class="btn btn-primary" type="submit" style="width:100%">Simulate Shutdown</button>
      </form>

      <div class="card" id="results">
        <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;">
          <h2 style="margin:0">Invariant Verdict</h2>
          <span id="statusBadge" class="badge badge-PASS">LOADING...</span>
        </div>
        <div class="kpis">
          <div class="kpi"><div class="kpi-label">Avg In-Flight</div><div class="kpi-val" id="kInFlight">-</div></div>
          <div class="kpi"><div class="kpi-label">Leaked Reqs</div><div class="kpi-val" id="kLeaked">-</div></div>
          <div class="kpi"><div class="kpi-label">Drain Complete</div><div class="kpi-val" id="kDrain">-</div></div>
          <div class="kpi"><div class="kpi-label">SIGKILL Headroom</div><div class="kpi-val" id="kHeadroom">-</div></div>
        </div>
        <h2>Diagnostics</h2>
        <div id="issuesList"></div>
        <h2>Shutdown Timeline</h2>
        <ul class="timeline" id="timelineList"></ul>
        <h2>Recommended Kubernetes Spec</h2>
        <pre id="yamlOut"></pre>
      </div>
    </div>
  </div>
  <script>
    const PRESETS = {
      go: { rps: 2888, p95Ms: 2.8, maxMs: 450, lbDelaySec: 5, preStopSec: 6, graceSec: 30, keepAliveSec: 60 },
      broken: { rps: 1500, p95Ms: 12, maxMs: 2500, lbDelaySec: 6, preStopSec: 0, graceSec: 30, keepAliveSec: 75 },
      slow: { rps: 120, p95Ms: 850, maxMs: 24000, lbDelaySec: 5, preStopSec: 7, graceSec: 30, keepAliveSec: 30 }
    };

    document.getElementById("themeBtn").addEventListener("click", () => {
      const cur = document.documentElement.getAttribute("data-theme");
      document.documentElement.setAttribute("data-theme", cur === "light" ? "dark" : "light");
    });

    document.querySelectorAll("[data-preset]").forEach(btn => {
      btn.addEventListener("click", () => {
        const p = PRESETS[btn.getAttribute("data-preset")];
        if (!p) return;
        Object.keys(p).forEach(k => { const el = document.getElementById(k); if (el) el.value = p[k]; });
        runSim();
      });
    });

    async function runSim() {
      const payload = {
        rps: Number(document.getElementById("rps").value),
        p95Ms: Number(document.getElementById("p95Ms").value),
        maxMs: Number(document.getElementById("maxMs").value),
        lbDelaySec: Number(document.getElementById("lbDelaySec").value),
        preStopSec: Number(document.getElementById("preStopSec").value),
        graceSec: Number(document.getElementById("graceSec").value),
        keepAliveSec: Number(document.getElementById("keepAliveSec").value)
      };
      const res = await fetch("/api/simulate", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload)
      });
      const data = await res.json();
      const badge = document.getElementById("statusBadge");
      badge.textContent = data.status;
      badge.className = "badge badge-" + data.status;

      document.getElementById("kInFlight").textContent = data.metrics.inFlightAvg.toLocaleString();
      document.getElementById("kLeaked").textContent = data.metrics.leakedRequests.toLocaleString();
      document.getElementById("kDrain").textContent = data.metrics.drainEndSec + "s";
      document.getElementById("kHeadroom").textContent = data.metrics.headroomSec + "s";

      const issuesEl = document.getElementById("issuesList");
      issuesEl.innerHTML = "";
      data.issues.forEach(i => {
        const div = document.createElement("div");
        div.className = "issue issue-" + i.severity;
        div.textContent = "[" + i.code + "] " + i.message;
        issuesEl.appendChild(div);
      });

      const tlEl = document.getElementById("timelineList");
      tlEl.innerHTML = "";
      data.timeline.forEach(item => {
        const li = document.createElement("li");
        const s = document.createElement("span");
        s.className = "t-sec";
        s.textContent = "+" + item.t + "s";
        const t = document.createElement("span");
        t.textContent = item.label;
        li.appendChild(s);
        li.appendChild(t);
        tlEl.appendChild(li);
      });

      document.getElementById("yamlOut").textContent = data.k8sYaml;
    }

    document.getElementById("simForm").addEventListener("submit", (e) => {
      e.preventDefault();
      runSim();
    });

    runSim();
  </script>
</body>
</html>`;

export default {
  async fetch(request) {
    const url = new URL(request.url);
    if (request.method === "GET" && url.pathname === "/health") {
      return jsonResponse({ ok: true });
    }
    if (request.method === "POST" && url.pathname === "/api/simulate") {
      try {
        const body = await request.json();
        return jsonResponse(simulateDrain(body || {}));
      } catch {
        return jsonResponse({ error: "Invalid JSON payload" }, 400);
      }
    }
    if (request.method === "GET" && url.pathname === "/") {
      return new Response(HTML, {
        status: 200,
        headers: {
          "Content-Type": "text/html; charset=utf-8",
          ...SECURITY_HEADERS
        }
      });
    }
    return jsonResponse({ error: "Not found" }, 404);
  }
};