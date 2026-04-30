from flask import Flask, request, jsonify, render_template_string
import sqlite3
import os
import sys

# Allow importing from parent directory (for logger)
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from logger import get_active_blocks, clear_blocks, purge_all, set_spoof_ip, remove_block, add_block

app = Flask(__name__)
DB_PATH = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "guardian_events.db")

DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>GUARDIAN IPS — Blue Team SOC</title>
    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link href="https://fonts.googleapis.com/css2?family=Orbitron:wght@400;700;900&family=JetBrains+Mono:ital,wght@0,400;0,500;0,700;1,400&display=swap" rel="stylesheet">
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        :root {
            --bg: #05070d;
            --panel: #0d1117;
            --panel2: #161b22;
            --border: #21262d;
            --border2: #30363d;
            --text: #c9d1d9;
            --muted: #6e7681;
            --accent: #388bfd;
            --threat: #f85149;
            --safe: #3fb950;
            --warn: #d29922;
            --purple: #bc8cff;
        }
        body {
            background: var(--bg);
            color: var(--text);
            font-family: 'JetBrains Mono', monospace;
            height: 100vh;
            overflow: hidden;
            display: flex;
            flex-direction: column;
        }

        /* ── HEADER ─────────────────────────────────── */
        .header {
            background: var(--panel);
            border-bottom: 1px solid var(--border);
            padding: 10px 20px;
            display: flex;
            align-items: center;
            justify-content: space-between;
            flex-shrink: 0;
        }
        .header-brand { display: flex; align-items: center; gap: 12px; }
        .header h1 {
            font-family: 'Orbitron', sans-serif;
            font-size: 1em;
            color: var(--accent);
            letter-spacing: 4px;
            text-transform: uppercase;
        }
        .live-dot {
            width: 8px; height: 8px;
            background: var(--safe);
            border-radius: 50%;
            display: inline-block;
            animation: pulse 2s infinite;
        }
        @keyframes pulse {
            0%, 100% { opacity: 1; box-shadow: 0 0 0 0 rgba(63,185,80,0.4); }
            50% { opacity: 0.7; box-shadow: 0 0 0 5px rgba(63,185,80,0); }
        }
        .header-meta { font-size: 0.72em; color: var(--muted); }
        #system-time { color: var(--accent); }

        /* ── STATS BAR ───────────────────────────────── */
        .stats-bar {
            display: grid;
            grid-template-columns: repeat(4, 1fr) 180px;
            gap: 8px;
            padding: 10px 20px;
            background: var(--panel);
            border-bottom: 1px solid var(--border);
            flex-shrink: 0;
        }
        .stat-card {
            background: var(--panel2);
            border: 1px solid var(--border);
            border-radius: 5px;
            padding: 10px 14px;
            position: relative;
            overflow: hidden;
        }
        .stat-card::before {
            content: '';
            position: absolute;
            top: 0; left: 0; right: 0;
            height: 2px;
            background: var(--accent);
        }
        .stat-card.warn::before { background: var(--warn); }
        .stat-card.threat::before { background: var(--threat); }
        .stat-card.safe::before { background: var(--safe); }
        .stat-card.purple::before { background: var(--purple); }
        .stat-label {
            font-size: 0.62em;
            color: var(--muted);
            text-transform: uppercase;
            letter-spacing: 1.5px;
            margin-bottom: 4px;
        }
        .stat-value {
            font-size: 1.8em;
            font-weight: 700;
            font-family: 'Orbitron', sans-serif;
            color: var(--accent);
        }
        .stat-card.warn .stat-value { color: var(--warn); }
        .stat-card.threat .stat-value { color: var(--threat); }
        .stat-card.safe .stat-value { color: var(--safe); }
        .stat-card.purple .stat-value { color: var(--purple); }
        .stat-sub { font-size: 0.68em; color: var(--muted); margin-top: 2px; }

        /* ── SHIELD CONTROL ──────────────────────────── */
        .shield-card {
            background: var(--panel2);
            border: 1px solid var(--border);
            border-radius: 5px;
            padding: 10px 14px;
            display: flex;
            flex-direction: column;
            gap: 6px;
        }
        .shield-status {
            font-family: 'Orbitron', sans-serif;
            font-size: 0.72em;
            font-weight: 700;
            text-align: center;
            padding: 6px;
            border-radius: 4px;
            cursor: pointer;
            border: none;
            transition: opacity 0.2s;
            width: 100%;
        }
        .shield-status:hover { opacity: 0.85; }
        .shield-on { background: rgba(63,185,80,0.15); color: var(--safe); border: 1px solid var(--safe); }
        .shield-off { background: rgba(248,81,73,0.15); color: var(--threat); border: 1px solid var(--threat); }

        /* ── MAIN LAYOUT ─────────────────────────────── */
        .main-grid {
            display: grid;
            grid-template-columns: 1fr 360px;
            flex: 1;
            overflow: hidden;
        }

        /* ── EVENT LOG ───────────────────────────────── */
        .log-panel {
            display: flex;
            flex-direction: column;
            border-right: 1px solid var(--border);
            overflow: hidden;
        }
        .panel-header {
            padding: 8px 16px;
            font-size: 0.68em;
            color: var(--muted);
            text-transform: uppercase;
            letter-spacing: 2px;
            border-bottom: 1px solid var(--border);
            background: var(--panel2);
            display: flex;
            align-items: center;
            gap: 8px;
            flex-shrink: 0;
        }
        .panel-header-badge {
            margin-left: auto;
            font-size: 0.9em;
            padding: 2px 8px;
            border-radius: 10px;
            background: rgba(56,139,253,0.15);
            color: var(--accent);
            border: 1px solid rgba(56,139,253,0.3);
        }
        .event-scroll {
            flex: 1;
            overflow-y: auto;
            padding: 6px 8px;
            scrollbar-width: thin;
            scrollbar-color: var(--border2) transparent;
        }
        .event-item {
            padding: 7px 10px;
            margin-bottom: 3px;
            border-radius: 4px;
            border-left: 3px solid var(--border2);
            background: var(--panel2);
            font-size: 0.76em;
            line-height: 1.6;
        }
        .event-item.action-DROP { border-color: var(--threat); }
        .event-item.action-TARPIT { border-color: var(--warn); }
        .event-item.action-PASS, .event-item.action-ACCEPT { border-color: var(--safe); }
        .event-time { color: var(--muted); font-size: 0.9em; }
        .event-ip { color: var(--accent); font-weight: 700; }
        .event-stage { color: var(--purple); }
        .badge {
            display: inline-block;
            padding: 1px 5px;
            border-radius: 3px;
            font-size: 0.85em;
            font-weight: 700;
        }
        .badge-drop { background: rgba(248,81,73,0.15); color: var(--threat); }
        .badge-tarpit { background: rgba(210,153,34,0.15); color: var(--warn); }
        .badge-pass { background: rgba(63,185,80,0.12); color: var(--safe); }
        .badge-accept { background: rgba(56,139,253,0.12); color: var(--accent); }
        .event-reason { color: var(--muted); font-size: 0.9em; }

        /* ── RIGHT PANEL ─────────────────────────────── */
        .right-panel {
            display: flex;
            flex-direction: column;
            overflow: hidden;
        }

        /* Tabs */
        .tab-bar {
            display: flex;
            border-bottom: 1px solid var(--border);
            background: var(--panel2);
            flex-shrink: 0;
        }
        .tab {
            flex: 1;
            padding: 9px 4px;
            font-size: 0.68em;
            text-align: center;
            color: var(--muted);
            cursor: pointer;
            text-transform: uppercase;
            letter-spacing: 1px;
            border-bottom: 2px solid transparent;
            transition: 0.2s;
        }
        .tab.active { color: var(--accent); border-color: var(--accent); }
        .tab:hover { color: var(--text); }
        .tab-content { display: none; flex: 1; overflow-y: auto; padding: 12px; }
        .tab-content.active { display: block; }

        /* Forms */
        .form-row { margin-bottom: 10px; }
        .form-label {
            font-size: 0.68em;
            color: var(--muted);
            text-transform: uppercase;
            letter-spacing: 1px;
            display: block;
            margin-bottom: 4px;
        }
        .form-input, .form-select {
            width: 100%;
            background: var(--bg);
            border: 1px solid var(--border2);
            color: var(--text);
            padding: 8px 10px;
            border-radius: 4px;
            font-family: 'JetBrains Mono', monospace;
            font-size: 0.8em;
        }
        .form-input:focus, .form-select:focus {
            outline: none;
            border-color: var(--accent);
        }
        .form-select option { background: var(--panel2); }
        .btn {
            width: 100%;
            padding: 9px;
            border-radius: 4px;
            border: 1px solid var(--border2);
            font-family: 'JetBrains Mono', monospace;
            font-size: 0.8em;
            font-weight: 700;
            cursor: pointer;
            transition: 0.2s;
            display: block;
            text-align: center;
            margin-bottom: 6px;
        }
        .btn:hover { opacity: 0.8; }
        .btn-primary { background: rgba(56,139,253,0.15); color: var(--accent); border-color: var(--accent); }
        .btn-danger { background: rgba(248,81,73,0.12); color: var(--threat); border-color: var(--threat); }
        .btn-warn { background: rgba(210,153,34,0.12); color: var(--warn); border-color: var(--warn); }
        .btn-muted { background: var(--panel2); color: var(--muted); }

        /* Block items */
        .block-item {
            background: var(--panel2);
            border: 1px solid var(--border);
            border-radius: 5px;
            padding: 10px 12px;
            margin-bottom: 8px;
            border-left: 3px solid var(--threat);
        }
        .block-header {
            display: flex;
            justify-content: space-between;
            align-items: center;
            margin-bottom: 5px;
        }
        .block-ip { color: var(--threat); font-weight: 700; font-size: 0.9em; }
        .block-reason { color: var(--muted); font-size: 0.75em; margin-bottom: 5px; word-break: break-all; }
        .block-meta { display: flex; gap: 6px; flex-wrap: wrap; align-items: center; }
        .expiry-tag {
            font-size: 0.7em;
            padding: 2px 6px;
            border-radius: 3px;
        }
        .expiry-perm { background: rgba(248,81,73,0.12); color: var(--threat); border: 1px solid rgba(248,81,73,0.3); }
        .expiry-timed { background: rgba(210,153,34,0.12); color: var(--warn); border: 1px solid rgba(210,153,34,0.3); }
        .release-btn {
            padding: 3px 8px;
            font-size: 0.7em;
            border-radius: 3px;
            border: 1px solid var(--border2);
            background: var(--panel);
            color: var(--safe);
            cursor: pointer;
            font-family: 'JetBrains Mono', monospace;
            transition: 0.2s;
        }
        .release-btn:hover { border-color: var(--safe); }
        .empty-state {
            text-align: center;
            color: var(--muted);
            font-size: 0.8em;
            padding: 30px 10px;
        }
        .section-divider {
            font-size: 0.65em;
            color: var(--muted);
            text-transform: uppercase;
            letter-spacing: 2px;
            margin: 14px 0 8px;
            padding-bottom: 6px;
            border-bottom: 1px solid var(--border);
        }

        /* Stage legend */
        .stage-legend { display: grid; grid-template-columns: 1fr; gap: 6px; margin-bottom: 12px; }
        .stage-item {
            display: flex;
            align-items: flex-start;
            gap: 10px;
            padding: 8px 10px;
            border-radius: 4px;
            background: var(--panel2);
            border: 1px solid var(--border);
            font-size: 0.75em;
        }
        .stage-icon { font-size: 1.2em; flex-shrink: 0; margin-top: 1px; }
        .stage-name { color: var(--text); font-weight: 700; }
        .stage-desc { color: var(--muted); font-size: 0.9em; margin-top: 2px; }
        .stage-status { font-size: 0.85em; padding: 2px 6px; border-radius: 3px; background: rgba(63,185,80,0.12); color: var(--safe); margin-left: auto; flex-shrink: 0; }

        /* Toast notification */
        #toast {
            position: fixed;
            bottom: 20px;
            left: 50%;
            transform: translateX(-50%);
            background: var(--panel2);
            border: 1px solid var(--border2);
            color: var(--text);
            padding: 10px 20px;
            border-radius: 6px;
            font-size: 0.8em;
            opacity: 0;
            transition: opacity 0.3s;
            z-index: 1000;
            pointer-events: none;
        }
        #toast.show { opacity: 1; }

        /* Scrollbar styling */
        ::-webkit-scrollbar { width: 4px; }
        ::-webkit-scrollbar-track { background: transparent; }
        ::-webkit-scrollbar-thumb { background: var(--border2); border-radius: 2px; }
    </style>
</head>
<body>
    <!-- HEADER -->
    <div class="header">
        <div class="header-brand">
            <span class="live-dot"></span>
            <h1>GUARDIAN IPS — BLUE TEAM SOC</h1>
        </div>
        <div class="header-meta">
            <span id="system-time">--:--:--</span> &nbsp;|&nbsp;
            <span id="status-msg">Connecting to pipeline...</span>
        </div>
    </div>

    <!-- STATS BAR -->
    <div class="stats-bar">
        <div class="stat-card">
            <div class="stat-label">Stage 1 · ML Detections</div>
            <div class="stat-value" id="stat-s1">—</div>
            <div class="stat-sub">TLS fingerprint events</div>
        </div>
        <div class="stat-card warn">
            <div class="stat-label">Stage 2/3 · Blocks</div>
            <div class="stat-value" id="stat-waf">—</div>
            <div class="stat-sub">Behavioral + WAF intercepts</div>
        </div>
        <div class="stat-card threat">
            <div class="stat-label">Stage 4 · Tarpits</div>
            <div class="stat-value" id="stat-tp">—</div>
            <div class="stat-sub">Active honeypot engagements</div>
        </div>
        <div class="stat-card safe">
            <div class="stat-label">Backend Health</div>
            <div class="stat-value" id="stat-health">—</div>
            <div class="stat-sub">Protected application status</div>
        </div>
        <div class="shield-card">
            <div class="stat-label">IPS Shield</div>
            <button id="shield-btn" class="shield-status shield-on" onclick="toggleShield()">
                ACTIVE
            </button>
            <button class="shield-status shield-off" style="font-size:.7em; padding:4px;" onclick="purgeAll()">
                Full Reset
            </button>
        </div>
    </div>

    <!-- MAIN LAYOUT -->
    <div class="main-grid">

        <!-- LIVE EVENT LOG -->
        <div class="log-panel">
            <div class="panel-header">
                Live Security Event Feed
                <span class="panel-header-badge" id="event-count">0 events</span>
            </div>
            <div id="event-scroll" class="event-scroll">
                <div class="event-item">
                    <span class="event-time">--:--:--</span>
                    <span style="color:var(--muted)"> · Connecting to Guardian pipeline...</span>
                </div>
            </div>
        </div>

        <!-- RIGHT PANEL (tabbed) -->
        <div class="right-panel">
            <div class="tab-bar">
                <div class="tab active" onclick="switchTab('blocks')">Blocks</div>
                <div class="tab" onclick="switchTab('control')">Control</div>
                <div class="tab" onclick="switchTab('overview')">Pipeline</div>
            </div>

            <!-- TAB: BLOCK MANAGEMENT -->
            <div id="tab-blocks" class="tab-content active">

                <div class="section-divider">Add Manual Block</div>
                <div class="form-row">
                    <label class="form-label">IP Address</label>
                    <input class="form-input" id="block-ip" placeholder="e.g. 10.0.0.99" type="text">
                </div>
                <div class="form-row">
                    <label class="form-label">Reason</label>
                    <input class="form-input" id="block-reason" placeholder="SOC manual block">
                </div>
                <div class="form-row">
                    <label class="form-label">Duration</label>
                    <select class="form-select" id="block-duration">
                        <option value="0">Permanent</option>
                        <option value="5">5 minutes</option>
                        <option value="15">15 minutes</option>
                        <option value="30">30 minutes</option>
                        <option value="60">1 hour</option>
                        <option value="1440">24 hours</option>
                    </select>
                </div>
                <button class="btn btn-danger" onclick="manualBlock()">Block IP Now</button>

                <div class="section-divider" style="margin-top:16px;">
                    Active Kernel Bans &nbsp;<span id="block-badge" style="color:var(--threat)">0</span>
                </div>
                <div id="blocks-list">
                    <div class="empty-state">No active bans — pipeline clean</div>
                </div>

                <button class="btn btn-warn" style="margin-top:10px;" onclick="releaseAll()">
                    Sweep All Bans
                </button>
            </div>

            <!-- TAB: CONTROLS -->
            <div id="tab-control" class="tab-content">
                <div class="section-divider">IPS Shield Control</div>
                <p style="font-size:0.75em; color:var(--muted); margin-bottom:12px; line-height:1.6;">
                    Toggle the Intrusion Prevention Shield. When offline, all traffic 
                    bypasses the 4-stage pipeline and hits the vulnerable backend directly.
                </p>
                <button id="toggle-btn" class="btn btn-primary" onclick="toggleShield()">
                    Toggle Shield (Currently: ONLINE)
                </button>

                <div class="section-divider" style="margin-top:20px;">Identity Translation (Demo Tools)</div>
                <p style="font-size:0.75em; color:var(--muted); margin-bottom:10px; line-height:1.6;">
                    <b>Identity Translation</b> maps incoming requests to our simulated attacker IP (10.0.0.99).
                    Enable "Force Translate ALL" to make YOUR real browser appear on the dashboard.
                </p>
                <div class="stage-item" style="background:var(--panel); border-style:dashed;">
                    <div style="font-size:0.75em;">Force Translate ALL Traffic</div>
                    <button id="translate-btn" class="release-btn" style="margin-left:auto; width:100px;" onclick="toggleTranslation()">
                        OFF
                    </button>
                </div>

                <div class="section-divider" style="margin-top:25px;">Quick Launch</div>
                <a href="https://localhost" target="_blank" style="text-decoration:none;">
                    <button class="btn btn-primary">Open Vulnerable Target App</button>
                </a>
                <a href="http://localhost:5050" target="_blank" style="text-decoration:none;">
                    <button class="btn btn-danger">Open Attack Console</button>
                </a>

                <div class="section-divider" style="margin-top:25px;">Data Management</div>
                <button class="btn btn-danger" onclick="purgeAll()">
                    Full Factory Reset (All Data)
                </button>
            </div>

            <!-- TAB: PIPELINE OVERVIEW -->
            <div id="tab-overview" class="tab-content">
                <div class="section-divider">4-Stage Defense Pipeline</div>
                <div class="stage-legend">
                    <div class="stage-item">
                        <span class="stage-icon">S1</span>
                        <div>
                            <div class="stage-name">Stage 1 · ML Kernel Engine</div>
                            <div class="stage-desc">Real-time TLS ClientHello fingerprinting. Blocks bot tools via JA3-style handshake signatures.</div>
                        </div>
                        <span class="stage-status">ACTIVE</span>
                    </div>
                    <div class="stage-item">
                        <span class="stage-icon">S2</span>
                        <div>
                            <div class="stage-name">Stage 2 · Behavioral Tracker</div>
                            <div class="stage-desc">Tracks request patterns (DirBusting, Flood).</div>
                        </div>
                        <span class="stage-status">ACTIVE</span>
                    </div>
                    <div class="stage-item">
                        <span class="stage-icon">S3</span>
                        <div>
                            <div class="stage-name">Stage 3 · Deep Payload WAF</div>
                            <div class="stage-desc">Inspects HTTP for SQLi, XSS, CMDi, Path Traversal.</div>
                        </div>
                        <span class="stage-status">ACTIVE</span>
                    </div>
                    <div class="stage-item">
                        <span class="stage-icon">S4</span>
                        <div>
                            <div class="stage-name">Stage 4 · Adaptive Tarpit</div>
                            <div class="stage-desc">Exponential backoff honeypot (2ⁿ seconds).</div>
                        </div>
                        <span class="stage-status">ACTIVE</span>
                    </div>
                </div>
            </div>
        </div>
    </div>

    <!-- TOAST -->
    <div id="toast"></div>

<script>
    let totalEvents = 0;
    let isOffline = false;
    let isForcedTranslate = false;

    // ── Tab switching ─────────────────────────────────────────────
    function switchTab(tab) {
        document.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
        document.querySelectorAll('.tab-content').forEach(t => t.classList.remove('active'));
        event.target.classList.add('active');
        document.getElementById('tab-' + tab).classList.add('active');
    }

    // ── Toast ─────────────────────────────────────────────────────
    function toast(msg, color) {
        const el = document.getElementById('toast');
        el.textContent = msg;
        el.style.borderColor = color || 'var(--border2)';
        el.classList.add('show');
        setTimeout(() => el.classList.remove('show'), 2500);
    }

    // ── Time ──────────────────────────────────────────────────────
    function updateClock() {
        document.getElementById('system-time').textContent = new Date().toLocaleTimeString();
    }
    setInterval(updateClock, 1000);
    updateClock();

    // ── Duration formatter ────────────────────────────────────────
    function fmtDuration(s) {
        if (s === null) return 'Permanent';
        if (s <= 0) return 'Expiring...';
        if (s < 60) return `${s}s`;
        if (s < 3600) return `${Math.floor(s/60)}m ${s%60}s`;
        return `${Math.floor(s/3600)}h ${Math.floor((s%3600)/60)}m`;
    }

    // ── Action badge ──────────────────────────────────────────────
    function actionBadge(action) {
        const map = { DROP: 'drop', TARPIT: 'tarpit', PASS: 'pass', ACCEPT: 'accept', BLOCK: 'drop' };
        const cls = map[action] || 'pass';
        return `<span class="badge badge-${cls}">${action}</span>`;
    }

    // ── Main poll ─────────────────────────────────────────────────
    async function poll() {
        try {
            const res = await fetch('/api/stats');
            if (!res.ok) throw new Error('API error');
            const d = await res.json();

            // Stats
            document.getElementById('stat-s1').textContent = d.s1;
            document.getElementById('stat-waf').textContent = d.waf;
            document.getElementById('stat-tp').textContent = d.tp;
            const h = d.health;
            const hEl = document.getElementById('stat-health');
            hEl.textContent = h + '%';
            hEl.closest('.stat-card').className = 'stat-card ' + (h >= 90 ? 'safe' : h >= 70 ? 'warn' : 'threat');

            // Shield
            isOffline = d.offline;
            const shieldBtn = document.getElementById('shield-btn');
            shieldBtn.className = 'shield-status ' + (isOffline ? 'shield-off' : 'shield-on');
            shieldBtn.textContent = isOffline ? 'OFFLINE' : 'ACTIVE';
            document.getElementById('toggle-btn').textContent =
                'Toggle Shield (Currently: ' + (isOffline ? 'OFFLINE)' : 'ONLINE)');

            // Identity
            isForcedTranslate = d.force_translate;
            const transBtn = document.getElementById('translate-btn');
            transBtn.textContent = isForcedTranslate ? 'ON' : 'OFF';
            transBtn.style.color = isForcedTranslate ? 'var(--safe)' : 'var(--muted)';
            transBtn.style.borderColor = isForcedTranslate ? 'var(--safe)' : 'var(--border2)';

            // Status
            document.getElementById('status-msg').textContent =
                isOffline ? 'IPS OFFLINE — Raw mode' : 'All systems operational';

            // Events
            if (d.logs && d.logs.length > 0) {
                totalEvents = d.total || d.logs.length;
                document.getElementById('event-count').textContent = `${d.s1 + d.waf + d.tp} events`;
                const feed = document.getElementById('event-scroll');
                feed.innerHTML = d.logs.map(log => {
                    const t = log.time ? log.time.split(' ')[1] : '?';
                    const cls = 'action-' + (log.action || 'ACCEPT');
                    return `<div class="event-item ${cls}">
                        <span class="event-time">${t}</span>
                        &nbsp;<span class="event-ip">${log.ip || '?'}</span>
                        &nbsp;<span class="event-stage">[${log.stage || '?'}]</span><br>
                        ${actionBadge(log.action)} <span class="event-reason">${log.reason || ''}</span>
                    </div>`;
                }).join('');
            }

            // Blocks
            renderBlocks(d.blocks || []);

        } catch(e) {
            document.getElementById('status-msg').textContent = 'Pipeline connection error';
        }
    }

    function renderBlocks(blocks) {
        document.getElementById('block-badge').textContent = blocks.length;
        const el = document.getElementById('blocks-list');
        if (blocks.length === 0) {
            el.innerHTML = '<div class="empty-state">No active bans — all clear</div>';
            return;
        }
        el.innerHTML = blocks.map(b => {
            const expiry = b.expires_in_s !== null
                ? `<span class="expiry-tag expiry-timed">${fmtDuration(b.expires_in_s)}</span>`
                : `<span class="expiry-tag expiry-perm">Permanent</span>`;
            const ts = b.timestamp ? new Date(b.timestamp * 1000).toLocaleTimeString() : '?';
            return `<div class="block-item">
                <div class="block-header">
                    <span class="block-ip">${b.value}</span>
                    <button class="release-btn" onclick="releaseIP('${b.value}')">Release</button>
                </div>
                <div class="block-reason">${b.reason}</div>
                <div class="block-meta">
                    ${expiry}
                    <span style="color:var(--muted);font-size:0.7em;">Blocked at ${ts}</span>
                </div>
            </div>`;
        }).join('');
    }

    // ── API Actions ───────────────────────────────────────────────
    async function toggleShield() {
        const status = isOffline ? 'online' : 'offline';
        await fetch('/api/toggle', {
            method: 'POST',
            headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({status})
        });
        toast(status === 'offline' ? 'Shield taken OFFLINE' : 'Shield back ONLINE',
              status === 'offline' ? 'var(--threat)' : 'var(--safe)');
        poll();
    }

    async function toggleTranslation() {
        const status = isForcedTranslate ? '0' : '1';
        await fetch('/api/toggle_translate', {
            method: 'POST',
            headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({status})
        });
        toast(status === '1' ? 'Force Demo IP: ON' : 'Force Demo IP: OFF', 'var(--accent)');
        poll();
    }

    async function manualBlock() {
        const ip = document.getElementById('block-ip').value.trim();
        const reason = document.getElementById('block-reason').value.trim() || 'Manual SOC block';
        const dur = parseInt(document.getElementById('block-duration').value) || 0;
        if (!ip) { toast('Enter an IP address', 'var(--warn)'); return; }
        await fetch('/api/block', {
            method: 'POST',
            headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({ip, reason, duration_minutes: dur || null})
        });
        document.getElementById('block-ip').value = '';
        document.getElementById('block-reason').value = '';
        toast(`${ip} blocked`, 'var(--threat)');
        poll();
    }

    async function releaseIP(ip) {
        await fetch('/api/unblock', {
            method: 'POST',
            headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({ip})
        });
        toast(`${ip} released`, 'var(--safe)');
        poll();
    }

    async function releaseAll() {
        if (!confirm('Release all blocked IPs?')) return;
        await fetch('/api/clear_blocks', {method: 'POST'});
        toast('All IPs released', 'var(--safe)');
        poll();
    }

    async function purgeAll() {
        if (!confirm('FULL RESET: Delete all events, blocks, and history?')) return;
        await fetch('/api/purge', {method: 'POST'});
        toast('System reset complete', 'var(--warn)');
        poll();
    }

    // ── Auto-poll ─────────────────────────────────────────────────
    setInterval(poll, 1500);
    poll();
</script>
</body>
</html>"""


def get_db_stats():
    if not os.path.exists(DB_PATH):
        return 0, 0, 0, 100, 0
    try:
        conn = sqlite3.connect(DB_PATH, timeout=2)
        cursor = conn.cursor()

        cursor.execute("SELECT COUNT(*) FROM events WHERE stage LIKE 'Stage 1%'")
        s1 = cursor.fetchone()[0]

        cursor.execute("SELECT COUNT(*) FROM events WHERE action IN ('TARPIT','DROP','BLOCK') AND stage NOT LIKE 'Stage 1%'")
        waf = cursor.fetchone()[0]

        cursor.execute("SELECT COUNT(*) FROM events WHERE action='TARPIT'")
        tp = cursor.fetchone()[0]

        cursor.execute("SELECT action FROM events WHERE stage='System Health' ORDER BY id DESC LIMIT 50")
        health_rows = cursor.fetchall()
        health = 100
        if health_rows:
            stable = sum(1 for h in health_rows if h[0] == 'STABLE')
            health = int((stable / len(health_rows)) * 100)

        cursor.execute("SELECT COUNT(*) FROM events")
        total = cursor.fetchone()[0]
        
        cursor.execute("SELECT value FROM session_state WHERE key='force_translate'")
        ft = cursor.fetchone()
        force_translate = (ft[0] == '1') if ft else False

        conn.close()
        return s1, waf, tp, health, total, force_translate
    except Exception:
        return 0, 0, 0, 100, 0, False


@app.route('/api/stats')
def api_stats():
    result = get_db_stats()
    s1, waf, tp, health = result[0], result[1], result[2], result[3]
    total = result[4]
    force_translate = result[5]
    logs = []
    if os.path.exists(DB_PATH):
        try:
            conn = sqlite3.connect(DB_PATH, timeout=2)
            cursor = conn.cursor()
            cursor.execute(
                "SELECT datetime(timestamp,'unixepoch','localtime'), ip_address, stage, action, reason "
                "FROM events ORDER BY id DESC LIMIT 50"
            )
            logs = [{"time": r[0], "ip": r[1], "stage": r[2], "action": r[3], "reason": r[4]}
                    for r in cursor.fetchall()]
            conn.close()
        except Exception:
            pass

    return jsonify({
        "s1": s1, "waf": waf, "tp": tp, "health": health, "total": total,
        "offline": os.path.exists('/tmp/IPS_OFFLINE'),
        "force_translate": force_translate,
        "blocks": get_active_blocks(),
        "logs": logs
    })


@app.route('/api/toggle', methods=['POST'])
def api_toggle():
    status = request.json.get('status', 'online')
    if status == 'offline':
        open('/tmp/IPS_OFFLINE', 'w').close()
    else:
        if os.path.exists('/tmp/IPS_OFFLINE'):
            os.remove('/tmp/IPS_OFFLINE')
    return jsonify({"success": True, "status": status})


@app.route('/api/toggle_translate', methods=['POST'])
def api_toggle_translate():
    status = request.json.get('status', '0')
    try:
        conn = sqlite3.connect(DB_PATH, timeout=5)
        conn.execute("INSERT OR REPLACE INTO session_state (key, value) VALUES ('force_translate', ?)", (status,))
        conn.commit()
        conn.close()
    except: pass
    return jsonify({"success": True})


@app.route('/api/block', methods=['POST'])
def api_block():
    ip = request.json.get('ip', '').strip()
    reason = request.json.get('reason', 'Manual SOC block')
    duration_minutes = request.json.get('duration_minutes', None)
    if ip:
        add_block(ip, reason, duration_minutes=duration_minutes)
    return jsonify({"success": True})


@app.route('/api/unblock', methods=['POST'])
def api_unblock():
    ip = request.json.get('ip', '').strip()
    if ip:
        remove_block(ip)
    return jsonify({"success": True})


@app.route('/api/clear_blocks', methods=['POST'])
def api_clear_blocks():
    clear_blocks()
    return jsonify({"success": True})


@app.route('/api/purge', methods=['POST'])
def api_purge():
    purge_all()
    return jsonify({"success": True})


@app.route('/api/register_spoof', methods=['POST'])
def api_register_spoof():
    ip = request.json.get('ip', '').strip()
    if ip:
        set_spoof_ip(ip)
    return jsonify({"success": True})


@app.route('/')
def index():
    return render_template_string(DASHBOARD_HTML)


if __name__ == '__main__':
    # Shared certificates from the root directory
    cert_path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "stub_cert.pem")
    key_path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "stub_key.pem")
    
    print("[*] Starting Secure Dashboard on Port 8080...")
    app.run(host='0.0.0.0', port=8080, debug=False, ssl_context=(cert_path, key_path))
