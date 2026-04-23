from flask import Flask, request, jsonify, render_template_string
import sqlite3
import os
from collections import defaultdict
from logger import get_active_blocks, clear_blocks, set_spoof_ip, remove_block

app = Flask(__name__)
DB_PATH = "guardian_events.db"

# Modern, interactive Dashboard with Request Tiles
DASHBOARD_HTML = """
<!DOCTYPE html>
<html>
<head>
    <title>Guardian 🛡️ Blue Team Dashboard</title>
    <meta http-equiv="refresh" content="3">
    <style>
        body { background-color: #0b0e14; color: #adbac7; font-family: 'Inter', system-ui, sans-serif; margin: 0; padding: 20px; }
        h1 { color: #539bf5; text-align: center; font-weight: 800; letter-spacing: -1px; margin-bottom: 30px; }
        .container { max-width: 1300px; margin: 0 auto; }
        
        .stats { display: flex; gap: 20px; margin-bottom: 30px; }
        .stat-box { background: #1c2128; border: 1px solid #444c56; border-radius: 12px; padding: 20px; text-align: center; flex: 1; transition: transform 0.2s; }
        .stat-box:hover { transform: translateY(-3px); border-color: #539bf5; }
        .stat-label { font-size: 0.9em; text-transform: uppercase; letter-spacing: 1px; color: #768390; }
        .stat-value { font-size: 2.5em; font-weight: 800; margin-top: 10px; color: #539bf5; }
        
        .toggle-container { margin-bottom: 30px; text-align: center; background: #1c2128; padding: 20px; border-radius: 12px; border: 1px solid #444c56; }
        .toggle-btn { padding: 12px 24px; font-weight: bold; font-size: 1em; border: none; border-radius: 8px; cursor: pointer; transition: 0.3s; }
        .toggle-on { background: #347d39; color: white; box-shadow: 0 0 15px rgba(52, 125, 57, 0.4); }
        .toggle-off { background: #ae2c2c; color: white; box-shadow: 0 0 15px rgba(174, 44, 44, 0.4); }

        /* Request Tiles */
        .request-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(400px, 1fr)); gap: 15px; }
        .request-tile { background: #1c2128; border: 1px solid #444c56; border-radius: 12px; padding: 15px; cursor: pointer; position: relative; overflow: hidden; transition: 0.2s; }
        .request-tile:hover { border-color: #539bf5; background: #22272e; }
        .tile-header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 10px; }
        .tile-ip { font-family: monospace; font-size: 1.1em; color: #adbac7; font-weight: bold; }
        .tile-time { font-size: 0.85em; color: #768390; }
        
        .stage-pills { display: flex; gap: 8px; margin-top: 10px; }
        .pill { padding: 4px 10px; border-radius: 20px; font-size: 0.75em; font-weight: bold; text-transform: uppercase; }
        .pill.PASS { background: rgba(52, 125, 57, 0.2); color: #57ab5a; border: 1px solid #347d39; }
        .pill.BLOCK { background: rgba(174, 44, 44, 0.2); color: #f47067; border: 1px solid #ae2c2c; }
        .pill.TARPIT { background: rgba(150, 110, 0, 0.2); color: #c69026; border: 1px solid #966e00; }
        .pill.ACCEPT { background: #2d333b; color: #adbac7; border: 1px solid #444c56; }
        
        .forensic-details { margin-top: 15px; padding-top: 15px; border-top: 1px solid #444c56; display: none; }
        .forensic-step { display: flex; margin-bottom: 8px; font-size: 0.9em; }
        .step-stage { width: 140px; color: #768390; flex-shrink: 0; }
        .step-reason { color: #adbac7; }
        
        .active .forensic-details { display: block; }
        .final-status { position: absolute; top: 0; right: 0; padding: 4px 12px; border-bottom-left-radius: 12px; font-size: 0.8em; font-weight: bold; }
        .status-SECURE { background: #347d39; color: white; }
        .status-THREAT { background: #ae2c2c; color: white; }
    </style>
    <script>
        function toggleIPS(status) {
            fetch('/api/toggle', {
                method: 'POST',
                headers: {'Content-Type': 'application/json'},
                body: JSON.stringify({ status: status })
            }).then(() => window.location.reload());
        }
        function clearBlocks() {
            fetch('/api/clear_blocks', { method: 'POST' }).then(() => window.location.reload());
        }
        function toggleDetails(el) {
            el.classList.toggle('active');
        }
    </script>
    <meta http-equiv="refresh" content="3">
</head>
<body>
    <div class="container">
        <h1>🛡️ GUARDIAN IPS LIVE DASHBOARD</h1>
        
        <div class="toggle-container">
            {% if ips_offline %}
                <button class="toggle-btn toggle-off" onclick="toggleIPS('online')">❌ PROTECTION OFFLINE - REACTIVATE FIREWALL</button>
            {% else %}
                <button class="toggle-btn toggle-on" onclick="toggleIPS('offline')">✅ SHIELD ACTIVE - SIMULATE COMPROMISE</button>
            {% endif %}
        </div>
        
        <div class="stats">
            <div class="stat-box">
                <div class="stat-label">Network Drops (ML)</div>
                <div class="stat-value">{{ stage1_events }}</div>
            </div>
            <div class="stat-box">
                <div class="stat-label">Payload Neutralized</div>
                <div class="stat-value" style="color: #f47067;">{{ blocked_events }}</div>
            </div>
            <div class="stat-box">
                <div class="stat-label">Active Tarpits</div>
                <div class="stat-value" style="color: #c69026;">{{ tarpit_events }}</div>
            </div>
            <div class="stat-box">
                <div class="stat-label">Target Health</div>
                <div class="stat-value" style="color: {{ '#347d39' if health > 90 else '#ae2c2c' }}; transition: 1s;">{{ health }}%</div>
            </div>
        </div>

        <h3>📡 Live Inspection View (Click for Forensics)</h3>
        <div class="request-grid">
            {% for req in requests %}
            <div class="request-tile" onclick="toggleDetails(this)">
                {% if req.is_malicious %}
                    <div class="final-status status-THREAT">NEUTRALIZED</div>
                {% else %}
                    <div class="final-status status-SECURE">SECURE</div>
                {% endif %}
                
                <div class="tile-header">
                    <div class="tile-ip">{{ req.ip }}</div>
                    <div class="tile-time">{{ req.time }}</div>
                </div>
                
                <div class="stage-pills">
                    {% for step in req.steps %}
                        <span class="pill {{ 'BLOCK' if step.action in ['DROP', 'TARPIT'] else 'PASS' }}">{{ step.stage_short }}</span>
                    {% endfor %}
                </div>

                <div class="forensic-details">
                    {% for step in req.steps %}
                    <div class="forensic-step">
                        <div class="step-stage">{{ step.stage }}</div>
                        <div class="step-reason">
                            <span style="color: {{ '#f47067' if step.action in ['DROP', 'TARPIT'] else '#57ab5a' }}">{{ step.action }}</span>: 
                            {{ step.reason }}
                        </div>
                    </div>
                    {% endfor %}
                </div>
            </div>
            {% endfor %}
        </div>

        <div style="display: flex; gap: 20px; margin-top: 30px;">
            <div style="flex: 1;">
                <h3>🛡️ Active Network Blocks (Kernel Level)</h3>
                <div style="background: #1c2128; border: 1px solid #444c56; border-radius: 12px; padding: 15px;">
                    {% if active_blocks %}
                        {% for b in active_blocks %}
                        <div style="display: flex; justify-content: space-between; align-items: center; padding: 10px; border-bottom: 1px solid #30363d;">
                            <div>
                                <span style="font-family: monospace; color: #ff7b72; font-weight: bold;">{{ b.value }}</span>
                                <br><small style="color: #768390">{{ b.reason }}</small>
                            </div>
                            <button onclick="unblockIP('{{ b.value }}')" style="background: #2d333b; color: #adbac7; border: 1px solid #444c56; padding: 5px 10px; border-radius: 6px; cursor: pointer;">🔓 Release</button>
                        </div>
                        {% endfor %}
                    {% else %}
                        <p style="color: #768390; text-align: center;">No active kernel blocks.</p>
                    {% endif %}
                    
                    <div style="text-align: right; margin-top: 15px;">
                        <button class="toggle-btn" style="background: #2d333b; font-size: 0.85em;" onclick="clearBlocks()">🧹 Full Forensic Reset</button>
                    </div>
                </div>
            </div>
        </div>
    </div>

    <script>
        async function unblockIP(ip) {
            await fetch('/api/unblock', {
                method: 'POST',
                headers: {'Content-Type': 'application/json'},
                body: JSON.stringify({ ip: ip })
            });
            location.reload();
        }

        async function clearBlocks() {
            if(confirm('Are you sure you want to clear history and blocks?')) {
                await fetch('/api/clear_blocks', { method: 'POST' });
                location.reload();
            }
        }
    </script>
</body>
</html>
"""

def get_db_stats():
    if not os.path.exists(DB_PATH):
        return 0, 0, 0, []
        
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    
    # Simple Stats
    cursor.execute("SELECT COUNT(*) FROM events WHERE stage LIKE 'Stage 1%'")
    stage1 = cursor.fetchone()[0]
    cursor.execute("SELECT COUNT(*) FROM events WHERE action IN ('DROP', 'TARPIT') AND stage NOT LIKE 'Stage 1%'")
    blocked = cursor.fetchone()[0]
    cursor.execute("SELECT COUNT(*) FROM events WHERE action='TARPIT'")
    tarpit = cursor.fetchone()[0]

    # Calculate Health: Percentage of non-5xx backend responses in last 50 events
    cursor.execute("SELECT action FROM events WHERE stage='System Health' ORDER BY id DESC LIMIT 50")
    health_events = cursor.fetchall()
    if not health_events:
        health = 100
    else:
        stable = sum(1 for h in health_events if h[0] == 'STABLE')
        health = int((stable / len(health_events)) * 100)
    
    # Complex Grouping by Request/Session
    cursor.execute("SELECT datetime(timestamp, 'unixepoch', 'localtime'), ip_address, request_id, stage, action, reason FROM events ORDER BY id DESC LIMIT 100")
    raw_events = cursor.fetchall()
    conn.close()

    grouped = defaultdict(list)
    for r in raw_events:
        # Use request_id if available, otherwise bucket by IP and roughly time (within 2s)
        rid = r[2] if r[2] else f"{r[1]}_{r[0][:-2]}" 
        grouped[rid].append({
            "time": r[0],
            "ip": r[1],
            "stage": r[3],
            "stage_short": r[3].split(' ')[1] if '(' in r[3] else r[3],
            "action": r[4],
            "reason": r[5]
        })

    requests = []
    for rid, steps in grouped.items():
        # Sort steps by stage order (approx)
        steps.sort(key=lambda x: x['stage'])
        requests.append({
            "ip": steps[0]['ip'],
            "time": steps[0]['time'],
            "is_malicious": any(s['action'] in ('DROP', 'TARPIT') for s in steps),
            "steps": steps
        })
    
    # Sort requests by most recent activity
    requests.sort(key=lambda x: x['time'], reverse=True)
    return stage1, blocked, tarpit, health, requests[:15]

@app.route('/api/toggle', methods=['POST'])
def toggle():
    if request.json.get('status') == 'offline': open('/tmp/IPS_OFFLINE', 'w').close()
    else: 
        if os.path.exists('/tmp/IPS_OFFLINE'): os.remove('/tmp/IPS_OFFLINE')
    return jsonify({"success": True})

@app.route('/api/clear_blocks', methods=['POST'])
def clear_blocks_api():
    clear_blocks()
    return jsonify({"success": True})

@app.route('/api/register_spoof', methods=['POST'])
def register_spoof():
    ip = request.json.get('ip')
    if ip:
        set_spoof_ip(ip)
    return jsonify({"success": True})

@app.route('/api/unblock', methods=['POST'])
def unblock():
    ip = request.json.get('ip')
    if ip:
        remove_block(ip)
    return jsonify({"success": True})

@app.route('/')
def index():
    s1, b, tp, h, requests = get_db_stats()
    ips_offline = os.path.exists('/tmp/IPS_OFFLINE')
    active = get_active_blocks()
    return render_template_string(DASHBOARD_HTML, 
                                stage1_events=s1,
                                blocked_events=b, 
                                tarpit_events=tp, 
                                health=h,
                                requests=requests, 
                                ips_offline=ips_offline, 
                                active_blocks=active)

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8080)

