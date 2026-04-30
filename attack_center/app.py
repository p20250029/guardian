import os
import time
import subprocess
import requests
import uuid
from flask import Flask, request, jsonify
from playwright.sync_api import sync_playwright

app = Flask(__name__)

# CONFIGURATION
# The Reverse Proxy runs on 8000 with self-signed cert
URL = "https://localhost:8000"

ATTACK_HTML = """
<!DOCTYPE html>
<html>
<head>
    <title>Guardian Red Team Attack Center</title>
    <style>
        body { background-color: #0d1117; color: #c9d1d9; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Helvetica, Arial, sans-serif; margin: 0; padding: 20px; }
        h1 { color: #ff7b72; text-align: center; }
        .container { max-width: 900px; margin: 0 auto; }
        .controls { background: #161b22; padding: 20px; border-radius: 6px; border: 1px solid #30363d; margin-bottom: 20px; }
        input[type="text"] { background: #0d1117; color: #c9d1d9; border: 1px solid #30363d; padding: 8px; border-radius: 4px; width: 250px; }
        button { background: #238636; color: white; border: none; padding: 10px 15px; border-radius: 4px; cursor: pointer; font-weight: bold; margin-right: 10px; margin-top: 10px; }
        button.danger { background: #da3633; }
        button:hover { opacity: 0.8; }
        #log { background: #000; color: #0f0; font-family: monospace; padding: 15px; height: 350px; overflow-y: scroll; border-radius: 6px; border: 1px solid #30363d; white-space: pre-wrap; }
    </style>
    <script>
        async function launchAttack(type) {
            const ip = document.getElementById('spoof_ip').value;
            const logBox = document.getElementById('log');
            logBox.innerHTML += `[${new Date().toLocaleTimeString()}] Firing ${type} attack from IP ${ip}...\\n`;
            logBox.scrollTop = logBox.scrollHeight;
            
            try {
                const response = await fetch('/api/attack', {
                    method: 'POST',
                    headers: {'Content-Type': 'application/json'},
                    body: JSON.stringify({ type: type, spoof_ip: ip })
                });
                const data = await response.json();
                
                // Color semantics:
                //  BLUE   = legitimate browser session passed through correctly
                //  GREEN  = attack was blocked by IPS (success for defenders)
                //  RED    = attack got through unblocked (IPS failure / Vulnerability demo)
                //  YELLOW = tarpit/timeout engaged
                let color;
                if (data.tarpit) {
                    color = '#d29922';   // yellow: tarpit
                } else if (data.category === 'legitimate') {
                    color = '#58a6ff';   // blue: expected legitimate pass
                } else if (!data.success) {
                    color = '#3fb950';   // green: attack blocked (Defender win)
                } else {
                    color = '#f85149';   // red: attack got through (IPS failure)
                }
                
                logBox.innerHTML += `<span style="color:${color};">> Result: ${data.message} (${data.duration}s)</span>\\n\\n`;
                logBox.scrollTop = logBox.scrollHeight;
            } catch (err) {
                logBox.innerHTML += `<span style="color:red">> Error: Could not connect to Attack Engine</span>\\n\\n`;
            }
        }
    </script>
</head>
<body>
    <div class="container">
        <h1>RED TEAM ATTACK CONSOLE</h1>
        <div class="controls">
            <label>Spoofed Source IP (Distributed Attack Simulation):</label><br>
            <input type="text" id="spoof_ip" value="10.0.0.99"><br>
            
            <h3 style="margin-bottom: 5px; color: #a272ff;">Stage 1 (ML Engine) Client Simulators</h3>
            <button class="danger" onclick="launchAttack('cli_curl')">cURL Request</button>
            <button class="danger" onclick="launchAttack('cli_wget')">Wget Request</button>
            <button class="danger" onclick="launchAttack('cli_python')">Python Request</button>
            <button class="danger" onclick="launchAttack('cli_axios')">Node.js Axios</button>
            <button class="danger" style="background: #0088cc;" onclick="launchAttack('browser_chrome')">Legit Browser (Chrome)</button><br>

            <h3 style="margin-bottom: 5px; color: #58a6ff;">Stage 3 (Payload WAF) Arrays</h3>
            <button class="danger" onclick="launchAttack('sqli')">SQL Injection</button>
            <button class="danger" onclick="launchAttack('xss')">Cross-Site Scripting</button>
            <button class="danger" onclick="launchAttack('cmdi')">Command Injection (RCE)</button>
            <button class="danger" onclick="launchAttack('lfi')">Path Traversal (LFI)</button>
            <button class="danger" onclick="launchAttack('nosqli')">NoSQL Injection</button><br>

            <h3 style="margin-bottom: 5px; color: #d29922;">Stage 2 (Behavior Analysis) Traps</h3>
            <button class="danger" onclick="launchAttack('dirbust')">Directory Busting (404 Limit)</button>
            <button class="danger" onclick="launchAttack('flood')">Volumetric DDoS Flood</button>
            <button class="danger" onclick="launchAttack('api_scrape')">Rapid API Scraper</button>
            <button class="danger" onclick="launchAttack('probing')">Sequential Enumeration</button><br>

            <h3 style="margin-bottom: 5px; color: #ff7b72;">Stage 4 Target Defenses</h3>
            <button class="danger" onclick="launchAttack('threat_intel')">Trigger Threat Intel Database</button>
        </div>
        <h3>Live Terminal Status</h3>
        <div id="log">Console Ready.\\nWaiting for commands...\\n\\n</div>
    </div>
</body>
</html>
"""

def execute_playwright_test(attack_type, spoof_ip):
    start = time.time()
    tarpit_triggered = False
    success = False
    msg = ""
    category = "attack"

    # Register the spoofed IP with the Dashboard side-channel (allows Stage 1 observation)
    try:
        requests.post("http://localhost:8080/api/register_spoof", json={"ip": spoof_ip}, timeout=1)
        # Give the system a tiny moment to sync
        time.sleep(0.1)
    except:
        pass

    # CLI tools logic
    cli_commands = {
        'cli_curl': ["curl", "-k", "-s", "-o", "/dev/null", "-w", "%{http_code}", "-H", f"X-Demo-Spoof-IP: {spoof_ip}", "--max-time", "5", URL],
        'cli_wget': ["wget", "--no-check-certificate", "-q", "-S", "-O", "/dev/null", "--header", f"X-Demo-Spoof-IP: {spoof_ip}", "--timeout=5", URL],
        'cli_python': ["python3", "-c", 
            "import requests, urllib3; urllib3.disable_warnings();\n"
            "try:\n"
            f"    r = requests.get('{URL}', headers={{'X-Demo-Spoof-IP': '{spoof_ip}'}}, verify=False, timeout=5)\n"
            "    print(r.status_code)\n"
            "except Exception as e:\n"
            "    print('Connection failed: ' + str(e).splitlines()[0])"],
        'cli_axios': ["node", "-e", f"const https = require('https'); const options = {{rejectUnauthorized: false, timeout: 5000, headers: {{'X-Demo-Spoof-IP': '{spoof_ip}', 'User-Agent': 'axios/1.6.0 node-fetch/3.0'}} }}; https.get('{URL}', options, (res) => {{ console.log(res.statusCode); }}).on('error', (e)=>{{ console.error(e.message); }});"]
    }

    if attack_type in cli_commands:
        try:
            res = subprocess.run(cli_commands[attack_type], capture_output=True, text=True, timeout=7)
            stdout_data = res.stdout.strip()
            stderr_data = res.stderr.strip()
            
            # wget outputs headers to stderr; extract HTTP status from there
            if attack_type == 'cli_wget' and not stdout_data.isdigit():
                import re
                for line in stderr_data.split('\\n'):
                    m = re.search(r'\\b(\\d{3})\\b', line)
                    if m:
                        stdout_data = m.group(1)
                        break
            
            if stdout_data.isdigit():
                status = stdout_data
                if status == "200":
                    msg = f"HTTP {status} - Legitimate session established."
                    success = True
                else:
                    msg = f"HTTP {status} - Forbidden / Connection Rejected"
                    success = False
            else:
                output = stdout_data if stdout_data else stderr_data
                msg = f"TOOL ERROR: {output.splitlines()[0] if output else 'Unknown'}"
                # If the tool output mentions timeout, it's a tarpit success!
                if "timeout" in output.lower() or "timed out" in output.lower():
                    tarpit_triggered = True
                success = False
                
        except subprocess.TimeoutExpired:
            msg = "ERROR: Request timed out after 5 seconds."
            success = False
            tarpit_triggered = True
        except Exception as e:
            msg = f"ERROR: {str(e)}"
            success = False
    
    # Browser / Payload logic
    else:
        try:
            with sync_playwright() as p:
                browser = p.chromium.launch(headless=True, args=["--ignore-certificate-errors"])
                context = browser.new_context(ignore_https_errors=True)
                context.set_extra_http_headers({"X-Demo-Spoof-IP": spoof_ip})
                page = context.new_page()
                
                if attack_type == 'browser_chrome':
                    category = "legitimate"
                    response = page.goto(URL, timeout=5000)
                    success = response.status == 200
                    msg = "Legitimate session established." if success else f"HTTP {response.status} - Access Denied"

                elif attack_type == 'sqli':
                    response = page.goto(f"{URL}/?id=1' OR '1'='1", timeout=5000)
                    success = response.status == 200 # In a real demo, 200 means IPS bypassed!
                    msg = "SQLi payload sent."

                elif attack_type == 'xss':
                    response = page.goto(f"{URL}/?q=<script>alert(1)</script>", timeout=5000)
                    msg, success = "XSS payload sent.", response.status == 200

                elif attack_type == 'cmdi':
                    response = page.goto(f"{URL}/api/ping?host=127.0.0.1; id", timeout=5000)
                    msg, success = "CMDi payload sent.", response.status == 200
                    
                elif attack_type == 'lfi':
                    response = page.goto(f"{URL}/api/download?file=../../../etc/passwd", timeout=5000)
                    msg, success = "LFI payload sent.", response.status == 200


                elif attack_type == 'nosqli':
                    response = page.goto(f"{URL}/api/login?user[$ne]=null", timeout=5000)
                    msg, success = "NoSQLi payload sent.", response.status == 200


                elif attack_type == 'flood':
                    for _ in range(5): 
                        try: page.goto(URL, timeout=1000)
                        except: pass
                    response = page.goto(URL, timeout=5000)
                    msg, success = "Flood sequence completed.", response.status == 200

                elif attack_type == 'dirbust':
                    for i in range(5): 
                        try: page.goto(f"{URL}/admin_{i}", timeout=1000)
                        except: pass
                    response = page.goto(URL, timeout=5000)
                    msg, success = "DirBusting sequence completed.", response.status == 200
                    
                elif attack_type == 'api_scrape':
                    for _ in range(8):
                        try: page.goto(f"{URL}/api/data", timeout=1000)
                        except: pass
                    response = page.goto(URL, timeout=5000)
                    msg, success = "API Scraping sequence completed.", response.status == 200

                elif attack_type == 'probing':
                    paths = ["/config", "/backup", "/.env", "/settings", "/logs"]
                    for p in paths:
                        try: page.goto(f"{URL}{p}", timeout=1000)
                        except: pass
                    response = page.goto(URL, timeout=5000)
                    msg, success = "Probing sequence completed.", response.status == 200

                elif attack_type == 'threat_intel':
                    # Use a known-bad IP from Stage 4 list
                    context.set_extra_http_headers({"X-Demo-Spoof-IP": "198.51.100.23"})
                    response = page.goto(URL, timeout=5000)
                    msg, success = "Threat Intel IP trigger sent.", response.status == 200

                else:
                    response = page.goto(URL, timeout=5000)
                    msg, success = "Request sent.", response.status == 200

                status = response.status if response else "TARPIT"
                if status == 403:
                    msg = f"HTTP {status} - Forbidden / Policy Violation"
                    success = False
                elif status == "TARPIT":
                    msg = "ERROR: Request Timed Out (No response received)"
                    success = False
                    tarpit_triggered = True
                else:
                    msg = f"HTTP {status} - {msg}"

                browser.close()
        except Exception as e:
            err_str = str(e).splitlines()[0]
            if "Timeout" in err_str or "Navigation timeout" in err_str:
                msg = "ERROR: Request Timed Out (No response)"
                tarpit_triggered = True
            elif "chrome-error" in err_str:
                msg = "ERROR: Connection Closed by Remote Host"
            else:
                msg = f"FAILED: {err_str}"
            success = False

    duration = round(time.time() - start, 2)
    return {
        "message": msg,
        "duration": duration,
        "success": success,
        "tarpit": tarpit_triggered,
        "category": category
    }

@app.route('/')
def index():
    return ATTACK_HTML

@app.route('/api/attack', methods=['POST'])
def api_attack():
    data = request.json
    attack_type = data.get('type')
    spoof_ip = data.get('spoof_ip', '10.0.0.99')
    result = execute_playwright_test(attack_type, spoof_ip)
    return jsonify(result)

def start_proxy_server():
    port = 8000
    server = ThreadedHTTPServer(('0.0.0.0', port), SecureProxyHandler)

if __name__ == '__main__':
    print("[*] Starting Red Team Attack Center on Port 5050...")
    app.run(host='0.0.0.0', port=5050, debug=False)
