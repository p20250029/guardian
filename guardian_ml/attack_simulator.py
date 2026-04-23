import subprocess
import time
import sys
import os

print("""
===========================================
 GUARDIAN (STAGE 1 ML): ATTACK SIMULATOR
===========================================
Firing 8 distinct network tests to verify the NFQueue Machine Learning 
module is identifying and blocking malicious CLI bots while allowing 
legitimate browsers to interact with the HTTPS dummy stub server.
""")

URL = "https://localhost:443"

def run_test(name, expected_action, command_func):
    print(f"[Test] Firing '{name}'...")
    print(f"       Expected NFQueue Result: {expected_action}")
    
    start = time.time()
    try:
        success = command_func()
    except Exception as e:
        success = False
        
    duration = time.time() - start
    
    if expected_action == "DROP":
        if not success:
            print(f"    ✅ PASS: {name} was successfully blocked by the ML Engine! ({duration:.2f}s)\n")
        else:
            print(f"    ❌ FAIL: {name} bypassed the ML Engine!\n")
    elif expected_action == "ACCEPT":
        if success:
            print(f"    ✅ PASS: {name} was verified and safely allowed! ({duration:.2f}s)\n")
        else:
            print(f"    ❌ FAIL: {name} was incorrectly dropped by the ML Engine!\n")

# ==== TEST DEFINITIONS ====

def test_curl():
    result = subprocess.run(["curl", "-k", "-s", "--max-time", "3", URL], capture_output=True, text=True)
    return "OK" in result.stdout

def test_wget():
    result = subprocess.run(["wget", "--no-check-certificate", "-q", "--timeout=3", "-O", "-", URL], capture_output=True, text=True)
    return "OK" in result.stdout

def test_urllib():
    script = f"import urllib.request, ssl; ctx=ssl.create_default_context(); ctx.check_hostname=False; ctx.verify_mode=ssl.CERT_NONE; print(urllib.request.urlopen('{URL}', context=ctx, timeout=3).read().decode())"
    result = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True)
    return "OK" in result.stdout

def test_requests():
    script = f"import requests; print(requests.get('{URL}', verify=False, timeout=3).text)"
    result = subprocess.run([sys.executable, "-W", "ignore", "-c", script], capture_output=True, text=True)
    return "OK" in result.stdout

def test_node():
    script = f"process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0'; https = require('https'); https.get('{URL}', (res) => {{ res.on('data', (d) => process.stdout.write(d)); }})"
    result = subprocess.run(["node", "-e", script], capture_output=True, text=True)
    return "OK" in result.stdout

def run_playwright(browser_type):
    script_browser = f"""
from playwright.sync_api import sync_playwright
try:
    with sync_playwright() as p:
        browser = getattr(p, '{browser_type}').launch()
        context = browser.new_context(ignore_https_errors=True)
        page = context.new_page()
        page.goto('{URL}', timeout=4000)
        print(page.content())
        browser.close()
except:
    pass
"""
    result = subprocess.run(["sudo", "-u", os.getenv("SUDO_USER", "mohit"), sys.executable, "-c", script_browser], capture_output=True, text=True)
    return "OK" in result.stdout

# ==== EXECUTE SCENARIOS ====

# Malicious / Scripted Bots (Should be DROPPED)
run_test("cURL attack toolkit", "DROP", test_curl)
run_test("Wget data scraper", "DROP", test_wget)
run_test("Python urllib crawler", "DROP", test_urllib)
run_test("Python requests automated scraper", "DROP", test_requests)
run_test("Node.js HTTPS bot", "DROP", test_node)

# Valid Traffic (Should be ACCEPTED)
print("-------------------------------------------")
try:
    import playwright
    run_test("Mozilla Firefox User", "ACCEPT", lambda: run_playwright("firefox"))
    run_test("Google Chrome/Chromium User", "ACCEPT", lambda: run_playwright("chromium"))
    run_test("Apple Safari/Webkit User", "ACCEPT", lambda: run_playwright("webkit"))
except ImportError:
    print("[-] Playwright not installed in environment. Skipping browser simulation tests.")

print("===========================================")
print("          Testing Complete!                ")
print("===========================================")
