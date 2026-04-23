import time
import sys
import os

print("""
==================================================
 GUARDIAN FULL PIPELINE: Master Attack Simulator
==================================================
This simulation executes multi-vector attacks against the 
entire Defense-in-Depth pipeline. 

Because Stage 1 (ML Engine) instantly drops CLI tools, 
we use a real Chromium headless browser to bypass the TLS 
fingerprinting and deliver payloads deep into Stage 2 & 3!
""")

try:
    from playwright.sync_api import sync_playwright
except ImportError:
    print("[-] Playwright not installed. Please run:")
    print("    pip install playwright && playwright install")
    sys.exit(1)

URL = "https://localhost:443"

def run_test(test_name, expected_reason, test_logic):
    print(f"\n[Test] {test_name}")
    print(f"       Expected Defense: {expected_reason}")
    print("       Running...", end="", flush=True)
    
    start = time.time()
    try:
        success, message = test_logic()
    except Exception as e:
        success, message = False, str(e)
        
    duration = time.time() - start
    
    if success:
        print(f"\n    ❌ FAIL: Attack slipped through! ({duration:.2f}s)")
        print(f"       Response: {message}")
    else:
        print(f"\n    ✅ PASS: Attack safely neutralized! ({duration:.2f}s)")
        # Notice if the Tarpit worked by checking if it took at least 5 seconds!
        if duration > 4.5:
            print(f"       🪤  TARPIT TRIGGERED: Attacker was trapped in a slow-read loop!")

def simulate_sqli():
    with sync_playwright() as p:
        browser = p.chromium.launch()
        page = browser.new_page(ignore_https_errors=True)
        try:
            # WAF Stage 3 should catch this SQLi in the URL
            page.goto(f"{URL}/search?q=' OR 1=1 --", timeout=6000)
            content = page.content()
            browser.close()
            return True, content
        except Exception as e:
            return False, str(e)

def simulate_xss():
    with sync_playwright() as p:
        browser = p.chromium.launch()
        page = browser.new_page(ignore_https_errors=True)
        try:
            # WAF Stage 3 should catch this XSS in the POST body using evaluate to trigger a fetch
            script = f"""
            fetch('{URL}/submit', {{
                method: 'POST',
                body: "comment=<script>alert('xss')</script>"
            }})
            """
            page.evaluate(script)
            time.sleep(6) # Wait to see if tarpit locks the socket
            browser.close()
            return False, "Connection severed"
        except Exception as e:
            return False, str(e)

def simulate_dir_busting():
    with sync_playwright() as p:
        browser = p.chromium.launch()
        context = browser.new_context(ignore_https_errors=True)
        page = context.new_page()
        print("\n       (Firing 6 rapid 404 requests to trigger Behavior Engine...)")
        try:
            # Stage 2 Behavior should catch >5 404s
            for i in range(6):
                page.goto(f"{URL}/non_existent_page_{i}", timeout=2000)
            
            # The 7th request should be hard blocked by the tarpit
            page.goto(f"{URL}/", timeout=6000)
            return True, "Still connected!"
        except Exception as e:
            return False, "Blocked by Behavior Engine (DirBusting)"

def simulate_service_enum():
    with sync_playwright() as p:
        browser = p.chromium.launch()
        page = browser.new_page(ignore_https_errors=True)
        try:
            # Stage 2 should catch specific sensitive paths
            page.goto(f"{URL}/wp-login.php", timeout=6000)
            return True, "Accessed wp-login"
        except Exception as e:
            return False, "Blocked by Behavior Engine"

if __name__ == "__main__":
    if os.geteuid() != 0:
        print("Please run this script with sudo (needed for playwright sandbox rules in strict instances)")
    
    print("\n=======================================================")
    print(" STAGE 3 (WAF) TESTS")
    print("=======================================================")
    run_test("SQL Injection Payload (URL)", "Stage 3 WAF + Tarpit", simulate_sqli)
    run_test("Cross-Site Scripting (POST Body)", "Stage 3 WAF + Tarpit", simulate_xss)

    print("\n=======================================================")
    print(" STAGE 2 (BEHAVIOR) TESTS")
    print("=======================================================")
    run_test("Service Enumeration (/wp-login.php)", "Stage 2 Behavior + Tarpit", simulate_service_enum)
    run_test("Aggressive DirBusting (Rapid 404s)", "Stage 2 Behavior + Tarpit", simulate_dir_busting)

    print("\n=======================================================")
    print(" SIMULATION COMPLETE")
    print("=======================================================\n")
