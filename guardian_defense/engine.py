import time

class DefenseEngine:
    def __init__(self):
        print("[*] Loading Stage 4: Active Defense (Adaptive Tarpit Mode)...")
        # Static Intel DB - These require code changes to unblock (Infrastructure Level)
        self.known_malicious_ips = set([
            "198.51.100.23", # Dummy AbuseIPDB malicious IP
            "203.0.113.88",  # Dummy Tor Exit Node
        ])
        self.dynamic_blacklist = set()
        self.tarpit_history = {} # Track repeat offenders for exponential backoff

    def check_threat_intel(self, ip_address):
        """Immediately rejects known bad IPs before proxy routing begins."""
        if ip_address in self.known_malicious_ips:
            return True, "IP found in Global Threat Intel Blacklist (AbuseIPDB)"
        if ip_address in self.dynamic_blacklist:
            return True, "IP manually blacklisted / Adaptive block"
        return False, "IP reputation clean"

    def get_intel_report(self):
        return {
            "static": list(self.known_malicious_ips),
            "dynamic": list(self.dynamic_blacklist)
        }
    
    def clear_dynamic(self):
        self.dynamic_blacklist.clear()
        self.tarpit_history.clear()

    def execute_tarpit(self, wfile, ip_address, reason):
        """
        Adaptive Tarpit: Wastes attacker time using (2^n) seconds.
        n = number of previous malicious attempts.
        """
        # Calculate Backoff Level
        level = self.tarpit_history.get(ip_address, 0) + 1
        self.tarpit_history[ip_address] = level
        
        backoff_seconds = min(pow(2, level), 60) # Cap at 60s
        
        print(f"[!] Adaptive Tarpit (Level {level}) - Throttling {ip_address} for {backoff_seconds}s...")
        
        try:
            # Send stylized security warning with "Penalty" info
            shield_html = f"""
            <html><body style='background:#000;color:#ff4444;font-family:monospace;text-align:center;padding-top:100px;'>
            <h1>GUARDIAN IPS ACTIVE LOCKDOWN</h1>
            <p>Your requests have been categorized as malicious.</p>
            <p>Reason: {reason}</p>
            <p><b>Adaptive Throttling Level: {level}</b></p>
            <p>Next Penalty: {min(pow(2, level+1), 60)}s</p>
            <p><b>IDENTITY TRACKED. PERSISTENT BLOCK ACTIVE.</b></p>
            </body></html>
            """
            wfile.write(b"HTTP/1.1 403 Forbidden\r\n")
            wfile.write(b"Content-Type: text/html\r\n")
            wfile.write(b"Content-Length: " + str(len(shield_html)).encode() + b"\r\n")
            wfile.write(b"Connection: close\r\n\r\n")
            wfile.write(shield_html.encode())
            wfile.flush()
            
            # THE BACKOFF: Hold the thread captive
            time.sleep(backoff_seconds)
        except Exception:
            pass
