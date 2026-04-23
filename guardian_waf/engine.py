import re
import urllib.parse

class WafEngine:
    def __init__(self):
        print("[*] Loading Stage 3: Deep Payload Inspection (WAF)...")
        # Compile standard WAF regexes for extreme performance
        self.rules = {
            "SQL Injection": re.compile(r"(?i)(union\s+select|or\s+1=1|drop\s+table|--$|xp_cmdshell|WAITFOR\s+DELAY)", re.IGNORECASE),
            "Command Injection": re.compile(r"(?i)(;\s*rm\s+-rf|\|\s*bash|\$\(|\bcat\s+/etc/passwd|/bin/sh|/bin/bash)", re.IGNORECASE),
            "XSS / HTML Injection": re.compile(r"(?i)(<script>|javascript:|onerror=|onload=|document\.cookie)", re.IGNORECASE),
            "Path Traversal": re.compile(r"(?i)(\.\./|\.\.\\|%2e%2e%2f|/etc/passwd|/windows/win\.ini)", re.IGNORECASE),
            "Log4Shell (JNDI)": re.compile(r"(?i)(\$\{jndi:(ldap|rmi|dns|nis|iiop|corba|nds|http):)", re.IGNORECASE),
            "Shellshock": re.compile(r"\(\)\s*\{\s*:;\s*\}\s*;", re.IGNORECASE),
            "NoSQL Injection": re.compile(r"(?i)(\$gt|\$ne|\$where|\$regex|\$eq)", re.IGNORECASE),
            "Vulnerability Scanners": re.compile(r"(?i)(sqlmap|nikto|nmap|burpsuite|acunetix|dirbuster)", re.IGNORECASE),
            "Automated Tools": re.compile(r"(?i)(python-requests|urllib|postmanruntime|curl|wget|node-fetch|axios|go-http-client|playwright|puppeteer|zgrab|masscan|httpx)", re.IGNORECASE)
        }

    def inspect_request(self, path, headers, body=None):
        """
        Inspects the decrypted HTTP payload.
        Returns: (is_malicious: bool, reason: str)
        """
        # Decode URL-encoded paths to prevent bypasses like %2527
        decoded_path = urllib.parse.unquote(path)
        decoded_path = urllib.parse.unquote(decoded_path) # Double decode check
        
        # Scan path
        for attack_type, regex in self.rules.items():
            if regex.search(decoded_path):
                return True, f"[{attack_type}] detected in URL path"
                
        # Stage 3.1: Minimum Fingerprint Check (Anti-Evasion)
        user_agent = headers.get("User-Agent", "").strip()
        if not user_agent:
            return True, "Mandatory header missing: User-Agent required for legitimate traffic"
            
        for attack_type, regex in self.rules.items():
            if regex.search(user_agent):
                return True, f"[{attack_type}] detected in User-Agent header"
                
        # Scan POST body
        if body:
            decoded_body = urllib.parse.unquote(body.decode('utf-8', errors='ignore'))
            for attack_type, regex in self.rules.items():
                if regex.search(decoded_body):
                    return True, f"[{attack_type}] detected in POST body"

        return False, "Payload clean"
