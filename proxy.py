import ssl
import os
import subprocess
import uuid
import time
from socketserver import ThreadingMixIn
from http.server import HTTPServer, BaseHTTPRequestHandler
from guardian_behavior import track_request, record_404
from guardian_waf import inspect_request
from guardian_defense import check_threat_intel, execute_tarpit
import logger
import urllib.request
import urllib.error

class SecureProxyHandler(BaseHTTPRequestHandler):
    def get_client_ip(self):
        """Allows Host Demo UI to spoof IP logic for Distributed Botnet testing"""
        spoof_ip = self.headers.get('X-Demo-Spoof-IP')
        return spoof_ip if spoof_ip else self.client_address[0]
        
    def is_ips_offline(self):
        """Checks if the Blue Team UI requested an IPS shutdown to demonstrate raw vulnerabilities"""
        return os.path.exists('/tmp/IPS_OFFLINE')

    def handle_malicious(self, client_ip, stage, reason, request_id):
        """Immediately delegates the malicious connection to the Defense Engine's tarpit.
           Also signals the Kernel Firewall (Stage 1) to block this IP globally."""
        print(f"[!] PROXY BLOCKED: {client_ip} - {reason}")
        logger.log_event(client_ip, stage, "TARPIT", f"Neutralized via Adaptive Tarpit: {reason}", request_id=request_id)
        
        # Add persistent block for Stage 1 synchronization
        logger.add_block(client_ip, reason)
        
        # Execute the tarpit (sends 403 and sleeps)
        execute_tarpit(self.wfile, client_ip, reason)

    def do_POST(self):
        self.handle_proxy(is_post=True)

    def do_GET(self):
        self.handle_proxy(is_post=False)

    def handle_proxy(self, is_post=False):
        client_ip = self.get_client_ip()
        request_id = uuid.uuid4().hex[:8]
        user_agent = self.headers.get('User-Agent', 'Unknown')
        print(f"[*] Incoming Request [{request_id}]: {self.command} {self.path} from {client_ip}")
        
        # If the IPS is manually toggled offline by the Presentation UI, skip all security logic!
        if not self.is_ips_offline():
            # 0. PERSISTENT BLOCK ENFORCEMENT
            active_blocks = logger.get_active_blocks()
            blocked_ips = {b['value'] for b in active_blocks}
            if client_ip in blocked_ips:
                block_reason = next((b['reason'] for b in active_blocks if b['value'] == client_ip), "Previously blocked")
                self.handle_malicious(client_ip, "Stage 4 (Tarpit)", f"Persistent Block: {block_reason}", request_id)
                return

            # 1. Stage 4: Threat Intel Prescreening
            is_known_bad, threat_reason = check_threat_intel(client_ip)
            if is_known_bad:
                self.handle_malicious(client_ip, "Stage 4 (Threat Intel)", threat_reason, request_id)
                return

            # 2. Stage 2: Behavioral Tracking (Rate Limiter / 404 monitoring)
            is_spam, behavior_reason = track_request(client_ip, self.path)
            if is_spam:
                self.handle_malicious(client_ip, "Stage 2 (Behavior Analysis)", behavior_reason, request_id)
                return

            # 3. Stage 3: Payload WAF Inspection
            body = None
            if is_post and 'Content-Length' in self.headers:
                length = int(self.headers['Content-Length'])
                body = self.rfile.read(length)
                
            is_vuln, waf_reason = inspect_request(self.path, self.headers, body)
            if is_vuln:
                self.handle_malicious(client_ip, "Stage 3 (Payload WAF)", waf_reason, request_id)
                return
                
            logger.log_event(client_ip, "Stage 3 (Payload WAF)", "PASS", "No malicious payloads found", request_id=request_id)
        else:
            print(f"    [IPS OFFLINE] Bypassing all scans. Forwarding directly...")
            body = None
            if is_post and 'Content-Length' in self.headers:
                length = int(self.headers['Content-Length'])
                body = self.rfile.read(length)

        # --- TRAFFIC ALLOWED: FORWARD TO VULNERABLE APP (PORT 8005) ---
        target_url = f"http://127.0.0.1:8005{self.path}"
        try:
            req = urllib.request.Request(target_url, data=body, method=self.command)
            for k, v in self.headers.items():
                if k.lower() not in ['host', 'content-length', 'connection']:
                    req.add_header(k, v)
                    
            with urllib.request.urlopen(req, timeout=5) as response:
                content = response.read()
                status = response.status
                headers = response.getheaders()
                
            # If Vulnerable App returned a 404, report it back to the Behavior tracker
            if status == 404:
                is_dirbust, db_reason = record_404(client_ip)
                if is_dirbust:
                    self.handle_malicious(client_ip, "Stage 2 (Behavior Analysis)", db_reason, request_id)
                    return
                    
            self.send_response(status)
            for k, v in headers:
                if k.lower() not in ['content-length', 'connection', 'transfer-encoding']:
                    self.send_header(k, v)
            self.send_header('Content-Length', str(len(content)))
            self.send_header('Connection', 'close')
            self.end_headers()
            self.wfile.write(content)
            
        except urllib.error.HTTPError as e:
            if e.code == 404:
                is_dirbust, db_reason = record_404(client_ip)
                if is_dirbust:
                    self.handle_malicious(client_ip, "Stage 2 (Behavior Analysis)", db_reason, request_id)
                    return
            self.send_response(e.code)
            self.send_header('Content-Type', 'text/html')
            self.send_header('Connection', 'close')
            self.end_headers()
            self.wfile.write(e.read())
        except Exception as e:
            self.send_response(502)
            self.send_header('Content-Type', 'text/html')
            self.end_headers()
            self.wfile.write(f"<html><body><h1>502 Bad Gateway</h1><p>Backend service unavailable: {str(e)}</p></body></html>".encode())

    def log_message(self, format, *args):
        pass # Suppress standard python http logs to keep console clean

class ThreadedHTTPServer(ThreadingMixIn, HTTPServer):
    """Handle requests in a separate thread to support non-blocking Tarpits"""
    daemon_threads = True

def start_proxy_server():
    port = 8000
    server = ThreadedHTTPServer(('0.0.0.0', port), SecureProxyHandler)
    
    # Auto-generate self-signed cert if missing
    if not os.path.exists("stub_cert.pem"):
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-keyout", "stub_key.pem", "-out", "stub_cert.pem", "-sha256", "-days", "365", "-nodes", "-subj", "/C=US/ST=State/L=City/O=Guardian/CN=localhost"])
        
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certfile="stub_cert.pem", keyfile="stub_key.pem")
    server.socket = context.wrap_socket(server.socket, server_side=True)
    
    print(f"[*] Starting Secure TLS Reverse Proxy on Port {port}...")
    server.serve_forever()

if __name__ == "__main__":
    start_proxy_server()
