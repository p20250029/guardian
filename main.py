import os
import time
import subprocess
import threading
from netfilterqueue import NetfilterQueue
from scapy.all import IP, TCP
from guardian_ml import check_malicious
from logger import log_event, add_block, get_active_blocks, clear_blocks, get_translated_ip

# HIGH-SPEED IN-MEMORY PROTECTION STATE
BLOCK_CACHE = {} 
GRACE_CACHE = {} # IPs that were recently unblocked
LAST_SYNC_SIGNAL = "0"

def sync_protection_state():
    """Background thread to keep the kernel in sync with the SOC DB (Low Latency)"""
    global BLOCK_CACHE, LAST_SYNC_SIGNAL, GRACE_CACHE
    while True:
        try:
            conn = sqlite3.connect("guardian_events.db")
            signal = conn.execute("SELECT value FROM session_state WHERE key='sync_trigger'").fetchone()
            
            # Check for Grace Period updates
            grace_res = conn.execute("SELECT value FROM session_state WHERE key='grace_ip'").fetchone()
            if grace_res:
                GRACE_CACHE[grace_res[0]] = time.time() + 30 # 30s immunity
            
            conn.close()
            
            if not signal or signal[0] != LAST_SYNC_SIGNAL:
                from logger import get_active_blocks
                blocks = get_active_blocks()
                BLOCK_CACHE = {b['value']: b.get('reason', 'Adaptive Block') for b in blocks}
                if signal: LAST_SYNC_SIGNAL = signal[0]
        except: pass
        time.sleep(0.12)


# Start High-Speed Sync
threading.Thread(target=sync_protection_state, daemon=True).start()

class GuardianKernel:
    def __init__(self):
        print("[*] Initializing Guardian Kernel (Loopback-Secure Stage 1)...")
        self.ml_engine = MLEngine()

def process_packet(packet):
    global BLOCK_CACHE
    try:
        # 0. UNIVERSAL FAIL-OPEN: If the IPS is toggled offline globally, bypass ALL kernel traps
        if os.path.exists('/tmp/IPS_OFFLINE'):
            packet.accept()
            return

        # Identity Translation (0.00ms latency - In Memory)
        ip_src_raw = pkt_scapy.src if pkt_scapy.haslayer(IP) else "127.0.0.1"
        ip_src = get_translated_ip(ip_src_raw) 

        # 1. REMEDIATION GRACE PERIOD (Visibility Fix)
        # If the IP was JUST unblocked, give it 30s of immunity from the ML Engine
        if ip_src in GRACE_CACHE:
            if time.time() < GRACE_CACHE[ip_src]:
                packet.accept()
                return
            else:
                del GRACE_CACHE[ip_src]

        # 2. GLOBAL BLOCK ENFORCEMENT (Zero Latency)
        if ip_src in BLOCK_CACHE:
            reason = BLOCK_CACHE[ip_src]
            print(f"[*] KERNEL_DROP: {ip_src} blocked. ({reason})")
            log_event(ip_src, "Stage 1 (ML Engine)", "DROP", f"Kernel Lockdown: {reason}")
            packet.drop()
            return

        # Check Stage 1: Machine Learning Fingerprinting
        is_malicious, ml_reason = check_malicious(packet)
        
        if is_malicious:
            print(f"[!] DROPPING (Stage 1 ML): {ip_src} - {ml_reason}")
            log_event(ip_src, "Stage 1 (ML Engine)", "DROP", ml_reason)
            add_block(ip_src, "IP", f"Behavioral/ML: {ml_reason}")
            packet.drop()
            return
        elif ml_reason != "Not a TLS ClientHello":
            print(f"[+] ALLOWING (Stage 1 ML): {ip_src} - {ml_reason}")
            log_event(ip_src, "Stage 1 (ML Engine)", action, ml_reason)
        # For standard packets (ACKs, non-TLS data), just accept silently for performance
        packet.accept()

    except Exception as e:
        print(f"[-] Error processing packet in NFQueue: {e}")
        packet.accept()

def main():
    print("[*] Starting Modular NFQueue Guardian Pipeline (Stage 1)...")
    
    # Ensure background services can import 'logger' from the root
    env = os.environ.copy()
    env["PYTHONPATH"] = "."

    print("[*] Booting Blue Team Live Dashboard (Port 8080)...")
    dashboard_proc = subprocess.Popen(["python3", "dashboard/app.py"], env=env)
    
    print("[*] Booting Mock Vulnerable Target (Port 8000)...")
    vuln_proc = subprocess.Popen(["python3", "vulnerable_app/app.py"], env=env)
    
    print("[*] Booting Python Reverse Proxy Firewall (Port 443)...")
    proxy_proc = subprocess.Popen(["python3", "proxy.py"], env=env)

    # Start the IPS queue
    nfqueue = NetfilterQueue()
    queue_num = 1
    nfqueue.bind(queue_num, process_packet)
    
    print(f"[*] Bound to NFQueue #{queue_num}. Filtering Edge traffic...")
    try:
        nfqueue.run()
    except KeyboardInterrupt:
        pass
    finally:
        print("[*] Shutting down Ecosystem Web Servers...")
        proxy_proc.terminate()
        dashboard_proc.terminate()
        vuln_proc.terminate()
        print("[*] Unbinding NFQueue kernel hooks...")
        nfqueue.unbind()

if __name__ == "__main__":
    main()
