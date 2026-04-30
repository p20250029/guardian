import os
import time
import sqlite3
import subprocess
import threading
from netfilterqueue import NetfilterQueue
from scapy.all import IP, TCP
from guardian_ml import check_malicious
from logger import log_event, get_active_blocks, get_translated_ip

# HIGH-SPEED IN-MEMORY PROTECTION STATE
BLOCK_CACHE = {}
GRACE_CACHE = {}  # IPs that were recently unblocked - 30s immunity after release
LAST_SYNC_SIGNAL = "0"

def sync_protection_state():
    """Background thread: keeps in-memory BLOCK_CACHE in sync with the DB."""
    global BLOCK_CACHE, LAST_SYNC_SIGNAL, GRACE_CACHE
    last_periodic_refresh = 0
    while True:
        try:
            now = time.time()
            conn = sqlite3.connect("guardian_events.db", timeout=2)
            signal = conn.execute("SELECT value FROM session_state WHERE key='sync_trigger'").fetchone()

            # Check for Grace Period signal (issued by remove_block in logger.py)
            grace_res = conn.execute("SELECT value FROM session_state WHERE key='grace_ip'").fetchone()
            if grace_res and grace_res[0]:
                GRACE_CACHE[grace_res[0]] = now + 30  # 30-second immunity
                conn.execute("DELETE FROM session_state WHERE key='grace_ip'")
                conn.commit()

            conn.close()

            # Sync if signal changed OR every 5 seconds (to catch natural expirations)
            if (not signal or signal[0] != LAST_SYNC_SIGNAL) or (now - last_periodic_refresh > 5):
                blocks = get_active_blocks()
                BLOCK_CACHE = {b['value']: b.get('reason', 'Blocked') for b in blocks}
                last_periodic_refresh = now
                if signal:
                    LAST_SYNC_SIGNAL = signal[0]
        except Exception:
            pass
        time.sleep(0.15)


# Start background sync thread
threading.Thread(target=sync_protection_state, daemon=True).start()


def process_packet(packet):
    global BLOCK_CACHE
    try:
        # 0. FAIL-OPEN: If IPS is toggled offline from the dashboard, bypass everything
        if os.path.exists('/tmp/IPS_OFFLINE'):
            packet.accept()
            return

        raw = packet.get_payload()
        pkt_scapy = IP(raw)

        # Identity Translation: map 127.0.0.1 to the demo spoofed attacker IP
        ip_src_raw = pkt_scapy.src if pkt_scapy.haslayer(IP) else "127.0.0.1"
        ip_src = get_translated_ip(ip_src_raw)
        # SAFETY: If translation failed (DB not ready, race condition), ip_src is still
        # "127.0.0.1". Never block 127.0.0.1 or we permanently kill all localhost demo traffic.
        is_translated = (ip_src != "127.0.0.1")

        # 1. GRACE PERIOD: Recently released IPs get 30s of immunity
        if is_translated and ip_src in GRACE_CACHE:
            if time.time() < GRACE_CACHE[ip_src]:
                packet.accept()
                return
            else:
                del GRACE_CACHE[ip_src]

        # 2. BLOCK CACHE ENFORCEMENT (only if we know the real IP)
        if is_translated and ip_src in BLOCK_CACHE:
            # Silently drop packets for already blocked IPs to prevent dashboard flooding
            packet.drop()
            return

        # 3. ML INSPECTION: Fingerprint the TLS ClientHello to identify the client tool.
        # Stage 1 is DETECTION ONLY -- it logs to the dashboard but does NOT enforce blocks.
        # Enforcement happens at the proxy (Stages 2-4) which has reliable User-Agent and IP data.
        is_malicious, ml_reason = check_malicious(packet)

        if is_malicious:
            print(f"[!] STAGE 1 DETECTION: {ip_src} - {ml_reason}")
            log_event(ip_src, "Stage 1 (ML Engine)", "DROP", ml_reason)
        elif ml_reason != "Not a TLS ClientHello":
            log_event(ip_src, "Stage 1 (ML Engine)", "ACCEPT", ml_reason)

        packet.accept()


    except Exception as e:
        print(f"[-] NFQueue processing error: {e}")
        packet.accept()


def main():
    print("[*] Starting Guardian Pipeline (Stage 1 Kernel + All Services)...")

    env = os.environ.copy()
    env["PYTHONPATH"] = "."

    print("[*] Booting Blue Team Dashboard (Port 8080)...")
    dashboard_proc = subprocess.Popen(["python3", "dashboard/app.py"], env=env)

    print("[*] Booting Vulnerable Target App (Port 8005)...")
    vuln_proc = subprocess.Popen(["python3", "vulnerable_app/app.py"], env=env)

    print("[*] Booting TLS Reverse Proxy / IPS (Port 8000)...")
    proxy_proc = subprocess.Popen(["python3", "proxy.py"], env=env)

    # Bind to NFQueue
    nfqueue = NetfilterQueue()
    queue_num = 1
    nfqueue.bind(queue_num, process_packet)
    print(f"[*] Bound to NFQueue #{queue_num}. Guardian is ACTIVE.")

    try:
        nfqueue.run()
    except KeyboardInterrupt:
        pass
    finally:
        print("[*] Shutting down Guardian services...")
        proxy_proc.terminate()
        dashboard_proc.terminate()
        vuln_proc.terminate()
        nfqueue.unbind()
        print("[*] Clean shutdown complete.")


if __name__ == "__main__":
    main()
