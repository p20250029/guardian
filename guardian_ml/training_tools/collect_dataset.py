import subprocess
import time
import os
import csv
import json
import threading
import sys

import logging
logging.getLogger("scapy.runtime").setLevel(logging.ERROR)

from scapy.all import sniff, bind_layers, TCP
from scapy.layers.tls.all import TLS, TLSClientHello, TLS_Ext_SupportedGroups, TLS_Ext_SignatureAlgorithms

# Force Scapy to parse Port 4443 as TLS traffic
bind_layers(TCP, TLS, dport=4443)
bind_layers(TCP, TLS, sport=4443)

collected_features = None

def parse_packet(pkt):
    global collected_features
    if pkt.haslayer(TLSClientHello):
        client_hello = pkt[TLSClientHello]
        
        tls_version = hex(getattr(client_hello, 'version', 0))
        ciphers = getattr(client_hello, 'ciphers', [])
        cipher_suites = [hex(c) for c in ciphers]
        
        supported_groups = []
        signature_algs = []
        extension_types = []
        
        if hasattr(client_hello, 'ext'):
            for ext in client_hello.ext:
                extension_types.append(hex(ext.type))
                if isinstance(ext, TLS_Ext_SupportedGroups):
                    supported_groups = [hex(g) for g in getattr(ext, 'groups', [])]
                elif isinstance(ext, TLS_Ext_SignatureAlgorithms):
                    signature_algs = [hex(a) for a in getattr(ext, 'sig_algs', [])]
        
        collected_features = {
            "tls_version": tls_version,
            "cipher_suites": cipher_suites,
            "extension_types": extension_types,
            "supported_groups": supported_groups,
            "signature_algorithms": signature_algs
        }

def sniff_one_packet():
    global collected_features
    collected_features = None
    
    def stop_sniff(pkt):
        return collected_features is not None

    sniff(iface="lo", filter="tcp dst port 4443", prn=parse_packet, stop_filter=stop_sniff, timeout=5)

def run_client(name):
    url = "https://localhost:4443"
    try:
        if name == "curl":
            subprocess.run(["curl", "-k", "-s", url], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        elif name == "wget":
            subprocess.run(["wget", "--no-check-certificate", "-q", "-O", "/dev/null", url])
        elif name == "requests":
            script = f"import requests; requests.get('{url}', verify=False)"
            subprocess.run([sys.executable, "-W", "ignore", "-c", script], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        elif name == "urllib":
            script = f"import urllib.request, ssl; ctx=ssl.create_default_context(); ctx.check_hostname=False; ctx.verify_mode=ssl.CERT_NONE; urllib.request.urlopen('{url}', context=ctx)"
            subprocess.run([sys.executable, "-c", script], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        elif name == "node":
            script = f"process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0'; https = require('https'); https.get('{url}')"
            subprocess.run(["node", "-e", script], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        elif name == "chromium":
            script = f"from playwright.sync_api import sync_playwright\nwith sync_playwright() as p:\n browser = p.chromium.launch()\n page = browser.new_page(ignore_https_errors=True)\n page.goto('{url}')\n browser.close()"
            subprocess.run(["sudo", "-u", os.getenv("SUDO_USER", "mohit"), sys.executable, "-c", script], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        elif name == "firefox":
            script = f"from playwright.sync_api import sync_playwright\nwith sync_playwright() as p:\n browser = p.firefox.launch()\n page = browser.new_page(ignore_https_errors=True)\n page.goto('{url}')\n browser.close()"
            subprocess.run(["sudo", "-u", os.getenv("SUDO_USER", "mohit"), sys.executable, "-c", script], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        elif name == "webkit":
            script = f"from playwright.sync_api import sync_playwright\nwith sync_playwright() as p:\n browser = p.webkit.launch()\n page = browser.new_page(ignore_https_errors=True)\n page.goto('{url}')\n browser.close()"
            subprocess.run(["sudo", "-u", os.getenv("SUDO_USER", "mohit"), sys.executable, "-c", script], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except Exception as e:
        print(f"Error running {name}: {e}")

def main():
    if os.geteuid() != 0:
        print("Please run this script with sudo (required for scapy sniffing)")
        sys.exit(1)

    print("[*] Launching Dummy HTTPS Server on port 4443...")
    script_dir = os.path.dirname(os.path.abspath(__file__))
    server_path = os.path.join(script_dir, "server.py")
    server_proc = subprocess.Popen([sys.executable, server_path], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(2)

    clients = ["curl", "wget", "requests", "urllib", "node", "chromium", "firefox", "webkit"]
    iterations = 200
    client_id_map = {client: i for i, client in enumerate(clients)}
    
    raw_dataset = []
    if os.path.exists("dataset.json"):
        try:
            with open("dataset.json", "r") as f:
                raw_dataset = json.load(f)
            print(f"[*] Resuming from previous dataset.json ({len(raw_dataset)} existing rows found!)")
        except Exception:
            pass

    print(f"[*] Starting collection loop for 8 clients ({iterations} iterations each)")
    # print("[*] Note: Firefox/Webkit Playwright clients may fail and fall back gracefully if not installed.")

    for client in clients:
        existing_count = sum(1 for row in raw_dataset if row.get("client_name") == client)
        if existing_count >= iterations:
            print(f"  -> Skipping '{client}', already captured {existing_count}/{iterations} packets.")
            continue
            
        print(f"  -> Collecting data for '{client}'...", end="", flush=True)
        success_count = 0
        for _ in range(iterations):
            t = threading.Thread(target=sniff_one_packet)
            t.start()
            
            time.sleep(0.3) 
            run_client(client)
            t.join()
            
            if collected_features:
                copy_feats = collected_features.copy()
                copy_feats['client_name'] = client
                copy_feats['client_id'] = client_id_map[client]
                raw_dataset.append(copy_feats)
                success_count += 1
                
            time.sleep(0.1)
        print(f" (Captured {success_count}/{iterations} packets)")

    server_proc.terminate()

    with open("dataset.json", "w") as f:
        json.dump(raw_dataset, f, indent=2)

    print("[*] Formatting one-hot encoded CSV (dataset.csv)...")
    all_ciphers = sorted(list(set(c for row in raw_dataset for c in row["cipher_suites"])))
    all_ext_types = sorted(list(set(e for row in raw_dataset for e in row.get("extension_types", []))))
    all_groups = sorted(list(set(g for row in raw_dataset for g in row.get("supported_groups", []))))
    all_algs = sorted(list(set(a for row in raw_dataset for a in row.get("signature_algorithms", []))))
    
    with open("../feature_map.json", "w") as f:
        json.dump({
            "client_map": client_id_map,
            "columns": ["tls_version"] + all_ciphers + all_ext_types + all_groups + all_algs
        }, f, indent=2)

    with open("dataset.csv", "w", newline="") as f:
        writer = csv.writer(f)
        for row in raw_dataset:
            tlsv = int(row["tls_version"], 16) if row.get("tls_version") else 0
            csv_row = [row['client_id'], tlsv]
            
            for c in all_ciphers: csv_row.append(1 if c in row["cipher_suites"] else 0)
            for e in all_ext_types: csv_row.append(1 if e in row.get("extension_types", []) else 0)
            for g in all_groups: csv_row.append(1 if g in row.get("supported_groups", []) else 0)
            for a in all_algs: csv_row.append(1 if a in row.get("signature_algorithms", []) else 0)
            writer.writerow(csv_row)
            
    print(f"[*] Complete! Generated mathematically balanced dataset -> 'dataset.csv' [{len(raw_dataset)} rows]")

if __name__ == "__main__":
    main()
