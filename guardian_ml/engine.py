import json
import joblib
import logging
import warnings
warnings.filterwarnings("ignore", category=UserWarning, module="sklearn")

logging.getLogger("scapy.runtime").setLevel(logging.ERROR)
from scapy.all import IP, TCP

class MLEngine:
    def __init__(self, model_path="dt_model.pkl", map_path="feature_map.json"):
        print("[*] Loading ML Engine...")
        self.clf = joblib.load(model_path)
        with open(map_path, 'r') as f:
            mapping = json.load(f)
            self.client_map = {int(v): k for k, v in mapping['client_map'].items()}
            self.feature_columns = mapping['columns']

        # List of tools we classify as malicious bots/scripts (not browsers)
        self.malicious_tools = ["curl", "wget", "requests", "urllib", "node", "python", "axios", "go"]

    def extract_features_raw(self, tcp_payload: bytes):
        """
        Parses TLS ClientHello directly from raw TCP payload bytes.
        This is the same technique used by the real JA3 fingerprinting library.
        Returns a feature dict, or None if this isn't a valid TLS ClientHello.
        """
        try:
            if len(tcp_payload) < 43:
                return None
            # TLS Record Layer: byte 0 must be 0x16 (Handshake)
            if tcp_payload[0] != 0x16:
                return None
            # Handshake type: byte 5 must be 0x01 (ClientHello)
            if tcp_payload[5] != 0x01:
                return None

            # Client-advertised TLS version is at bytes 9-10 (inside ClientHello body)
            pos = 9
            client_version = hex((tcp_payload[pos] << 8) | tcp_payload[pos + 1])
            pos += 2  # Skip version
            pos += 32  # Skip 32-byte Random

            # Session ID
            session_len = tcp_payload[pos]
            pos += 1 + session_len

            # Cipher Suites
            cs_len = (tcp_payload[pos] << 8) | tcp_payload[pos + 1]
            pos += 2
            cipher_suites = []
            for i in range(0, cs_len, 2):
                cs = (tcp_payload[pos + i] << 8) | tcp_payload[pos + i + 1]
                cipher_suites.append(hex(cs))
            pos += cs_len

            # Compression Methods
            comp_len = tcp_payload[pos]
            pos += 1 + comp_len

            # Extensions
            extension_types, supported_groups, signature_algs = [], [], []
            if pos + 2 <= len(tcp_payload):
                ext_total = (tcp_payload[pos] << 8) | tcp_payload[pos + 1]
                pos += 2
                end = pos + ext_total
                while pos + 4 <= end and end <= len(tcp_payload):
                    ext_type = (tcp_payload[pos] << 8) | tcp_payload[pos + 1]
                    ext_len  = (tcp_payload[pos + 2] << 8) | tcp_payload[pos + 3]
                    pos += 4
                    extension_types.append(hex(ext_type))
                    # Supported Groups (0x000a)
                    if ext_type == 0x000a and pos + 2 <= len(tcp_payload):
                        g_len = (tcp_payload[pos] << 8) | tcp_payload[pos + 1]
                        for gi in range(0, g_len, 2):
                            if pos + 2 + gi + 1 < len(tcp_payload):
                                g = (tcp_payload[pos + 2 + gi] << 8) | tcp_payload[pos + 2 + gi + 1]
                                supported_groups.append(hex(g))
                    # Signature Algorithms (0x000d)
                    elif ext_type == 0x000d and pos + 2 <= len(tcp_payload):
                        a_len = (tcp_payload[pos] << 8) | tcp_payload[pos + 1]
                        for ai in range(0, a_len, 2):
                            if pos + 2 + ai + 1 < len(tcp_payload):
                                a = (tcp_payload[pos + 2 + ai] << 8) | tcp_payload[pos + 2 + ai + 1]
                                signature_algs.append(hex(a))
                    pos += ext_len

            return {
                "tls_version": client_version,
                "cipher_suites": cipher_suites,
                "extension_types": extension_types,
                "supported_groups": supported_groups,
                "signature_algorithms": signature_algs
            }
        except IndexError as e:
            print(f"[!] ML Parse IndexError at byte ~pos: {e} | payload_len={len(tcp_payload)} first8={tcp_payload[:8].hex()}")
            return None
        except Exception as e:
            print(f"[!] ML Parse Exception: {e} | first8={tcp_payload[:8].hex()}")
            return None

    def vectorize(self, features):
        """Converts raw TLS features into the one-hot encoded vector expected by the ML Model."""
        vector = []
        for col in self.feature_columns:
            if col == "tls_version":
                vector.append(int(features.get("tls_version", "0"), 16))
            elif col in features["cipher_suites"]:
                vector.append(1)
            elif col in features["extension_types"]:
                vector.append(1)
            elif col in features["supported_groups"]:
                vector.append(1)
            elif col in features["signature_algorithms"]:
                vector.append(1)
            else:
                vector.append(0)
        return [vector]

    def is_malicious(self, packet):
        """Takes a raw netfilter packet, returns (is_malicious: bool, reason: str)"""
        pkt_scapy = IP(packet.get_payload())

        features = None
        if pkt_scapy.haslayer(TCP):
            tcp = pkt_scapy[TCP]
            # .load is the raw bytes attribute Scapy sets for unrecognised payloads.
            # bytes(.payload) returns b'' for NoPayload (SYN/ACK). Use .load first.
            tcp_payload = getattr(tcp, 'load', b'') or b''
            if tcp_payload:
                first_bytes = tcp_payload[:8].hex()
                print(f"[*] ML TCP Data: {first_bytes} (len={len(tcp_payload)})")
                features = self.extract_features_raw(tcp_payload)

        if not features:
            return False, "Not a TLS ClientHello"


        vector = self.vectorize(features)
        prediction = self.clf.predict(vector)[0]
        
        # Robust label decoding
        # The model might return a string name or a numeric index depending on how it was saved
        if isinstance(prediction, (int, float)):
            client_tool = self.client_map.get(int(prediction), f"unknown_{prediction}")
        else:
            client_tool = str(prediction)

        # Handle numeric string edge case
        if client_tool.isdigit():
            client_tool = self.client_map.get(int(client_tool), f"unknown_{client_tool}")

        print(f"[*] ML LOGIC: Identified client as -> {client_tool} (raw: {prediction})")

        # Extract some XAI metadata for the forensic log
        tls_ver = features.get('tls_version', 'Unknown')
        c_count = len(features.get('cipher_suites', []))
        forensic_info = f" [TLS:{tls_ver}, Ciphers:{c_count}]"

        # Decision Logic: If not a known browser, and in blocklist, drop it!
        is_malicious = False
        for target in self.malicious_tools:
            if target.lower() in client_tool.lower():
                is_malicious = True
                break
        
        if is_malicious:
            return True, f"Edge Drop (Stage 1 ML): Malicious tool detected ({client_tool}){forensic_info}"
        
        return False, f"Edge Pass: Identified as legitimate client ({client_tool}){forensic_info}"
