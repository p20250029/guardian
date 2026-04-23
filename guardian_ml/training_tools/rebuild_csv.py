import json
import csv
import os

def rebuild():
    print("[*] Rebuilding CSV instantly from existing JSON files...")
    
    # Load the raw dataset
    if not os.path.exists("dataset.json"):
        print("[-] Error: dataset.json not found!")
        return
        
    with open("dataset.json", "r") as f:
        raw_dataset = json.load(f)
        
    # Strongly enforce the structure of the existing feature_map
    with open("../feature_map.json", "r") as f:
        feature_map = json.load(f)
        columns = feature_map["columns"]
        
    # We ignore the first column because it is 'tls_version' which is handled specially
    feature_cols = columns[1:] 

    with open("dataset.csv", "w", newline="") as f:
        writer = csv.writer(f)
        for row in raw_dataset:
            tlsv = int(row.get("tls_version", "0"), 16)
            csv_row = [row['client_id'], tlsv]
            
            # Fast lookup sets
            present_features = set(row.get("cipher_suites", []) + 
                                   row.get("extension_types", []) + 
                                   row.get("supported_groups", []) + 
                                   row.get("signature_algorithms", []))
            
            for col in feature_cols:
                csv_row.append(1 if col in present_features else 0)
                
            writer.writerow(csv_row)
            
    print(f"[+] Success! Reconstructed dataset.csv instantly with {len(raw_dataset)} rows matching the exact model architecture!")

if __name__ == "__main__":
    rebuild()
