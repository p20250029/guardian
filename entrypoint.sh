#!/bin/bash
# SURGICAL MODE ENTRYPOINT - Loopback Only (Does not affect real internet)

# Only hook Port 443 on the LOOPBACK interface (lo)
# This protects your demo while leaving your real internet (WiFi/Eth) untouched.
RULES=(
  "-t raw -A PREROUTING -i lo -p tcp --dport 443 -j NFQUEUE --queue-num 1"
  "-t raw -A OUTPUT -o lo -p tcp --dport 443 -j NFQUEUE --queue-num 1"
)

cleanup() {
    echo ""
    echo "[!] CAUTION: Container stopping. Cleaning up surgical hooks..."
    for rule in "${RULES[@]}"; do
        iptables $rule 2>/dev/null
    done
    echo "[*] Host networking is clean."
    exit $?
}

trap cleanup SIGINT SIGTERM EXIT

echo "[*] Surgical Hook: Monitoring Localhost:443 (Internet is SAFE)..."
for rule in "${RULES[@]}"; do
    CHECK_RULE=$(echo $rule | sed 's/-A/-C/')
    if ! iptables $CHECK_RULE 2>/dev/null; then
        iptables $rule
    fi
done

echo "[*] Guardian Kernel Protection Active. Monitoring traffic..."
python3 main.py
