#!/bin/bash
# GUARDIAN ENTRYPOINT - Loopback-Only, Safe Cleanup

PORT=8000
QUEUE_NUM=1

add_rule()   { iptables -t raw -A PREROUTING -i lo -p tcp --dport $PORT -j NFQUEUE --queue-num $QUEUE_NUM 2>/dev/null || true; }
del_rule()   { iptables -t raw -D PREROUTING -i lo -p tcp --dport $PORT -j NFQUEUE --queue-num $QUEUE_NUM 2>/dev/null || true; }
check_rule() { iptables -t raw -C PREROUTING -i lo -p tcp --dport $PORT -j NFQUEUE --queue-num $QUEUE_NUM 2>/dev/null; }

cleanup() {
    echo ""
    echo "[*] SHUTDOWN: Removing iptables hook..."
    del_rule
    echo "[*] Host networking RESTORED."
}

trap cleanup SIGINT SIGTERM EXIT

# Remove any stale rule from a previous run first, then add fresh
del_rule
add_rule

echo "[*] Guardian hook active: localhost:${PORT} -> NFQueue #${QUEUE_NUM}"
echo "[*] Internet traffic is UNAFFECTED."

python3 main.py
