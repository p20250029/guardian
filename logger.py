import sqlite3
import time
import os

DB_PATH = "guardian_events.db"

def init_db():
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp REAL,
            ip_address TEXT,
            request_id TEXT,
            stage TEXT,
            action TEXT,
            reason TEXT
        )
    ''')
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS active_blocks (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ip_or_fingerprint TEXT UNIQUE,
            type TEXT,
            reason TEXT,
            timestamp REAL,
            expires_at REAL
        )
    ''')
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS session_state (
            key TEXT PRIMARY KEY,
            value TEXT
        )
    ''')
    cursor.execute('CREATE TABLE IF NOT EXISTS behavior_history (ip TEXT, timestamp REAL)')
    cursor.execute('CREATE TABLE IF NOT EXISTS error_history (ip TEXT, timestamp REAL)')
    
    # Initialize Demo Mode to ON by default
    cursor.execute("INSERT OR IGNORE INTO session_state (key, value) VALUES ('force_translate', '1')")
    # Initialize Spoof IP (Red Team IP)
    cursor.execute("INSERT OR IGNORE INTO session_state (key, value) VALUES ('current_spoof_ip', '10.0.0.99')")
    
    conn.commit()
    conn.close()

def trigger_sync(conn):
    """Signals main.py to refresh its in-memory block cache."""
    conn.execute("INSERT OR REPLACE INTO session_state (key, value) VALUES ('sync_trigger', ?)", (str(time.time()),))

def add_block(value, reason, block_type="IP", duration=30):
    """Adds or UPDATES a block for an IP. Prevents stacking multiple bans."""
    try:
        conn = sqlite3.connect(DB_PATH, timeout=5)
        cursor = conn.cursor()
        expires_at = time.time() + duration
        
        # Upsert logic to prevent duplicate overlapping records
        cursor.execute("SELECT id FROM active_blocks WHERE ip_or_fingerprint=?", (value,))
        existing = cursor.fetchone()
        
        if existing:
            cursor.execute("UPDATE active_blocks SET reason=?, expires_at=? WHERE id=?", (reason, expires_at, existing[0]))
        else:
            cursor.execute("INSERT INTO active_blocks (ip_or_fingerprint, type, reason, timestamp, expires_at) VALUES (?, ?, ?, ?, ?)", 
                           (value, block_type, reason, time.time(), expires_at))
        
        trigger_sync(conn)
        conn.commit()
        conn.close()
    except Exception as e:
        print(f"[-] DB Error (add_block): {e}")

def get_active_blocks():
    """Returns only blocks that are still valid, and PURGES expired ones."""
    blocks = []
    try:
        conn = sqlite3.connect(DB_PATH, timeout=5)
        cursor = conn.cursor()
        now = time.time()
        
        # 1. Purge truly expired blocks so they don't haunt the cache
        cursor.execute("DELETE FROM active_blocks WHERE expires_at IS NOT NULL AND expires_at < ?", (now,))
        conn.commit()
        
        # 2. Retrieve remaining active blocks
        cursor.execute("SELECT ip_or_fingerprint, type, reason, timestamp, expires_at FROM active_blocks ORDER BY timestamp DESC")
        for r in cursor.fetchall():
            blocks.append({
                "value": r[0],
                "type": r[1],
                "reason": r[2],
                "timestamp": int(r[3]),
                "expires_at": r[4],
                "expires_in_s": max(0, int(r[4] - now)) if r[4] else None
            })
        conn.close()
    except Exception as e:
        print(f"[-] DB Error (get_active_blocks): {e}")
    return blocks

def log_behavior(ip, is_error=False):
    table = "error_history" if is_error else "behavior_history"
    try:
        conn = sqlite3.connect(DB_PATH, timeout=5.0)
        conn.cursor().execute(f"INSERT INTO {table} (ip, timestamp) VALUES (?, ?)", (ip, time.time()))
        conn.commit()
        conn.close()
    except:
        pass

def get_behavior_count(ip, window, is_error=False):
    table = "error_history" if is_error else "behavior_history"
    try:
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        cursor.execute(f"SELECT COUNT(*) FROM {table} WHERE ip=? AND timestamp > ?", (ip, time.time() - window))
        count = cursor.fetchone()[0]
        conn.close()
        return count
    except:
        return 0

def remove_block(value):
    try:
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        cursor.execute("DELETE FROM active_blocks WHERE ip_or_fingerprint=?", (value,))
        cursor.execute("DELETE FROM behavior_history WHERE ip=?", (value,))
        cursor.execute("DELETE FROM error_history WHERE ip=?", (value,))
        trigger_sync(cursor)
        # Grant grace period
        cursor.execute("INSERT OR REPLACE INTO session_state (key, value) VALUES ('grace_ip', ?)", (value,))
        conn.commit()
        conn.close()
    except:
        pass

def clear_blocks():
    """Clears all blocks and behavioral history (keeps event log)."""
    try:
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        cursor.execute("DELETE FROM active_blocks")
        cursor.execute("DELETE FROM behavior_history")
        cursor.execute("DELETE FROM error_history")
        trigger_sync(cursor)
        conn.commit()
        conn.close()
    except:
        pass

def purge_all():
    """Full factory reset: clears ALL data including event logs."""
    try:
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        cursor.execute("DELETE FROM active_blocks")
        cursor.execute("DELETE FROM behavior_history")
        cursor.execute("DELETE FROM error_history")
        cursor.execute("DELETE FROM events")
        trigger_sync(cursor)
        conn.commit()
        conn.close()
    except:
        pass

def set_spoof_ip(ip):
    try:
        conn = sqlite3.connect(DB_PATH)
        conn.cursor().execute("INSERT OR REPLACE INTO session_state (key, value) VALUES ('current_spoof_ip', ?)", (ip,))
        conn.commit()
        conn.close()
    except:
        pass

def get_translated_ip(ip):
    try:
        conn = sqlite3.connect(DB_PATH, timeout=1)
        cursor = conn.cursor()
        # Force Demo Mode check
        cursor.execute("SELECT value FROM session_state WHERE key='force_translate'")
        force = cursor.fetchone()
        if not force or force[0] != '1':
            if ip != "127.0.0.1":
                conn.close()
                return ip
        cursor.execute("SELECT value FROM session_state WHERE key='current_spoof_ip'")
        res = cursor.fetchone()
        conn.close()
        return res[0] if res else ip
    except:
        return ip

def log_event(ip_address, stage, action, reason, request_id=None):
    translated_ip = get_translated_ip(ip_address)
    if action in ('DROP', 'TARPIT', 'BLOCK'):
        try:
            conn = sqlite3.connect(DB_PATH, timeout=1)
            res = conn.execute(
                "SELECT 1 FROM events WHERE ip_address=? AND action=? AND stage=? AND timestamp > ? LIMIT 1",
                (translated_ip, action, stage, time.time() - 5)
            ).fetchone()
            conn.close()
            if res: return
        except: pass
    try:
        conn = sqlite3.connect(DB_PATH, timeout=5.0)
        conn.cursor().execute(
            "INSERT INTO events (timestamp, ip_address, request_id, stage, action, reason) VALUES (?, ?, ?, ?, ?, ?)",
            (time.time(), translated_ip, request_id, stage, action, reason)
        )
        conn.commit()
        conn.close()
    except Exception as e:
        print(f"[-] Log Error: {e}")

init_db()
