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
    try:
        cursor.execute("ALTER TABLE events ADD COLUMN request_id TEXT")
    except: pass # Column already exists
    
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS active_blocks (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ip_or_fingerprint TEXT UNIQUE,
            type TEXT, -- 'IP' or 'Fingerprint'
            reason TEXT,
            timestamp REAL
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
    conn.commit()
    conn.close()

def add_block(value, block_type, reason):
    try:
        conn = sqlite3.connect(DB_PATH, timeout=5.0)
        cursor = conn.cursor()
        cursor.execute("INSERT OR REPLACE INTO active_blocks (ip_or_fingerprint, type, reason, timestamp) VALUES (?, ?, ?, ?)", 
                       (value, block_type, reason, time.time()))
        conn.commit()
        conn.close()
    except Exception as e:
        print(f"[-] Block logging error: {e}")

def get_active_blocks():
    try:
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        cursor.execute("SELECT ip_or_fingerprint, type, reason FROM active_blocks")
        res = cursor.fetchall()
        conn.close()
        return [{"value": r[0], "type": r[1], "reason": r[2]} for r in res]
    except:
        return []

def log_behavior(ip, is_error=False):
    table = "error_history" if is_error else "behavior_history"
    try:
        conn = sqlite3.connect(DB_PATH, timeout=5.0)
        conn.cursor().execute(f"INSERT INTO {table} (ip, timestamp) VALUES (?, ?)", (ip, time.time()))
        conn.commit()
        conn.close()
    except: pass

def get_behavior_count(ip, window, is_error=False):
    table = "error_history" if is_error else "behavior_history"
    try:
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        cursor.execute(f"SELECT COUNT(*) FROM {table} WHERE ip=? AND timestamp > ?", (ip, time.time() - window))
        count = cursor.fetchone()[0]
        conn.close()
        return count
    except: return 0

def clear_blocks():
    try:
        conn = sqlite3.connect(DB_PATH)
        conn.cursor().execute("DELETE FROM active_blocks")
        conn.cursor().execute("DELETE FROM behavior_history")
        conn.cursor().execute("DELETE FROM error_history")
        conn.commit()
        conn.close()
    except:
        pass

def remove_block(value):
    try:
        conn = sqlite3.connect(DB_PATH)
        # 1. Clear the block
        conn.cursor().execute("DELETE FROM active_blocks WHERE ip_or_fingerprint=?", (value,))
        # 2. Signal the kernel for an instant cache refresh
        conn.cursor().execute("INSERT OR REPLACE INTO session_state (key, value) VALUES ('sync_trigger', ?)", (time.time(),))
        # 3. Grant a 30-second 'Grace Period' so the user can show the site working
        conn.cursor().execute("INSERT OR REPLACE INTO session_state (key, value) VALUES ('grace_ip', ?)", (value,))
        conn.commit()
        conn.close()
    except: pass

def set_spoof_ip(ip):
    try:
        conn = sqlite3.connect(DB_PATH, timeout=5.0)
        conn.cursor().execute("INSERT OR REPLACE INTO session_state (key, value) VALUES ('current_spoof_ip', ?)", (ip,))
        conn.commit()
        conn.close()
    except: pass

def get_translated_ip(ip):
    if ip != "127.0.0.1":
        return ip
    try:
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        cursor.execute("SELECT value FROM session_state WHERE key='current_spoof_ip'")
        res = cursor.fetchone()
        conn.close()
        return res[0] if res else ip
    except: return ip

def log_event(ip_address, stage, action, reason, request_id=None):
    """
    Thread-safe synchronous write to SQLite with deduplication
    """
    translated_ip = get_translated_ip(ip_address)
    
    # DEDUPLICATION: Don't flood the dashboard with identical DROP/TARPIT events
    if action in ('DROP', 'TARPIT', 'BLOCK'):
        try:
            conn = sqlite3.connect(DB_PATH)
            # If we already logged this IP/Action in the last 5 seconds, skip
            res = conn.execute("SELECT 1 FROM events WHERE ip_address=? AND action=? AND timestamp > ? LIMIT 1", 
                               (translated_ip, action, time.time() - 5)).fetchone()
            conn.close()
            if res: return
        except: pass

    try:
        conn = sqlite3.connect(DB_PATH, timeout=5.0)
        cursor = conn.cursor()
        cursor.execute(
            "INSERT INTO events (timestamp, ip_address, request_id, stage, action, reason) VALUES (?, ?, ?, ?, ?, ?)",
            (time.time(), translated_ip, request_id, stage, action, reason)
        )
        conn.commit()
        conn.close()
    except Exception as e:
        print(f"[-] Database logging error: {e}")

# Initialize on import
init_db()
