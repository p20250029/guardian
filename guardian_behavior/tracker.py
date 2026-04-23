from logger import log_behavior, get_behavior_count, clear_blocks, get_active_blocks

class BehaviorTracker:
    def __init__(self, request_limit=10, time_window=10):
        print("[*] Loading Stage 2: Behavioral Analysis Engine (Persistent)...")
        self.request_limit = request_limit
        self.time_window = time_window

    def track_request(self, ip_address, path):
        """Called immediately when request arrives. Returns (is_spam, reason)"""
        # Record new request in DB
        log_behavior(ip_address, is_error=False)
        
        # Check standard volumetric limit in DB (Agressive for demo)
        count = get_behavior_count(ip_address, self.time_window, is_error=False)
        if count > 6:
            return True, f"Volumetric abuse detected (>6 reqs per {self.time_window}s)"
            
        # Check specific suspicious endpoints (Service Enum) - still fast lookup
        suspicious_paths = ['/admin', '/.env', '/wp-login.php', '/phpmyadmin']
        if any(sp in path for sp in suspicious_paths):
            return True, f"Suspicious service enumeration detected ({path})"

        return False, "Behavior normal"

    def record_404(self, ip_address):
        """Called by proxy if the requested resource was not found"""
        log_behavior(ip_address, is_error=True)
        count = get_behavior_count(ip_address, self.time_window, is_error=True)
        
        if count >= 3:
            return True, "DirBusting / Aggressive Path Scanning detected (>=3 404s)"
            
        return False, "Clear"

    def get_active_blocks(self):
        """Returns a list of IPs currently flagged for behavioral abuse (from persistent storage)"""
        return get_active_blocks()

    def clear_all(self):
        clear_blocks()
