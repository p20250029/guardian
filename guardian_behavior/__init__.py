from .tracker import BehaviorTracker

# Stateful singleton initialization
_tracker = BehaviorTracker()

def track_request(ip_address, path):
    """
    Called immediately when request arrives.
    Returns: (is_spam: bool, reason: str)
    """
    return _tracker.track_request(ip_address, path)

def record_404(ip_address):
    """
    Called by proxy if the requested resource was not found.
    Returns: (is_banned: bool, reason: str)
    """
    return _tracker.record_404(ip_address)

def get_behavioral_blocks():
    return _tracker.get_active_blocks()

def clear_behavioral_blocks():
    _tracker.clear_all()
