from .engine import DefenseEngine

# Singleton initialization
_defense_engine = DefenseEngine()

def check_threat_intel(ip_address):
    """
    Immediately rejects known bad IPs before proxy routing begins.
    Returns: (is_known_bad: bool, reason: str)
    """
    return _defense_engine.check_threat_intel(ip_address)

def execute_tarpit(wfile, reason):
    """
    Traps the attacker in a continuous slow-read loop.
    """
    _defense_engine.execute_tarpit(wfile, reason)

def get_intel_report():
    return _defense_engine.get_intel_report()

def clear_dynamic_intel():
    _defense_engine.clear_dynamic()
