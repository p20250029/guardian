from .engine import WafEngine

# Singleton initialization
_waf_engine = WafEngine()

def inspect_request(path, headers, body=None):
    """
    Inspects the decrypted HTTP payload.
    Returns: (is_malicious: bool, reason: str)
    """
    return _waf_engine.inspect_request(path, headers, body)
