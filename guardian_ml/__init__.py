import os
from .engine import MLEngine

# Abstract away the paths so main.py doesn't need to know about them
_BASE_DIR = os.path.dirname(os.path.abspath(__file__))
_MODEL_PATH = os.path.join(_BASE_DIR, "dt_model.pkl")
_MAP_PATH = os.path.join(_BASE_DIR, "feature_map.json")

# Instantiate a global engine instance internally for performance
_ml_engine = MLEngine(model_path=_MODEL_PATH, map_path=_MAP_PATH)

def check_malicious(scapy_packet):
    """
    Function callback that analyzes a packet.
    Returns: (is_malicious: bool, reason: str)
    """
    return _ml_engine.is_malicious(scapy_packet)
