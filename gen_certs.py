import subprocess

# Note: We import ssl inside the script to avoid dependency crashes when scanning the proxy
try:
    import ssl
except ImportError:
    pass
    
def generate_certs():
    """Generates self-signed TLS certificates for the proxy"""
    subprocess.run([
        "openssl", "req", "-x509", "-newkey", "rsa:2048", 
        "-keyout", "stub_key.pem", "-out", "stub_cert.pem", 
        "-sha256", "-days", "365", "-nodes", 
        "-subj", "/C=US/ST=State/L=City/O=Guardian/CN=localhost"
    ], capture_output=True)
