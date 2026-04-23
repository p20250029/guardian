import ssl
import http.server

class SimpleHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"OK\n")
    def log_message(self, format, *args):
        pass

if __name__ == '__main__':
    server_address = ('localhost', 4443)
    httpd = http.server.HTTPServer(server_address, SimpleHandler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    try:
        context.load_cert_chain(certfile="cert.pem", keyfile="key.pem")
    except FileNotFoundError:
        import subprocess
        print("[*] Generating certificates...")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-keyout", "key.pem", "-out", "cert.pem", "-sha256", "-days", "365", "-nodes", "-subj", "/C=US/ST=State/L=City/O=Guardian/CN=localhost"])
        context.load_cert_chain(certfile="cert.pem", keyfile="key.pem")
    
    httpd.socket = context.wrap_socket(httpd.socket, server_side=True)
    print("Starting dummy HTTPS server on port 4443...")
    httpd.serve_forever()
