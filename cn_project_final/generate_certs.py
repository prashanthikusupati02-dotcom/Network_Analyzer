"""
generate_certs.py — One-time SSL certificate generator
Run this once on the server machine before starting server.py
"""
import subprocess, sys, os

def generate():
    print("Generating self-signed SSL certificate (valid 365 days)...")
    cmd = [
        "openssl", "req", "-x509", "-newkey", "rsa:2048",
        "-keyout", "server.key", "-out", "server.crt",
        "-days", "365", "-nodes",
        "-subj", "/CN=10.240.28.220/O=NetworkAnalyzer/C=IN"
    ]
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode == 0:
        print("✓ server.crt and server.key created")
        print("\nCopy server.crt to each client machine (same directory as client.py)")
        print("Keep server.key SECRET — never share it")
    else:
        print("✗ openssl not found. Install with: sudo apt install openssl")
        print(r.stderr)
        sys.exit(1)

if __name__ == "__main__":
    if os.path.exists("server.crt"):
        ans = input("server.crt already exists. Overwrite? [y/N]: ")
        if ans.lower() != "y":
            print("Skipped.")
            sys.exit(0)
    generate()
