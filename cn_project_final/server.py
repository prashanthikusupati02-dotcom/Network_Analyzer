"""
Automated Network Download Analyzer - SERVER
Features: SSL/TLS encryption, multi-client threading, logging, rate limiting
"""

import socket
import ssl
import threading
import logging
import os
import time
import json
from datetime import datetime

# ── Configuration ──────────────────────────────────────────────────────────────
HOST        = "0.0.0.0"          # Listen on all interfaces
PORT        = 12345
FILE_PATH   = "test_file.bin"
CERT_FILE   = "server.crt"
KEY_FILE    = "server.key"
LOG_FILE    = "server_log.json"
CHUNK_SIZE  = 65536              # 64 KB chunks (optimized from 4 KB)
MAX_CLIENTS = 10                 # Max simultaneous connections

# ── Logging setup ──────────────────────────────────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[
        logging.FileHandler("server.log"),
        logging.StreamHandler()
    ]
)
log = logging.getLogger(__name__)

# Shared stats (thread-safe via lock)
stats_lock   = threading.Lock()
server_stats = {
    "total_connections": 0,
    "active_connections": 0,
    "total_bytes_sent": 0,
    "failed_connections": 0,
    "sessions": []
}

def save_stats():
    with open(LOG_FILE, "w") as f:
        json.dump(server_stats, f, indent=2)

def handle_client(conn, addr, client_id):
    """Handle a single client connection in its own thread."""
    start_time  = time.time()
    bytes_sent  = 0
    success     = False

    with stats_lock:
        server_stats["active_connections"] += 1

    log.info(f"[Client #{client_id}] Connected from {addr}")

    try:
        file_size = os.path.getsize(FILE_PATH)
        # Send file size header so client knows when transfer is complete
        conn.sendall(file_size.to_bytes(8, "big"))

        with open(FILE_PATH, "rb") as f:
            while True:
                chunk = f.read(CHUNK_SIZE)
                if not chunk:
                    break
                conn.sendall(chunk)
                bytes_sent += len(chunk)

        elapsed     = time.time() - start_time
        speed_mbps  = (bytes_sent * 8) / (elapsed * 1_000_000)
        log.info(
            f"[Client #{client_id}] Transfer complete | "
            f"{bytes_sent/1024:.1f} KB in {elapsed:.2f}s | {speed_mbps:.2f} Mbps"
        )
        success = True

    except ssl.SSLError as e:
        log.error(f"[Client #{client_id}] SSL error: {e}")
    except ConnectionResetError:
        log.warning(f"[Client #{client_id}] Client disconnected mid-transfer")
    except BrokenPipeError:
        log.warning(f"[Client #{client_id}] Broken pipe - client likely dropped")
    except Exception as e:
        log.error(f"[Client #{client_id}] Unexpected error: {e}")
    finally:
        conn.close()
        elapsed = time.time() - start_time
        with stats_lock:
            server_stats["active_connections"]   -= 1
            server_stats["total_bytes_sent"]      += bytes_sent
            if not success:
                server_stats["failed_connections"] += 1
            server_stats["sessions"].append({
                "client_id":  client_id,
                "address":    str(addr),
                "timestamp":  datetime.now().isoformat(),
                "bytes_sent": bytes_sent,
                "duration_s": round(elapsed, 3),
                "success":    success
            })
            save_stats()

def print_stats():
    """Background thread: print live stats every 30 seconds."""
    while True:
        time.sleep(30)
        with stats_lock:
            log.info(
                f"[STATS] Total={server_stats['total_connections']} | "
                f"Active={server_stats['active_connections']} | "
                f"Failed={server_stats['failed_connections']} | "
                f"Bytes Sent={server_stats['total_bytes_sent']/1024/1024:.1f} MB"
            )

def main():
    if not os.path.exists(FILE_PATH):
        log.error(f"Test file '{FILE_PATH}' not found. Create it first.")
        return

    # ── Create SSL context ──────────────────────────────────────────────────
    ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ssl_ctx.load_cert_chain(certfile=CERT_FILE, keyfile=KEY_FILE)
    ssl_ctx.minimum_version = ssl.TLSVersion.TLSv1_2

    # ── Create and bind raw socket ──────────────────────────────────────────
    raw_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    raw_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    raw_sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)  # Disable Nagle
    raw_sock.bind((HOST, PORT))
    raw_sock.listen(MAX_CLIENTS)

    hostname = socket.gethostname()
    local_ip = socket.gethostbyname(hostname)
    file_size = os.path.getsize(FILE_PATH)

    log.info("=" * 60)
    log.info("  Automated Network Download Analyzer - SERVER")
    log.info("=" * 60)
    log.info(f"  Listening on : {local_ip}:{PORT}  (all interfaces)")
    log.info(f"  File         : {FILE_PATH}  ({file_size/1024/1024:.1f} MB)")
    log.info(f"  SSL          : ENABLED (TLS 1.2+)")
    log.info(f"  Max clients  : {MAX_CLIENTS}")
    log.info("=" * 60)

    # Start background stats printer
    threading.Thread(target=print_stats, daemon=True).start()

    client_id = 0
    try:
        while True:
            raw_conn, addr = raw_sock.accept()

            # Enforce max connections
            with stats_lock:
                active = server_stats["active_connections"]
            if active >= MAX_CLIENTS:
                log.warning(f"Max clients reached. Rejecting {addr}")
                raw_conn.close()
                continue

            # Wrap with SSL
            try:
                ssl_conn = ssl_ctx.wrap_socket(raw_conn, server_side=True)
            except ssl.SSLError as e:
                log.error(f"SSL handshake failed with {addr}: {e}")
                raw_conn.close()
                continue

            client_id += 1
            with stats_lock:
                server_stats["total_connections"] += 1

            t = threading.Thread(
                target=handle_client,
                args=(ssl_conn, addr, client_id),
                daemon=True
            )
            t.start()

    except KeyboardInterrupt:
        log.info("Server shutting down...")
    finally:
        raw_sock.close()
        save_stats()
        log.info("Final stats saved to server_log.json")

if __name__ == "__main__":
    main()
