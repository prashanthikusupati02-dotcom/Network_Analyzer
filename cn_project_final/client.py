"""
Automated Network Download Analyzer - CLIENT
Features: SSL/TLS, scheduled hourly downloads, retry logic,
          throughput logging, statistical analysis, congestion detection
"""

import socket
import ssl
import time
import os
import json
import statistics
import logging
import argparse
from datetime import datetime, timedelta

# ── Configuration ──────────────────────────────────────────────────────────────
PORT            = 12345
CERT_FILE       = "server.crt"           # Server's self-signed cert for verification
SAVE_PATH       = "received_file.bin"
LOG_FILE        = "download_log.json"
CHUNK_SIZE      = 65536                  # 64 KB chunks
MAX_RETRIES     = 3
RETRY_DELAY_S   = 5
INTERVAL_S      = 3600                   # 1 hour between downloads
TOTAL_RUNS      = 24                     # 24-hour monitoring window
CONGESTION_THRESHOLD = 0.7              # Flag hour if speed < 70% of median

# ── Logging setup ──────────────────────────────────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[
        logging.FileHandler("client.log"),
        logging.StreamHandler()
    ]
)
log = logging.getLogger(__name__)


def make_ssl_context():
    """Create SSL context; uses server cert for verification (or skips if absent)."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    if os.path.exists(CERT_FILE):
        ctx.load_verify_locations(CERT_FILE)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        log.info("SSL: certificate verification ENABLED")
    else:
        ctx.check_hostname = False
        ctx.verify_mode    = ssl.CERT_NONE
        log.warning("SSL: server.crt not found — skipping certificate verification")
    return ctx


def download_once(server_ip: str, ssl_ctx, run_id: int) -> dict:
    """
    Attempt a single file download.
    Returns a result dict with timing, speed, success, error fields.
    """
    result = {
        "run_id":     run_id,
        "timestamp":  datetime.now().isoformat(),
        "server_ip":  server_ip,
        "success":    False,
        "bytes":      0,
        "duration_s": 0,
        "speed_kbps": 0,
        "speed_mbps": 0,
        "error":      None,
    }

    raw_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    raw_sock.settimeout(30)                          # 30s connect timeout
    raw_sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)

    try:
        ssl_sock = ssl_ctx.wrap_socket(raw_sock, server_hostname=server_ip)
        start = time.perf_counter()
        ssl_sock.connect((server_ip, PORT))

        # Read 8-byte file-size header
        header = ssl_sock.recv(8)
        if len(header) < 8:
            raise ValueError("Incomplete header received")
        expected_size = int.from_bytes(header, "big")

        received = 0
        with open(SAVE_PATH, "wb") as f:
            while received < expected_size:
                remaining = expected_size - received
                chunk     = ssl_sock.recv(min(CHUNK_SIZE, remaining))
                if not chunk:
                    break
                f.write(chunk)
                received += len(chunk)

        end = time.perf_counter()

        if received < expected_size:
            raise ConnectionError(
                f"Incomplete transfer: got {received}/{expected_size} bytes"
            )

        elapsed        = end - start
        speed_kbps     = (received / 1024) / elapsed
        speed_mbps     = (received * 8) / (elapsed * 1_000_000)

        result.update({
            "success":    True,
            "bytes":      received,
            "duration_s": round(elapsed, 3),
            "speed_kbps": round(speed_kbps, 2),
            "speed_mbps": round(speed_mbps, 3),
        })

    except ssl.SSLError as e:
        result["error"] = f"SSL error: {e}"
        log.error(f"[Run #{run_id}] {result['error']}")
    except socket.timeout:
        result["error"] = "Connection timed out"
        log.error(f"[Run #{run_id}] {result['error']}")
    except ConnectionRefusedError:
        result["error"] = "Connection refused — is the server running?"
        log.error(f"[Run #{run_id}] {result['error']}")
    except ConnectionError as e:
        result["error"] = str(e)
        log.error(f"[Run #{run_id}] {result['error']}")
    except Exception as e:
        result["error"] = str(e)
        log.error(f"[Run #{run_id}] Unexpected: {result['error']}")
    finally:
        try:
            raw_sock.close()
        except Exception:
            pass

    return result


def download_with_retry(server_ip: str, ssl_ctx, run_id: int) -> dict:
    """Wraps download_once with retry logic."""
    for attempt in range(1, MAX_RETRIES + 1):
        if attempt > 1:
            log.info(f"[Run #{run_id}] Retry {attempt}/{MAX_RETRIES} in {RETRY_DELAY_S}s…")
            time.sleep(RETRY_DELAY_S)

        result = download_once(server_ip, ssl_ctx, run_id)
        result["attempt"] = attempt

        if result["success"]:
            return result

        log.warning(f"[Run #{run_id}] Attempt {attempt} failed: {result['error']}")

    log.error(f"[Run #{run_id}] All {MAX_RETRIES} attempts exhausted.")
    return result   # return last (failed) result


# ── Statistical analysis ───────────────────────────────────────────────────────

def analyze_results(results: list) -> dict:
    """Compute throughput stats and identify congestion windows."""
    successful = [r for r in results if r["success"]]
    failed     = [r for r in results if not r["success"]]

    if not successful:
        return {"error": "No successful downloads to analyze"}

    speeds = [r["speed_kbps"] for r in successful]
    med    = statistics.median(speeds)

    congested_runs = [
        r for r in successful
        if r["speed_kbps"] < CONGESTION_THRESHOLD * med
    ]

    analysis = {
        "total_runs":          len(results),
        "successful":          len(successful),
        "failed":              len(failed),
        "failure_rate_pct":    round(len(failed) / len(results) * 100, 1),
        "speed_kbps": {
            "min":    round(min(speeds), 2),
            "max":    round(max(speeds), 2),
            "mean":   round(statistics.mean(speeds), 2),
            "median": round(med, 2),
            "stdev":  round(statistics.stdev(speeds), 2) if len(speeds) > 1 else 0,
        },
        "congested_hours":     len(congested_runs),
        "congestion_threshold_kbps": round(CONGESTION_THRESHOLD * med, 2),
        "congested_run_ids":   [r["run_id"] for r in congested_runs],
        "busiest_hour_run_id": max(successful, key=lambda r: r["speed_kbps"])["run_id"],
        "slowest_hour_run_id": min(successful, key=lambda r: r["speed_kbps"])["run_id"],
    }
    return analysis


def print_report(results: list, analysis: dict):
    """Pretty-print a summary report to the console."""
    sep = "=" * 65
    print(f"\n{sep}")
    print("  AUTOMATED NETWORK DOWNLOAD ANALYZER — REPORT")
    print(sep)
    print(f"  Runs        : {analysis['total_runs']}")
    print(f"  Successful  : {analysis['successful']}")
    print(f"  Failed      : {analysis['failed']}  ({analysis['failure_rate_pct']}%)")
    print()

    s = analysis["speed_kbps"]
    print(f"  Speed (KB/s):")
    print(f"    Min    : {s['min']:.2f}")
    print(f"    Max    : {s['max']:.2f}")
    print(f"    Mean   : {s['mean']:.2f}")
    print(f"    Median : {s['median']:.2f}")
    print(f"    StdDev : {s['stdev']:.2f}")
    print()
    print(f"  Congested hours : {analysis['congested_hours']}  "
          f"(threshold < {analysis['congestion_threshold_kbps']:.0f} KB/s)")
    if analysis["congested_run_ids"]:
        print(f"  Congested runs  : {analysis['congested_run_ids']}")
    print(f"  Fastest run     : #{analysis['busiest_hour_run_id']}")
    print(f"  Slowest run     : #{analysis['slowest_hour_run_id']}")
    print(sep)

    # Per-run table
    print(f"\n  {'Run':>4}  {'Time':20}  {'Speed KB/s':>10}  {'Duration':>8}  {'Status'}")
    print(f"  {'-'*4}  {'-'*20}  {'-'*10}  {'-'*8}  {'-'*14}")
    for r in results:
        ts     = r["timestamp"][:19]
        status = "OK" if r["success"] else f"FAIL ({r.get('error','')[:20]})"
        speed  = f"{r['speed_kbps']:.2f}" if r["success"] else "—"
        dur    = f"{r['duration_s']:.2f}s"  if r["success"] else "—"
        print(f"  {r['run_id']:>4}  {ts:20}  {speed:>10}  {dur:>8}  {status}")

    print(f"\n{sep}\n")


# ── Main scheduler ─────────────────────────────────────────────────────────────

def run_scheduler(server_ip: str, runs: int = TOTAL_RUNS, interval: int = INTERVAL_S):
    ssl_ctx = make_ssl_context()
    results = []

    log.info("=" * 65)
    log.info("  Automated Network Download Analyzer - CLIENT")
    log.info("=" * 65)
    log.info(f"  Server   : {server_ip}:{PORT}")
    log.info(f"  Runs     : {runs}  (interval = {interval}s)")
    log.info(f"  SSL      : ENABLED")
    log.info("=" * 65)

    for run_id in range(1, runs + 1):
        log.info(f"\n[Run {run_id}/{runs}] Starting download…")
        result = download_with_retry(server_ip, ssl_ctx, run_id)

        if result["success"]:
            log.info(
                f"[Run {run_id}] ✓  {result['speed_kbps']:.2f} KB/s  "
                f"({result['speed_mbps']:.3f} Mbps)  in {result['duration_s']:.2f}s"
            )
        else:
            log.warning(f"[Run {run_id}] ✗  Failed: {result['error']}")

        results.append(result)

        # Persist results after every run
        with open(LOG_FILE, "w") as f:
            json.dump({"results": results}, f, indent=2)

        if run_id < runs:
            next_run = datetime.now() + timedelta(seconds=interval)
            log.info(f"Next run at {next_run.strftime('%H:%M:%S')} (sleeping {interval}s)…")
            time.sleep(interval)

    # Final report
    analysis = analyze_results(results)
    with open(LOG_FILE, "w") as f:
        json.dump({"results": results, "analysis": analysis}, f, indent=2)

    print_report(results, analysis)
    log.info(f"Full log saved to {LOG_FILE}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Network Download Analyzer Client")
    parser.add_argument("server_ip",  nargs="?",             help="Server IP address")
    parser.add_argument("--runs",     type=int, default=24,  help="Number of downloads (default 24)")
    parser.add_argument("--interval", type=int, default=3600, help="Seconds between runs (default 3600)")
    parser.add_argument("--quick",    action="store_true",    help="Quick test: 3 runs, 10s apart")
    args = parser.parse_args()

    ip = args.server_ip or input("Enter Server IP: ").strip()

    if args.quick:
        run_scheduler(ip, runs=3, interval=10)
    else:
        run_scheduler(ip, runs=args.runs, interval=args.interval)
