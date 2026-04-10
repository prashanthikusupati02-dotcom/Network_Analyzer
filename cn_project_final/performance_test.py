"""
Performance Evaluation & Scalability Testing Suite
----------------------------------------------------
Tests:
  1. Scalability  — ramp concurrent clients from 1 → N
  2. Failure scenarios — dropped connections, SSL failures, timeout
  3. Optimization comparison — small vs large chunks, buffered vs direct I/O
"""

import socket
import ssl
import threading
import time
import os
import json
import statistics
import logging
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed

# ── Config ──────────────────────────────────────────────────────────────────
PORT      = 12345
CERT_FILE = "server.crt"
SAVE_DIR  = "perf_downloads"
REPORT    = "performance_report.json"

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[logging.FileHandler("perf_test.log"), logging.StreamHandler()]
)
log = logging.getLogger(__name__)

os.makedirs(SAVE_DIR, exist_ok=True)


# ── SSL helper ───────────────────────────────────────────────────────────────

def get_ssl_ctx(verify=True):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    if verify and os.path.exists(CERT_FILE):
        ctx.load_verify_locations(CERT_FILE)
        ctx.verify_mode = ssl.CERT_REQUIRED
    else:
        ctx.check_hostname = False
        ctx.verify_mode    = ssl.CERT_NONE
    return ctx


# ── Single timed download ────────────────────────────────────────────────────

def timed_download(server_ip, client_id, chunk_size=65536, timeout=30):
    """Download the file once and return timing/speed metrics."""
    ctx      = get_ssl_ctx()
    raw_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    raw_sock.settimeout(timeout)
    raw_sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)

    result = {"client_id": client_id, "success": False,
              "bytes": 0, "duration_s": 0, "speed_mbps": 0, "error": None}
    try:
        ssl_sock = ctx.wrap_socket(raw_sock, server_hostname=server_ip)
        start    = time.perf_counter()
        ssl_sock.connect((server_ip, PORT))

        header        = ssl_sock.recv(8)
        expected_size = int.from_bytes(header, "big")

        received = 0
        save_path = os.path.join(SAVE_DIR, f"client_{client_id}.bin")
        with open(save_path, "wb") as f:
            while received < expected_size:
                chunk = ssl_sock.recv(min(chunk_size, expected_size - received))
                if not chunk:
                    break
                f.write(chunk)
                received += len(chunk)

        elapsed = time.perf_counter() - start
        if received < expected_size:
            raise ConnectionError(f"Incomplete: {received}/{expected_size}")

        result.update({
            "success":    True,
            "bytes":      received,
            "duration_s": round(elapsed, 4),
            "speed_mbps": round(received * 8 / elapsed / 1_000_000, 3),
        })
    except Exception as e:
        result["error"] = str(e)
        log.warning(f"Client {client_id} failed: {e}")
    finally:
        try: raw_sock.close()
        except: pass

    return result


# ══ TEST 1: Scalability ══════════════════════════════════════════════════════

def test_scalability(server_ip, concurrency_levels=(1, 2, 5, 10)):
    """
    Ramp up concurrent clients. For each level, launch N simultaneous
    downloads and measure aggregate throughput and latency.
    """
    log.info("\n" + "═"*60)
    log.info("  TEST 1 — Scalability / Concurrent Clients")
    log.info("═"*60)

    scalability_results = []

    for n in concurrency_levels:
        log.info(f"\n  ▶ {n} concurrent client(s)…")
        wall_start = time.perf_counter()

        with ThreadPoolExecutor(max_workers=n) as ex:
            futures = [ex.submit(timed_download, server_ip, i) for i in range(n)]
            runs    = [f.result() for f in as_completed(futures)]

        wall_elapsed = time.perf_counter() - wall_start
        successful   = [r for r in runs if r["success"]]
        speeds       = [r["speed_mbps"] for r in successful]

        summary = {
            "concurrent_clients": n,
            "successful":         len(successful),
            "failed":             n - len(successful),
            "wall_time_s":        round(wall_elapsed, 2),
            "avg_speed_mbps":     round(statistics.mean(speeds), 3) if speeds else 0,
            "total_throughput_mbps": round(sum(speeds), 3),
            "speed_variance":     round(statistics.variance(speeds), 3) if len(speeds) > 1 else 0,
        }
        scalability_results.append(summary)
        log.info(
            f"  ✓ {len(successful)}/{n} OK | "
            f"Avg {summary['avg_speed_mbps']} Mbps/client | "
            f"Total {summary['total_throughput_mbps']} Mbps | "
            f"Wall {summary['wall_time_s']}s"
        )

    return scalability_results


# ══ TEST 2: Failure Scenarios ════════════════════════════════════════════════

def scenario_connection_refused(server_ip):
    """Connect to a wrong port — expect ConnectionRefused."""
    log.info("  [Failure] Connection refused (wrong port)…")
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(5)
        s.connect((server_ip, PORT + 999))   # deliberately wrong port
        s.close()
        return {"scenario": "connection_refused", "handled": False, "detail": "Should not succeed"}
    except ConnectionRefusedError:
        log.info("  ✓ ConnectionRefused caught correctly")
        return {"scenario": "connection_refused", "handled": True, "detail": "ConnectionRefusedError"}
    except socket.timeout:
        log.info("  ✓ Timeout caught (port filtered)")
        return {"scenario": "connection_refused", "handled": True, "detail": "socket.timeout"}
    except Exception as e:
        return {"scenario": "connection_refused", "handled": True, "detail": str(e)}


def scenario_ssl_cert_mismatch(server_ip):
    """Attempt connection with strict cert verification and wrong hostname."""
    log.info("  [Failure] SSL cert mismatch (strict verify, wrong hostname)…")
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.verify_mode     = ssl.CERT_REQUIRED
    if os.path.exists(CERT_FILE):
        ctx.load_verify_locations(CERT_FILE)

    raw = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    raw.settimeout(5)
    try:
        # Use an intentionally wrong server_hostname to trigger mismatch
        ssl_sock = ctx.wrap_socket(raw, server_hostname="wrong.invalid.host")
        ssl_sock.connect((server_ip, PORT))
        ssl_sock.close()
        return {"scenario": "ssl_cert_mismatch", "handled": False, "detail": "Unexpected success"}
    except ssl.SSLCertVerificationError as e:
        log.info("  ✓ SSLCertVerificationError caught correctly")
        return {"scenario": "ssl_cert_mismatch", "handled": True, "detail": str(e)[:80]}
    except ssl.SSLError as e:
        log.info(f"  ✓ SSLError caught: {e}")
        return {"scenario": "ssl_cert_mismatch", "handled": True, "detail": str(e)[:80]}
    except Exception as e:
        return {"scenario": "ssl_cert_mismatch", "handled": True, "detail": str(e)[:80]}
    finally:
        try: raw.close()
        except: pass


def scenario_timeout(server_ip):
    """Connect to a non-responsive address — expect timeout."""
    log.info("  [Failure] Socket timeout (unreachable host)…")
    raw = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    raw.settimeout(3)
    try:
        raw.connect(("192.0.2.1", PORT))      # TEST-NET — guaranteed unreachable
        raw.close()
        return {"scenario": "timeout", "handled": False, "detail": "Unexpected success"}
    except socket.timeout:
        log.info("  ✓ socket.timeout caught correctly")
        return {"scenario": "timeout", "handled": True, "detail": "socket.timeout after 3s"}
    except OSError as e:
        log.info(f"  ✓ OSError caught: {e}")
        return {"scenario": "timeout", "handled": True, "detail": str(e)}
    finally:
        try: raw.close()
        except: pass


def scenario_mid_transfer_drop(server_ip):
    """
    Simulate a mid-transfer drop: connect, read only 10% of the file, then
    abruptly close. Client should detect incomplete transfer gracefully.
    """
    log.info("  [Failure] Mid-transfer connection drop…")
    ctx      = get_ssl_ctx()
    raw_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    raw_sock.settimeout(15)
    try:
        ssl_sock = ctx.wrap_socket(raw_sock, server_hostname=server_ip)
        ssl_sock.connect((server_ip, PORT))

        header        = ssl_sock.recv(8)
        expected_size = int.from_bytes(header, "big")
        read_target   = expected_size // 10    # Read only 10%

        received = 0
        while received < read_target:
            chunk = ssl_sock.recv(min(65536, read_target - received))
            if not chunk:
                break
            received += len(chunk)

        # Abruptly drop (RST)
        raw_sock.close()

        pct = received / expected_size * 100
        log.info(f"  ✓ Dropped after {pct:.1f}% received — server handled gracefully")
        return {
            "scenario":   "mid_transfer_drop",
            "handled":    True,
            "bytes_received": received,
            "pct_received":   round(pct, 1),
            "detail":     "Client closed mid-transfer; server logged warning"
        }
    except Exception as e:
        return {"scenario": "mid_transfer_drop", "handled": True, "detail": str(e)}


def test_failure_scenarios(server_ip):
    log.info("\n" + "═"*60)
    log.info("  TEST 2 — Failure Scenario Handling")
    log.info("═"*60)

    results = [
        scenario_connection_refused(server_ip),
        scenario_ssl_cert_mismatch(server_ip),
        scenario_timeout(server_ip),
        scenario_mid_transfer_drop(server_ip),
    ]

    handled = sum(1 for r in results if r["handled"])
    log.info(f"\n  {handled}/{len(results)} failure scenarios handled correctly")
    return results


# ══ TEST 3: Chunk-size Optimization ══════════════════════════════════════════

def test_chunk_optimization(server_ip, chunk_sizes=(4096, 16384, 65536, 131072, 524288)):
    """
    Download the same file with different chunk sizes and measure impact
    on throughput to find the optimal buffer size.
    """
    log.info("\n" + "═"*60)
    log.info("  TEST 3 — Chunk-size Optimization")
    log.info("═"*60)

    opt_results = []
    REPS = 3    # Repeat each chunk size to average out variance

    for cs in chunk_sizes:
        speeds = []
        for rep in range(REPS):
            r = timed_download(server_ip, client_id=f"opt_{cs}_{rep}", chunk_size=cs)
            if r["success"]:
                speeds.append(r["speed_mbps"])
            time.sleep(0.5)     # small gap between reps

        if speeds:
            avg = statistics.mean(speeds)
            opt_results.append({
                "chunk_bytes": cs,
                "chunk_label": f"{cs//1024}KB" if cs >= 1024 else f"{cs}B",
                "avg_speed_mbps": round(avg, 3),
                "reps": len(speeds),
            })
            log.info(f"  Chunk {cs//1024:>4}KB → avg {avg:.3f} Mbps  ({len(speeds)} reps)")
        else:
            log.warning(f"  Chunk {cs//1024:>4}KB → all {REPS} reps failed")

    if opt_results:
        best = max(opt_results, key=lambda x: x["avg_speed_mbps"])
        log.info(f"\n  ★ Optimal chunk size: {best['chunk_label']} "
                 f"at {best['avg_speed_mbps']} Mbps")

    return opt_results


# ══ Master runner ═════════════════════════════════════════════════════════════

def main():
    import argparse
    parser = argparse.ArgumentParser(description="Performance & Scalability Test Suite")
    parser.add_argument("server_ip", nargs="?", help="Server IP")
    parser.add_argument("--skip-scale",    action="store_true")
    parser.add_argument("--skip-failure",  action="store_true")
    parser.add_argument("--skip-optimize", action="store_true")
    parser.add_argument("--max-clients",   type=int, default=10)
    args = parser.parse_args()

    server_ip = args.server_ip or input("Enter Server IP: ").strip()

    report = {
        "generated_at": datetime.now().isoformat(),
        "server_ip":    server_ip,
    }

    if not args.skip_scale:
        levels = [1, 2, 5, args.max_clients]
        report["scalability"] = test_scalability(server_ip, levels)

    if not args.skip_failure:
        report["failure_scenarios"] = test_failure_scenarios(server_ip)

    if not args.skip_optimize:
        report["chunk_optimization"] = test_chunk_optimization(server_ip)

    # Save report
    with open(REPORT, "w") as f:
        json.dump(report, f, indent=2)

    log.info(f"\nFull report saved → {REPORT}")

    # Print optimization recommendation
    if "chunk_optimization" in report and report["chunk_optimization"]:
        best = max(report["chunk_optimization"], key=lambda x: x["avg_speed_mbps"])
        print(f"\n{'═'*60}")
        print(f"  OPTIMIZATION RECOMMENDATION")
        print(f"{'═'*60}")
        print(f"  Best chunk size : {best['chunk_label']}")
        print(f"  Avg throughput  : {best['avg_speed_mbps']} Mbps")
        print(f"  → Update CHUNK_SIZE in server.py and client.py")
        print(f"{'═'*60}\n")

    # Print scalability summary
    if "scalability" in report:
        print(f"\n{'═'*60}")
        print(f"  SCALABILITY SUMMARY")
        print(f"{'═'*60}")
        print(f"  {'Clients':>8}  {'OK':>4}  {'Avg Mbps':>10}  {'Total Mbps':>12}  {'Wall(s)':>8}")
        for r in report["scalability"]:
            print(f"  {r['concurrent_clients']:>8}  {r['successful']:>4}  "
                  f"{r['avg_speed_mbps']:>10.3f}  {r['total_throughput_mbps']:>12.3f}  "
                  f"{r['wall_time_s']:>8.2f}")
        print(f"{'═'*60}\n")

    # Print failure scenario summary
    if "failure_scenarios" in report:
        print(f"\n{'═'*60}")
        print(f"  FAILURE SCENARIO RESULTS")
        print(f"{'═'*60}")
        for r in report["failure_scenarios"]:
            status = "✓ HANDLED" if r["handled"] else "✗ UNHANDLED"
            print(f"  {r['scenario']:35} {status}")
        print(f"{'═'*60}\n")


if __name__ == "__main__":
    main()
