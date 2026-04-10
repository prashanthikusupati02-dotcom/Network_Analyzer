# Automated Network Download Analyzer

TCP-based Python network analyzer with **SSL/TLS**, **multi-client support**,
scheduled hourly downloads, congestion detection, and a performance/scalability
test suite.

---

## Files

| File | Purpose |
|---|---|
| `server.py` | Multi-client SSL server — serves the test file |
| `client.py` | Scheduled download client — runs every hour for 24h |
| `performance_test.py` | Scalability, failure, and optimization tests |
| `generate_certs.py` | One-time SSL certificate generator |
| `server.crt` / `server.key` | SSL certificate & private key (auto-generated) |
| `test_file.bin` | 10 MB file served to clients |

---

## Quick Start

### Step 1 — Generate SSL certificates (server machine, once only)
```bash
python generate_certs.py
```
This creates `server.crt` and `server.key`.
**Copy `server.crt` to every client machine** (same folder as `client.py`).

### Step 2 — Create a test file (server machine)
```bash
dd if=/dev/urandom of=test_file.bin bs=1M count=10
```

### Step 3 — Start the server
```bash
python server.py
```
Output includes the server's IP address. Share it with clients.

### Step 4 — Start a client
```bash
# Full 24-hour run (1 download per hour)
python client.py <SERVER_IP>

# Quick test (3 downloads, 10 seconds apart)
python client.py <SERVER_IP> --quick

# Custom schedule
python client.py <SERVER_IP> --runs 12 --interval 1800
```

### Step 5 — Run performance tests
```bash
python performance_test.py <SERVER_IP>
```

---

## Multi-Device Setup

```
Device A (Server)          Device B/C/D (Clients)
─────────────────          ──────────────────────
server.py                  client.py
server.crt  ─── copy ───►  server.crt
server.key  (keep secret)
test_file.bin
```

All devices must be on the same network (or have routed connectivity).
The server accepts up to **10 simultaneous connections** (configurable via
`MAX_CLIENTS` in `server.py`).

---

## SSL Details

- Protocol : TLS 1.2 minimum (TLS 1.3 if both sides support it)
- Cert type : Self-signed RSA-2048 X.509
- Client verification : enabled when `server.crt` is present on client
- Without `server.crt` : client runs with cert verification disabled (warns)

---

## Output Files

| File | Contents |
|---|---|
| `server.log` | Per-connection events, speeds, errors |
| `server_log.json` | Machine-readable server session history |
| `client.log` | Download events and scheduler output |
| `download_log.json` | All run results + statistical analysis |
| `performance_report.json` | Scalability, failure, and optimization results |

---

## Statistical Analysis (client)

After all runs complete, `client.py` prints:

- Min / max / mean / median / stdev of download speed
- Congested hours (runs where speed < 70% of median)
- Fastest and slowest run IDs

---

## Performance Test Suite

`performance_test.py` runs three independent tests:

### Test 1 — Scalability
Ramps concurrent clients from 1 → 2 → 5 → 10 simultaneously,
measuring aggregate throughput and per-client speed variance.

### Test 2 — Failure Scenarios
| Scenario | What's tested |
|---|---|
| Connection refused | Wrong port → `ConnectionRefusedError` |
| SSL cert mismatch | Wrong hostname → `SSLCertVerificationError` |
| Timeout | Unreachable host → `socket.timeout` |
| Mid-transfer drop | Client disconnects at 10% → server logs warning |

### Test 3 — Chunk-size Optimization
Downloads with chunk sizes 4 KB → 16 KB → 64 KB → 128 KB → 512 KB
and identifies the chunk size yielding highest throughput.
Updates recommendation printed at the end.

---

## Configuration Reference

### server.py
```python
PORT        = 12345      # Listening port
CHUNK_SIZE  = 65536      # Transfer chunk size (bytes)
MAX_CLIENTS = 10         # Max simultaneous connections
```

### client.py
```python
PORT                    = 12345
INTERVAL_S              = 3600   # Seconds between downloads
TOTAL_RUNS              = 24     # Total number of downloads
MAX_RETRIES             = 3      # Retries on failure
CONGESTION_THRESHOLD    = 0.7    # Flag if speed < 70% of median
```
