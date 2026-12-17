# Latency benchmark

Measures the latency VERA adds over a plain access to a resource, on the running demo stack
(`docker compose up` from the repository root). Each phase is timed client-side; the proof request
is approved as soon as it reaches the wallet, so the user's approval time is not counted.

| Mode     | What it does                                                                 |
|----------|------------------------------------------------------------------------------|
| `public` | plain GET/PUT of a public resource (baseline)                                |
| `vc`     | authenticated access via demo-app-2 (public hospital, plain Read/Write)      |
| `nr`     | non-repudiable access via demo-app-1 (private clinic, NRRead/NRWrite), key released by the CSS |
| `nr-ttp` | non-repudiable read via demo-app-1, key released by the TTP                  |

## Run

```sh
./setup_pod.sh                                   # resources in my-pod/bench/ (lost if solid-css is recreated)
python3 bench.py 30 3 results/results.jsonl      # 30 iterations, 3 warm-up; optional: read | write | login
python3 analyze.py results/results.jsonl         # table + results/results-summary.json
./ttp_write.sh 5                                 # writes whose K_W the app withholds: TTP resolution time
```

The wallet must hold the degree credential (issue it from the issuer UI first).

## Files

- `bench.py`: the benchmark; read sizes 1/10/100 KB, write sizes 1/10/100 KB and 1 MB.
- `analyze.py`: median, p95, mean±sd per phase, overhead vs `public` and vs `vc`, and the VP sub-phases when recorded.
- `setup_pod.sh`: creates the public and dual-ACR resources.
- `ttp_write.sh`, `nrwrite_e2e.py`: TTP write resolution, read from the CSS log.
- `results/`: the runs from 2026-12-03, on one machine with about 58 containers and OpenTelemetry tracing on all services.
  - `results.jsonl`: main run (n=30).
  - `split.jsonl`: a run (n=20) that also splits the VP phase: `vp_request` (app signs the wrapped VPR and DIDComm delivers it), `vp_accept` (wallet builds and signs the VP), `vp_return` (DIDComm back, app verifies the VP and wraps it).
  - `ttp-write.txt`: TTP write resolution.

## Results (medians, ms)

| Op    | Size   | public | vc  | nr          | nr-ttp     |
|-------|--------|-------:|----:|------------:|-----------:|
| read  | 1 KB   | 49     | 286 | 322 (+37)   | 340 (+54)  |
| read  | 10 KB  | 59     | 285 | 332 (+47)   | 337 (+52)  |
| read  | 100 KB | 60     | 283 | 338 (+55)   | 346 (+63)  |
| write | 1 KB   | 60     | 275 | 317 (+42)   |            |
| write | 10 KB  | 57     | 271 | 315 (+43)   |            |
| write | 100 KB | 53     | 276 | 324 (+48)   |            |
| write | 1 MB   | 56     | 272 | 381 (+109)  |            |

In brackets, the overhead over `vc`. Login (DID exchange, once per session): ~160 ms.
TTP write resolution after the 30 s timeout: 32 ms.

Non-repudiable reads return the encrypted resource in the `encryptedresource` header (≈1.38× the
resource size), so `bench.py` raises Python's header line limit; browsers cap headers at ~256 KB.

## Scalability with the resource size

```sh
./setup_pod.sh 1024 10240 102400 1048576 5242880 10485760
READ_SIZES=1024,10240,102400,1048576,5242880,10485760 WRITE_SIZES=$READ_SIZES python3 bench.py 20 2 results/sizes.jsonl read write
docker exec -i solid-css node - /community-server/dist/util/VeraCrypto.js < crypto_micro.js   # crypto only
```

- `results/sizes.jsonl`: end-to-end sweep, 1 KB–10 MB (n=20).
- `results/crypto-micro.json`: `encryptResource`/`decryptResource` alone in the CSS's Node, 1 KB–64 MB.
- `results/crypto-micro-native-base64url.json`, `results/sizes-native-base64url.jsonl`: the same after
  switching `toBase64Url`/`fromBase64Url` to Node's native `base64url` codec (identical output, commit
  4b82e10 here and c143332b in the CSS), which removed the regex passes over E.

Size-dependent cost of non-repudiation (median ms; read: NR access+release minus VC access;
write: NR write minus VC access), before -> after the native base64url codec:

| Size   | read (CSS)  | read (TTP)  | write      |
|--------|------------:|------------:|-----------:|
| 1 KB   | 43 -> 40    | 53 -> 48    | 38 -> 39   |
| 100 KB | 55 -> 46    | 61 -> 54    | 47 -> 40   |
| 1 MB   | 131 -> 97   | 139 -> 100  | 101 -> 73  |
| 5 MB   | 521 -> 344  | 642 -> 369  | 391 -> 198 |
| 10 MB  | 1224 -> 725 | 1457 -> 734 | 950 -> 398 |

Crypto only, 10 MB: encrypt 386 -> 124 ms, decrypt 189 -> 76 ms; AES-256-GCM alone is 7-8 ms.
The two sweeps ran on a loaded machine with different background load (the VP phase is ~290 ms
in the first and ~315 ms in the second), so compare differences within a run, not absolute totals.
