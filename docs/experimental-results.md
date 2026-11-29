# PQTLS-Guard: Experimental Results

## 1. Scope

This report documents the completed benign-workload experiments for the
PQTLS-Guard prototype. The experiments measure TLS 1.3 handshake behavior
using cleartext handshake metadata extracted from packet captures and
server-container resource telemetry.

The completed experiments establish a preliminary benign baseline. They do
not evaluate attack detection or mitigation effectiveness.

## 2. Experimental environment

The testbed used Docker containers on WSL Ubuntu:

- TLS server: OpenSSL 3.5.9, listening on TCP port 4433.
- TLS client: OpenSSL 3.5.9.
- Packet capture: tcpdump in the server's network namespace.
- Network feature extraction: the PQTLS-Guard packet-processing sensor.
- Host telemetry: Docker container CPU, memory, and PID measurements.
- TLS version: TLS 1.3.
- Tested groups:
  - `X25519` (classical)
  - `X25519MLKEM768` (hybrid)

The server was configured to support both groups. The client workload
performed successful TLS connections at controlled target rates.

The monitor used packet metadata and visible TLS handshake fields. It did
not use session keys or decrypt encrypted application data.

## 3. Dataset construction

Nine completed experiment runs were available for analysis. Two additional
runs did not complete successfully and were not included.

The connection-level dataset was constructed by pairing client records with
network feature records in chronological order within each run. Runs were
excluded from this dataset when the client and network record counts differed.
For included pairs, the client/network timestamp difference was checked and
was no greater than 100 ms.

The resulting datasets are:

| Dataset | Records | Coverage |
|---|---:|---|
| Benign connection dataset | 50 | Five runs with matching client and network record counts |
| Benign host telemetry dataset | 57 | Nine completed runs |

The 50 connection records comprise:

| TLS group | Target rate | Connections |
|---|---:|---:|
| X25519 | 1 CPS | 20 |
| X25519 | 2 CPS | 10 |
| X25519MLKEM768 | 1 CPS | 20 |
| **Total** | | **50** |

All 50 client attempts represented in the connection-level dataset completed
successfully.

Four higher-rate runs were excluded from connection-level analysis because
the client and extracted network record counts differed:

| Target rate | Client records | Network records |
|---|---:|---:|
| 50 CPS | 250 | 229 |
| 10 CPS | 50 | 47 |
| 10 CPS | 50 | 47 |
| 10 CPS | 50 | 46 |

These records were not treated as complete connection-level observations.
The host telemetry dataset retains samples from completed runs even when
their connection-level records were excluded.

## 4. Benign connection results

The table reports the median client-observed duration and the median
network-extracted connection duration. These are different measurement
boundaries and should not be interpreted as interchangeable.

| TLS group | Target rate | n | Client duration median (ms) | Network duration median (ms) |
|---|---:|---:|---:|---:|
| X25519 | 1 CPS | 20 | 32.273 | 4.707 |
| X25519 | 2 CPS | 10 | 28.782 | 4.266 |
| X25519MLKEM768 | 1 CPS | 20 | 31.220 | 4.796 |

### Additional network observations

- Median TCP RTT was 0.026 ms for X25519 at 1 CPS, 0.025 ms for X25519
  at 2 CPS, and 0.029 ms for X25519MLKEM768 at 1 CPS.
- The extracted server-flight byte count was consistently 1,748 bytes for
  X25519 and 1,738 bytes for X25519MLKEM768 in these records.
- No client-side or server-side TCP retransmissions were recorded in the
  50 included connection records.

These are observations from this testbed and sample, not general performance
claims about classical or hybrid TLS.

## 5. Host resource telemetry

The 57 host telemetry samples produced the following descriptive statistics:

| Metric | Mean | Median | Minimum | Maximum |
|---|---:|---:|---:|---:|
| CPU utilization (%) | 1.127 | 0.220 | 0.000 | 10.770 |
| Memory utilization (%) | 0.063 | 0.060 | 0.050 | 0.090 |
| Memory usage (bytes) | 3,724,890.93 | 3,674,210 | 2,859,466 | 5,214,568 |
| Process count (PIDs) | 1.000 | 1 | 1 | 1 |

Telemetry was sampled approximately every two seconds. Therefore, these
measurements characterize the observed container-level resource baseline;
they are not per-handshake resource measurements.

## 6. Interpretation

The completed experiments demonstrate that the testbed can generate
successful classical and hybrid TLS 1.3 handshakes, capture packet traces,
extract connection-level handshake features, and collect server-container
resource telemetry.

The connection-level dataset contains 50 successful benign observations
across five runs. The host telemetry dataset contains 57 samples across
nine completed runs.

The results provide preliminary descriptive baselines for handshake timing,
network behavior, and server-container resource usage. They do not establish
that the measured features can distinguish benign traffic from an attack.

## 7. Limitations

1. **No attack workload was evaluated.** The available runs are benign.
   Consequently, attack detection accuracy, recall, precision, false-positive
   rate under attack conditions, and detection latency have not been measured.

2. **No mitigation experiment was completed.** The effect of detector-guided
   rate limiting on server resource pressure and legitimate handshake
   success remains unevaluated.

3. **The connection-level sample is small.** It contains 50 observations
   from five runs and should be treated as a preliminary baseline.

4. **Higher-rate connection records are incomplete.** Four runs at 10 CPS
   and 50 CPS had fewer extracted network records than client attempts and
   were excluded from connection-level analysis. The cause of the mismatch
   has not been established.

5. **The rate/group comparison is incomplete.** The 2 CPS condition contains
   classical observations only; there is no matching hybrid 2 CPS run.

6. **Host telemetry is coarsely sampled.** Approximately two-second sampling
   does not support precise attribution of CPU or memory changes to
   individual handshakes.

7. **No detector generalization claim is supported.** No labeled attack
   dataset or held-out attack scenario was available for evaluation.

## 8. Conclusion and next steps

PQTLS-Guard currently provides a working experimental pipeline for collecting
and analyzing TLS 1.3 handshake metadata alongside server-container
telemetry. The completed results establish a preliminary benign baseline.

Further work is required before making claims about handshake-exhaustion
detection or mitigation. This includes controlled attack workloads,
validated packet-capture completeness, detector evaluation on held-out runs,
and experiments measuring the effect of mitigation on both server resources
and legitimate clients.
