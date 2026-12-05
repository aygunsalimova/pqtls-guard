# PQTLS-Guard: Research Design

## 1. Working title

**PQTLS-Guard: Passive Detection of Post-ServerHello Client Abandonment in TLS 1.3**

The title reflects the current implemented system and experimental evidence. The study evaluates the observable behavior in both classical and hybrid post-quantum TLS 1.3 configurations.

## 2. Research objective and scope

This research investigates whether passive TLS 1.3 handshake metadata can identify client abandonment behavior after the server's final ServerHello.

The study develops and evaluates a lightweight monitoring pipeline consisting of:

- Passive packet capture and TLS handshake metadata extraction.
- Connection-level characterization of post-ServerHello client behavior.
- A rolling-window detector based on the ratio of observable abandonment candidates.

The experiments compare classical X25519 and hybrid X25519MLKEM768 key-exchange configurations.

The current research focuses on detecting an observable connection behavior. It does not establish that every detected connection represents a failed TLS handshake, a malicious client, or a successful resource-exhaustion attack.

The study does not currently implement or evaluate active mitigation, host/network feature fusion, or machine-learning-based detection.

## 3. Research questions

### RQ1 — Observable abandonment behavior

Can passive TLS 1.3 handshake metadata identify client connections that exhibit abandonment behavior after the server's final ServerHello?

### RQ2 — Detection performance

How does a lightweight rolling-ratio detector behave under different abandonment fractions, observation windows, and detection thresholds?

### RQ3 — TLS configuration comparison

Does the observable post-ServerHello abandonment signature occur in both classical X25519 and hybrid X25519MLKEM768 TLS 1.3 configurations?

These questions are limited to the behaviors and configurations evaluated in the current experimental environment.

## 4. Research contributions

The intended contributions are:

1. **Passive TLS 1.3 measurement pipeline:** A packet-capture and connection-reconstruction pipeline that extracts observable handshake and TCP metadata without TLS session keys or decryption.

2. **Post-ServerHello abandonment characterization:** A flow-level characterization of client behavior using final ServerHello parsing, subsequent client encrypted-record observations, TCP reset direction, and connection termination metadata.

3. **Lightweight detection method:** An interpretable rolling-window detector that calculates the proportion of eligible connections matching the observable abandonment-candidate conditions.

4. **Classical and hybrid comparison:** An experimental comparison of the observed signature under X25519 and X25519MLKEM768 configurations.

These contributions must be distinguished from claims about resource exhaustion, universal attack detection, or mitigation effectiveness.

## 5. Related work and novelty boundary

The related-work analysis must establish how the proposed observable behavior differs from, or overlaps with, existing TLS handshake-exhaustion research.

A particularly important comparison is:

**Lee et al. (2026):** https://arxiv.org/abs/2607.12504

The comparison should investigate:

- The handshake phase at which their clients stop progressing.
- Whether ServerHello is received before abandonment.
- Whether connections are terminated with TCP RST, FIN, or silence.
- Whether the attack workload uses incomplete or completed handshakes.
- Which server-side resource costs are measured.
- Whether their detection approach uses observable handshake metadata or other signals.

The exact attack termination phase in the related work remains unresolved. No claim of a novel attack phase or fundamentally different attack mechanism should be made until this is clarified.

The study should distinguish its contribution in terms of passive observability, connection-level characterization, and lightweight detection, subject to the final literature comparison.

## 6. Threat model

### Attacker capabilities

The experimental attacker is a remote client capable of establishing TCP connections and initiating TLS 1.3 handshakes against the target server.

The primary controlled behavior is:

1. Establish a TCP connection.
2. Initiate a TLS 1.3 handshake.
3. Allow the server's final ServerHello to be observed.
4. Terminate the server-side TCP connection with a reset before continuing the normal client-side exchange.

The workload can be combined with benign TLS connections to create controlled mixtures.

### Defender capabilities

The passive monitoring system can observe:

- Cleartext TLS ClientHello and ServerHello metadata.
- TCP connection establishment and termination behavior.
- TCP resets and FIN flags.
- TLS record types and observable encrypted-record presence.
- Experiment timestamps and workload logs.

The sensor does not decrypt TLS application data, use session keys, modify packets, or block connections.

### Threat boundaries

The current study does not evaluate:

- TCP SYN floods.
- Malformed-certificate attacks.
- Application-layer denial-of-service attacks.
- Distributed botnet behavior.
- Cryptographic compromise.
- Active admission control or traffic filtering.

The controlled experiments use a single-server testbed and do not establish resilience against distributed attacks.

## 7. System architecture

The implemented system contains three primary components.

### 7.1 TLS server

An OpenSSL-based TLS 1.3 server supports the tested X25519 and X25519MLKEM768 key-exchange configurations.

### 7.2 Passive sensor

The sensor processes packet captures and reconstructs connection-level TLS and TCP metadata.

It does not decrypt encrypted handshake records.

### 7.3 Detection engine

The detector aggregates eligible connection records into time windows and calculates the abandonment-candidate ratio.

The detector reports alerts when the configured threshold is reached and the minimum eligible-flow requirement is satisfied.

Host telemetry is collected as experimental context, but it is not currently fused into the implemented detector.

## 8. Experimental environment

The prototype uses:

- WSL Ubuntu and Docker.
- OpenSSL 3.5.9.
- TLS 1.3 over TCP port 4433.
- X25519 and X25519MLKEM768 key-exchange configurations.
- tcpdump packet capture in the server network namespace.
- Python packet-processing sensor using dpkt and pandas.
- Docker host-container CPU, memory, and PID telemetry.
- Python experiment runner and per-run manifests.

The server container uses a Docker memory limit of approximately 6.05 GB. Host telemetry is sampled approximately every two seconds.

The hybrid configuration uses X25519MLKEM768 key establishment. The server certificate in the current testbed is conventional; therefore, the experiments do not demonstrate post-quantum authentication using ML-DSA.

## 9. Workload design and ground truth

### 9.1 Benign workload

The benign workload initiates TLS 1.3 connections and allows the client to proceed through its normal handshake behavior.

Client-side logs record connection attempts and outcomes.

### 9.2 Abandonment workload

The abandonment workload uses a TCP proxy to observe server responses and identify a complete ServerHello handshake record.

After observing the ServerHello, it waits for a configurable delay and then sends a TCP reset on the server-side connection.

The corrected workload records both the configured delay and the measured userspace interval between ServerHello observation and the reset operation.

### 9.3 Mixed workload

Mixed experiments combine benign and abandonment clients at controlled proportions.

The experiment runner records the requested rate, duration, concurrency, workload mode, TLS configuration, and abandonment fraction.

### 9.4 Ground-truth labeling

Benign and abandonment labels must come from the controlled workload schedule and client-side experiment logs, not from resource spikes or detector output.

Three concepts must remain separate:

1. **Workload ground truth:** What the experiment instructed the client to do.
2. **Sensor observation:** What the passive packet sensor reconstructed from captured traffic.
3. **Detector output:** Whether an observation window met the configured alert conditions.

A successful abandonment procedure means that the client observed ServerHello and sent the intended reset. It does not mean that the TLS handshake completed or that the server experienced resource exhaustion.

## 10. Passive sensor and observable features

The sensor reconstructs TLS connection records from packet captures using TCP stream reassembly.

Relevant fields include:

- ClientHello and ServerHello metadata.
- Negotiated key-exchange group.
- ClientHello lengths and key-share information.
- Final ServerHello parsing status.
- Client encrypted-record observations after the final ServerHello.
- TCP reset direction.
- Client FIN observations.
- Connection timing and packet statistics.

### 10.1 Important TLS 1.3 visibility limitation

After ServerHello, subsequent TLS 1.3 handshake messages are encrypted.

A passive sensor without session keys cannot distinguish the client's encrypted Finished message from subsequent encrypted application data.

Therefore, the sensor cannot directly prove that the client did not send Finished or that the TLS handshake failed.

The implemented observable signal is the absence of an observed client encrypted record after the final ServerHello, combined with TCP termination metadata.

### 10.2 Data-quality requirements

Before relying on an experimental dataset:

- Compare client attempts with observed TCP connections.
- Compare TCP connections with observed TLS ClientHello messages.
- Verify packet-capture start and stop boundaries.
- Investigate missing or duplicated reconstructed records.
- Record packet-capture drop statistics where available.
- Validate timestamp alignment.
- Preserve raw packet captures and original logs.
- Avoid pairing records solely by chronological order when connection identity cannot be established reliably.

The current load-scaling experiments showed matching client and sensor record totals at the tested rates. This does not replace broader TCP and TLS reconstruction validation.

## 11. Detection methodology

The current detector is a network-only, rolling-window threshold detector.

### 11.1 Eligible connections

A connection is eligible when the sensor successfully parses the final ServerHello:

`sh_final_parsed == 1`

### 11.2 Abandonment-candidate conditions

An eligible connection is classified as an observable abandonment candidate when:

- No client encrypted record is observed after the final ServerHello.
- The TCP reset is attributed to the client.
- No client FIN is observed.

In terms of the implemented features:

`cli_encrypted_record_seen_after_final_sh == 0`

`rst_by == "c"`

`fin_c == 0`

These conditions identify a network-observable candidate, not definitive proof of an incomplete TLS handshake.

### 11.3 Rolling-window ratio

For each observation window:

\[
R_w =
\frac{\text{Abandonment candidates in window }w}
{\text{Eligible final-ServerHello connections in window }w}
\]

An alert is generated when:

\[
R_w \geq \theta
\]

and the number of eligible connections meets the configured minimum-flow requirement.

The threshold and minimum-flow requirement are experimental parameters, not universally calibrated operating values.

### 11.4 Detector evaluation

The evaluation considers:

- Pure benign traffic.
- Pure abandonment traffic.
- Mixed workloads with different abandonment fractions.
- Multiple observation-window sizes.
- Different detection thresholds.
- Repeated experimental runs.
- Classical and hybrid TLS configurations.

The study reports window-level alert behavior and threshold sensitivity. Window observations from the same run are correlated and must not be treated as fully independent statistical trials.

## 12. Experimental results and evaluation

### 12.1 Baseline behavior

Controlled pure-benign and pure-abandonment experiments demonstrated that the implemented candidate conditions distinguish the two workload types in the test environment.

These results establish behavior under controlled workloads, not a production false-positive rate.

### 12.2 Mixed-workload experiments

Mixed experiments were conducted with 10%, 25%, and 50% abandonment fractions.

Four repeated hybrid 25% runs produced the following results at a threshold of 0.25:

| Window    | Alerts | Valid windows | Alert rate |
| --------- | -----: | ------------: | ---------: |
| 1 second  |    110 |           125 |      88.0% |
| 5 seconds |     22 |            28 |      78.6% |

A classical X25519 comparison using three repeated 25% runs produced:

| Window    | Alerts | Valid windows | Alert rate |
| --------- | -----: | ------------: | ---------: |
| 1 second  |     88 |            92 |      95.7% |
| 5 seconds |     17 |            21 |      81.0% |

At a threshold of 0.50, neither configuration generated alerts in these 25% mixed-workload comparisons.

These are descriptive results from the tested runs. They do not establish universal detection performance or statistically independent generalization.

### 12.3 Threshold sensitivity

The threshold sweep showed that alert behavior changes with the configured candidate-ratio threshold and the abandonment fraction.

The threshold of 0.25 was useful for the repeated 25% experiments, while 0.50 was more conservative in those experiments.

Neither threshold should be described as universally calibrated.

### 12.4 Classical and hybrid comparison

The observable post-ServerHello abandonment signature was present in both X25519 and X25519MLKEM768 experiments.

This supports the conclusion that the observed signal is not unique to hybrid post-quantum key establishment.

The PQ-related contribution is the evaluation of the monitoring approach in a hybrid TLS 1.3 deployment, not a claim that the abandonment signature itself is PQ-specific.

### 12.5 Load-scaling experiments

Four hybrid mixed-workload experiments were conducted at 25, 50, 100, and 150 connections per second.

All used:

- 30-second workload duration.
- Concurrency of 10.
- 25% requested abandonment fraction.
- Approximately two-second host telemetry sampling.

| Metric                   | 25 cps | 50 cps | 100 cps | 150 cps |
| ------------------------ | -----: | -----: | ------: | ------: |
| Client connections       |    751 |  1,500 |   3,000 |   4,500 |
| Mean CPU (%)             |   5.01 |   8.59 |   14.87 |   16.54 |
| Peak sampled CPU (%)     |   6.93 |  13.86 |   19.86 |   22.36 |
| Mean memory (MB)         |   2.99 |   2.98 |    2.98 |    2.97 |
| Peak sampled memory (MB) |   3.22 |   3.23 |    3.22 |    2.99 |
| Sensor records           |    751 |  1,500 |   3,000 |   4,500 |

All reconstructed records in these four runs contained a successfully parsed final ServerHello. Client totals and sensor-record totals matched.

CPU utilization increased with offered connection rate in these measurements. Memory usage remained approximately stable.

The measurements do not demonstrate resource exhaustion, maximum server capacity, or service degradation. The two-second telemetry interval may miss short-lived peaks.

### 12.6 Reset-delay validation

The corrected abandonment workload was smoke-tested with a configured 200 ms delay.

Three attempts produced measured userspace intervals of:

- 200.24 ms.
- 201.15 ms.
- 205.71 ms.

This validates the corrected timing instrumentation for the smoke test. It does not retroactively validate the timing of earlier experiments, which used an earlier workload implementation.

The measured interval is from userspace ServerHello detection to immediately before the reset operation, not an exact wire-level measurement.

## 13. Limitations and validity threats

The study has the following limitations:

1. **Passive visibility:** The sensor cannot decrypt TLS 1.3 encrypted handshake messages or prove that Finished was absent.

2. **Behavioral interpretation:** An observable abandonment candidate does not necessarily represent malicious intent or an unsuccessful TLS handshake.

3. **Controlled environment:** The results come from a single-server Docker testbed and do not establish distributed-attack resilience.

4. **Resource evidence:** The current measurements do not demonstrate resource exhaustion or legitimate-service degradation.

5. **Telemetry resolution:** Host telemetry is sampled approximately every two seconds, limiting the observation of short-lived resource peaks.

6. **Threshold calibration:** Detector thresholds are evaluated experimentally and are not universally calibrated.

7. **Run independence:** Multiple time windows within one experiment are correlated. Repeated-run variability must be reported separately.

8. **TLS configuration:** The study compares X25519 and X25519MLKEM768 key establishment but does not implement post-quantum certificate authentication.

9. **Historical workload timing:** Earlier abandonment experiments used a workload implementation whose reset-delay behavior was not verified. Historical results must not be described as having a controlled 20 ms delay.

10. **Related-work uncertainty:** The precise relationship between the observed abandonment phase and the attack mechanics in Lee et al. remains to be clarified.

## 14. Current implementation status

### Completed

- Docker-based TLS 1.3 experimental environment.
- Classical X25519 and hybrid X25519MLKEM768 handshake tests.
- Passive packet capture.
- TCP stream reassembly and TLS metadata sensor.
- Connection-level feature extraction.
- Experiment runner and per-run manifests.
- Benign, abandonment, and mixed workload modes.
- Host CPU, memory, and PID telemetry collection.
- Network-only rolling-ratio detector.
- Pure benign and pure abandonment baseline experiments.
- Mixed 10%, 25%, and 50% experiments.
- Four repeated hybrid 25% experiments.
- Threshold sweep.
- Three classical X25519 control experiments.
- Load-scaling experiments at 25–150 cps.
- Corrected abandonment delay measurement.
- Thirteen sensor unit tests passing.

### Remaining

- Complete the Lee et al. attack-mechanics and novelty comparison.
- Review the final detector implementation and reporting consistency.
- Validate the corrected client CSV schema with a fresh smoke test.
- Complete the final end-to-end regression checks.
- Consolidate figures, tables, and experimental results.
- Update the paper methodology and limitations.
- Freeze and document the prototype.

## 15. Immediate next steps

The remaining work follows this order:

1. **Related-work clarification:** Determine whether Lee et al. observe or intentionally create post-ServerHello abandonment.
2. **Detector audit:** Verify candidate-ratio computation, denominator handling, and reporting.
3. **Workload validation:** Confirm the corrected abandonment workload and CSV output schema.
4. **Final regression:** Run the sensor tests, compilation checks, and end-to-end capture-to-detection workflow.
5. **Prototype freeze:** Avoid introducing new detector architectures, ML, mitigation, or unrelated features.
6. **Paper preparation:** Consolidate the evidence and make every claim traceable to an experiment or source.

## 16. Non-claims

This research does not claim:

- That hybrid TLS always consumes more CPU or memory than classical TLS.
- That the observed abandonment signature is unique to post-quantum TLS.
- That every abandonment candidate is a malicious client.
- That the passive sensor proves the absence of TLS Finished.
- That the experiments demonstrate resource exhaustion.
- That the detector is production-ready or universally calibrated.
- That host telemetry provides per-handshake resource attribution.
- That the system provides active mitigation.
- That the current single-server testbed demonstrates distributed-botnet resilience.
- That the attack phase is novel relative to existing work before the related-work comparison is complete.

The central claim is narrower: the prototype passively extracts TLS 1.3 and TCP metadata, characterizes observable client abandonment after the final ServerHello, and evaluates a lightweight rolling-ratio detector under controlled classical and hybrid TLS workloads.
