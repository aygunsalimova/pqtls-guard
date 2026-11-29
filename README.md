# PQTLS-Guard

PQTLS-Guard is a passive monitoring prototype for TLS 1.3 handshakes,
including post-quantum hybrid key exchange.

It extracts observable handshake metadata from packet captures and collects
server-container resource telemetry. It does not require TLS session keys
or decrypt encrypted application data.

The current experimental focus is **TLS handshake exhaustion**. The completed
experiments establish a preliminary benign-workload baseline. Attack detection
and mitigation effectiveness have not yet been experimentally validated.

## Current capabilities

- Extract TLS 1.3 handshake and connection features from PCAP files.
- Identify offered and negotiated key-exchange groups.
- Record connection timing, packet counts, byte counts, and retransmissions.
- Collect server-container CPU, memory, and process-count telemetry.
- Run reproducible TLS client workloads against a Docker-based test server.
- Export experiment data for offline analysis.

## Repository layout

- `sensor/handshakes.py` — PCAP-to-CSV network feature extraction.
- `monitoring/` — server-container resource telemetry.
- `client/` — sequential and concurrent TLS client workloads.
- `capture/` — packet-capture container configuration.
- `scripts/run_experiment.py` — experiment orchestration.
- `analysis/` — dataset construction and analysis scripts.
- `tests/` — sensor unit tests using synthetic PCAPs.
- `docs/experimental-results.md` — completed benign baseline and limitations.
- `docs/` — supporting notes and sample data.

## Setup (WSL Ubuntu)

Create and activate the virtual environment:

    python3 -m venv .venv
    source .venv/bin/activate

Install dependencies:

    pip install -r requirements.txt

Run unit tests:

    python -m unittest discover -s tests

Run the sensor smoke test:

    bash scripts/smoke_test.sh

## Experimental status

The current benign connection dataset contains 50 successfully completed
client observations from five runs. The separate host telemetry dataset
contains 57 samples from nine completed runs.

Four higher-rate runs were excluded from connection-level analysis because
the number of extracted network records did not match the number of client
attempts.

No attack workload has yet been evaluated. Detection accuracy, generalization
to held-out attack scenarios, and mitigation effectiveness therefore remain
open evaluation tasks.

See [Experimental Results](docs/experimental-results.md) for methodology,
measurements, and limitations.
