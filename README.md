# pqtls-guard

Passive monitor for post-quantum hybrid TLS 1.3 handshakes. Reads only cleartext
handshake metadata (no keys, no decryption) and aims to detect (1) silent
posture drift/downgrade and (2) handshake-exhaustion attacks, with closed-loop mitigation.

## Layout
- `sensor/handshakes.py`  pcap -> one CSV row per TLS connection
- `tests/`                unit tests on synthetic pcaps (`python -m unittest discover -s tests`)
- `scripts/smoke_test.sh` real hybrid capture in Docker + sensor run
- `analysis/cic/`         scripts used to audit CIC-PQC_OAV v1 (E0/E1/E3)
- `testbed/`              Docker Compose testbed (next step)
- `docs/`                 notes, decisions, results log

## Setup (WSL Ubuntu)
    python3 -m venv ~/venvs/pqtls && source ~/venvs/pqtls/bin/activate
    pip install -r requirements.txt
    python -m unittest discover -s tests
    bash scripts/smoke_test.sh

    Terminal code:
    cd ~/pqtls-guard
    source .venv/bin/activate