#!/usr/bin/env bash
# Capture one real hybrid (X25519MLKEM768) handshake in Docker and run the sensor on it.
# Run in WSL from the repo root with Docker Desktop running:  bash scripts/smoke_test.sh
set -euo pipefail
mkdir -p out
docker run --rm -v "$PWD/out:/out" debian:trixie-slim bash -c '
set -e
apt-get update -qq >/dev/null && apt-get install -y -qq openssl tcpdump tshark procps >/dev/null 2>&1
openssl version
cd /tmp
openssl req -x509 -newkey rsa:2048 -nodes -keyout k.pem -out c.pem -subj /CN=localhost -days 2 2>/dev/null
tcpdump -i lo -U -w /out/hybrid.pcap "tcp port 4433" 2>/dev/null &
sleep 1
openssl s_server -accept 4433 -cert c.pem -key k.pem -groups X25519MLKEM768:X25519 -www >/dev/null 2>&1 &
sleep 1
echo "--- hybrid client"
echo | openssl s_client -connect localhost:4433 -groups X25519MLKEM768 2>&1 | grep -iE "negotiated|temp key|group" || true
echo "--- classical-only client"
echo | openssl s_client -connect localhost:4433 -groups X25519 2>&1 | grep -iE "negotiated|temp key|group" || true
sleep 1; pkill tcpdump || true; sleep 1
echo "--- tshark view"
tshark -r /out/hybrid.pcap -Y "tls.handshake.type==1 || tls.handshake.type==2" -T fields \
  -e frame.len -e tls.handshake.type -e tls.handshake.extensions_supported_group \
  -e tls.handshake.extensions_key_share_group -e tls.handshake.extensions_key_share_key_exchange_length
'
echo "--- sensor"
python -m sensor.handshakes out/hybrid.pcap -o out/hybrid.csv --port 4433
python - <<'P'
import pandas as pd
d = pd.read_csv("out/hybrid.csv")
print(d[[
    "ch_groups",
    "ch_ks_groups",
    "ch_ks_lens",
    "ch_len",
    "ch_segments",
    "sh_group",
    "sh_ks_len",
    "cli_encrypted_records_after_sh",
    "observed_state",
    "t_first_cli_encrypted_ms",
]].to_string(index=False))
P
