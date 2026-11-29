import csv
import json
from pathlib import Path
from datetime import datetime, timezone

RESULTS = Path("results")
MAX_DELTA_MS = 100

connection_rows = []
host_rows = []
excluded = []

for run_dir in sorted(RESULTS.glob("run_*")):
    manifest_path = run_dir / "manifest.json"
    if not manifest_path.exists():
        continue

    manifest = json.loads(manifest_path.read_text())
    if manifest.get("status") != "completed":
        continue

    cfg = manifest["configuration"]
    metadata = {
        "run_id": manifest["run_id"],
        "tls_group": cfg.get("tls_group", ""),
        "target_rate_cps": cfg.get("target_rate_cps", ""),
        "client_duration_seconds": cfg.get("client_duration_seconds", ""),
        "client_mode": cfg.get("client_mode", "sequential"),
        "client_concurrency": cfg.get("client_concurrency", 1),
    }

    # Preserve host telemetry independently at its original sampling rate.
    host_path = run_dir / "host_telemetry.csv"
    if host_path.exists():
        with host_path.open(newline="") as f:
            for row in csv.DictReader(f):
                host_rows.append({
                    **metadata,
                    **{f"host_{k}": v for k, v in row.items()},
                })

    client_path = run_dir / "client.csv"
    network_path = run_dir / "network_features.csv"

    if not client_path.exists() or not network_path.exists():
        excluded.append((run_dir.name, "missing client/network CSV"))
        continue

    with client_path.open(newline="") as f:
        clients = list(csv.DictReader(f))
    with network_path.open(newline="") as f:
        networks = list(csv.DictReader(f))

    if len(clients) != len(networks):
        excluded.append((
            run_dir.name,
            f"record count mismatch: client={len(clients)}, network={len(networks)}"
        ))
        continue

    clients.sort(key=lambda r: datetime.fromisoformat(
        r["timestamp_utc"]).timestamp())
    networks.sort(key=lambda r: float(r["t_start"]))

    run_pairs = []
    valid = True

    for client, network in zip(clients, networks):
        client_time = datetime.fromisoformat(
            client["timestamp_utc"]).timestamp()
        network_time = float(network["t_start"])
        delta_ms = abs(client_time - network_time) * 1000

        if delta_ms > MAX_DELTA_MS:
            excluded.append((
                run_dir.name,
                f"timestamp difference {delta_ms:.1f} ms exceeds {MAX_DELTA_MS} ms"
            ))
            valid = False
            break

        network_utc = datetime.fromtimestamp(
            network_time, timezone.utc).isoformat()

        run_pairs.append({
            **metadata,
            "client_network_delta_ms": round(delta_ms, 3),
            "network_timestamp_utc": network_utc,
            **{f"client_{k}": v for k, v in client.items()},
            **{f"network_{k}": v for k, v in network.items()},
        })

    if valid:
        connection_rows.extend(run_pairs)

def write_csv(path, rows):
    if not rows:
        print(f"No rows to write: {path}")
        return
    fields = list(dict.fromkeys(
        key for row in rows for key in row.keys()
    ))
    with path.open("w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)

write_csv(RESULTS / "benign_connection_dataset.csv", connection_rows)
write_csv(RESULTS / "benign_host_telemetry_dataset.csv", host_rows)

print(f"Connection-level rows: {len(connection_rows)}")
print(f"Host telemetry rows:   {len(host_rows)}")
print(f"Excluded runs:         {len(excluded)}")
for run_id, reason in excluded:
    print(f"  {run_id}: {reason}")
