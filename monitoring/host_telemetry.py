
#!/usr/bin/env python3
"""Collect timestamped Docker container resource telemetry."""

import argparse
import csv
import json
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path


FIELDS = [
    "timestamp_utc",
    "container_name",
    "cpu_percent",
    "memory_usage_bytes",
    "memory_limit_bytes",
    "memory_percent",
    "pids",
]


def docker_stats(container):
    command = [
        "docker",
        "stats",
        "--no-stream",
        "--format",
        "{{json .}}",
        container,
    ]

    result = subprocess.run(
        command,
        capture_output=True,
        text=True,
        check=True,
        timeout=10,
    )

    return json.loads(result.stdout.strip())



def parse_bytes(value):
    """Convert Docker's human-readable byte value into bytes."""
    value = value.strip()

    units = {
        "B": 1,
        "kB": 1000,
        "MB": 1000**2,
        "GB": 1000**3,
        "TB": 1000**4,
        "KiB": 1024,
        "MiB": 1024**2,
        "GiB": 1024**3,
        "TiB": 1024**4,
    }

    for unit in sorted(units, key=len, reverse=True):
        if value.endswith(unit):
            number = float(value[:-len(unit)])
            return int(number * units[unit])

    raise ValueError(f"Unrecognized Docker memory unit: {value}")



def collect(container):
    stats = docker_stats(container)

    memory_usage, memory_limit = stats["MemUsage"].split(" / ")

    return {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "container_name": container,
        "cpu_percent": float(stats["CPUPerc"].rstrip("%")),
        "memory_usage_bytes": parse_bytes(memory_usage),
        "memory_limit_bytes": parse_bytes(memory_limit),
        "memory_percent": float(stats["MemPerc"].rstrip("%")),
        "pids": int(stats["PIDs"]),
    }


def main():
    parser = argparse.ArgumentParser(
        description="Collect Docker container CPU and memory telemetry."
    )
    parser.add_argument("--container", default="pqtls-server")
    parser.add_argument("--interval", type=float, default=1.0)
    parser.add_argument("--duration", type=float, default=60.0)
    parser.add_argument("--output", default="results/host_telemetry.csv")
    args = parser.parse_args()

    if args.interval <= 0 or args.duration <= 0:
        parser.error("--interval and --duration must be positive")

    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)

    start = time.monotonic()
    deadline = start + args.duration
    next_sample = start
    count = 0

    with output.open("w", newline="") as file:
        writer = csv.DictWriter(file, fieldnames=FIELDS)
        writer.writeheader()
        file.flush()

        while time.monotonic() < deadline:
            row = collect(args.container)
            writer.writerow(row)
            file.flush()
            count += 1

            print(
                f"Sample {count}: "
                f"CPU={row['cpu_percent']:.2f}%, "
                f"Memory={row['memory_usage_bytes']} bytes, "
                f"PIDs={row['pids']}",
                flush=True,
            )

            next_sample += args.interval
            delay = next_sample - time.monotonic()

            if delay > 0:
                time.sleep(delay)
            else:
                next_sample = time.monotonic()

    print(f"\nCollected {count} samples: {output}", flush=True)


if __name__ == "__main__":
    main()
