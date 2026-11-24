import argparse
import csv
import re
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path


def run_handshake(host, port, group, timeout):
    command = [
        "openssl", "s_client",
        "-connect", f"{host}:{port}",
        "-tls1_3",
        "-groups", group,
        "-no_ticket",
        "-brief",
    ]

    started_at = datetime.now(timezone.utc).isoformat()
    start = time.perf_counter()

    try:
        result = subprocess.run(
            command,
            input="",
            text=True,
            capture_output=True,
            timeout=timeout,
        )
        exit_code = result.returncode
        output = result.stdout + result.stderr
    except subprocess.TimeoutExpired:
        exit_code = -1
        output = "CLIENT_TIMEOUT"

    duration_ms = (time.perf_counter() - start) * 1000

    match = re.search(r"Negotiated TLS1\.3 group:\s*(\S+)", output)
    if not match:
        match = re.search(r"Peer Temp Key:\s*([^,\n]+)", output)

    negotiated_group = match.group(1).strip() if match else ""

    success = (
        exit_code == 0
        and "CONNECTION ESTABLISHED" in output
        and bool(negotiated_group)
    )

    return {
        "timestamp_utc": started_at,
        "requested_group": group,
        "negotiated_group": negotiated_group,
        "success": int(success),
        "exit_code": exit_code,
        "client_observed_duration_ms": round(duration_ms, 3),
    }


def main():
    parser = argparse.ArgumentParser(
        description="Generate a controlled sequential TLS 1.3 workload."
    )
    parser.add_argument("--host", default="172.17.0.2")
    parser.add_argument("--port", type=int, default=4433)
    parser.add_argument("--group", default="X25519MLKEM768")
    parser.add_argument("--rate", type=float, default=1.0,
                        help="Target connections per second.")
    parser.add_argument("--duration", type=int, default=60,
                        help="Workload duration in seconds.")
    parser.add_argument("--timeout", type=float, default=10.0)
    parser.add_argument("--output", default="/results/benign.csv")
    args = parser.parse_args()

    if args.rate <= 0 or args.duration <= 0:
        parser.error("--rate and --duration must be positive")

    interval = 1.0 / args.rate
    output_path = Path(args.output)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    fields = [
        "timestamp_utc",
        "requested_group",
        "negotiated_group",
        "success",
        "exit_code",
        "client_observed_duration_ms",
    ]

    rows = []
    experiment_start = time.monotonic()
    deadline = experiment_start + args.duration
    next_attempt = experiment_start
    attempt = 0

    while True:
        now = time.monotonic()
        if now >= deadline:
            break

        delay = next_attempt - now
        if delay > 0:
            time.sleep(min(delay, deadline - now))

        if time.monotonic() >= deadline:
            break

        row = run_handshake(
            args.host, args.port, args.group, args.timeout
        )
        rows.append(row)
        attempt += 1

        print(
            f"Attempt {attempt}: success={row['success']}, "
            f"group={row['negotiated_group'] or 'unknown'}, "
            f"duration={row['client_observed_duration_ms']} ms",
            flush=True,
        )

        next_attempt += interval
        now = time.monotonic()
        if next_attempt < now:
            missed_slots = int((now - next_attempt) // interval) + 1
            next_attempt += missed_slots * interval

    with output_path.open("w", newline="") as file:
        writer = csv.DictWriter(file, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)

    successes = sum(row["success"] for row in rows)
    print(
        f"\nFinished: {len(rows)} attempts, {successes} successful. "
        f"Results: {output_path}",
        flush=True,
    )


if __name__ == "__main__":
    main()
