import argparse
import csv
import re
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path


def run_handshake(host, port, group, timeout):
    started_at = datetime.now(timezone.utc).isoformat()
    start = time.perf_counter()

    command = [
        "openssl", "s_client",
        "-connect", f"{host}:{port}",
        "-tls1_3",
        "-groups", group,
        "-no_ticket",
        "-brief",
    ]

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
        description="Generate a bounded-concurrency TLS 1.3 workload."
    )
    parser.add_argument("--host", default="172.17.0.2")
    parser.add_argument("--port", type=int, default=4433)
    parser.add_argument("--group", default="X25519MLKEM768")
    parser.add_argument("--rate", type=float, default=1.0,
                        help="Target connection attempts per second.")
    parser.add_argument("--duration", type=int, default=60,
                        help="Workload submission duration in seconds.")
    parser.add_argument("--concurrency", type=int, default=4,
                        help="Maximum simultaneous client connections.")
    parser.add_argument("--timeout", type=float, default=10.0)
    parser.add_argument("--output", default="/results/concurrent.csv")
    args = parser.parse_args()

    if args.rate <= 0 or args.duration <= 0:
        parser.error("--rate and --duration must be positive")
    if args.concurrency <= 0 or args.timeout <= 0:
        parser.error("--concurrency and --timeout must be positive")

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
    skipped_slots = 0
    max_observed_in_flight = 0

    experiment_start = time.monotonic()
    deadline = experiment_start + args.duration
    next_attempt = experiment_start

    executor = ThreadPoolExecutor(max_workers=args.concurrency)
    pending = set()

    try:
        while True:
            now = time.monotonic()
            if now >= deadline:
                break

            delay = next_attempt - now
            if delay > 0:
                time.sleep(min(delay, max(0, deadline - now)))

            if time.monotonic() >= deadline:
                break

            completed = {future for future in pending if future.done()}
            for future in completed:
                rows.append(future.result())
            pending.difference_update(completed)

            if len(pending) >= args.concurrency:
                skipped_slots += 1
            else:
                future = executor.submit(
                    run_handshake,
                    args.host,
                    args.port,
                    args.group,
                    args.timeout,
                )
                pending.add(future)
                max_observed_in_flight = max(
                    max_observed_in_flight, len(pending)
                )

            next_attempt += interval
            now = time.monotonic()
            if next_attempt < now:
                missed = int((now - next_attempt) // interval) + 1
                skipped_slots += missed
                next_attempt += missed * interval

        for future in as_completed(pending):
            rows.append(future.result())

    finally:
        executor.shutdown(wait=True)

    rows.sort(key=lambda row: row["timestamp_utc"])

    with output_path.open("w", newline="") as file:
        writer = csv.DictWriter(file, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)

    successes = sum(row["success"] for row in rows)
    failures = len(rows) - successes
    achieved_rate = len(rows) / args.duration

    print("\nWorkload finished.")
    print(f"Submitted attempts: {len(rows)}")
    print(f"Successful handshakes: {successes}")
    print(f"Failed handshakes: {failures}")
    print(f"Skipped schedule slots: {skipped_slots}")
    print(f"Target rate: {args.rate:.2f} attempts/sec")
    print(f"Achieved submission rate: {achieved_rate:.2f} attempts/sec")
    print(f"Maximum observed in-flight clients: {max_observed_in_flight}")
    print(f"Maximum configured concurrency: {args.concurrency}")
    print(f"Results: {output_path}", flush=True)


if __name__ == "__main__":
    main()
