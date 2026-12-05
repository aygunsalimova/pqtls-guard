import argparse
import csv
import select
import socket
import struct
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path


def has_server_hello(data):
    """Detect a ServerHello in a complete TLS handshake record."""
    pos = 0
    while pos + 5 <= len(data):
        content_type = data[pos]
        length = int.from_bytes(data[pos + 3 : pos + 5], "big")

        if pos + 5 + length > len(data):
            break

        payload = data[pos + 5 : pos + 5 + length]
        if content_type == 22 and payload and payload[0] == 2:
            return True

        pos += 5 + length

    return False


def run_one(host, port, group, reset_delay, timeout):
    started_at = datetime.now(timezone.utc).isoformat()
    start = time.perf_counter()

    result = {
        "server_bytes": 0,
        "server_hello": False,
        "reset_sent": False,
        "error": "",
        "actual_reset_delay_ms": None,
    }

    listener = socket.socket()
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    listener.settimeout(timeout)
    proxy_port = listener.getsockname()[1]

    def relay():
        client = server = None

        try:
            client, _ = listener.accept()
            server = socket.create_connection((host, port), timeout=timeout)

            client.setblocking(False)
            server.setblocking(False)

            received = bytearray()
            deadline = time.monotonic() + timeout
            reset_at = None

            server_hello_seen_at = None

            while time.monotonic() < deadline:
                readable, _, _ = select.select([client, server], [], [], 0.01)

                if client in readable:
                    data = client.recv(65535)
                    if not data:
                        break
                    server.sendall(data)

                if server in readable:
                    data = server.recv(65535)
                    if not data:
                        break

                    result["server_bytes"] += len(data)
                    received.extend(data)

                    server_hello_seen_at = None

                    if not result["server_hello"]:
                        result["server_hello"] = has_server_hello(received)
                        if result["server_hello"]:
                            server_hello_seen_at = time.monotonic()

                    if result["server_hello"]:
                        # Wait after observing a complete ServerHello before sending RST.
                        if reset_delay > 0:
                            time.sleep(reset_delay)
                        # Abort the server-side TCP connection with RST.
                        result["actual_reset_delay_ms"] = round(
                            (time.monotonic() - server_hello_seen_at) * 1000,
                            3,
                        )
                        server.setsockopt(
                            socket.SOL_SOCKET,
                            socket.SO_LINGER,
                            struct.pack("ii", 1, 0),
                        )
                        server.close()
                        server = None
                        result["reset_sent"] = True

                        # Close the local proxy side to release s_client.
                        client.close()
                        client = None
                        break

            if not result["server_hello"]:
                result["error"] = "ServerHello not observed"
            elif not result["reset_sent"]:
                result["error"] = "Reset not sent before timeout"

        except Exception as exc:
            result["error"] = str(exc)

        finally:
            if server:
                server.close()
            if client:
                client.close()
            listener.close()

    thread = threading.Thread(target=relay, daemon=True)
    thread.start()

    proc = None

    try:
        proc = subprocess.Popen(
            [
                "openssl",
                "s_client",
                "-connect",
                f"127.0.0.1:{proxy_port}",
                "-tls1_3",
                "-groups",
                group,
                "-no_ticket",
                "-quiet",
            ],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

        thread.join(timeout + 2)

        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=1)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()

        if thread.is_alive():
            result["error"] = "Relay timed out"
            listener.close()
            thread.join(1)

    except Exception as exc:
        result["error"] = str(exc)

    finally:
        if proc is not None and proc.poll() is None:
            proc.kill()
            proc.wait()

    duration_ms = (time.perf_counter() - start) * 1000

    return {
        "timestamp_utc": started_at,
        "requested_group": group,
        "server_hello_observed": int(result["server_hello"]),
        "server_response_bytes": result["server_bytes"],
        "reset_sent": int(result["reset_sent"]),
        "success": int(result["server_hello"] and result["reset_sent"]),
        "reset_delay_ms": round(reset_delay * 1000, 3),
        "duration_ms": round(duration_ms, 3),
        "error": result["error"],
        "actual_reset_delay_ms": result["actual_reset_delay_ms"],
    }


def main():
    parser = argparse.ArgumentParser(
        description="Generate controlled post-ServerHello TLS abandonment."
    )
    parser.add_argument("--host", default="172.17.0.2")
    parser.add_argument("--port", type=int, default=4433)
    parser.add_argument("--group", default="X25519MLKEM768")
    parser.add_argument("--rate", type=float, default=1.0)
    parser.add_argument("--duration", type=float, default=10)
    parser.add_argument("--concurrency", type=int, default=4)
    parser.add_argument("--reset-delay", type=float, default=0.02)
    parser.add_argument("--timeout", type=float, default=5)
    parser.add_argument("--output", default="/results/abandon.csv")
    args = parser.parse_args()

    if args.rate <= 0 or args.duration <= 0:
        parser.error("--rate and --duration must be positive")
    if args.concurrency <= 0 or args.timeout <= 0:
        parser.error("--concurrency and --timeout must be positive")
    if args.reset_delay < 0:
        parser.error("--reset-delay cannot be negative")

    output_path = Path(args.output)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    fields = [
        "timestamp_utc",
        "requested_group",
        "server_hello_observed",
        "server_response_bytes",
        "reset_sent",
        "success",
        "reset_delay_ms",
        "actual_reset_delay_ms",
        "duration_ms",
        "error",
    ]

    rows = []
    skipped_slots = 0
    max_in_flight = 0

    interval = 1.0 / args.rate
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
                time.sleep(min(delay, deadline - now))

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
                    run_one,
                    args.host,
                    args.port,
                    args.group,
                    args.reset_delay,
                    args.timeout,
                )
                pending.add(future)
                max_in_flight = max(max_in_flight, len(pending))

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

    print("\nAbandonment workload finished.")
    print(f"Submitted attempts: {len(rows)}")
    print(f"Successful abandonments: {successes}")
    print(f"Failed attempts: {failures}")
    print(f"Skipped schedule slots: {skipped_slots}")
    print(f"Target rate: {args.rate:.2f} attempts/sec")
    print(f"Achieved submission rate: " f"{len(rows) / args.duration:.2f} attempts/sec")
    print(f"Maximum observed in-flight: {max_in_flight}")
    print(f"Configured concurrency: {args.concurrency}")
    print(f"Results: {output_path}", flush=True)


if __name__ == "__main__":
    main()
