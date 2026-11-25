
#!/usr/bin/env python3
"""Orchestrate a controlled PQ-TLS experiment."""

import argparse
import json
import subprocess
import sys
import time
import uuid

from datetime import datetime, timezone
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent

SERVER_CONTAINER = "pqtls-server"
CLIENT_IMAGE = "pqtls-guard-client:dev"
CAPTURE_IMAGE = "pqtls-guard-capture:dev"

SERVER_PORT = 4433
TELEMETRY_INTERVAL = 2.0


# imports, configuration, and helper functions

def utc_now():
    """Return the current UTC timestamp in ISO 8601 format."""
    return datetime.now(timezone.utc).isoformat()


def run_command(command, check=True):
    """Run a command and return its completed process."""
    return subprocess.run(
        command,
        cwd=ROOT,
        text=True,
        capture_output=True,
        check=check,
    )


def get_server_ip():
    """Discover the server's IPv4 address on its Docker network."""
    result = run_command([
        "docker",
        "inspect",
        SERVER_CONTAINER,
        "--format",
        "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}",
    ])

    address = result.stdout.strip()

    if not address:
        raise RuntimeError("Could not discover the server container IP.")

    return address


def create_run_directory(group, rate):
    """Create a unique directory for one experiment."""
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    run_id = f"run_{timestamp}_{group.lower()}_{rate:g}cps"

    output_dir = ROOT / "results" / run_id
    output_dir.mkdir(parents=True, exist_ok=False)

    return run_id, output_dir


def write_manifest(output_dir, manifest):
    """Write experiment metadata to JSON."""
    path = output_dir / "manifest.json"

    with path.open("w") as file:
        json.dump(manifest, file, indent=2)

    return path


# start and manage packet capture and host telemetry

def start_capture(run_id, output_dir):
    """Start tcpdump in the server's network namespace."""
    container_name = f"pqtls-capture-{run_id}"

    pcap_path = output_dir / "capture.pcap"
    log_path = output_dir / "capture.log"

    log_file = log_path.open("w")

    command = [
        "docker", "run",
        "--rm",
        "--name", container_name,
        "--network", f"container:{SERVER_CONTAINER}",
        "-v", f"{output_dir}:/capture",
        CAPTURE_IMAGE,
        "tcpdump",
        "-i", "eth0",
        "-nn",
        "-s", "0",
        "-U",
        "-w", "/capture/capture.pcap",
        "tcp", "port", str(SERVER_PORT),
    ]

    process = subprocess.Popen(
        command,
        cwd=ROOT,
        stdout=log_file,
        stderr=subprocess.STDOUT,
    )


    startup_deadline = time.monotonic() + 10

    while time.monotonic() < startup_deadline:
        if process.poll() is not None:
            log_file.close()
            raise RuntimeError(
                f"Packet capture failed to start. See {log_path}"
            )

        status = run_command([
            "docker", "inspect",
            container_name,
            "--format",
            "{{.State.Running}}",
        ], check=False)

        if status.returncode == 0 and status.stdout.strip() == "true":
            break

        time.sleep(0.25)

    else:
        run_command(
            ["docker", "stop", container_name],
            check=False,
        )

        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.terminate()
            process.wait(timeout=5)

        log_file.close()
        raise RuntimeError(
            f"Packet capture did not become ready within 10 seconds. "
            f"See {log_path}"
        )


    return {
        "process": process,
        "log_file": log_file,
        "container_name": container_name,
        "pcap_path": pcap_path,
        "started_at": utc_now(),
    }



def stop_capture(capture):
    """Stop tcpdump and allow the PCAP file to close cleanly."""
    process = capture["process"]
    container_name = capture["container_name"]

    if process.poll() is None:
        stop_result = run_command(
            ["docker", "stop", container_name],
            check=False,
        )

        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            run_command(
                ["docker", "kill", container_name],
                check=False,
            )

            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.terminate()
                process.wait(timeout=5)

    capture["log_file"].close()
    capture["finished_at"] = utc_now()


def start_telemetry(output_dir, duration):
    """Start host telemetry collection."""
    telemetry_path = output_dir / "host_telemetry.csv"
    log_path = output_dir / "telemetry.log"

    log_file = log_path.open("w")

    command = [
        sys.executable,
        str(ROOT / "monitoring" / "host_telemetry.py"),
        "--container", SERVER_CONTAINER,
        "--interval", str(TELEMETRY_INTERVAL),
        "--duration", str(duration + 5),
        "--output", str(telemetry_path),
    ]

    process = subprocess.Popen(
        command,
        cwd=ROOT,
        stdout=log_file,
        stderr=subprocess.STDOUT,
    )

    return {
        "process": process,
        "log_file": log_file,
        "csv_path": telemetry_path,
        "started_at": utc_now(),
    }


def stop_telemetry(telemetry):
    """Wait for telemetry collection to finish."""
    process = telemetry["process"]

    try:
        process.wait(timeout=15)
    except subprocess.TimeoutExpired:
        process.terminate()
        process.wait(timeout=5)

    telemetry["log_file"].close()
    telemetry["finished_at"] = utc_now()

    if process.returncode != 0:
        raise RuntimeError(
            "Host telemetry collector failed. "
            f"See {telemetry['csv_path'].parent / 'telemetry.log'}"
        )


# client workload execution and offline network-feature extraction

def run_client(output_dir, server_ip, group, rate, duration,
               mode="sequential", concurrency=4):
    """Run the controlled TLS workload in a Docker client container."""
    container_name = f"pqtls-client-{output_dir.name}"

    if mode not in ("sequential", "concurrent"):
        raise ValueError("mode must be 'sequential' or 'concurrent'")

    client_script = (
        "/app/benign.py" if mode == "sequential"
        else "/app/concurrent_client.py"
    )

    client_path = output_dir / "client.csv"
    log_path = output_dir / "client.log"

    command = [
        "docker", "run",
        "--rm",
        "--name", container_name,
        "-v", f"{output_dir}:/results",
        CLIENT_IMAGE,
        "python3", client_script,
        "--host", server_ip,
        "--port", str(SERVER_PORT),
        "--group", group,
        "--rate", str(rate),
        "--duration", str(duration),
        "--output", "/results/client.csv",
    ]

    if mode == "concurrent":
        command.extend(["--concurrency", str(concurrency)])

    started_at = utc_now()

    with log_path.open("w") as log_file:
        process = subprocess.run(
            command,
            cwd=ROOT,
            stdout=log_file,
            stderr=subprocess.STDOUT,
            check=False,
        )

    finished_at = utc_now()

    if process.returncode != 0:
        raise RuntimeError(
            f"Client workload failed. See {log_path}"
        )

    if not client_path.exists():
        raise RuntimeError("Client CSV was not created.")

    return {
        "csv_path": client_path,
        "log_path": log_path,
        "started_at": started_at,
        "finished_at": finished_at,
        "exit_code": process.returncode,
    }


def extract_network_features(output_dir):
    """Extract TLS connection features from the captured PCAP."""
    pcap_path = output_dir / "capture.pcap"
    features_path = output_dir / "network_features.csv"
    log_path = output_dir / "sensor.log"

    if not pcap_path.exists() or pcap_path.stat().st_size == 0:
        raise RuntimeError("PCAP file is missing or empty.")

    command = [
        sys.executable,
        "-m", "sensor.handshakes",
        str(pcap_path),
        "-o", str(features_path),
        "--port", str(SERVER_PORT),
    ]

    result = run_command(command, check=False)

    log_path.write_text(
        result.stdout + result.stderr
    )

    if result.returncode != 0:
        raise RuntimeError(
            f"Network feature extraction failed. See {log_path}"
        )

    if not features_path.exists():
        raise RuntimeError("Network feature CSV was not created.")

    print(result.stdout.strip(), flush=True)

    return {
        "csv_path": features_path,
        "log_path": log_path,
    }


# main orchestration function and command-line arguments

def main():
    parser = argparse.ArgumentParser(
        description="Run a synchronized PQ-TLS experiment."
    )

    parser.add_argument(
        "--group",
        default="X25519MLKEM768",
        help="TLS key exchange group.",
    )
    parser.add_argument(
        "--rate",
        type=float,
        default=1.0,
        help="Target client connections per second.",
    )
    parser.add_argument(
        "--duration",
        type=int,
        default=60,
        help="Client workload duration in seconds.",
    )
    parser.add_argument(
        "--mode",
        choices=["sequential", "concurrent"],
        default="sequential",
        help="Client workload execution mode.",
    )
    parser.add_argument(
        "--concurrency",
        type=int,
        default=4,
        help="Maximum simultaneous client connections in concurrent mode.",
    )

    args = parser.parse_args()

    if args.rate <= 0 or args.duration <= 0:
        parser.error("--rate and --duration must be positive")
    if args.concurrency <= 0:
        parser.error("--concurrency must be positive")

    run_id, output_dir = create_run_directory(
        args.group, args.rate
    )

    manifest = {
        "run_id": run_id,
        "status": "initializing",
        "created_at": utc_now(),
        "configuration": {
            "server_container": SERVER_CONTAINER,
            "server_port": SERVER_PORT,
            "client_image": CLIENT_IMAGE,
            "capture_image": CAPTURE_IMAGE,
            "tls_group": args.group,
            "target_rate_cps": args.rate,
            "client_duration_seconds": args.duration,
            "client_mode": args.mode,
            "client_concurrency": args.concurrency,
            "telemetry_interval_seconds": TELEMETRY_INTERVAL,
        },
        "components": {},
    }

    capture = None
    telemetry = None

    write_manifest(output_dir, manifest)

    print(f"Experiment: {run_id}", flush=True)
    print(f"Output directory: {output_dir}", flush=True)

    try:
        server_ip = get_server_ip()
        manifest["configuration"]["server_ip"] = server_ip

        print(f"Server IP: {server_ip}", flush=True)

        print("\n[1/4] Starting packet capture...", flush=True)
        capture = start_capture(run_id, output_dir)
        manifest["components"]["capture"] = {
            "started_at": capture["started_at"],
            "pcap": str(capture["pcap_path"].relative_to(ROOT)),
        }

        print("\n[2/4] Starting host telemetry...", flush=True)
        telemetry = start_telemetry(output_dir, args.duration)
        manifest["components"]["telemetry"] = {
            "started_at": telemetry["started_at"],
            "csv": str(telemetry["csv_path"].relative_to(ROOT)),
        }

        # Allow capture and telemetry to initialize before traffic begins.
        time.sleep(2)

        print("\n[3/4] Running client workload...", flush=True)
        client = run_client(
            output_dir,
            server_ip,
            args.group,
            args.rate,
            args.duration,
            args.mode,
            args.concurrency,
        )

        manifest["components"]["client"] = {
            "started_at": client["started_at"],
            "finished_at": client["finished_at"],
            "exit_code": client["exit_code"],
            "csv": str(client["csv_path"].relative_to(ROOT)),
        }

        manifest["status"] = "workload_completed"
        write_manifest(output_dir, manifest)

    except Exception as error:
        manifest["status"] = "failed"
        manifest["error"] = str(error)
        raise


    finally:
        cleanup_errors = []

        if capture is not None:
            print("\nStopping packet capture...", flush=True)
            try:
                stop_capture(capture)
                manifest["components"]["capture"]["finished_at"] = (
                    capture["finished_at"]
                )
            except Exception as error:
                cleanup_errors.append(
                    f"Capture cleanup failed: {error}"
                )

        if telemetry is not None:
            print("Waiting for host telemetry...", flush=True)
            try:
                stop_telemetry(telemetry)
                manifest["components"]["telemetry"]["finished_at"] = (
                    telemetry["finished_at"]
                )
            except Exception as error:
                cleanup_errors.append(
                    f"Telemetry cleanup failed: {error}"
                )

        if cleanup_errors:
            manifest["status"] = "failed"
            manifest["cleanup_errors"] = cleanup_errors

        write_manifest(output_dir, manifest)

        if cleanup_errors:
            raise RuntimeError("; ".join(cleanup_errors))


    print("\n[4/4] Extracting network features...", flush=True)

    sensor = extract_network_features(output_dir)

    manifest["components"]["sensor"] = {
        "csv": str(sensor["csv_path"].relative_to(ROOT)),
        "log": str(sensor["log_path"].relative_to(ROOT)),
        "finished_at": utc_now(),
    }

    manifest["status"] = "completed"
    manifest["finished_at"] = utc_now()

    write_manifest(output_dir, manifest)

    print("\nExperiment completed successfully.", flush=True)
    print(f"Results: {output_dir}", flush=True)


if __name__ == "__main__":
    main()
