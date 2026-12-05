import argparse
from pathlib import Path

import pandas as pd


def detect(path, window, threshold, min_flows):
    df = pd.read_csv(path)
    input_rows = len(df)

    required = {
        "t_start",
        "conn_id",
        "sh_final_parsed",
        "cli_encrypted_record_seen_after_final_sh",
        "rst_by",
        "fin_c",
    }
    missing = required - set(df.columns)
    if missing:
        raise ValueError(f"Missing required columns: {sorted(missing)}")

    df["t_start"] = pd.to_datetime(df["t_start"], unit="s", utc=True, errors="coerce")
    for col in [
        "sh_final_parsed",
        "cli_encrypted_record_seen_after_final_sh",
        "fin_c",
    ]:
        df[col] = pd.to_numeric(df[col], errors="coerce")

    if df["conn_id"].duplicated().any():
        duplicates = int(df["conn_id"].duplicated().sum())
        raise ValueError(f"Found {duplicates} duplicate conn_id rows")

    df = df.dropna(
        subset=[
            "t_start",
            "conn_id",
            "sh_final_parsed",
            "cli_encrypted_record_seen_after_final_sh",
            "fin_c",
        ]
    ).copy()

    # Only parsed final ServerHellos are eligible for the denominator.
    eligible = df[df["sh_final_parsed"] == 1].copy()

    # Observable signature; this is not proof of TLS handshake failure.
    eligible["abandonment_candidate"] = (
        (eligible["cli_encrypted_record_seen_after_final_sh"] == 0)
        & (eligible["rst_by"] == "c")
        & (eligible["fin_c"] == 0)
    )

    eligible["window"] = eligible["t_start"].dt.floor(window)

    result = eligible.groupby("window").agg(
        eligible_flows=("conn_id", "nunique"),
        abandonment_candidates=("abandonment_candidate", "sum"),
    )

    result["candidate_ratio"] = (
        result["abandonment_candidates"] / result["eligible_flows"]
    )
    result["alert"] = (result["eligible_flows"] >= min_flows) & (
        result["candidate_ratio"] >= threshold
    )

    output = Path(path).with_name("detector_windows.csv")
    result.to_csv(output)

    print(f"\nInput: {path}")
    print(f"Input rows: {input_rows}")
    print(f"Rows with valid required fields: {len(df)}")
    print(f"Eligible final-ServerHello flows: {len(eligible)}")
    print(f"Excluded rows: {input_rows - len(eligible)}")
    print(f"Windows: {len(result)}")
    print(f"Alerted windows: {int(result['alert'].sum())}")
    print(f"Maximum candidate ratio: {result['candidate_ratio'].max():.3f}")
    print(f"Output: {output}")
    print("\nFirst windows:")
    print(result.head(10).to_string())


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("csv")
    parser.add_argument("--window", default="1s")
    parser.add_argument("--threshold", type=float, default=0.5)
    parser.add_argument("--min-flows", type=int, default=5)
    args = parser.parse_args()

    detect(args.csv, args.window, args.threshold, args.min_flows)
