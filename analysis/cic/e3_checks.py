#!/usr/bin/env python3
"""Follow-up to E3 on CIC-PQC_OAV v1.

A. What does each scenario look like? (outcome, key-exchange group)
B. Median values per scenario for the main numeric features (which scenarios look alike?)
C. Can a model simply recognise the scenario from the features? (scenario-identification accuracy)
D. Repeat E3 (held-out scenarios) over several seeds, RandomForest and XGBoost if installed.

Usage: python e3_checks.py --cic "path/to/ml_features_and_labels.csv" [--seeds 3]
Read-only. Paste the printed output back.
"""
import argparse
import re

import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.preprocessing import StandardScaler

pd.set_option("display.width", 220)
pd.set_option("display.max_columns", 30)
pd.set_option("display.max_rows", 100)


def split_name(v):
    s = str(v).strip().lower()
    return "train" if s.startswith("tr") else "val" if s.startswith("va") else "test" if s.startswith("te") else s


def scenario_of(s):
    s = re.split(r"[\\/]", str(s).strip())[-1]
    s = re.sub(r"\.pcap.*$", "", s)
    return re.sub(r"[_-]?run\d+.*$", "", s)


def onehot_label(df, prefix):
    cols = [c for c in df.columns if c.startswith(prefix)]
    if not cols:
        return pd.Series("n/a", index=df.index)
    b = df[cols].astype(str).apply(lambda c: c.str.lower().eq("true") | c.eq("1") | c.eq("1.0"))
    out = b.idxmax(axis=1).str.replace(prefix, "", regex=False)
    return out.where(b.any(axis=1), "none")


def make_model(kind, seed):
    if kind == "xgb":
        from xgboost import XGBClassifier
        return XGBClassifier(n_estimators=100, learning_rate=0.1, max_depth=6, eval_metric="logloss",
                             random_state=seed, n_jobs=-1)
    return RandomForestClassifier(n_estimators=100, random_state=seed, n_jobs=-1)


def fit_predict(X, y, trm, tem, kind, seed):
    med = X[trm].median()
    Xf = X.fillna(med)
    sc = StandardScaler().fit(Xf[trm])
    m = make_model(kind, seed).fit(sc.transform(Xf[trm]), y[trm])
    return m.predict(sc.transform(Xf[tem]))


def main(path, seeds):
    df = pd.read_csv(path)
    y = df["label"].astype(int)
    sp = df["split"].map(split_name)
    scen = df["ID"].map(scenario_of)
    X = df.drop(columns=["label", "split", "taxonomy", "ID"])
    raw = X.copy()
    for c in X.columns:
        if X[c].dtype == object:
            X[c] = X[c].astype(str).str.lower().map({"true": 1, "false": 0}).fillna(pd.to_numeric(X[c], errors="coerce"))
    X = X.astype(float)
    tr, te = sp == "train", sp == "test"

    print("=" * 78, "\nA. Outcome and key-exchange group per scenario (row counts)\n", "=" * 78, sep="")
    outc = onehot_label(raw, "e9_conn_outcome_")
    kex = onehot_label(raw, "e1_alg_suite_")
    print(pd.crosstab(scen, outc).to_string(), "\n")
    print(pd.crosstab(scen, kex).to_string())

    print("\n" + "=" * 78, "\nB. Median of main numeric features per scenario\n", "=" * 78, sep="")
    cols = [c for c in ("e2c_total_bytes", "e6b_flow_duration_ms", "e2_client_size", "e2_client_record_len",
                        "e2_server_record_len", "e5_entropy_c", "e6_time_char") if c in X.columns]
    med = X[cols].groupby(scen).median().round(1)
    med.insert(0, "label", y.groupby(scen).max())
    print(med.sort_values(["label"] + cols[:1]).to_string())

    print("\n" + "=" * 78, "\nC. Scenario identification from features (21-way classifier, test split)\n", "=" * 78, sep="")
    ids = scen.astype("category").cat.codes
    Xf = X.fillna(X[tr].median())
    sc = StandardScaler().fit(Xf[tr])
    m = RandomForestClassifier(n_estimators=100, random_state=0, n_jobs=-1).fit(sc.transform(Xf[tr]), ids[tr])
    p = m.predict(sc.transform(Xf[te]))
    acc = (p == ids[te].values)
    print(f"overall accuracy: {acc.mean() * 100:.2f}%  (chance with 21 classes is about 5%)")
    per = pd.Series(acc, index=scen[te].values).groupby(level=0).mean().mul(100).round(1)
    print(per.sort_values().to_string())

    print("\n" + "=" * 78, f"\nD. E3 over {seeds} seeds (mean +- sd)\n", "=" * 78, sep="")
    kinds = ["rf"]
    try:
        import xgboost  # noqa: F401
        kinds.append("xgb")
    except Exception:
        pass
    normal_te = te & (y == 0)
    for kind in kinds:
        print(f"\nmodel: {kind}")
        rows = []
        for a in sorted(scen[y == 1].unique()):
            is_a = scen == a
            vals = []
            for s in range(seeds):
                pred = pd.Series(fit_predict(X, y, tr & ~is_a, is_a, kind, s), index=X.index[is_a])
                vals.append(pred.mean() * 100)
            rows.append((a, "anomaly: recall UNSEEN %", f"{np.mean(vals):.1f} +- {np.std(vals):.1f}"))
        for n in sorted(scen[y == 0].unique()):
            is_n = scen == n
            vals = []
            for s in range(seeds):
                pred = pd.Series(fit_predict(X, y, tr & ~is_n, is_n, kind, s), index=X.index[is_n])
                vals.append(pred.mean() * 100)
            rows.append((n, "normal: flagged UNSEEN %", f"{np.mean(vals):.1f} +- {np.std(vals):.1f}"))
        print(pd.DataFrame(rows, columns=["scenario", "measure", "value"]).to_string(index=False))


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--cic", required=True)
    ap.add_argument("--seeds", type=int, default=3)
    a = ap.parse_args()
    main(a.cic, a.seeds)
