#!/usr/bin/env python3
"""Week-1 check: inspect CIC-PQC_OAV v1 and NF-CSE-CIC-IDS2018-v3, then run the E1 baseline.

Usage:
  python e1_inspect.py --cic path/to/cic_pqc_oav.csv [--nf path/to/nf_cse_cic_ids2018_v3.csv] [--nf-full]

Needs: pandas, numpy, scikit-learn (xgboost optional). Reads CSV or Parquet.
Nothing is modified on disk; results are printed so you can paste them back.
"""
import argparse
import sys

import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (accuracy_score, f1_score, precision_score,
                             recall_score, roc_auc_score)
from sklearn.preprocessing import StandardScaler
from sklearn.tree import DecisionTreeClassifier


def read_any(path, **kw):
    if path.lower().endswith((".parquet", ".pq")):
        return pd.read_parquet(path)
    return pd.read_csv(path, **kw)


def find_col(df, name):
    for c in df.columns:
        if c.strip().lower() == name:
            return c
    return None


def split_name(v):
    s = str(v).strip().lower()
    if s.startswith("tr"):
        return "train"
    if s.startswith("va"):
        return "val"
    if s.startswith("te"):
        return "test"
    return s


def to_numeric_frame(X):
    X = X.copy()
    for c in X.columns:
        if X[c].dtype == bool:
            X[c] = X[c].astype(int)
        elif X[c].dtype == object:
            low = X[c].astype(str).str.strip().str.lower()
            if set(low.dropna().unique()) <= {"true", "false", "0", "1"}:
                X[c] = low.map({"true": 1, "false": 0, "1": 1, "0": 0})
            else:
                try:
                    X[c] = pd.to_numeric(X[c])
                except Exception:
                    print(f"  [warn] dropping non-numeric column: {c}")
                    X = X.drop(columns=[c])
    return X


def metrics(y, pred, prob):
    return dict(acc=accuracy_score(y, pred) * 100,
                prec=precision_score(y, pred, zero_division=0) * 100,
                rec=recall_score(y, pred, zero_division=0) * 100,
                f1=f1_score(y, pred, zero_division=0) * 100,
                auc=roc_auc_score(y, prob) * 100)


def part_cic(path):
    print("=" * 70, "\nPART 1: CIC-PQC_OAV v1\n", "=" * 70, sep="")
    df = read_any(path)
    print("shape:", df.shape)
    print("columns:", list(df.columns))
    lab = find_col(df, "label")
    spl = find_col(df, "split")
    tax = find_col(df, "taxonomy")
    idc = find_col(df, "id")
    print(f"label={lab} split={spl} taxonomy={tax} id={idc}")
    if lab is None:
        sys.exit("No 'label' column found; paste the column list back to me.")
    print("\nlabel counts:\n", df[lab].value_counts(dropna=False))
    if spl:
        print("\nsplit x label:\n", pd.crosstab(df[spl], df[lab]))
    if tax:
        print("\ntaxonomy x label:\n", pd.crosstab(df[tax].fillna("NA"), df[lab]))
    miss = df.isna().sum()
    print("\ncolumns with missing values:\n", miss[miss > 0])
    print("\nKeskin reference: 40,010 rows; 35,000 normal / 5,010 anomaly; "
          "splits 24,006 / 8,002 / 8,002")

    if spl is None:
        print("\nNo split column: skipping E1 baseline.")
        return
    print("\n" + "-" * 70, "\nE1 baseline (predefined split, threshold 0.5)\n", "-" * 70, sep="")
    drop = [c for c in (lab, spl, tax, idc) if c]
    y = df[lab].astype(int)
    X = to_numeric_frame(df.drop(columns=drop))
    s = df[spl].map(split_name)
    tr, te = (s == "train"), (s == "test")
    med = X[tr].median()
    X = X.fillna(med)
    sc = StandardScaler().fit(X[tr])
    Xtr, Xte = sc.transform(X[tr]), sc.transform(X[te])
    print(f"features used: {X.shape[1]}  train={tr.sum()}  test={te.sum()}")

    models = {
        "DecisionTree": DecisionTreeClassifier(random_state=42),
        "RandomForest": RandomForestClassifier(n_estimators=100, random_state=42, n_jobs=-1),
    }
    try:
        from xgboost import XGBClassifier
        models["XGBoost"] = XGBClassifier(n_estimators=100, learning_rate=0.1,
                                          max_depth=6, eval_metric="logloss")
    except Exception:
        print("  (xgboost not installed; skipping)")
    fitted = {}
    print(f"\n{'model':14s} {'acc':>7s} {'prec':>7s} {'rec':>7s} {'f1':>7s} {'auc':>7s}")
    for n, m in models.items():
        m.fit(Xtr, y[tr])
        prob = m.predict_proba(Xte)[:, 1]
        pred = (prob >= 0.5).astype(int)
        r = metrics(y[te], pred, prob)
        fitted[n] = pred
        print(f"{n:14s} {r['acc']:7.2f} {r['prec']:7.2f} {r['rec']:7.2f} {r['f1']:7.2f} {r['auc']:7.2f}")
    print("Keskin (DT/RF): acc 97.79  prec 100.00  rec 82.34  f1 90.31")

    if tax:
        print("\nPer-taxonomy recall on TEST anomalies (RandomForest):")
        t = df.loc[te, [tax]].copy()
        t["y"] = y[te].values
        t["pred"] = fitted["RandomForest"]
        a = t[t["y"] == 1]
        g = a.groupby(tax)["pred"].agg(["size", "sum"])
        g["missed"] = g["size"] - g["sum"]
        g["recall_%"] = (g["sum"] / g["size"] * 100).round(1)
        print(g.rename(columns={"size": "n", "sum": "caught"}).sort_values("missed", ascending=False))


def part_nf(path, full):
    print("\n" + "=" * 70, "\nPART 2: NF-CSE-CIC-IDS2018-v3\n", "=" * 70, sep="")
    if path.lower().endswith((".parquet", ".pq")):
        df = pd.read_parquet(path)
        chunks = [df]
    else:
        chunks = pd.read_csv(path, chunksize=500_000)
    tot = 0
    lab_counts = {}
    atk_counts = {}
    tcp = tcp443 = 0
    udp = 0
    first = None
    for ch in chunks:
        if first is None:
            first = ch.head(3)
            print("columns:", list(ch.columns))
            print("n columns:", ch.shape[1])
        tot += len(ch)
        for k, v in ch["Label"].value_counts().items():
            lab_counts[k] = lab_counts.get(k, 0) + v
        if "Attack" in ch.columns:
            for k, v in ch["Attack"].value_counts().items():
                atk_counts[k] = atk_counts.get(k, 0) + v
        is_tcp = ch["PROTOCOL"] == 6
        tcp += int(is_tcp.sum())
        tcp443 += int((is_tcp & ((ch["L4_DST_PORT"] == 443) | (ch["L4_SRC_PORT"] == 443))).sum())
        udp += int((ch["PROTOCOL"] == 17).sum())
        if not full and tot >= 500_000:
            print("(sampled first ~500k rows only; add --nf-full for a full pass)")
            break
    print("rows seen:", tot)
    print("Label counts:", lab_counts)
    print("Attack counts:", atk_counts)
    print(f"TCP share: {tcp / tot:.1%}  UDP share: {udp / tot:.1%}  "
          f"TCP flows touching port 443: {tcp443 / tot:.2%} of all flows")
    print("Any column with 'tls', 'kex', 'group', 'cipher' in its name?",
          [c for c in first.columns if any(k in c.lower() for k in ("tls", "kex", "group", "cipher"))])


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--cic", required=True)
    ap.add_argument("--nf")
    ap.add_argument("--nf-full", action="store_true")
    a = ap.parse_args()
    part_cic(a.cic)
    if a.nf:
        part_nf(a.nf, a.nf_full)
