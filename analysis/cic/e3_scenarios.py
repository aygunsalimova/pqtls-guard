#!/usr/bin/env python3
"""E3 on CIC-PQC_OAV v1: hold out whole scenarios instead of random sessions.

For every anomaly scenario A:   train on all other scenarios (train split), test on ALL rows of A
                                (unseen scenario) plus normal rows of the test split (for false alarms).
For every normal scenario N:    train without N, measure how often N is flagged (benign variability).
Also reports a plain rule: "connection outcome is not Success".

Usage: python e3_scenarios.py --cic "path/to/ml_features_and_labels.csv"
Needs: pandas, numpy, scikit-learn. Read-only. Paste the printed tables back.
"""
import argparse
import re

import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.preprocessing import StandardScaler


def split_name(v):
    s = str(v).strip().lower()
    return "train" if s.startswith("tr") else "val" if s.startswith("va") else "test" if s.startswith("te") else s


def scenario_of(s):
    s = str(s).strip()
    s = re.split(r"[\\/]", s)[-1]
    s = re.sub(r"\.pcap.*$", "", s)
    s = re.sub(r"[_-]?run\d+.*$", "", s)
    return s


def fit_predict(X, y, train_mask, test_mask):
    med = X[train_mask].median()
    Xf = X.fillna(med)
    sc = StandardScaler().fit(Xf[train_mask])
    rf = RandomForestClassifier(n_estimators=100, random_state=42, n_jobs=-1)
    rf.fit(sc.transform(Xf[train_mask]), y[train_mask])
    return rf.predict(sc.transform(Xf[test_mask]))


def main(path):
    df = pd.read_csv(path)
    y = df["label"].astype(int)
    sp = df["split"].map(split_name)
    scen = df["ID"].map(scenario_of)
    print("sample IDs:", df["ID"].head(3).tolist(), "->", scen.head(3).tolist())
    print("distinct scenarios found:", scen.nunique())
    print(pd.crosstab(scen, [y.rename("label")]).assign(total=lambda t: t.sum(axis=1)).to_string())
    if scen.nunique() < 5 or scen.nunique() > 60:
        print("\nScenario names do not look right; paste the sample IDs above back to me.")
        return
    print("\nscenario x split:")
    print(pd.crosstab(scen, sp).to_string())

    X = df.drop(columns=["label", "split", "taxonomy", "ID"])
    for c in X.columns:
        if X[c].dtype == object:
            X[c] = X[c].astype(str).str.lower().map({"true": 1, "false": 0}).fillna(pd.to_numeric(X[c], errors="coerce"))
    X = X.astype(float)
    success = X["e9_conn_outcome_Success"] == 1

    tr, te = sp == "train", sp == "test"
    normal_te = te & (y == 0)

    # reference model: standard predefined split
    ref_pred = pd.Series(fit_predict(X, y, tr, te), index=X.index[te])
    ref_fpr = ref_pred[y[te] == 0].mean() * 100

    print("\n" + "=" * 78, "\nE3a: leave-one-ANOMALY-scenario-out (recall on the held-out scenario)\n", "=" * 78, sep="")
    print(f"reference false-alarm rate on normal test rows (standard split): {ref_fpr:.2f}%\n")
    rows = []
    for a in sorted(scen[y == 1].unique()):
        is_a = scen == a
        train_mask = tr & ~is_a
        test_mask = is_a | normal_te
        pred = pd.Series(fit_predict(X, y, train_mask, test_mask), index=X.index[test_mask])
        unseen = pred[is_a[test_mask]].mean() * 100
        fpr = pred[(~is_a)[test_mask]].mean() * 100
        seen_rows = is_a & te
        seen = ref_pred[seen_rows[te]].mean() * 100 if seen_rows.any() else np.nan
        rule = (~success[is_a]).mean() * 100
        rows.append((a, int(is_a.sum()), round(seen, 1), round(unseen, 1), round(rule, 1), round(fpr, 2)))
    print(pd.DataFrame(rows, columns=["anomaly scenario", "n", "recall seen %", "recall UNSEEN %",
                                      "rule recall %", "false alarm % (this fit)"]).to_string(index=False))

    print("\n" + "=" * 78, "\nE3b: leave-one-NORMAL-scenario-out (share of that normal scenario flagged)\n", "=" * 78, sep="")
    rows = []
    for n in sorted(scen[y == 0].unique()):
        is_n = scen == n
        pred = pd.Series(fit_predict(X, y, tr & ~is_n, is_n), index=X.index[is_n])
        seen_rows = is_n & te
        seen = ref_pred[seen_rows[te]].mean() * 100
        rows.append((n, int(is_n.sum()), round(seen, 2), round(pred.mean() * 100, 2)))
    print(pd.DataFrame(rows, columns=["normal scenario", "n", "flagged % (seen)", "flagged % (UNSEEN)"]).to_string(index=False))


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--cic", required=True)
    main(ap.parse_args().cic)
