#!/usr/bin/env python3
"""E0/E1 follow-up on CIC-PQC_OAV v1: why are ~20% of anomalies always missed, and are there shortcuts?

Usage:  python e0_leakage.py --cic "path/to/ml_features_and_labels.csv"
Needs:  pandas, numpy, scikit-learn.  Read-only; prints results to paste back.
"""
import argparse

import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import roc_auc_score
from sklearn.preprocessing import StandardScaler

pd.set_option("display.width", 200)
pd.set_option("display.max_rows", 200)


def split_name(v):
    s = str(v).strip().lower()
    return "train" if s.startswith("tr") else "val" if s.startswith("va") else "test" if s.startswith("te") else s


def main(path):
    df = pd.read_csv(path)
    y = df["label"].astype(int)
    sp = df["split"].map(split_name)
    tax = df["taxonomy"].fillna("NA")
    X = df.drop(columns=["label", "split", "taxonomy", "ID"])
    for c in X.columns:
        if X[c].dtype == object:
            X[c] = X[c].astype(str).str.lower().map({"true": 1, "false": 0}).fillna(pd.to_numeric(X[c], errors="coerce"))
    X = X.astype(float)
    tr, te = sp == "train", sp == "test"

    print("=" * 70, "\nA. Missingness by taxonomy (fraction of NaN per column)\n", "=" * 70, sep="")
    miss = X.isna().groupby(tax).mean()
    print(miss.loc[:, miss.sum() > 0].round(3).T)

    print("\n" + "=" * 70, "\nB. Single-feature power on TEST (AUC, 0.5 = useless, 1.0 = perfect)\n", "=" * 70, sep="")
    rows = []
    for c in X.columns:
        v = X.loc[te, c].fillna(-1e9)
        if v.nunique() > 1:
            a = roc_auc_score(y[te], v)
            rows.append((c, max(a, 1 - a)))
        ind = X.loc[te, c].isna().astype(int)
        if ind.nunique() > 1:
            a = roc_auc_score(y[te], ind)
            rows.append((c + "  [is-missing]", max(a, 1 - a)))
    print(pd.DataFrame(rows, columns=["feature", "auc"]).sort_values("auc", ascending=False).head(12).to_string(index=False))

    print("\n" + "=" * 70, "\nC. Missed vs caught anomalies (RandomForest, test split)\n", "=" * 70, sep="")
    med = X[tr].median()
    Xf = X.fillna(med)
    sc = StandardScaler().fit(Xf[tr])
    rf = RandomForestClassifier(n_estimators=100, random_state=42, n_jobs=-1).fit(sc.transform(Xf[tr]), y[tr])
    pred = rf.predict(sc.transform(Xf[te]))
    t = pd.DataFrame({"y": y[te].values, "pred": pred, "tax": tax[te].values}, index=X.index[te])
    anom = t[t.y == 1]
    print("test anomalies caught / missed per taxonomy:")
    print(pd.crosstab(anom.tax, anom.pred.map({1: "caught", 0: "missed"})))

    grp = {
        "normal(train)": X[tr & (y == 0)].mean(),
        "caught": X.loc[anom[anom.pred == 1].index].mean(),
        "missed": X.loc[anom[anom.pred == 0].index].mean(),
    }
    print("\nfeature means (NaN ignored):")
    print(pd.DataFrame(grp).round(3))

    print("\n" + "=" * 70, "\nD. Are missed anomalies identical to normal rows?\n", "=" * 70, sep="")
    key = pd.util.hash_pandas_object(X.fillna(-1e9).round(6), index=False)
    normal_keys = set(key[y == 0])
    missed_idx = anom[anom.pred == 0].index
    dup = key.loc[missed_idx].isin(normal_keys)
    print(f"missed anomalies: {len(missed_idx)}; with an exactly identical feature vector among normal rows: {int(dup.sum())}")
    print("by taxonomy:", dup.groupby(tax.loc[missed_idx]).sum().to_dict())
    all_anom = key[y == 1]
    print(f"all anomalies (all splits) identical to some normal row: {int(all_anom.isin(normal_keys).sum())} of {len(all_anom)}")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--cic", required=True)
    main(ap.parse_args().cic)
