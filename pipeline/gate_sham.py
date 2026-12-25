"""Sahte saldırı kapısı (iter 11.2; iter 12'de kapı 2, aynı ölçüt; charter kural 8). Ölçüt önceden sabitlendi, sonuca göre DEĞİŞMEZ:
aynı düğüm, RF, hem A hem A+M+B, üç kipin her birinde oturum ortalaması AUROC 0,44–0,56.

  docker compose --profile analysis run --rm --entrypoint python evaluate gate_sham.py \
      --reps r1,...,r10 --out /data/results/i11_gate

Model, protokol ve metrik evaluate.py ile aynı: near_boundary dışarıda, negatif = A2'nin benign
pencereleri, leave-one-REP-out, RF(200, random_state=seed), oturum başına AUROC ortalaması,
%95 GA oturum bootstrap'ı (1000). M+B bilgi için yazılır, kapıya girmez. Blok düzeyi (iter 12,
yalnız rapor, kapıya girmez): aynı 1 s skorlarının 10 s'lik blok ortalaması üzerinden AUROC.
"""
import argparse
import itertools
import glob
import os
import re

import numpy as np
import pandas as pd
from joblib import Parallel, delayed
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import roc_auc_score

GATE_LO, GATE_HI = 0.44, 0.56
GATE_GROUPS = ["A", "A+M+B"]
ap = argparse.ArgumentParser()
ap.add_argument("--data", default="/data")
ap.add_argument("--out", default="/data/results/i11_gate")
ap.add_argument("--profile", default="p2")
ap.add_argument("--reps", required=True)
ap.add_argument("--seed", type=int, default=20261223)
ap.add_argument("--boot", type=int, default=1000)
args = ap.parse_args()
os.makedirs(args.out, exist_ok=True)
pd.set_option("display.width", 250)
pd.set_option("display.max_columns", 40)
REPS = args.reps.split(",")
MODES = ["nosec", "oscore", "dtls-cookie-on"]

files = [os.path.join(args.data, f"features_sham_{m}_{args.profile}_{r}.csv") for m in MODES for r in REPS]
missing = [f for f in files if not os.path.exists(f)]
assert not missing, f"eksik oturum: {missing}"
df = pd.concat([pd.read_csv(f) for f in files], ignore_index=True)
df["y"] = (df["label"] == "attack").astype(int)
G = {g: [c for c in df.columns if c.startswith(g + "_")] for g in "AMB"}
d0 = df[(df["near_boundary"] == 0) & (df["source"] == "A2")]
print(f"KAPI: sham {args.profile}, REP={REPS}, seed={args.seed}; olcut {GATE_LO}-{GATE_HI}, gruplar {GATE_GROUPS}")
print("PILOT VERI: bulgu degil.\n")

GROUPS = ["A", "M+B", "A+M+B"]


def cell(m, g, r):
    """Tek hücre (kip, grup, test oturumu): pencere ve blok AUROC. n_jobs sonucu değiştirmez."""
    d = d0[d0["mode"] == m]
    cols = [c for x in g.split("+") for c in G[x]]
    tr, te = d[d["repetition"] != r], d[d["repetition"] == r]
    assert not set(tr["repetition"]) & set(te["repetition"])
    if te.empty or tr["y"].nunique() < 2 or te["y"].nunique() < 2:
        return None, None
    mdl = RandomForestClassifier(n_estimators=200, random_state=args.seed, n_jobs=1).fit(tr[cols], tr["y"])
    sc = mdl.predict_proba(te[cols])[:, 1]
    b = te.assign(score=sc, blk=te["window_index"] // 10).groupby("blk").agg(y=("y", "mean"), score=("score", "mean"))
    b["score"] = b["score"].round(9)   # eşit skorların ortalaması son bitte farklılaşmasın (sahte sıralama)
    assert b["y"].isin([0, 1]).all(), "blok icinde karisik etiket"
    return roc_auc_score(te["y"], sc), (roc_auc_score(b["y"], b["score"]) if b["y"].nunique() == 2 else None)


keys = list(itertools.product(MODES, GROUPS, REPS))
res = dict(zip(keys, Parallel(n_jobs=min(12, os.cpu_count() or 1))(delayed(cell)(*k) for k in keys)))

rows, sess_rows = [], []
for m in MODES:
    for g in GROUPS:
        per = {r: res[m, g, r][0] for r in REPS if res[m, g, r][0] is not None}
        blk_per = {r: res[m, g, r][1] for r in REPS if res[m, g, r][1] is not None}
        v = np.array([per[r] for r in REPS if r in per])
        rng = np.random.default_rng(args.seed)
        means = [v[rng.integers(0, len(v), len(v))].mean() for _ in range(args.boot)]
        lo, hi = np.percentile(means, [2.5, 97.5])
        ok = GATE_LO <= v.mean() <= GATE_HI
        rows.append({"mode": m, "grup": g, "n_oturum": len(v), "ort": v.mean(), "ga_alt": lo, "ga_ust": hi,
                     "aralikta": ok, "kapiya_girer": g in GATE_GROUPS,
                     "blok_ort": np.mean(list(blk_per.values())) if blk_per else np.nan})
        sess_rows.append({"mode": m, "grup": g, "duzey": "pencere", **{r: per.get(r, np.nan) for r in REPS}})
        sess_rows.append({"mode": m, "grup": g, "duzey": "blok", **{r: blk_per.get(r, np.nan) for r in REPS}})

t = pd.DataFrame(rows)
s = pd.DataFrame(sess_rows)
t.to_csv(os.path.join(args.out, "gate.tsv"), sep="\t", index=False, float_format="%.4f")
s.to_csv(os.path.join(args.out, "gate_sessions.tsv"), sep="\t", index=False, float_format="%.4f")
print("=== Kapi tablosu (ayni dugum, RF, oturum ortalamasi AUROC, %95 GA oturum bootstrap) ===")
print(t.to_string(index=False, float_format=lambda x: f"{x:.3f}"), "\n")
print("=== Oturum basina AUROC ===")
print(s.to_string(index=False, float_format=lambda x: f"{x:.3f}"), "\n")
gate = t[t["kapiya_girer"]]
passed = bool(gate["aralikta"].all())
print(f"KAPI {'GECTI' if passed else 'GECMEDI'}: {int(gate['aralikta'].sum())}/{len(gate)} hucre {GATE_LO}-{GATE_HI} araliginda")
