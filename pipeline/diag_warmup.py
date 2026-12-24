"""Sham teşhisi (iter 11.1). YALNIZ TEŞHİS: ana hattın özniteliklerini/protokolünü değiştirmez.

  docker compose --profile analysis run --rm --entrypoint python evaluate diag_warmup.py \
      --attacks sham,fuzzing --profile p2 --out /data/results/i11_diag

Aynı düğüm (yalnız A2 pencereleri), near_boundary dışarıda, leave-one-REP-out, RF (evaluate.py
ile aynı model). Çıktılar:
  a) A özniteliklerinin tek başına AUROC'u (oturum başına; >0,5 = saldırı penceresinde büyük)
     ve sınıf medyanları.
  b) İstek->yanıt gecikmesinin oturum içi seyri: 20 s dilimlerinde medyan ve %90; benign
     istemci ve A2 ayrı.
  c) A grubu RF AUROC'u: olduğu gibi / gecikme taşıyan öznitelikler (A_iat_*, A_duration)
     çıkarılmış / ilk 30 s'nin pencereleri çıkarılmış.
  d) Hedef = "pencere oturumun ilk yarısında mı" (t<60 s), aynı RF; A ve A+M+B.
"""
import argparse
import glob
import os
import re

import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import roc_auc_score

ap = argparse.ArgumentParser()
ap.add_argument("--data", default="/data")
ap.add_argument("--out", default="/data/results/i11_diag")
ap.add_argument("--profile", default="p2")
ap.add_argument("--attacks", default="sham,fuzzing")
ap.add_argument("--seed", type=int, default=20261223)
ap.add_argument("--reps", default="", help="ör. r1,r2 (boş = hepsi)")
args = ap.parse_args()
os.makedirs(args.out, exist_ok=True)
ATTACKS = args.attacks.split(",")
MODES = ["nosec", "oscore", "dtls-cookie-on"]
LAT_COLS = ["A_iat_mean", "A_iat_std", "A_duration"]
pd.set_option("display.width", 250)
pd.set_option("display.max_columns", 40)
pd.set_option("display.max_rows", 400)


def load(kind):
    rx = re.compile(rf"^{kind}_({'|'.join(ATTACKS)})_.+_{args.profile}_r\d+\.csv$")
    files = sorted(f for f in glob.glob(os.path.join(args.data, f"{kind}_*.csv")) if rx.match(os.path.basename(f)))
    if args.reps:
        keep = set(args.reps.split(","))
        files = [f for f in files if re.search(r"_(r\d+)\.csv$", f).group(1) in keep]
    return pd.concat([pd.read_csv(f, dtype={"code": str}) for f in files], ignore_index=True)


df = load("features")
df["y"] = (df["label"] == "attack").astype(int)
df["t"] = df["window_index"]                     # 1 s pencere: t = oturum saatinde saniye
A = [c for c in df.columns if c.startswith("A_")]
M = [c for c in df.columns if c.startswith("M_")]
B = [c for c in df.columns if c.startswith("B_")]
REPS = sorted(df["repetition"].unique(), key=lambda r: int(r[1:]))
print(f"seed={args.seed} profil={args.profile} siniflar={ATTACKS} REP={REPS} oturum={df['session_id'].nunique()}")
print("TESHIS: ana hatta kalici oznitelik degisikligi degildir. Pilot, bulgu degil.\n")
same = df[(df["source"] == "A2") & (df["near_boundary"] == 0)]


def save(t, name, title):
    t.to_csv(os.path.join(args.out, f"{name}.tsv"), sep="\t", index=False, float_format="%.4f")
    print(f"=== {title} ===")
    print(t.to_string(index=False) if not t.empty else "(bos)", "\n", flush=True)


def loro(d, cols, ycol="y"):
    """Leave-one-REP-out RF; oturum başına AUROC listesi döner."""
    out = {}
    for r in REPS:
        tr, te = d[d["repetition"] != r], d[d["repetition"] == r]
        if te.empty or tr[ycol].nunique() < 2:
            continue
        m = RandomForestClassifier(n_estimators=200, random_state=args.seed, n_jobs=-1).fit(tr[cols], tr[ycol])
        s = m.predict_proba(te[cols])[:, 1]
        for sid, g in te.assign(score=s).groupby("session_id"):
            if g[ycol].nunique() == 2:
                out[sid] = roc_auc_score(g[ycol], g["score"])
    return out


def per_rep(res):
    row = {}
    for sid, v in res.items():
        row[re.search(r"_(r\d+)$", sid).group(1)] = v
    vals = [row.get(r, np.nan) for r in REPS]
    return vals + [np.nanmean(vals)]


# a) tek öznitelik AUROC, oturum başına
rows = []
for a in ATTACKS:
    for m in MODES:
        d = same[(same["attack"] == a) & (same["mode"] == m)]
        for c in A:
            vals = []
            for r in REPS:
                g = d[d["repetition"] == r]
                vals.append(roc_auc_score(g["y"], g[c]) if g["y"].nunique() == 2 and g[c].nunique() > 1 else np.nan)
            rows.append([a, m, c] + vals + [np.nanmean(vals), d.loc[d.y == 0, c].median(), d.loc[d.y == 1, c].median()])
ta = pd.DataFrame(rows, columns=["attack", "mode", "feature"] + REPS + ["ort", "med_a2_benign", "med_saldiri"])
ta["sapma"] = (ta["ort"] - 0.5).abs()
ta = ta.sort_values(["attack", "mode", "sapma"], ascending=[True, True, False])
save(ta.groupby(["attack", "mode"]).head(5).drop(columns="sapma"), "a_single_feature",
     "a) A ozniteligi tek basina AUROC (oturum basina; >0,5 = saldiri penceresinde buyuk), ilk 5 + medyanlar")
save(ta.drop(columns="sapma"), "a_single_feature_all", "a) butun A oznitelikleri")

# b) gecikme seyri
pk = load("packets")
pk = pk[pk["handshake"] == 0].sort_values(["session_id", "t_rel"])
pk["src"] = np.where(pk["cls"] == "benign", "benign", "A2")
lat = []
for (sid, src), g in pk.groupby(["session_id", "src"]):
    t_last = None
    for t, d_ in zip(g["t_rel"], g["dir"]):
        if d_ == "req":
            t_last = t
        elif t_last is not None:
            lat.append((sid, src, t_last, (t - t_last) * 1000))
            t_last = None
lat = pd.DataFrame(lat, columns=["session_id", "src", "t", "ms"]).merge(
    pk[["session_id", "attack", "mode"]].drop_duplicates(), on="session_id")
lat["dilim"] = (lat["t"] // 20 * 20).clip(0, 100).astype(int)
lat["dilim"] = lat["dilim"].map(lambda x: f"{x:03d}-{x + 20:03d}")
tb = lat.groupby(["attack", "mode", "src", "dilim"])["ms"].agg(
    med="median", p90=lambda s: s.quantile(0.9), n="size").reset_index()
tbp = tb.assign(v=tb.apply(lambda r: f"{r['med']:.2f}/{r['p90']:.2f}", axis=1)).pivot_table(
    index=["attack", "mode", "src"], columns="dilim", values="v", aggfunc="first").reset_index()
tb.to_csv(os.path.join(args.out, "b_latency_course_long.tsv"), sep="\t", index=False, float_format="%.4f")
save(tbp, "b_latency_course", "b) istek->yanit gecikmesi, 20 s dilimlerinde medyan/%90 (ms)")

# c) A grubu RF AUROC üç biçimde
rows = []
for a in ATTACKS:
    for m in MODES:
        d = same[(same["attack"] == a) & (same["mode"] == m)]
        for name, dd, cols in [("olduğu_gibi", d, A),
                               ("gecikme_cikarilmis", d, [c for c in A if c not in LAT_COLS]),
                               ("ilk30s_cikarilmis", d[d["t"] >= 30], A)]:
            rows.append([a, m, name] + per_rep(loro(dd, cols)))
tc = pd.DataFrame(rows, columns=["attack", "mode", "bicim"] + REPS + ["ort"])
save(tc, "c_A_rf_three_ways", "c) A grubu RF AUROC (ayni dugum, oturum basina; REP ayri + ortalama)")

# d) zaman tahmin edilebilirliği
rows = []
for a in ATTACKS:
    for m in MODES:
        d = same[(same["attack"] == a) & (same["mode"] == m)].copy()
        d["ilk_yari"] = (d["t"] < 60).astype(int)
        for g, cols in [("A", A), ("A+M+B", A + M + B)]:
            rows.append([a, m, g] + per_rep(loro(d, cols, ycol="ilk_yari")))
td = pd.DataFrame(rows, columns=["attack", "mode", "grup"] + REPS + ["ort"])
save(td, "d_time_predictability", "d) hedef = pencere ilk yarida mi (t<60 s); RF, ayni dugum, oturum basina AUROC")
print(f"Ciktilar: {args.out}")
