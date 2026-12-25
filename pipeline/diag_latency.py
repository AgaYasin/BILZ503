"""Yanıt süresi teşhisi (iter 13.1; H3, H1a, kural 6). Yalnız rapor; ana hatta öznitelik değişikliği yok.

  docker compose --profile analysis run --rm --entrypoint python evaluate -u diag_latency.py \\
      --attacks fuzzing,reject --reps r1,r2 --out /data/results/i13_pre [--data /data/arsiv]

  a) A alt grupları: RF AUROC, A / A_boyut / A_zaman / M+B / A_boyut+M+B / A+M+B (evaluate.py ile aynı
     model, bölme ve metrik; aynı düğüm).
  b) S - B gecikme farkı (A2; istek->yanıt, medyan, ms) oturum içinde küçülüyor mu: S istekleri ve
     karşılaştırma için B istekleri oturumdaki sırasına göre üçe bölünür (gecikme oturum boyunca
     kaydığından S üçte biri, aynı dönemin B üçte biriyle karşılaştırılır).
  c) Gözlemci uzaklığı: her YANIT zamanına rastgele gecikme eklenir, A yeniden hesaplanır (paket
     CSV'sinden; pcap değişmez), eğitim ve sınama aynı gözlemciden. --jitter-sd ms listesi.
       kirp : eklenen gecikme = max(0, N(0, sd)). Yanıtların yarısı HİÇ gecikmez.
       net  : gecikme + N(0, sd), sonuç >= 0 olacak şekilde kırpılır (bütün yanıtlar etkilenir).
     sd=0 öznitelik CSV'sini yeniden üretmeli (assert).
"""
import argparse
import json
import os

import numpy as np
import pandas as pd
from joblib import Parallel, delayed
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import roc_auc_score

ap = argparse.ArgumentParser()
ap.add_argument("--data", default="/data")
ap.add_argument("--out", required=True)
ap.add_argument("--profile", default="p2")
ap.add_argument("--attacks", default="fuzzing,reject")
ap.add_argument("--reps", required=True)
ap.add_argument("--stack", default="aiocoap", choices=["aiocoap", "libcoap"])
ap.add_argument("--seed", type=int, default=20261223)
ap.add_argument("--jitter-sd", default="0,0.1,0.5,1,5")
ap.add_argument("--jitter-mode", default="kirp,net")
ap.add_argument("--jitter-iter", type=int, default=10)
ap.add_argument("--parts", default="abc")
args = ap.parse_args()
os.makedirs(args.out, exist_ok=True)
pd.set_option("display.width", 250)
pd.set_option("display.max_columns", 40)
MODES = ["nosec", "oscore", "dtls-cookie-on"]
ATTACKS, REPS = args.attacks.split(","), args.reps.split(",")
A_ZAMAN = ["A_duration", "A_iat_mean", "A_iat_std"]
print(f"seed={args.seed} data={args.data} siniflar={ATTACKS} REP={REPS} yigin={args.stack}")
print("PILOT VERI: bulgu degil.\n")


def sid(a, m, r):
    return f"{a}_{m}{'_libcoap' if args.stack == 'libcoap' else ''}_{args.profile}_{r}"


SESS = [(a, m, r) for a in ATTACKS for m in MODES for r in REPS]
missing = [sid(*x) for x in SESS if not os.path.exists(f"{args.data}/features_{sid(*x)}.csv")]
assert not missing, f"eksik oturum: {missing}"
FEA = {x: pd.read_csv(f"{args.data}/features_{sid(*x)}.csv") for x in SESS}
PKT = {x: pd.read_csv(f"{args.data}/packets_{sid(*x)}.csv", dtype={"code": str}).sort_values("t_rel", kind="stable")
       for x in SESS}
PAT = {x: json.load(open(f"{args.data}/session_{sid(*x)}.json"))["block_pattern"] for x in SESS}


def save(t, name, title):
    t.to_csv(os.path.join(args.out, f"{name}.tsv"), sep="\t", index=False, float_format="%.6f")
    print(f"=== {title} ===")
    print(t.to_string(index=False, float_format=lambda v: f"{v:.3f}"), "\n", flush=True)


def auroc(per_rep, cols, seed=args.seed):
    """per_rep: {rep: df(y, cols)}; leave-one-REP-out, oturum başına AUROC listesi."""
    out = []
    for r in per_rep:
        tr, te = pd.concat([d for q, d in per_rep.items() if q != r]), per_rep[r]
        if tr["y"].nunique() < 2 or te["y"].nunique() < 2:
            continue
        m = RandomForestClassifier(n_estimators=200, random_state=seed, n_jobs=1)   # paralellik hücre düzeyinde
        m = m.fit(tr[cols], tr["y"])
        out.append(roc_auc_score(te["y"], m.predict_proba(te[cols])[:, 1]))
    return out


def usable(d):
    d = d[(d["near_boundary"] == 0) & (d["source"] == "A2")].copy()
    d["y"] = (d["label"] == "attack").astype(int)
    return d


COLS = list(FEA[SESS[0]].columns)
G = {p: [c for c in COLS if c.startswith(p + "_")] for p in "AMB"}
G["A_zaman"] = A_ZAMAN
G["A_boyut"] = [c for c in G["A"] if c not in A_ZAMAN]
assert set(A_ZAMAN) <= set(G["A"])

# --- a) alt gruplar -------------------------------------------------------------------
if "a" in args.parts:
    rows = []
    for a in ATTACKS:
        for m in MODES:
            per = {r: usable(FEA[a, m, r]) for r in REPS}
            row = dict(attack=a, mode=m)
            for g in ["A_boyut", "A_zaman", "A", "M+B", "A_boyut+M+B", "A+M+B"]:
                v = auroc(per, [c for x in g.split("+") for c in G[x]])
                row[g] = np.mean(v) if v else np.nan
            rows.append(row)
    save(pd.DataFrame(rows), "a_alt_gruplar", "a) A alt gruplari, RF, ayni dugum, oturum-basi ortalama AUROC")


# --- b) S - B gecikme farkı -----------------------------------------------------------
def latencies(p):
    """A2 istekleri sırayla: (tür S/B, gecikme ms). Yanıt, kendinden önceki son A2 isteğine."""
    out, t0 = [], None
    for t, d, c in zip(p["t_rel"], p["dir"], p["cls"]):
        if c == "benign":
            continue
        if d == "req":
            t0 = t
        elif t0 is not None:
            out.append(("S" if c == "attack" else "B", (t - t0) * 1000))
            t0 = None
    return out


if "b" in args.parts:
    rows, sess = [], []
    for a, m, r in SESS:
        L = latencies(PKT[a, m, r])
        s, b = [v for k, v in L if k == "S"], [v for k, v in L if k == "B"]
        S3, B3 = np.array_split(s, 3), np.array_split(b, 3)
        sess.append(dict(attack=a, mode=m, rep=r, n_S=len(s), n_B=len(b), med_S=np.median(s), med_B=np.median(b),
                         fark=np.median(s) - np.median(b),
                         **{f"fark_{i + 1}": np.median(S3[i]) - np.median(B3[i]) for i in range(3)}))
    q = pd.DataFrame(sess)
    q.to_csv(os.path.join(args.out, "b_gecikme_oturum.tsv"), sep="\t", index=False, float_format="%.4f")
    t = q.groupby(["attack", "mode"], sort=False).agg(
        n_oturum=("rep", "size"), med_B=("med_B", "median"), med_S=("med_S", "median"), fark=("fark", "median"),
        fark_min=("fark", "min"), fark_max=("fark", "max"), fark_1=("fark_1", "median"), fark_2=("fark_2", "median"),
        fark_3=("fark_3", "median")).reset_index()
    save(t, "b_gecikme_farki", "b) S - B gecikme farki (ms), oturum medyanlarinin medyani; fark_1..3 = oturumun ucte birleri")


# --- c) gözlemci uzaklığı -------------------------------------------------------------
def a_table(p, pat, sd, mode, rng):
    """Paket CSV'sinden A2'nin (pencere) A öznitelikleri; yanıtlara gecikme eklenmiş."""
    p = p[p["cls"] != "benign"]
    assert not p["handshake"].any(), "oturum icinde el sikisma"
    t, isreq = p["t_rel"].to_numpy(float).copy(), (p["dir"] == "req").to_numpy()
    size, atk = p["wire"].to_numpy(), (p["cls"] == "attack").to_numpy()
    if sd > 0:
        eps = rng.normal(0, sd / 1000, len(t))
        if mode == "kirp":
            add = np.maximum(eps, 0)
        else:
            last = pd.Series(np.where(isreq, t, np.nan)).ffill().to_numpy()
            add = np.maximum(eps, -(t - np.where(np.isnan(last), t, last)))
        t = np.where(isreq, t, t + add)
    keep = t < 120
    d = pd.DataFrame({"t": t, "req": isreq, "size": size, "atk": atk})[keep].sort_values("t", kind="stable")
    bnd = [10 * k for k in range(1, 12) if pat[k] != pat[k - 1]]
    rows = []
    for w, g in d.groupby(d["t"].floordiv(1).astype(int)):
        ts, sz, f = g["t"].to_numpy(), g["size"].to_numpy(), g["req"].to_numpy()
        iat = np.diff(ts) if len(ts) > 1 else np.array([0.0])
        nf, nb = int(f.sum()), int((~f).sum())
        rows.append({"window_index": w, "near_boundary": int(any(w in (b - 1, b) for b in bnd)), "source": "A2",
                     "label": "attack" if g["atk"].any() else "benign",
                     "A_pkt_count": len(sz), "A_byte_count": sz.sum(), "A_duration": ts[-1] - ts[0],
                     "A_iat_mean": iat.mean(), "A_iat_std": iat.std(), "A_size_mean": sz.mean(),
                     "A_size_std": sz.std(), "A_size_max": sz.max(), "A_fwd_pkts": nf, "A_bwd_pkts": nb,
                     "A_fwd_bytes": sz[f].sum(), "A_bwd_bytes": sz[~f].sum(), "A_dir_ratio": nf / (nb + 1)})
    return pd.DataFrame(rows)


if "c" in args.parts:
    for x in SESS:      # sd=0: öznitelik CSV'siyle aynı (t_rel 1 us'ye yuvarlı)
        z = a_table(PKT[x], PAT[x], 0, "kirp", None)
        f = FEA[x][FEA[x]["source"] == "A2"].reset_index(drop=True)
        assert (z["window_index"] == f["window_index"]).all() and (z["label"] == f["label"]).all(), x
        assert (z["near_boundary"] == f["near_boundary"]).all(), x
        assert np.allclose(z[G["A"]].to_numpy(float), f[G["A"]].to_numpy(float), atol=5e-6), x
    print("c) denetim: sd=0 oznitelik CSV'siyle ayni (butun oturumlar)")

    def jitter_job(a, m, jm, i, sd, it, pk, pat, cols):
        rng = np.random.default_rng([args.seed, ATTACKS.index(a), MODES.index(m), i, it])
        per = {r: usable(a_table(pk[r], pat[r], sd, jm, rng)) for r in REPS}
        return dict(attack=a, mode=m, gurultu=jm, sd=f"sd_{sd:g}ms", v=np.mean(auroc(per, cols)))

    SDS = [float(v) for v in args.jitter_sd.split(",")]
    jobs = [(a, m, jm, i, sd, it) for a in ATTACKS for m in MODES for jm in args.jitter_mode.split(",")
            for i, sd in enumerate(SDS) for it in range(args.jitter_iter if sd > 0 else 1)]
    res = Parallel(n_jobs=-1)(delayed(jitter_job)(*j, {r: PKT[j[0], j[1], r] for r in REPS},
                                                 {r: PAT[j[0], j[1], r] for r in REPS}, G["A"]) for j in jobs)
    res = pd.DataFrame(res).groupby(["attack", "mode", "gurultu", "sd"], sort=False)["v"].mean().unstack("sd")
    save(res[[f"sd_{s:g}ms" for s in SDS]].reset_index(), "c_gozlemci_uzakligi",
         f"c) gozlemci uzakligi: A, RF, ayni dugum, oturum-basi ortalama AUROC; {args.jitter_iter} yineleme ortalamasi")
print(f"Ciktilar: {args.out}")
