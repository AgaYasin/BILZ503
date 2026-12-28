"""Keşifsel ek analizler (dondurma sonrası, hipotez kararına GİRMEZ). RQ3, RQ4, RQ5; kural 6.

Dondurulan imaj ezilmez; betik salt okunur bağlanır, hesap imajdaki evalcore.py'dedir:
  cd testbed && docker compose --profile analysis run --rm -T -v ../pipeline/extra.py:/app/extra.py:ro \\
      --entrypoint python evaluate -u extra.py

Girdi: yalnız confirmatory.txt'deki done işaretli oturumlar, aiocoap. Aynı düğüm (A2), blok sınırına
bitişik pencereler dışarıda, REP'e göre gruplu bölme (c hariç), evalcore.SEED.
  a) 12 ana hücre x bütün öznitelik grupları, RF: oturum AUROC'ları. A+M+B ile A, M+B, A_boyut+M+B:
     REP eşleştirmeli iki yönlü Wilcoxon, 36 test tek Holm ailesi.
  b) A+M+B'de RF ile LR ve MLP: aynı test, 24 testlik ayrı Holm ailesi.
  c) Zaman kayması: A2'nin benign pencerelerinden oturumun koşunun ilk mi ikinci yarısında olduğu.
     Yarı = 780 oturumun başlangıç sırasında ilk 390 / son 390. Oturuma göre gruplu 5 kat, RF, A+M+B.
     Etiket oturum içinde sabit: oturum başına AUROC tanımsız, birleşik pencere AUROC'u ve oturum
     ortalama skorunun AUROC'u verilir; GA oturum bootstrap'ı.
  d) Dolgu maliyeti: reject p3'ün p2'ye göre bayt artışı, REP eşleştirmeli; trafik sınıfı başına
     (benign istemci / A2-benign / saldırı) ve toplam.
Wilcoxon: sıfır farklar atılır (n_sifirdisi yazılır); bütün farklar sıfırsa p = 1.
"""
import argparse
import json
import os

import evalcore as core   # numpy'den önce: iş parçacığı sayısını sabitler
import numpy as np
import pandas as pd
from scipy.stats import wilcoxon
from sklearn.metrics import roc_auc_score
from sklearn.model_selection import StratifiedGroupKFold

MAIN = [(a, m) for a in ("amplification", "fuzzing", "reject", "observe") for m in core.MODES]
FULL = "A+M+B"
BOOT = 10000
BOOT_C = 2000


def holm(p):
    """Holm düzeltmeli p değerleri (girdi sırasıyla)."""
    p = np.asarray(p, float)
    o = np.argsort(p, kind="stable")
    adj = np.empty(len(p))
    adj[o] = np.minimum(1, np.maximum.accumulate((len(p) - np.arange(len(p))) * p[o]))
    return adj


assert np.allclose(holm([0.01, 0.04, 0.03, 0.005]), [0.03, 0.06, 0.06, 0.02])


def paired(x, y):
    """x - y, ortak REP'ler."""
    assert set(x.index) == set(y.index), "REP kumeleri farkli"
    d = (x - y.loc[x.index]).to_numpy().round(12)
    nz = int((d != 0).sum())
    lo, hi = core.boot_ci(d, core.SEED, BOOT)[0]
    return dict(n_rep=len(d), n_sifirdisi=nz, ort_x=x.mean(), ort_y=y.mean(), ort_fark=d.mean(), lo95=lo, hi95=hi,
                p=float(wilcoxon(d, zero_method="wilcox", alternative="two-sided").pvalue) if nz else 1.0)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", default="/data")
    ap.add_argument("--list", default="/lists/confirmatory.txt")
    ap.add_argument("--out", default="/data/results/extra")
    ap.add_argument("--parts", default="abcd")
    args = ap.parse_args()
    os.makedirs(args.out, exist_ok=True)
    print("KESIFSEL: hipotez kararina girmez.")
    lst = core.read_list(args.list)
    miss = [s for s in lst["sid"] if not os.path.exists(f"{args.data}/done_{s}.ok")]
    assert not miss, f"eksik oturum: {miss}"
    use = lst[lst["stack"] == "aiocoap"]
    print(f"SEED={core.SEED}; listede {len(lst)} oturum, eksik 0\n")

    def save(t, name, title, show=None):
        t.to_csv(os.path.join(args.out, f"{name}.tsv"), sep="\t", index=False, float_format="%.6g")
        print(f"=== [KESIFSEL] {title} ===")
        print((t if show is None else show).to_string(index=show is not None, float_format=lambda v: f"{v:.4g}"),
              "\n", flush=True)

    sids = use[(use["profile"] == "p2") & (use["attack"] != "sham")]["sid"]
    df = pd.concat([pd.read_csv(f"{args.data}/features_{s}.csv", dtype={"code": str}) for s in sids], ignore_index=True)
    df["y"] = (df["label"] == "attack").astype(int)
    feats = core.feature_groups(df.columns)
    rep_of = df.drop_duplicates("session_id").set_index("session_id")["repetition"]
    reps = sorted(df["repetition"].unique(), key=lambda r: int(r[1:]))

    def job(k):
        a, m, g, mn = k
        cols = core.feats_of(feats, g)
        core.assert_supervised(cols)
        s = core.session_table(core.cv_predict(core.cell(df, a, m), cols, mn, "rep", core.SEED, reps))["auroc"]
        assert len(s) == len(reps), k
        return s.rename(index=rep_of)

    # Agir isler once: havuz sonda tek surecle beklemesin.
    keys = [(a, m, FULL, mn) for a, m in MAIN for mn in ("mlp", "lr")] if "b" in args.parts else []
    keys += [(a, m, g, "rf") for a, m in MAIN for g in core.ABLATION] if set("ab") & set(args.parts) else []
    auc = dict(zip(keys, core.pmap(job, keys)))
    if auc:
        save(pd.DataFrame([dict(attack=a, mode=m, group=g, model=mn, rep=r, auroc=v)
                           for (a, m, g, mn), s in auc.items() for r, v in s.items()]),
             "oturum_auroc", "a, b) oturum AUROC'lari; ortalamalar (RF)",
             pd.DataFrame([dict(attack=a, mode=m, group=g, v=s.mean()) for (a, m, g, mn), s in auc.items() if mn == "rf"])
             .pivot_table(index=["attack", "mode"], columns="group", values="v", sort=False)[core.ABLATION].round(3))

    def tests(pairs, name, title):
        t = pd.DataFrame([dict(attack=a, mode=m, x=lx, y=ly, **paired(auc[a, m, *kx], auc[a, m, *ky]))
                          for a, m in MAIN for lx, kx, ly, ky in pairs])
        t["p_holm"] = holm(t["p"])
        save(t, name, f"{title}; {len(t)} test, Holm; fark = x - y")

    if "a" in args.parts:
        tests([(FULL, (FULL, "rf"), g, (g, "rf")) for g in ("A", "M+B", "A_boyut+M+B")], "a_wilcoxon_gruplar",
              "a) A+M+B ile A, M+B, A_boyut+M+B (RF)")
    if "b" in args.parts:
        tests([("RF", (FULL, "rf"), mn.upper(), (FULL, mn)) for mn in ("lr", "mlp")], "b_wilcoxon_modeller",
              "b) RF ile LR, MLP (A+M+B)")
        print(f"MLP yakinsama uyarisi: {core.N_CONV_WARN}\n")

    if "c" in args.parts:
        ts = {s: json.load(open(f"{args.data}/session_{s}.json"))["start_ts"] for s in lst["sid"]}
        order = pd.Series(ts).sort_values()
        assert order.is_unique
        half = pd.Series((np.arange(len(order)) >= len(order) // 2).astype(int), index=order.index)
        cols = core.feats_of(feats, FULL)

        def drift(k):
            d = core.cell(df, *k)
            d = d[d["y"] == 0].reset_index(drop=True)
            h, g = d["session_id"].map(half).to_numpy(), d["session_id"].to_numpy()
            sc = np.full(len(d), np.nan)
            cv = StratifiedGroupKFold(5, shuffle=True, random_state=core.SEED)
            for tr, te in cv.split(d, h, g):
                assert not set(g[tr]) & set(g[te])
                assert len(set(h[tr])) == 2
                sc[te] = core.model("rf", core.SEED).fit(d.loc[tr, cols], h[tr]).predict_proba(d.loc[te, cols])[:, 1]
            assert not np.isnan(sc).any()
            S = [(h[g == s][0], sc[g == s]) for s in np.unique(g)]
            hs, ms = np.array([x[0] for x in S]), np.array([x[1].mean() for x in S])
            rng, bw, bs = np.random.default_rng(core.SEED), [], []
            while len(bw) < BOOT_C:
                i = rng.integers(0, len(S), len(S))
                if len(set(hs[i])) == 2:
                    bw.append(roc_auc_score(np.repeat(hs[i], [len(S[j][1]) for j in i]), np.concatenate([S[j][1] for j in i])))
                    bs.append(roc_auc_score(hs[i], ms[i]))
            (wl, wh), (sl, sh) = np.percentile(bw, [2.5, 97.5]), np.percentile(bs, [2.5, 97.5])
            return dict(attack=k[0], mode=k[1], n_ilk=int((hs == 0).sum()), n_ikinci=int((hs == 1).sum()), n_pencere=len(d),
                        auroc_pencere=roc_auc_score(h, sc), pencere_lo=wl, pencere_hi=wh,
                        auroc_oturum=roc_auc_score(hs, ms), oturum_lo=sl, oturum_hi=sh)

        save(pd.DataFrame(core.pmap(drift, MAIN)), "c_zaman_kaymasi",
             "c) zaman kaymasi: kosunun ilk/ikinci yarisi, A2-benign pencereleri, RF, A+M+B")

    if "d" in args.parts:
        rows = []
        for x in use[(use["attack"] == "reject") & use["profile"].isin(["p2", "p3"])].itertuples():
            p = pd.read_csv(f"{args.data}/packets_{x.sid}.csv", dtype={"code": str})
            p = p[p["handshake"] == 0]
            for c, g in [*p.groupby("cls"), ("toplam", p)]:
                q, r = g[g["dir"] == "req"]["wire"], g[g["dir"] == "resp"]["wire"]
                rows.append(dict(mode=x.mode, profile=x.profile, rep=x.rep, trafik=c, n_istek=len(q), n_yanit=len(r),
                                 istek_bayt=q.sum(), yanit_bayt=r.sum(), toplam_bayt=q.sum() + r.sum(),
                                 bayt_yanit_basina=r.mean()))
        s = pd.DataFrame(rows)
        s.to_csv(os.path.join(args.out, "d_dolgu_oturum.tsv"), sep="\t", index=False, float_format="%.6g")
        out = []
        for m in core.MODES:
            for c in ("benign", "a2b", "attack", "toplam"):
                z = s[(s["mode"] == m) & (s["trafik"] == c)].set_index("rep")
                a, b = z[z["profile"] == "p2"], z[z["profile"] == "p3"]
                assert set(a.index) == set(b.index) and a.index.is_unique and b.index.is_unique
                b = b.loc[a.index]
                row = dict(mode=m, trafik=c, n_rep=len(a), yanit_B_p2=a["bayt_yanit_basina"].mean(),
                           yanit_B_p3=b["bayt_yanit_basina"].mean())
                for col, ad in (("bayt_yanit_basina", "yanit_basina"), ("yanit_bayt", "yanit"), ("istek_bayt", "istek"),
                                ("toplam_bayt", "toplam")):
                    v = ((b[col] / a[col] - 1) * 100).to_numpy()
                    row[f"{ad}_artis_yuzde"] = v.mean()
                    row[f"{ad}_lo"], row[f"{ad}_hi"] = core.boot_ci(v, core.SEED, BOOT)[0]
                out.append(row)
        save(pd.DataFrame(out), "d_dolgu_maliyeti", "d) dolgu maliyeti, reject p3 / p2, REP eslestirmeli, % artis [%95 GA]")
    print(f"Ciktilar: {args.out}")


if __name__ == "__main__":
    main()
