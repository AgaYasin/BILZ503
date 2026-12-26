"""Değerlendirme hattı (iter 9-10). Oturum CSV'lerini birlikte okur; hücre = sınıf × kip.

  docker compose --profile analysis run --rm evaluate [--profile p2] [--window 1] [--seed N]

Negatif sınıf (iter 10, charter v0.9 [D]):
  ayni_dugum : ANA. Negatif = yalnız A2'nin benign pencereleri (eğitim ve test). Saldırı
               pencereleri de hep A2'den geldiğinden, benign istemcinin düğüm parmak izi
               (iter 9 E3: istek->yanıt gecikmesi) etiketi ele veremez.
  tum_benign : İKİNCİL. Negatif = bütün benign pencereler (iter 9 hesabı).
Protokoller (RQ4, H4):
  denetimli : REP'e göre gruplu bölme (leave-one-REP-out; aynı REP üç kipte aynı katta),
              gruplar A/M/B, S_ YASAK (assert).
  saf       : aynı oturumlar, rastgele pencere bölmesi, S_ dahil.
  ara       : yalnız bölme değişmiş / yalnız S_ eklenmiş.
  near_boundary pencereleri bütün koşullarda dışarıda.
AUROC oturum başına hesaplanıp ortalanır; %95 GA oturumlar üzerinden bootstrap. Birleşik
(pooled) AUROC ek sütun. İkincil "blok" (iter 12, yalnız rapor): aynı 1 s skorlarının 10 s'lik
blok ortalaması üzerinden oturum başına AUROC, ortalanır. Pencere 1 s'ye sabit. H3 ölçütü: GA üst sınırı ≤ 0,55 (3 oturumda hüküm YAZILMAZ).
Modeller: RF, LR, küçük MLP (ölçekleme yalnız eğitim katında). Ablasyon A, M, B, A+M, A+B,
M+B, A+M+B. Profil karşılaştırması (iter 13.4): dolgu p2|p3, sabit yanıt p2|p1; hepsi bu tek komutla. LOAO: üç sınıfla eğit, dördüncüyü görülmemiş REP'te sına (sham girmez).
Kontroller: oturum içi etiket permütasyonu (hücre başına 200 yineleme, LR), tek öznitelik
taraması, benign istemci vs A2-benign, eşleme denetimi (H3), teşhisler (iter 10 madde 5),
K/F-kontrolleri (paket CSV'lerinden). Sahte saldırı (sham) ayrı satır.

Rastgelelik tek yerden: --seed. Çıktıda yazılır. PİLOT: bulgu değil.
"""
import argparse
import glob
import multiprocessing as mp
import os
import re
import sys
import warnings

for _v in ("OMP_NUM_THREADS", "OPENBLAS_NUM_THREADS"):   # paralellik süreç düzeyinde (pmap)
    os.environ.setdefault(_v, "1")

import numpy as np
import pandas as pd
import sklearn
from sklearn.ensemble import RandomForestClassifier
from sklearn.exceptions import ConvergenceWarning
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score, roc_auc_score, roc_curve
from sklearn.model_selection import StratifiedKFold
from sklearn.neural_network import MLPClassifier
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

# MLP yakınsama uyarıları susturulur ama SAYILIR ve sonda raporlanır.
N_CONV_WARN = 0
_orig_showwarning = warnings.showwarning


def _count_warning(message, category, *a, **k):
    global N_CONV_WARN
    if issubclass(category, ConvergenceWarning):
        N_CONV_WARN += 1
        return
    _orig_showwarning(message, category, *a, **k)


warnings.showwarning = _count_warning
warnings.simplefilter("always", ConvergenceWarning)


def _pcall(i):
    n0 = N_CONV_WARN
    return _PFN(_PITEMS[i]), N_CONV_WARN - n0


def pmap(fn, items):
    """Bağımsız işleri süreçlere böler (fork: veri kopyalanmaz), sırayı korur. Her iş kendi tohumunu
    taşıdığından sonuç sıralı koşuyla aynı; yakınsama uyarıları toplanır."""
    global _PFN, _PITEMS, N_CONV_WARN
    _PFN, _PITEMS = fn, list(items)
    if not _PITEMS:
        return []
    with mp.get_context("fork").Pool(min(os.cpu_count() or 1, 14)) as pool:
        res = pool.map(_pcall, range(len(_PITEMS)), chunksize=1)
    N_CONV_WARN += sum(n for _, n in res)
    return [r for r, _ in res]


SEED = 20261223
MODES = ["nosec", "oscore", "dtls-cookie-on"]
ATTACK_ORDER = ["amplification", "fuzzing", "reject", "observe", "sham"]
NOT_IN_LOAO = {"sham"}
GROUP_PREFIX = {"A": "A_", "M": "M_", "B": "B_", "S": "S_"}
# A'nın alt grupları (iter 13.1; H3, H1a, RQ3): A_zaman = süre öznitelikleri, A_boyut = kalan A
# (sayı, boyut, yön). Yalnız ablasyon satırı; A'nın kendisi değişmez.
A_ZAMAN = ["A_duration", "A_iat_mean", "A_iat_std"]
ABLATION = ["A", "A_boyut", "A_zaman", "M", "B", "A+M", "A+B", "M+B", "A_boyut+M+B", "A+M+B"]
NEGATIVES = ["ayni_dugum", "tum_benign"]
H3_UPPER = 0.55
N_PERM = 200

ap = argparse.ArgumentParser()
ap.add_argument("--data", default="/data")
ap.add_argument("--out", default="/data/results")
ap.add_argument("--profile", default="p2")
ap.add_argument("--window", type=int, default=1, choices=[1])   # iter 12: 1 s'ye sabit
ap.add_argument("--seed", type=int, default=SEED)
ap.add_argument("--boot", type=int, default=1000)
ap.add_argument("--perm", type=int, default=N_PERM)
ap.add_argument("--stack", default="aiocoap", choices=["aiocoap", "libcoap"])   # ana tablolar tek yığın
args = ap.parse_args()
OUT = os.path.join(args.out, f"{args.profile}_w{args.window}_s{args.seed}" + ("" if args.stack == "aiocoap" else f"_{args.stack}"))
os.makedirs(OUT, exist_ok=True)

print(f"SEED={args.seed} profile={args.profile} window={args.window}s boot={args.boot} perm={args.perm}")
print(f"numpy={np.__version__} pandas={pd.__version__} sklearn={sklearn.__version__}")
print("PILOT VERI: dogrulayici analize girmez; 3 tekrar, bulgu degil. 3 oturumda H3 hukmu YAZILMAZ.\n")


# --- Veri -----------------------------------------------------------------------
def load(kind, profile=None):
    """profile: baska profilin dosyalari (iter 13.4 profil karsilastirmasi); yoksa None doner."""
    other, profile = profile is not None, profile or args.profile
    suffix = r"\.csv$" if (args.window == 1 or kind == "packets") else rf"_w{args.window}\.csv$"
    rx = re.compile(rf"^{kind}_.+_{profile}_r\d+" + suffix)
    files = sorted(f for f in glob.glob(os.path.join(args.data, f"{kind}_*.csv"))
                   if rx.match(os.path.basename(f)))
    # Yalnız "bitti" işaretli oturumlar (run_matrix.sh): yarım kalan ya da iki denemesi de başarısız
    # oturumun diskte kalan dosyası analize giremez (iter 13 kesinti denemesi).
    sid_ = lambda f: re.sub(r"(_w\d+)?\.csv$", "", os.path.basename(f))[len(kind) + 1:]
    unfinished = [f for f in files if not os.path.exists(os.path.join(args.data, f"done_{sid_(f)}.ok"))]
    if unfinished:
        print(f"UYARI: done isareti yok, ATLANDI ({kind}, {profile}): {[sid_(f) for f in unfinished]}")
    files = [f for f in files if f not in unfinished]
    if not files:
        if other:
            return None
        sys.exit(f"{kind} CSV yok ({profile}, w{args.window})")
    d = pd.concat([pd.read_csv(f, dtype={"code": str}) for f in files], ignore_index=True)
    d["stack"] = d["stack"].fillna("aiocoap") if "stack" in d else "aiocoap"   # iter 12.3 öncesi dosyalar aiocoap
    return d


# Ana tablolar tek yığından (--stack); çapraz-yığın tablosu iki yığını birlikte kullanır (DF_ALL).
DF_ALL = load("features")
DF_ALL["y"] = (DF_ALL["label"] == "attack").astype(int)
df = DF_ALL[DF_ALL["stack"] == args.stack].copy()
print(f"yigin={args.stack}; dosyalardaki yiginlar: {DF_ALL.groupby('stack')['session_id'].nunique().to_dict()}")
df["y"] = (df["label"] == "attack").astype(int)
FEATS = {g: [c for c in df.columns if c.startswith(p)] for g, p in GROUP_PREFIX.items()}
FEATS["A_zaman"] = [c for c in FEATS["A"] if c in A_ZAMAN]
FEATS["A_boyut"] = [c for c in FEATS["A"] if c not in A_ZAMAN]
assert len(FEATS["A_zaman"]) == len(A_ZAMAN) and len(FEATS["A_boyut"]) + len(A_ZAMAN) == len(FEATS["A"])
REPS = sorted(df["repetition"].unique(), key=lambda r: int(r[1:]))
ATTACKS = [a for a in ATTACK_ORDER if a in set(df["attack"])]
print(f"{df['session_id'].nunique()} oturum, {len(df)} pencere, REP={REPS}, siniflar={ATTACKS}")
print(pd.crosstab(df["attack"], df["mode"]).to_string(), "\n(satir: pencere)\n")


def feats_of(spec):
    return [c for g in spec.split("+") for c in FEATS[g]]


def assert_supervised(cols):
    bad = [c for c in cols if c.startswith("S_")]
    assert not bad, f"denetimli protokolde S_ ozniteligi: {bad}"


def cell(a, m, neg="ayni_dugum"):
    d = df[(df["attack"] == a) & (df["mode"] == m) & (df["near_boundary"] == 0)]
    if neg == "ayni_dugum":
        d = d[d["source"] == "A2"]          # saldırı pencereleri zaten yalnız A2
    return d


# --- Modeller ve metrikler ----------------------------------------------------------
def model(name, seed):
    if name == "rf":
        return RandomForestClassifier(n_estimators=200, random_state=seed, n_jobs=1)
    if name == "lr":
        return make_pipeline(StandardScaler(), LogisticRegression(max_iter=5000, random_state=seed))
    if name == "mlp":
        return make_pipeline(StandardScaler(), MLPClassifier(hidden_layer_sizes=(32,), max_iter=1000,
                                                             random_state=seed))
    raise ValueError(name)


MODELS = ["rf", "lr", "mlp"]


def tpr_at(y, s, fpr_max=0.01):
    fpr, tpr, _ = roc_curve(y, s)
    return float(tpr[fpr <= fpr_max].max())


def per_session(pred):
    """Oturum başına AUROC / PR-AUC / TPR@%1FPR (iki sınıf da olan oturumlar)."""
    rows = []
    for sid, g in pred.groupby("session_id"):
        y, s = g["y"].to_numpy(), g["score"].to_numpy()
        if len(np.unique(y)) == 2:
            rows.append((roc_auc_score(y, s), average_precision_score(y, s), tpr_at(y, s)))
    return np.array(rows)


BLOCK_S = 10


def block_auroc(pred):
    """İkincil, yalnız rapor: oturum başına, 1 s skorlarının 10 s'lik blok ortalaması
    üzerinden AUROC (blok etiketi = pencerelerinin etiketi; near_boundary zaten dışarıda)."""
    if pred.empty or "win" not in pred:
        return np.nan
    # blok = (oturum, kaynak, 10 s): tum_benign'de benign istemcinin pencereleri ayrı blok
    b = pred.assign(blk=pred["win"] // BLOCK_S).groupby(["session_id", "src", "blk"]).agg(
        y=("y", "mean"), score=("score", "mean")).reset_index()
    b["score"] = b["score"].round(9)   # eşit skorların ortalaması son bitte farklılaşmasın (sahte sıralama)
    assert b["y"].isin([0, 1]).all(), "blok icinde karisik etiket"
    v = [roc_auc_score(g["y"], g["score"]) for _, g in b.groupby("session_id") if g["y"].nunique() == 2]
    return float(np.mean(v)) if v else np.nan


def metrics(pred, seed, boot=None):
    """ANA: oturum başına AUROC ortalaması, %95 GA oturumlar üzerinden bootstrap.
    EK: birleşik (pooled) AUROC; ikincil blok düzeyi AUROC (blok)."""
    ps = per_session(pred)
    y, s = pred["y"].to_numpy(), pred["score"].to_numpy()
    pooled = roc_auc_score(y, s) if len(np.unique(y)) == 2 else np.nan
    blok = block_auroc(pred)
    if len(ps) == 0:
        return dict(auroc=np.nan, lo=np.nan, hi=np.nan, prauc=np.nan, tpr1=np.nan,
                    pooled=pooled, blok=blok, n_sess=0)
    rng = np.random.default_rng(seed)
    b = args.boot if boot is None else boot
    means = [ps[rng.integers(0, len(ps), len(ps)), 0].mean() for _ in range(b)]
    lo, hi = np.percentile(means, [2.5, 97.5])
    return dict(auroc=ps[:, 0].mean(), lo=lo, hi=hi, prauc=ps[:, 1].mean(), tpr1=ps[:, 2].mean(),
                pooled=pooled, blok=blok, n_sess=len(ps))


def cv_predict(d, cols, mname, split, seed, ycol="y"):
    """Test katı tahminleri. split='rep': leave-one-REP-out; 'random': katmanlı rastgele."""
    out = []
    if split == "rep":
        for r in REPS:
            tr, te = d[d["repetition"] != r], d[d["repetition"] == r]
            assert not set(tr["repetition"]) & set(te["repetition"]), "E4: REP hem egitimde hem testte"
            if te.empty or tr[ycol].nunique() < 2:
                continue
            m = model(mname, seed).fit(tr[cols], tr[ycol])
            out.append(pd.DataFrame({"session_id": te["session_id"].to_numpy(), "y": te[ycol].to_numpy(),
                                     "win": te["window_index"].to_numpy(), "src": te["source"].to_numpy(),
                                     "score": m.predict_proba(te[cols])[:, 1]}))
    else:
        skf = StratifiedKFold(n_splits=len(REPS), shuffle=True, random_state=seed)
        for tri, tei in skf.split(d, d[ycol]):
            tr, te = d.iloc[tri], d.iloc[tei]
            m = model(mname, seed).fit(tr[cols], tr[ycol])
            out.append(pd.DataFrame({"session_id": te["session_id"].to_numpy(), "y": te[ycol].to_numpy(),
                                     "win": te["window_index"].to_numpy(), "src": te["source"].to_numpy(),
                                     "score": m.predict_proba(te[cols])[:, 1]}))
    if not out:
        return pd.DataFrame(columns=["session_id", "y", "win", "src", "score"])
    return pd.concat(out, ignore_index=True)


def fmt(r):
    return f"{r['auroc']:.2f} [{r['lo']:.2f},{r['hi']:.2f}]" if pd.notna(r["auroc"]) else "-"


def save(t, name, title, show=None):
    t.to_csv(os.path.join(OUT, f"{name}.tsv"), sep="\t", index=False, float_format="%.4f")
    print(f"=== {title} ===")
    s = t if show is None else show
    print(s.to_string(index=show is not None) if not s.empty else "(bos)", "\n", flush=True)


CELLS = [(a, m) for a in ATTACKS for m in MODES if not cell(a, m, "tum_benign").empty]

# --- 1. Denetimli ablasyon: aynı düğüm (ANA) ve tum_benign (İKİNCİL) -----------------
def abl_job(j):
    a, mo, neg, g, mn = j
    cols = feats_of(g)
    assert_supervised(cols)
    return dict(attack=a, mode=mo, negative=neg, group=g, model=mn,
                **metrics(cv_predict(cell(a, mo, neg), cols, mn, "rep", args.seed), args.seed))


rows = pmap(abl_job, [(a, mo, neg, g, mn) for a, mo in CELLS for neg in NEGATIVES for g in ABLATION for mn in MODELS])
abl = pd.DataFrame(rows)
abl["cell"] = abl.apply(fmt, axis=1)
abl["h3_ust_sinir_le_055"] = abl["hi"] <= H3_UPPER   # yalnız bilgi; 3 oturumda hüküm yok
main = abl[(abl["model"] == "rf") & abl["group"].isin(["A", "M+B", "A+M+B"])]
show = main.pivot_table(index=["attack", "mode"], columns=["negative", "group"], values="cell", aggfunc="first")
show = show[[(n, g) for n in NEGATIVES for g in ["A", "M+B", "A+M+B"]]]
save(abl, "ablation", "Denetimli AUROC, RF: oturum-basi ortalama [%95 GA]; ayni_dugum (ANA) | tum_benign", show)
pool = main.pivot_table(index=["attack", "mode"], columns=["negative", "group"], values="pooled")
save(abl, "ablation", "Ayni tablo, birlesik (pooled) AUROC",
     pool[[(n, g) for n in NEGATIVES for g in ["A", "M+B", "A+M+B"]]].round(2))
blk = main.pivot_table(index=["attack", "mode"], columns=["negative", "group"], values="blok")
save(abl, "ablation", "Ikincil (yalniz rapor): blok duzeyi AUROC (10 s blok ortalamasi skor), RF",
     blk[[(n, g) for n in NEGATIVES for g in ["A", "M+B", "A+M+B"]]].round(2))
save(abl, "ablation", "Ayni dugum, ablasyon (RF, oturum-basi ortalama)",
     abl[(abl["model"] == "rf") & (abl["negative"] == "ayni_dugum")]
     .pivot_table(index=["attack", "mode"], columns="group", values="auroc")[ABLATION].round(2))
sub = abl[(abl["model"] == "rf") & (abl["negative"] == "ayni_dugum")]
save(abl, "ablation", "A alt gruplari (iter 13.1), ayni dugum, RF: oturum-basi ortalama [%95 GA]",
     sub.pivot_table(index=["attack", "mode"], columns="group", values="cell", aggfunc="first")
     [["A_boyut", "A_zaman", "A", "M+B", "A_boyut+M+B", "A+M+B"]])
save(abl, "ablation", "Ayni dugum, A+M+B, model karsilastirmasi",
     abl[(abl["group"] == "A+M+B") & (abl["negative"] == "ayni_dugum")]
     .pivot_table(index=["attack", "mode"], columns="model", values="auroc")[MODELS].round(2))
save(abl, "ablation", f"H3 bilgi: ayni dugum RF GA ust siniri (esik {H3_UPPER}; 3 oturumda HUKUM YOK)",
     abl[(abl["model"] == "rf") & (abl["negative"] == "ayni_dugum")]
     .pivot_table(index=["attack", "mode"], columns="group", values="hi")[["A", "M+B", "A+M+B"]].round(2))

# --- 1b. Çapraz yığın (iter 12.3; N1, H1a, H3, kural 7), aynı düğüm, RF ----------------------
# Bir yığının oturumlarıyla eğit, öbür yığının görülmemiş REP'inde sına (REP'ler ayrık); yanında
# sınanan yığının kendi içindeki leave-one-REP-out değeri.
def cross_stack(a, mo, cols, train_stack, test_stack):
    d = DF_ALL[(DF_ALL["attack"] == a) & (DF_ALL["mode"] == mo) & (DF_ALL["near_boundary"] == 0)
               & (DF_ALL["source"] == "A2")]
    tr_all, te_all = d[d["stack"] == train_stack], d[d["stack"] == test_stack]
    out = []
    for r in sorted(te_all["repetition"].unique(), key=lambda x: int(x[1:])):
        tr, te = tr_all[tr_all["repetition"] != r], te_all[te_all["repetition"] == r]
        assert not set(tr["repetition"]) & set(te["repetition"]), "capraz yigin: REP hem egitimde hem testte"
        if tr["y"].nunique() < 2 or te["y"].nunique() < 2:
            continue
        m = model("rf", args.seed).fit(tr[cols], tr["y"])
        out.append(pd.DataFrame({"session_id": te["session_id"].to_numpy(), "y": te["y"].to_numpy(),
                                 "win": te["window_index"].to_numpy(), "src": te["source"].to_numpy(), "score": m.predict_proba(te[cols])[:, 1]}))
    pred = pd.concat(out, ignore_index=True) if out else pd.DataFrame(columns=["session_id", "y", "win", "src", "score"])
    within = te_all
    wpred = []
    for r in sorted(within["repetition"].unique(), key=lambda x: int(x[1:])):
        tr, te = within[within["repetition"] != r], within[within["repetition"] == r]
        if tr["y"].nunique() < 2 or te["y"].nunique() < 2:
            continue
        m = model("rf", args.seed).fit(tr[cols], tr["y"])
        wpred.append(pd.DataFrame({"session_id": te["session_id"].to_numpy(), "y": te["y"].to_numpy(),
                                   "win": te["window_index"].to_numpy(), "src": te["source"].to_numpy(), "score": m.predict_proba(te[cols])[:, 1]}))
    wp = pd.concat(wpred, ignore_index=True) if wpred else pd.DataFrame(columns=["session_id", "y", "win", "src", "score"])
    return metrics(pred, args.seed), metrics(wp, args.seed)


def cross_job(j):
    a, mo, g, trs, tes = j
    cols = feats_of(g)
    assert_supervised(cols)
    c, w = cross_stack(a, mo, cols, trs, tes)
    return dict(attack=a, mode=mo, group=g, egitim=trs, sinama=tes,
                capraz=c["auroc"], capraz_lo=c["lo"], capraz_hi=c["hi"], capraz_blok=c["blok"],
                yigin_ici=w["auroc"], yigin_ici_lo=w["lo"], yigin_ici_hi=w["hi"], n_sess=c["n_sess"])


STACKS = sorted(DF_ALL["stack"].unique())
if set(STACKS) >= {"aiocoap", "libcoap"}:
    _both = [(a, mo) for a in ATTACK_ORDER for mo in MODES
             if set(DF_ALL[(DF_ALL["attack"] == a) & (DF_ALL["mode"] == mo)]["stack"]) >= {"aiocoap", "libcoap"}]
    rows = pmap(cross_job, [(a, mo, g, trs, tes) for a, mo in _both for g in ["A", "M+B", "A+M+B"]
                            for trs, tes in (("aiocoap", "libcoap"), ("libcoap", "aiocoap"))])
    cx = pd.DataFrame(rows)
    cx["deger"] = cx.apply(lambda r: f"{r['capraz']:.2f} | {r['yigin_ici']:.2f}" if pd.notna(r["capraz"]) else "-", axis=1)
    save(cx, "capraz_yigin", "Capraz yigin (ayni dugum, RF, oturum-basi ortalama): capraz | sinanan yiginin kendi ici",
         cx.pivot_table(index=["attack", "mode", "egitim", "sinama"], columns="group", values="deger",
                        aggfunc="first")[["A", "M+B", "A+M+B"]])
else:
    print(f"Capraz yigin: iki yigin yok ({STACKS}); atlandi\n")

# --- 1c. Profil karşılaştırması (iter 13.4; RQ5, H5), aynı düğüm, RF --------------------------
# dolgu: reject p2 | p3 (yanıt 48 B'ye dolgulu); sabit yanıt: reject, observe p2 | p1 (26 B sabit).
# İki taraf da YALNIZ ortak REP'lerle, kendi profili içinde leave-one-REP-out: eğitim boyu eşit.
PROFILE_CMP = [("dolgu", "p3", ["reject"]), ("sabit_yanit", "p1", ["reject", "observe"])]
DF_PROF = {}
if args.profile == "p2":
    for _, p_, _ in PROFILE_CMP:
        o = load("features", p_)
        if o is not None:
            o["y"] = (o["label"] == "attack").astype(int)
            DF_PROF[p_] = o[o["stack"] == args.stack]


def prof_cell(a, mo, p_):
    d = df if p_ == args.profile else DF_PROF[p_]
    return d[(d["attack"] == a) & (d["mode"] == mo) & (d["near_boundary"] == 0) & (d["source"] == "A2")]


def prof_job(j):
    name, a, mo, p_, g, common = j
    d = prof_cell(a, mo, p_)
    cols = feats_of(g)
    assert_supervised(cols)
    return dict(karsilastirma=name, attack=a, mode=mo, profile=p_, group=g, n_rep=len(common),
                **metrics(cv_predict(d[d["repetition"].isin(common)], cols, "rf", "rep", args.seed), args.seed))


PROF_JOBS = []
for name, p_, atks in PROFILE_CMP:
    for a, mo in [(a, mo) for a in atks for mo in MODES] if p_ in DF_PROF else []:
        common = sorted(set(prof_cell(a, mo, args.profile)["repetition"]) & set(prof_cell(a, mo, p_)["repetition"]))
        if len(common) >= 2:
            PROF_JOBS += [(name, a, mo, q, g, common) for q in (args.profile, p_)
                          for g in ["A_boyut", "A_zaman", "A", "M+B", "A+M+B"]]
if PROF_JOBS:
    prof = pd.DataFrame(pmap(prof_job, PROF_JOBS))
    prof["cell"] = prof.apply(fmt, axis=1)
    save(prof, "profil", "Dolgu (p2 | p3) ve sabit yanit (p2 | p1), ayni dugum, RF, ortak REP'ler: oturum-basi ortalama [%95 GA]",
         prof.pivot_table(index=["karsilastirma", "attack", "mode", "profile"], columns="group", values="cell",
                          aggfunc="first")[["A_boyut", "A_zaman", "A", "M+B", "A+M+B"]])
else:
    print("Profil karsilastirmasi: p1/p3 oturumu yok; atlandi\n")

# --- 2. Saf vs denetimli (RQ4, H4), aynı düğüm ------------------------------------------
COND = [("denetimli", "rep", "A+M+B"), ("yalniz_bolme", "random", "A+M+B"),
        ("yalniz_S", "rep", "A+M+B+S"), ("saf", "random", "A+M+B+S")]
def pure_job(j):
    a, mo, (cname, split, g), mn = j
    cols = feats_of(g)
    if cname == "denetimli":
        assert_supervised(cols)
    return dict(attack=a, mode=mo, condition=cname, model=mn,
                **metrics(cv_predict(cell(a, mo), cols, mn, split, args.seed), args.seed))


rows = pmap(pure_job, [(a, mo, c, mn) for a, mo in CELLS for c in COND for mn in MODELS])
pure = pd.DataFrame(rows)
save(pure, "pure_vs_supervised", "Saf vs denetimli AUROC (ayni dugum, RF, oturum-basi ortalama)",
     pure[pure["model"] == "rf"].pivot_table(index=["attack", "mode"], columns="condition", values="auroc")
     [[c for c, _, _ in COND]].round(2))

# --- 3. Leave-one-attack-out (RQ2), aynı düğüm; sham GİRMEZ ------------------------------
rows = []
cols = feats_of("A+M+B")
assert_supervised(cols)
loao_attacks = [a for a in ATTACKS if a not in NOT_IN_LOAO]
for mo in MODES:
    dm = df[(df["mode"] == mo) & (df["near_boundary"] == 0) & (df["source"] == "A2")
            & df["attack"].isin(loao_attacks)]
    for held in loao_attacks:
        for mn in MODELS:
            preds = []
            for r in REPS:
                tr = dm[(dm["attack"] != held) & (dm["repetition"] != r)]
                te = dm[(dm["attack"] == held) & (dm["repetition"] == r)]
                assert not set(tr["repetition"]) & set(te["repetition"]), "E4"
                if te.empty or tr["y"].nunique() < 2:
                    continue
                m = model(mn, args.seed).fit(tr[cols], tr["y"])
                preds.append(pd.DataFrame({"session_id": te["session_id"].to_numpy(), "y": te["y"].to_numpy(),
                                           "score": m.predict_proba(te[cols])[:, 1]}))
            if preds:
                rows.append(dict(mode=mo, held_out=held, model=mn,
                                 **metrics(pd.concat(preds, ignore_index=True), args.seed)))
loao = pd.DataFrame(rows, columns=["mode", "held_out", "model", "auroc", "lo", "hi", "prauc", "tpr1",
                                   "pooled", "n_sess"])
save(loao, "loao", "Leave-one-attack-out AUROC, ayni dugum, A+M+B (RF)",
     loao[loao["model"] == "rf"].pivot_table(index="held_out", columns="mode", values="auroc").round(2)
     if not loao.empty else loao)

# --- 4. Kontroller ----------------------------------------------------------------------
# 4a. Oturum içi etiket permütasyonu: hücre başına N_PERM yineleme, LR, aynı düğüm, A+M+B.
PERM_JOBS = []     # permütasyonlar sırayla çekilir (tohum aynı), sınama paralel
for a, mo in CELLS:
    d = cell(a, mo)
    rng = np.random.default_rng([args.seed, ATTACKS.index(a), MODES.index(mo)])
    for _ in range(args.perm):
        PERM_JOBS.append((a, mo, d.groupby("session_id")["y"].transform(
            lambda s: rng.permutation(s.to_numpy())).to_numpy()))


def perm_job(j):
    a, mo, yp = j
    ps = per_session(cv_predict(cell(a, mo).assign(y_perm=yp), cols, "lr", "rep", args.seed, ycol="y_perm"))
    return (a, mo, ps[:, 0].mean() if len(ps) else np.nan)


pres = pd.DataFrame(pmap(perm_job, PERM_JOBS), columns=["a", "mo", "v"])
rows = []
for a, mo in CELLS:
    vals = pres[(pres["a"] == a) & (pres["mo"] == mo)]["v"].dropna().to_numpy()
    rows.append(dict(attack=a, mode=mo, n=len(vals), mean=vals.mean(), sd=vals.std(ddof=1),
                     p2_5=np.percentile(vals, 2.5), p97_5=np.percentile(vals, 97.5),
                     in_047_053=bool(0.47 <= vals.mean() <= 0.53)))
perm = pd.DataFrame(rows)
save(perm, "control_permutation",
     f"Kontrol: oturum ici etiket permutasyonu, {args.perm} yineleme, LR, ayni dugum (ort ~0,5 beklenir; F4: 0,47-0,53)")

# 4b. Benign istemci vs A2-benign (bilgi; aynı-düğüm kararının gerekçesi)
rows = []
for a, mo in CELLS:
    b = cell(a, mo, "tum_benign")
    b = b[b["y"] == 0].copy()
    b["y_src"] = (b["source"] == "A2").astype(int)
    rows.append(dict(attack=a, mode=mo, **metrics(cv_predict(b, cols, "rf", "rep", args.seed, ycol="y_src"),
                                                  args.seed)))
ba = pd.DataFrame(rows)
save(ba, "control_benign_vs_a2benign", "Kontrol: benign istemci vs A2-benign (RF, A+M+B; bilgi)",
     ba.assign(cell=ba.apply(fmt, axis=1)).pivot_table(index="attack", columns="mode", values="cell",
                                                     aggfunc="first").reindex(columns=MODES))


# 4c. Tek öznitelik taraması (aynı düğüm): ham değer skor, AUROC = max(auc, 1-auc)
def single_auc(d, c):
    if d[c].nunique() < 2:
        return np.nan
    u = roc_auc_score(d["y"], d[c])
    return max(u, 1 - u)


rows = []
for a, mo in CELLS:
    d = cell(a, mo)
    for c in feats_of("A+M+B+S"):
        u = single_auc(d, c)
        if u > 0.9:
            rows.append(dict(attack=a, mode=mo, feature=c, auroc=round(u, 3)))
single = pd.DataFrame(rows, columns=["attack", "mode", "feature", "auroc"])
save(single, "control_single_feature", "Kontrol: tek oznitelik AUROC > 0,9, ayni dugum (S_ yalniz bilgi)",
     single.groupby(["attack", "mode"]).apply(
         lambda t: ", ".join(f"{f}={v:.2f}" for f, v in zip(t["feature"], t["auroc"])), include_groups=False)
     .rename("ozellikler").reset_index() if not single.empty else single)

# --- 5. Teşhis (iter 10 madde 5; yalnız rapor) --------------------------------------------
rows = []
for a, mo, g in ([("observe", m, "A") for m in MODES] + [("reject", "oscore", "M+B")]):
    if (a, mo) not in CELLS:
        continue
    d = cell(a, mo)
    res = sorted(((single_auc(d, c), c) for c in feats_of(g)), key=lambda t: -np.nan_to_num(t[0]))[:5]
    for u, c in res:
        rows.append(dict(attack=a, mode=mo, group=g, feature=c, auroc=round(u, 3),
                         median_a2_benign=d[d["y"] == 0][c].median(), median_attack=d[d["y"] == 1][c].median()))
diag = pd.DataFrame(rows)
save(diag, "diag_single_feature", "Teshis: tek oznitelik AUROC ilk 5 + sinif medyanlari (ayni dugum)")

# --- 6. Paket düzeyi: eşleme denetimi, gecikme, K/F-kontrolleri ---------------------------
pk = load("packets")
pk = pk[pk["stack"] == args.stack]
pk = pk[pk["handshake"] == 0].sort_values(["session_id", "t_rel"]).reset_index(drop=True)
pk["src"] = np.where(pk["cls"] == "benign", "benign", "A2")
req = pk[pk["dir"] == "req"].copy()
req["iat"] = req.groupby(["session_id", "src"])["t_rel"].diff()
req.loc[req["cls"] != req.groupby(["session_id", "src"])["cls"].shift(), "iat"] = np.nan

# İstek->yanıt gecikmesi: yanıt, aynı kaynağın kendinden önceki en yakın isteğine eşlenir
# (token paket CSV'sinde yok; benign hızında istekler seyrek olduğundan eşleme tektir;
# amplifikasyonun 8 eşzamanlı akışında yaklaşık).
lat = []
for (sid, src), g in pk.groupby(["session_id", "src"]):
    t_last, rows_ = None, []
    for t, d_, c in zip(g["t_rel"], g["dir"], g["cls"]):
        if d_ == "req":
            t_last = t
        elif t_last is not None:
            rows_.append((c, (t - t_last) * 1000))
    for c, ms in rows_:
        lat.append((sid, c, ms))
lat = pd.DataFrame(lat, columns=["session_id", "cls", "lat_ms"]).merge(
    pk[["session_id", "attack", "mode", "repetition"]].drop_duplicates(), on="session_id")

METRIC_SRC = {"istek_boyutu": (pk[pk["dir"] == "req"], "wire"), "yanit_boyutu": (pk[pk["dir"] == "resp"], "wire"),
              "istekler_arasi_sure": (req, "iat"), "istek_yanit_gecikmesi_ms": (lat, "lat_ms")}


def audit_rows(sub, level):
    out = []
    for mname, (src, col) in METRIC_SRC.items():
        s = src[src["session_id"].isin(sub)]
        ref = s[s["cls"] == "a2b"][col].dropna()          # ANA referans: aynı düğümün benign'i
        for c in ("benign", "a2b", "attack"):
            v = s[s["cls"] == c][col].dropna()
            if v.empty:
                continue
            pooled = np.sqrt((ref.var(ddof=1) + v.var(ddof=1)) / 2) if len(v) > 1 and len(ref) > 1 else np.nan
            dstd = (v.mean() - ref.mean()) / pooled if pooled and pooled > 0 else np.nan
            out.append(dict(level=level, metric=mname, cls=c, n=len(v), mean=v.mean(), median=v.median(),
                            std=v.std(ddof=1), min=v.min(), max=v.max(), std_diff_vs_a2b=dstd))
    return out


rows = []
for a, mo in CELLS:
    ss = pk[(pk["attack"] == a) & (pk["mode"] == mo)]
    for r in REPS:
        for x in audit_rows(ss[ss["repetition"] == r]["session_id"].unique(), r):
            rows.append(dict(attack=a, mode=mo, **x))
    for x in audit_rows(ss["session_id"].unique(), "tum_REP"):
        rows.append(dict(attack=a, mode=mo, **x))
aud = pd.DataFrame(rows)
sh = aud[aud["level"] == "tum_REP"].copy()
sh["deger"] = sh.apply(lambda r: f"{r['mean']:.2f}±{r['std']:.2f} [{r['min']:.3g}..{r['max']:.3g}]"
                       f" d={r['std_diff_vs_a2b']:+.2f}", axis=1)
save(aud, "audit_matching", "Esleme denetimi (H3), tum REP: ort±std [min..max] d=a2b'ye gore standart fark",
     sh[sh["metric"] != "istek_yanit_gecikmesi_ms"].pivot_table(
         index=["attack", "mode", "metric"], columns="cls", values="deger", aggfunc="first")
     .reindex(columns=["benign", "a2b", "attack"]))
lt = sh[sh["metric"] == "istek_yanit_gecikmesi_ms"].copy()
lt["deger"] = lt.apply(lambda r: f"med {r['median']:.2f} ort {r['mean']:.2f}±{r['std']:.2f}", axis=1)
save(aud, "audit_matching", "Teshis (c): istek->yanit gecikmesi (ms): benign istemci / A2-benign / saldiri",
     lt.pivot_table(index=["attack", "mode"], columns="cls", values="deger", aggfunc="first")
     .reindex(columns=["benign", "a2b", "attack"]))

# K-kontrolleri: Observe oranı, kodlar, OSCORE düz-metin istek / korumasız yanıt.
rows = []
for sid, s in pk.groupby("session_id"):
    rq, rs = s[s["dir"] == "req"], s[s["dir"] == "resp"]
    row = dict(session_id=sid, attack=s["attack"].iat[0], mode=s["mode"].iat[0], rep=s["repetition"].iat[0])
    for c in ("benign", "a2b", "attack"):
        q = rq[(rq["cls"] == c) & (rq["observe"] >= 0)]
        row[f"observe_{c}"] = round(q["observe"].mean(), 3) if len(q) else np.nan
        codes = rs[(rs["cls"] == c) & (rs["code"].notna())]["code"].astype(str).value_counts()
        row[f"kodlar_{c}"] = " ".join(f"{k}:{v}" for k, v in codes.items())
    if row["mode"] == "oscore":
        row["oscore_duz_istek"] = int((rq["oscore"] == 0).sum())
        row["oscore_korumasiz_yanit"] = int((rs["oscore"] == 0).sum())
    rows.append(row)
save(pd.DataFrame(rows), "kchecks", "K-kontrolleri (oturum basina)")

# F2 (iter 12.3 düzeltmesi, iter 10 sapma ii): yanıt kendi İSTEĞİNE eşlenir (aynı kaynaktan
# kendinden önceki son istek) ve isteğin Observe bayrağına göre süzülür; yanıtın kendi bayrağına
# değil. DTLS'te Observe görünmez: isteğin bayrağı aynı (sınıf, REP, yığın, kaynak) NoSec oturumunun
# aynı sıradaki isteğinden alınır (tohumlu istek dizisi üç kipte aynı). Observe'süz isteğe verilen
# yanıtlar p3'te kip içinde tek boyut olmalı.
rows = []


def f2(pk, p_):
    req_ = pk[pk["dir"] == "req"].copy()
    req_["k"] = req_.groupby(["session_id", "src"]).cumcount()
    ref_ = req_[req_["mode"] == "nosec"][["attack", "repetition", "stack", "src", "k", "observe"]].rename(
        columns={"observe": "obs_ref"})
    req_ = req_.reset_index().merge(ref_, on=["attack", "repetition", "stack", "src", "k"], how="left").set_index("index")
    req_["req_obs"] = np.where(req_["observe"] >= 0, req_["observe"], req_["obs_ref"])
    pk["req_obs"] = np.nan
    pk.loc[req_.index, "req_obs"] = req_["req_obs"]
    pk["req_obs"] = pk.groupby(["session_id", "src"])["req_obs"].ffill()
    for (a, mo), s in pk[pk["dir"] == "resp"].groupby(["attack", "mode"]):
        n_unpaired = int(s["req_obs"].isna().sum())
        s = s[s["req_obs"] == 0]
        if a == "amplification":
            s = s[s["cls"] != "attack"]                       # /large dolgulanmaz
        vc = s["wire"].value_counts()
        rows.append(dict(profile=p_, attack=a, mode=mo, n=len(s), n_eslesmeyen=n_unpaired, n_distinct=len(vc),
                         top=" ".join(f"{k}:{v}" for k, v in vc.head(4).items()),
                         top_share=round(vc.iloc[0] / len(s), 3) if len(s) else np.nan))


f2(pk, args.profile)
for p_ in DF_PROF:                                        # p1, p3 (iter 13.4)
    o = load("packets", p_)
    o = o[(o["stack"] == args.stack) & (o["handshake"] == 0)].sort_values(["session_id", "t_rel"]).reset_index(drop=True)
    o["src"] = np.where(o["cls"] == "benign", "benign", "A2")
    f2(o, p_)
save(pd.DataFrame(rows), "fcheck_response_sizes", "F2: Observe'suz ISTEGE verilen yanit boyutlari (istek-yanit eslesmeli, kip ici)")

# F3: aynı REP'te benign istemcinin istek boyutu dizisi üç kipte aynı mı (fark sabit mi)?
rows = []
for (a, r), s in pk[(pk["dir"] == "req") & (pk["cls"] == "benign")].groupby(["attack", "repetition"]):
    seqs = {mo: g.sort_values("t_rel")["wire"].to_numpy() for mo, g in s.groupby("mode")}
    if "nosec" not in seqs:
        continue
    for mo in ("oscore", "dtls-cookie-on"):
        if mo not in seqs:
            continue
        n = min(len(seqs["nosec"]), len(seqs[mo]))
        dif = pd.Series(seqs[mo][:n] - seqs["nosec"][:n]).value_counts()
        rows.append(dict(attack=a, rep=r, vs=mo, n=n, n_distinct_diff=len(dif),
                         diffs=" ".join(f"{k}:{v}" for k, v in dif.head(4).items()),
                         top_share=round(dif.iloc[0] / n, 3)))
save(pd.DataFrame(rows), "fcheck_request_sequence",
     "F3: benign istek boyutu dizisi, kip - nosec farki (tek deger = ayni dizi)")

print(f"MLP yakinsama uyarisi: {N_CONV_WARN} (max_iter=1000)")
print(f"Ciktilar: {OUT}")
