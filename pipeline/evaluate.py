"""Değerlendirme hattı (iter 9). Oturum CSV'lerini birlikte okur; hücre = sınıf × kip.

  docker compose --profile analysis run --rm evaluate [--profile p2] [--window 1] [--seed N]

Protokoller (RQ4, H4):
  denetimli : REP'e göre gruplu bölme (leave-one-REP-out; aynı REP üç kipte aynı katta),
              gruplar A/M/B, S_ YASAK (assert).
  saf       : aynı oturumlar, rastgele pencere bölmesi, S_ dahil.
  ara       : yalnız bölme değişmiş (rastgele, S_ yok) ve yalnız S_ eklenmiş (REP, S_ var).
  Saldırı sınırına bir pencereden yakın A2 pencereleri (near_boundary) DÖRT koşulda da
  çıkarılır; böylece 2×2 ayrıştırma yalnız bölme ve S_'yi değiştirir.
Modeller: RF, lojistik regresyon, küçük MLP (ölçekleme yalnız eğitim katında: Pipeline).
Metrikler: AUROC (ana), PR-AUC, TPR@%1FPR; %95 GA: oturum üzerinden küme bootstrap.
Ablasyon: A, M, B, A+M, A+B, M+B, A+M+B. LOAO: üç sınıfla eğit, dördüncüyü görülmemiş
REP'te sına. Kontroller: oturum içi etiket permütasyonu, tek öznitelik taraması, benign
istemci vs A2-benign, eşleme denetimi (H3) + K-kontrolleri (paket CSV'lerinden).

Rastgelelik tek yerden: --seed (varsayılan SEED). Çıktıda yazılır. PİLOT: bulgu değil.
"""
import argparse
import glob
import os
import re
import sys

import numpy as np
import pandas as pd
import sklearn
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score, roc_auc_score, roc_curve
from sklearn.model_selection import StratifiedKFold
from sklearn.neural_network import MLPClassifier
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

import warnings
from sklearn.exceptions import ConvergenceWarning

# MLP yakınsama uyarıları çıktıyı boğuyor: susturulur ama SAYILIR ve sonda raporlanır.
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

SEED = 20261223
MODES = ["nosec", "oscore", "dtls-cookie-on"]
ATTACKS = ["amplification", "fuzzing", "reject", "observe"]
GROUP_PREFIX = {"A": "A_", "M": "M_", "B": "B_", "S": "S_"}
ABLATION = ["A", "M", "B", "A+M", "A+B", "M+B", "A+M+B"]

ap = argparse.ArgumentParser()
ap.add_argument("--data", default="/data")
ap.add_argument("--out", default="/data/results")
ap.add_argument("--profile", default="p2")
ap.add_argument("--window", type=int, default=1, choices=[1, 5, 10])
ap.add_argument("--seed", type=int, default=SEED)
ap.add_argument("--boot", type=int, default=1000)
args = ap.parse_args()
OUT = os.path.join(args.out, f"{args.profile}_w{args.window}_s{args.seed}")
os.makedirs(OUT, exist_ok=True)

print(f"SEED={args.seed} profile={args.profile} window={args.window}s boot={args.boot}")
print(f"numpy={np.__version__} pandas={pd.__version__} sklearn={sklearn.__version__}")
print("PILOT VERI: dogrulayici analize girmez; 3 tekrar, bulgu degil.\n")


# --- Veri -----------------------------------------------------------------------
def load(kind):
    rx = re.compile(rf"^{kind}_.+_{args.profile}_r\d+" + (r"\.csv$" if args.window == 1 or kind == "packets"
                                                          else rf"_w{args.window}\.csv$"))
    files = sorted(f for f in glob.glob(os.path.join(args.data, f"{kind}_*.csv"))
                   if rx.match(os.path.basename(f)))
    if not files:
        sys.exit(f"{kind} CSV yok ({args.profile}, w{args.window})")
    return pd.concat([pd.read_csv(f, dtype={"code": str}) for f in files], ignore_index=True)


df = load("features")
df["y"] = (df["label"] == "attack").astype(int)
FEATS = {g: [c for c in df.columns if c.startswith(p)] for g, p in GROUP_PREFIX.items()}
REPS = sorted(df["repetition"].unique(), key=lambda r: int(r[1:]))
print(f"{df['session_id'].nunique()} oturum, {len(df)} pencere, REP={REPS}")
print(pd.crosstab([df["attack"]], df["mode"]).to_string(), "\n(satir: pencere)\n")


def feats_of(spec):
    return [c for g in spec.split("+") for c in FEATS[g]]


def assert_supervised(cols):
    bad = [c for c in cols if c.startswith("S_")]
    assert not bad, f"denetimli protokolde S_ ozniteligi: {bad}"


# --- Modeller ve metrikler ----------------------------------------------------------
def model(name, seed):
    if name == "rf":
        return RandomForestClassifier(n_estimators=200, random_state=seed, n_jobs=-1)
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


def metrics(pred, seed, boot=None):
    """pred: session_id, y, score. AUROC/PR-AUC/TPR@1%FPR + oturum küme bootstrap GA."""
    y, s = pred["y"].to_numpy(), pred["score"].to_numpy()
    if len(np.unique(y)) < 2:
        return dict(auroc=np.nan, lo=np.nan, hi=np.nan, prauc=np.nan, tpr1=np.nan, n=len(y))
    res = dict(auroc=roc_auc_score(y, s), prauc=average_precision_score(y, s), tpr1=tpr_at(y, s), n=len(y))
    sess = pred["session_id"].to_numpy()
    uniq = np.unique(sess)
    idx = {u: np.flatnonzero(sess == u) for u in uniq}
    rng = np.random.default_rng(seed)
    vals = []
    for _ in range(args.boot if boot is None else boot):
        ii = np.concatenate([idx[u] for u in rng.choice(uniq, size=len(uniq), replace=True)])
        if len(np.unique(y[ii])) == 2:
            vals.append(roc_auc_score(y[ii], s[ii]))
    res["lo"], res["hi"] = (np.percentile(vals, [2.5, 97.5]) if vals else (np.nan, np.nan))
    return res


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
                                     "score": m.predict_proba(te[cols])[:, 1]}))
    else:
        skf = StratifiedKFold(n_splits=len(REPS), shuffle=True, random_state=seed)
        for tri, tei in skf.split(d, d[ycol]):
            tr, te = d.iloc[tri], d.iloc[tei]
            m = model(mname, seed).fit(tr[cols], tr[ycol])
            out.append(pd.DataFrame({"session_id": te["session_id"].to_numpy(), "y": te[ycol].to_numpy(),
                                     "score": m.predict_proba(te[cols])[:, 1]}))
    return pd.concat(out, ignore_index=True)


def cell(a, m):
    return df[(df["attack"] == a) & (df["mode"] == m) & (df["near_boundary"] == 0)]


def fmt(r):
    return f"{r['auroc']:.2f} [{r['lo']:.2f},{r['hi']:.2f}]"


def save(t, name, title, pivot=None):
    t.to_csv(os.path.join(OUT, f"{name}.tsv"), sep="\t", index=False, float_format="%.4f")
    print(f"=== {title} ===")
    print((pivot if pivot is not None else t).to_string(index=pivot is not None), "\n", flush=True)


# --- 1. Denetimli ablasyon (RQ3, H1a/H1b, H2, H3, H5) --------------------------------
rows = []
for a in ATTACKS:
    for mo in MODES:
        d = cell(a, mo)
        if d.empty:
            continue
        for g in ABLATION:
            cols = feats_of(g)
            assert_supervised(cols)
            for mn in MODELS:
                r = metrics(cv_predict(d, cols, mn, "rep", args.seed), args.seed)
                rows.append(dict(attack=a, mode=mo, group=g, model=mn, **r))
abl = pd.DataFrame(rows)
abl["cell"] = abl.apply(fmt, axis=1)
main = abl[(abl["model"] == "rf") & abl["group"].isin(["A", "M+B", "A+M+B"])]
save(abl, "ablation", "Denetimli AUROC [%95 GA], RF, A / M+B / A+M+B (tum gruplar ve modeller: ablation.tsv)",
     main.pivot_table(index=["attack", "mode"], columns="group", values="cell", aggfunc="first")
     [["A", "M+B", "A+M+B"]])
save(abl, "ablation", "Denetimli AUROC, ablasyon (RF)",
     abl[abl["model"] == "rf"].pivot_table(index=["attack", "mode"], columns="group", values="auroc")[ABLATION].round(2))
save(abl, "ablation", "Denetimli AUROC, A+M+B, model karsilastirmasi",
     abl[abl["group"] == "A+M+B"].pivot_table(index=["attack", "mode"], columns="model", values="auroc")[MODELS].round(2))

# --- 2. Saf vs denetimli (RQ4, H4) -----------------------------------------------------
COND = [("denetimli", "rep", "A+M+B"), ("yalniz_bolme", "random", "A+M+B"),
        ("yalniz_S", "rep", "A+M+B+S"), ("saf", "random", "A+M+B+S")]
rows = []
for a in ATTACKS:
    for mo in MODES:
        d = cell(a, mo)
        if d.empty:
            continue
        for cname, split, g in COND:
            cols = feats_of(g)
            if cname == "denetimli":
                assert_supervised(cols)
            for mn in MODELS:
                r = metrics(cv_predict(d, cols, mn, split, args.seed), args.seed)
                rows.append(dict(attack=a, mode=mo, condition=cname, model=mn, **r))
pure = pd.DataFrame(rows)
save(pure, "pure_vs_supervised", "Saf vs denetimli AUROC (RF; tum modeller: pure_vs_supervised.tsv)",
     pure[pure["model"] == "rf"].pivot_table(index=["attack", "mode"], columns="condition", values="auroc")
     [[c for c, _, _ in COND]].round(2))

# --- 3. Leave-one-attack-out (RQ2) -------------------------------------------------------
rows = []
cols = feats_of("A+M+B")
assert_supervised(cols)
for mo in MODES:
    dm = df[(df["mode"] == mo) & (df["near_boundary"] == 0)]
    for held in ATTACKS:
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
loao = pd.DataFrame(rows)
save(loao, "loao", "Leave-one-attack-out AUROC, A+M+B (RF; tum modeller: loao.tsv)",
     loao[loao["model"] == "rf"].pivot_table(index="held_out", columns="mode", values="auroc")[MODES].round(2))

# --- 4. Kontroller ----------------------------------------------------------------------
rows_perm, rows_ba = [], []
rng = np.random.default_rng(args.seed)
for a in ATTACKS:
    for mo in MODES:
        d = cell(a, mo).copy()
        if d.empty:
            continue
        # 4a. Oturum içi etiket permütasyonu: AUROC ~0,5 beklenir (E3)
        d["y_perm"] = d.groupby("session_id")["y"].transform(lambda s: rng.permutation(s.to_numpy()))
        p = cv_predict(d, cols, "rf", "rep", args.seed, ycol="y_perm").rename(columns={})
        rows_perm.append(dict(attack=a, mode=mo, **metrics(p, args.seed)))
        # 4c. Benign istemci vs A2-benign (yalnız benign pencereler): ~0,5 beklenir (E3)
        b = d[d["y"] == 0].copy()
        b["y_src"] = (b["source"] == "A2").astype(int)
        p = cv_predict(b, cols, "rf", "rep", args.seed, ycol="y_src")
        rows_ba.append(dict(attack=a, mode=mo, **metrics(p, args.seed)))
perm = pd.DataFrame(rows_perm)
save(perm, "control_permutation", "Kontrol: oturum ici etiket permutasyonu (RF, A+M+B; ~0,5 beklenir)",
     perm.assign(cell=perm.apply(fmt, axis=1)).pivot_table(index="attack", columns="mode", values="cell",
                                                         aggfunc="first")[MODES])
ba = pd.DataFrame(rows_ba)
save(ba, "control_benign_vs_a2benign", "Kontrol: benign istemci vs A2-benign (RF, A+M+B; ~0,5 beklenir)",
     ba.assign(cell=ba.apply(fmt, axis=1)).pivot_table(index="attack", columns="mode", values="cell",
                                                     aggfunc="first")[MODES])

# 4b. Tek öznitelik taraması: ham değer skor, AUROC = max(auc, 1-auc) > 0,9
rows = []
for a in ATTACKS:
    for mo in MODES:
        d = cell(a, mo)
        if d.empty:
            continue
        for c in feats_of("A+M+B+S"):
            if d[c].nunique() < 2:
                continue
            auc = roc_auc_score(d["y"], d[c])
            auc = max(auc, 1 - auc)
            if auc > 0.9:
                rows.append(dict(attack=a, mode=mo, feature=c, group=c[0], auroc=round(auc, 3)))
single = pd.DataFrame(rows, columns=["attack", "mode", "feature", "group", "auroc"])
save(single, "control_single_feature", "Kontrol: tek oznitelik AUROC > 0,9 (S_ yalniz bilgi icin)",
     single.groupby(["attack", "mode"]).apply(
         lambda t: ", ".join(f"{f}={v:.2f}" for f, v in zip(t["feature"], t["auroc"])), include_groups=False)
     .rename("ozellikler").reset_index() if not single.empty else single)

# --- 5. Eşleme denetimi (H3) + K-kontrolleri (paket CSV'lerinden) -------------------------
pk = load("packets")
pk = pk[pk["handshake"] == 0]
pk = pk.sort_values(["session_id", "t_rel"])
# İstekler arası süre: aynı kaynağın ardışık iki isteği AYNI sınıftaysa (A2'nin saldırıyı
# aşan boşluğu sayılmaz). benign istemci = benign; A2 = a2b/attack.
req = pk[pk["dir"] == "req"].copy()
req["src"] = np.where(req["cls"] == "benign", "benign", "A2")
req["iat"] = req.groupby(["session_id", "src"])["t_rel"].diff()
req.loc[req["cls"] != req.groupby(["session_id", "src"])["cls"].shift(), "iat"] = np.nan

METRIC_SRC = {"istek_boyutu": (pk[pk["dir"] == "req"], "wire"), "yanit_boyutu": (pk[pk["dir"] == "resp"], "wire"),
              "istekler_arasi_sure": (req, "iat")}


def audit_rows(sub, level):
    out = []
    for mname, (src, col) in METRIC_SRC.items():
        s = src[src["session_id"].isin(sub)]
        ref = s[s["cls"] == "benign"][col].dropna()
        for c in ("benign", "a2b", "attack"):
            v = s[s["cls"] == c][col].dropna()
            if v.empty:
                continue
            pooled = np.sqrt((ref.var(ddof=1) + v.var(ddof=1)) / 2) if len(v) > 1 else np.nan
            dstd = (v.mean() - ref.mean()) / pooled if pooled and pooled > 0 else np.nan
            out.append(dict(level=level, metric=mname, cls=c, n=len(v), mean=v.mean(), std=v.std(ddof=1),
                            min=v.min(), max=v.max(), std_diff_vs_benign=dstd))
    return out


rows = []
for a in ATTACKS:
    for mo in MODES:
        ss = pk[(pk["attack"] == a) & (pk["mode"] == mo)]
        if ss.empty:
            continue
        for r in REPS:
            for x in audit_rows(ss[ss["repetition"] == r]["session_id"].unique(), r):
                rows.append(dict(attack=a, mode=mo, **x))
        for x in audit_rows(ss["session_id"].unique(), "tum_REP"):
            rows.append(dict(attack=a, mode=mo, **x))
aud = pd.DataFrame(rows)
aud_show = aud[aud["level"] == "tum_REP"].copy()
aud_show["deger"] = aud_show.apply(lambda r: f"{r['mean']:.2f}±{r['std']:.2f} [{r['min']:.3g}..{r['max']:.3g}]"
                                   f" d={r['std_diff_vs_benign']:+.2f}", axis=1)
save(aud, "audit_matching", "Esleme denetimi (H3), tum REP'ler: ort±std [min..max] d=standartlastirilmis fark",
     aud_show.pivot_table(index=["attack", "mode", "metric"], columns="cls", values="deger",
                          aggfunc="first")[["benign", "a2b", "attack"]])

# K-kontrolleri (iter 8 betiğinden taşındı): Observe oranı (K3), yanıt kodları (K4/E1),
# OSCORE düz-metin istek (K6) ve korumasız yanıt (E1).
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
kc = pd.DataFrame(rows)
save(kc, "kchecks", "K-kontrolleri (oturum basina)")
print(f"MLP yakinsama uyarisi: {N_CONV_WARN} (max_iter=1000)")
print(f"Ciktilar: {OUT}")
