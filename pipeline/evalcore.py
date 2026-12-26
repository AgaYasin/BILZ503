"""Ortak hesap: model, bölme, metrik, bootstrap (iter 14.3'te evaluate.py'den çıkarıldı, hesap aynı).
evaluate.py ve confirm.py bunu kullanır. İçe aktarınca hiçbir şey koşmaz.
"""
import multiprocessing as mp
import os
import warnings

for _v in ("OMP_NUM_THREADS", "OPENBLAS_NUM_THREADS"):   # paralellik süreç düzeyinde (pmap)
    os.environ.setdefault(_v, "1")

import numpy as np
import pandas as pd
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
H3_UPPER = 0.55
GROUP_PREFIX = {"A": "A_", "M": "M_", "B": "B_", "S": "S_"}
# A'nın alt grupları (iter 13.1; H3, H1a, RQ3): A_zaman = süre öznitelikleri, A_boyut = kalan A
# (sayı, boyut, yön). Yalnız ablasyon satırı; A'nın kendisi değişmez.
A_ZAMAN = ["A_duration", "A_iat_mean", "A_iat_std"]
ABLATION = ["A", "A_boyut", "A_zaman", "M", "B", "A+M", "A+B", "M+B", "A_boyut+M+B", "A+M+B"]


def read_list(path):
    """Koşucu listesi (ATTACK MODE COOKIE PROFILE REP [STACK]) -> sid, attack, mode, profile, rep, stack."""
    rows = []
    with open(path, encoding="utf-8") as f:
        for ln in f:
            x = ln.split("#")[0].split()
            if x:
                a, m, c, p, r = x[:5]
                st = x[5] if len(x) > 5 else "aiocoap"
                m = f"dtls-cookie-{c}" if m == "dtls" else m
                rows.append((f"{a}_{m}{'_libcoap' if st == 'libcoap' else ''}_{p}_{r}", a, m, p, r, st))
    return pd.DataFrame(rows, columns=["sid", "attack", "mode", "profile", "rep", "stack"])


def feature_groups(columns):
    f = {g: [c for c in columns if c.startswith(p)] for g, p in GROUP_PREFIX.items()}
    f["A_zaman"] = [c for c in f["A"] if c in A_ZAMAN]
    f["A_boyut"] = [c for c in f["A"] if c not in A_ZAMAN]
    assert len(f["A_zaman"]) == len(A_ZAMAN) and len(f["A_boyut"]) + len(A_ZAMAN) == len(f["A"])
    return f


def feats_of(feats, spec):
    return [c for g in spec.split("+") for c in feats[g]]


def assert_supervised(cols):
    bad = [c for c in cols if c.startswith("S_")]
    assert not bad, f"denetimli protokolde S_ ozniteligi: {bad}"


def cell(df, a, m, neg="ayni_dugum"):
    d = df[(df["attack"] == a) & (df["mode"] == m) & (df["near_boundary"] == 0)]
    if neg == "ayni_dugum":
        d = d[d["source"] == "A2"]          # saldırı pencereleri zaten yalnız A2
    return d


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


def session_table(pred):
    """Oturum başına AUROC / PR-AUC / TPR@%1FPR (iki sınıf da olan oturumlar); dizin session_id."""
    rows, ids = [], []
    for sid, g in pred.groupby("session_id"):
        y, s = g["y"].to_numpy(), g["score"].to_numpy()
        if len(np.unique(y)) == 2:
            rows.append((roc_auc_score(y, s), average_precision_score(y, s), tpr_at(y, s)))
            ids.append(sid)
    return pd.DataFrame(rows, index=ids, columns=["auroc", "prauc", "tpr1"])


def per_session(pred):
    return session_table(pred).to_numpy()


def boot_ci(v, seed, b, levels=(95,)):
    """Oturum bootstrap'ı: v'nin ortalamasının yüzdelik GA'ları, tek örneklemden. Eşleştirilmiş fark
    için v = REP'e göre eşlenmiş oturum farkları."""
    v = np.asarray(v, float)
    rng = np.random.default_rng(seed)
    means = [v[rng.integers(0, len(v), len(v))].mean() for _ in range(b)]
    return [tuple(np.percentile(means, [50 - lv / 2, 50 + lv / 2])) for lv in levels]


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


def metrics(pred, seed, boot):
    """ANA: oturum başına AUROC ortalaması, %95 GA oturumlar üzerinden bootstrap.
    EK: birleşik (pooled) AUROC; ikincil blok düzeyi AUROC (blok)."""
    ps = per_session(pred)
    y, s = pred["y"].to_numpy(), pred["score"].to_numpy()
    pooled = roc_auc_score(y, s) if len(np.unique(y)) == 2 else np.nan
    blok = block_auroc(pred)
    if len(ps) == 0:
        return dict(auroc=np.nan, lo=np.nan, hi=np.nan, prauc=np.nan, tpr1=np.nan,
                    pooled=pooled, blok=blok, n_sess=0)
    lo, hi = boot_ci(ps[:, 0], seed, boot)[0]
    return dict(auroc=ps[:, 0].mean(), lo=lo, hi=hi, prauc=ps[:, 1].mean(), tpr1=ps[:, 2].mean(),
                pooled=pooled, blok=blok, n_sess=len(ps))


def cv_predict(d, cols, mname, split, seed, reps, ycol="y"):
    """Test katı tahminleri. split='rep': leave-one-REP-out; 'random': katmanlı rastgele."""
    out = []
    if split == "rep":
        for r in reps:
            tr, te = d[d["repetition"] != r], d[d["repetition"] == r]
            assert not set(tr["repetition"]) & set(te["repetition"]), "E4: REP hem egitimde hem testte"
            if te.empty or tr[ycol].nunique() < 2:
                continue
            m = model(mname, seed).fit(tr[cols], tr[ycol])
            out.append(pd.DataFrame({"session_id": te["session_id"].to_numpy(), "y": te[ycol].to_numpy(),
                                     "win": te["window_index"].to_numpy(), "src": te["source"].to_numpy(),
                                     "score": m.predict_proba(te[cols])[:, 1]}))
    else:
        skf = StratifiedKFold(n_splits=len(reps), shuffle=True, random_state=seed)
        for tri, tei in skf.split(d, d[ycol]):
            tr, te = d.iloc[tri], d.iloc[tei]
            m = model(mname, seed).fit(tr[cols], tr[ycol])
            out.append(pd.DataFrame({"session_id": te["session_id"].to_numpy(), "y": te[ycol].to_numpy(),
                                     "win": te["window_index"].to_numpy(), "src": te["source"].to_numpy(),
                                     "score": m.predict_proba(te[cols])[:, 1]}))
    if not out:
        return pd.DataFrame(columns=["session_id", "y", "win", "src", "score"])
    return pd.concat(out, ignore_index=True)
