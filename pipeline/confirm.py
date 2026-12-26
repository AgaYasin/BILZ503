"""Doğrulayıcı analiz: H1a, H1b, H2, H3, H4, H5 (iter 14.3; charter v0.13 karar kuralları).

  docker compose --profile analysis run --rm confirm
  docker compose --profile analysis run --rm confirm --pilot /lists/iter13_main.txt ...   (çalışma sınaması; HÜKÜM YOK)

Girdi YALNIZ confirmatory.txt'deki, done işaretli ve dondurulan commit'le koşulmuş oturumlar.
Model RF, aynı düğüm, 1 s pencere, leave-one-REP-out; hesap evalcore.py'de (evaluate.py ile ortak).
Farklar REP eşleştirmeli (ortak REP'ler), GA'lar oturum bootstrap'ı (10000, yüzdelik).
Sonuç: SAGLANDI / CURUTULDU (yalnız H3'te tanımlı) / KARARSIZ. Eksik hücre SAGLANDI veremez.
"""
import argparse
import hashlib
import json
import os
import re
import sys

import evalcore as core
import numpy as np
import pandas as pd

N, O, D = core.MODES
S_, R_, U_ = "SAGLANDI", "CURUTULDU", "KARARSIZ"
MARGIN = 0.05            # H1a eşdeğerlik, H1b üst sınır
H2_LOWER = 0.90
BOOT = 10000
NAN = float("nan")

# Gereken hücreler: (sınıf, kip, profil, grup, protokol). denetimli = REP'e göre bölme, S_ yasak;
# saf = rastgele pencere bölmesi, S_ dahil (evaluate.py'deki "saf" koşulu).
NEED = ([("fuzzing", m, "p2", "A+M+B", "denetimli") for m in (N, O, D)]
        + [("fuzzing", m, "p2", "A+M+B+S", "saf") for m in (O, D)]
        + [("fuzzing", m, "p2", "A_boyut+M+B", "denetimli") for m in (O, D)]
        + [("sham", m, "p2", g, "denetimli") for m in (N, O, D) for g in ("A+M+B", "A_boyut+M+B")]
        + [("observe", m, "p2", "M+B", "denetimli") for m in (N, O, D)]
        + [("amplification", m, "p2", "A+M+B", "denetimli") for m in (N, O, D)]
        + [("reject", m, p, "A", "denetimli") for m in (O, D) for p in ("p2", "p3")])


# --- Karar kuralları: yalnız güven aralığı sınırlarına bakar -------------------------------
# q[ad] = dict(n, ort, lo95, hi95, lo90, hi90); hesaplanamayan nicelik NaN -> koşul sağlanmaz.
def rule_h1a(q):
    a, b = q["NoSec-OSCORE"], q["OSCORE-DTLS"]
    return S_ if a["lo95"] > 0 and b["lo90"] > -MARGIN and b["hi90"] < MARGIN else U_


def rule_h1b(q):
    return S_ if q["OSCORE-DTLS"]["lo95"] > 0 and q["NoSec-OSCORE"]["hi95"] < MARGIN else U_


def rule_h2(q):
    return S_ if all(q[m]["lo95"] > H2_LOWER for m in ("NoSec", "OSCORE", "DTLS")) else U_


def rule_h3(q):
    c = [q["OSCORE"], q["DTLS"]]
    if any(x["lo95"] > core.H3_UPPER for x in c):
        return R_
    return S_ if all(x["hi95"] <= core.H3_UPPER for x in c) else U_


def rule_h4(q):
    return S_ if all(q[f"{m} saf-denetimli"]["lo95"] > 0 for m in ("OSCORE", "DTLS")) else U_


def rule_h5(q):
    return S_ if all(q[f"{m} p2"]["lo95"] > core.H3_UPPER and q[f"{m} p2-p3"]["lo95"] > 0
                     for m in ("OSCORE", "DTLS")) else U_


RULES = {
    "H1a": (rule_h1a, "sinif 2, A+M+B: NoSec-OSCORE %95 GA alt > 0 VE OSCORE-DTLS %90 GA +-0,05 icinde"),
    "H1b": (rule_h1b, "sinif 4, M+B: OSCORE-DTLS %95 GA alt > 0 VE NoSec-OSCORE %95 GA ust < 0,05"),
    "H2": (rule_h2, "sinif 1, A+M+B: uc kipte %95 GA alt > 0,90"),
    "H3": (rule_h3, "sinif 2, A+M+B: OSCORE ve DTLS'te %95 GA ust <= 0,55; birinde alt > 0,55 ise CURUTULDU"),
    "H4": (rule_h4, "sinif 2, A+M+B: OSCORE ve DTLS'te saf-denetimli %95 GA alt > 0"),
    "H5": (rule_h5, "sinif 3, A: OSCORE ve DTLS'te p2 alt > 0,55 VE p2-p3 %95 GA alt > 0"),
}


# --- Nicelikler: oturum AUROC'larından ------------------------------------------------------
def summary(v, seed, boot):
    if len(v) < 2:
        return dict(n=len(v), ort=NAN, lo95=NAN, hi95=NAN, lo90=NAN, hi90=NAN)
    (lo95, hi95), (lo90, hi90) = core.boot_ci(v, seed, boot, (95, 90))
    return dict(n=len(v), ort=float(np.mean(v)), lo95=lo95, hi95=hi95, lo90=lo90, hi90=hi90)


def quantities(auc, seed=core.SEED, boot=BOOT):
    """auc[NEED anahtarı] = REP dizinli oturum AUROC'ları -> {hipotez: (kurala giren, yalnız rapor)}."""
    def one(*k):
        return summary(auc.get(k, pd.Series(dtype=float)).to_numpy(), seed, boot)

    def diff(k1, k2):                                     # aynı REP'ler eşlenir
        a, b = (auc.get(k, pd.Series(dtype=float)) for k in (k1, k2))
        c = [r for r in a.index if r in b.index]
        return summary((a.loc[c] - b.loc[c]).to_numpy(), seed, boot)

    f = lambda m, g="A+M+B", pr="denetimli", a="fuzzing", p="p2": (a, m, p, g, pr)
    ob = lambda m: ("observe", m, "p2", "M+B", "denetimli")
    rj = lambda m, p: ("reject", m, p, "A", "denetimli")
    names = {N: "NoSec", O: "OSCORE", D: "DTLS"}
    return {
        "H1a": ({"NoSec-OSCORE": diff(f(N), f(O)), "OSCORE-DTLS": diff(f(O), f(D))},
                {names[m]: one(*f(m)) for m in names}),
        "H1b": ({"OSCORE-DTLS": diff(ob(O), ob(D)), "NoSec-OSCORE": diff(ob(N), ob(O))},
                {names[m]: one(*ob(m)) for m in names}),
        "H2": ({names[m]: one(*f(m, a="amplification")) for m in names}, {}),
        "H3": ({names[m]: one(*f(m)) for m in (O, D)},
               {**{f"{names[m]} A_boyut+M+B": one(*f(m, "A_boyut+M+B")) for m in (O, D)},
                **{f"sham {names[m]} {g}": one(*f(m, g, a="sham")) for g in ("A+M+B", "A_boyut+M+B") for m in names}}),
        "H4": ({f"{names[m]} saf-denetimli": diff(f(m, "A+M+B+S", "saf"), f(m)) for m in (O, D)},
               {**{f"{names[m]} saf": one(*f(m, "A+M+B+S", "saf")) for m in (O, D)},
                **{f"{names[m]} denetimli": one(*f(m)) for m in (O, D)}}),
        "H5": ({**{f"{names[m]} p2": one(*rj(m, "p2")) for m in (O, D)},
                **{f"{names[m]} p2-p3": diff(rj(m, "p2"), rj(m, "p3")) for m in (O, D)}},
               {f"{names[m]} p3": one(*rj(m, "p3")) for m in (O, D)}),
    }


def decide(auc, seed=core.SEED, boot=BOOT):
    q = quantities(auc, seed, boot)
    return {h: RULES[h][0](q[h][0]) for h in RULES}, q


# --- Girdi seçimi -----------------------------------------------------------------------------
def select(lst, data, commit):
    """Liste satırı -> 'tamam' | 'done yok' | 'vazgecilmis' | 'commit farkli'. commit None: denetlenmez (pilot)."""
    out = []
    for sid in lst["sid"]:
        done = os.path.exists(os.path.join(data, f"done_{sid}.ok"))
        if not done:
            out.append("vazgecilmis" if os.path.isdir(os.path.join(data, "failed", sid, "try3")) else "done yok")
            continue
        with open(os.path.join(data, f"session_{sid}.json"), encoding="utf-8") as f:
            sess = json.load(f)
        assert sess["session_id"] == sid, sid
        out.append("tamam" if commit is None or sess["git_commit"] == commit[:12] else "commit farkli")
    return lst.assign(durum=out)


def read_freeze(path):
    """Dondurma dosyasındaki 'anahtar=deger' satırları (koşucuyla aynı satırlar)."""
    with open(path, encoding="utf-8") as f:
        return dict(re.findall(r"^([\w.-]+)=(\S+)\s*$", f.read(), re.M))


def load(lst, data):
    d = pd.concat([pd.read_csv(os.path.join(data, f"features_{s}.csv"), dtype={"code": str}) for s in lst["sid"]],
                  ignore_index=True)
    assert set(d["session_id"]) == set(lst["sid"]), "CSV'deki oturum adi listeyle uyusmuyor"
    d["y"] = (d["label"] == "attack").astype(int)
    return d


def compute(df, seed):
    feats = core.feature_groups(df.columns)
    rep_of = df.drop_duplicates("session_id").set_index("session_id")["repetition"]

    def job(k):
        a, m, p, g, proto = k
        d = core.cell(df[df["profile"] == p], a, m)
        cols = core.feats_of(feats, g)
        if proto == "denetimli":
            core.assert_supervised(cols)
        reps = sorted(d["repetition"].unique(), key=lambda r: int(r[1:]))
        if len(reps) < 2:
            return pd.Series(dtype=float)
        pred = core.cv_predict(d, cols, "rf", "random" if proto == "saf" else "rep", seed, reps)
        s = core.session_table(pred)["auroc"]
        return s.rename(index=rep_of)

    return dict(zip(NEED, core.pmap(job, NEED)))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", default="/data")
    ap.add_argument("--list", default="/lists/confirmatory.txt")
    ap.add_argument("--freeze", default="/contracts/freeze_draft.md")
    ap.add_argument("--out", default="/data/results/confirm")
    ap.add_argument("--pilot", nargs="+", metavar="LISTE", help="pilot listeleriyle calisma sinamasi; hukum yazilmaz")
    args = ap.parse_args()
    if args.pilot:
        commit = None
        lst = pd.concat([core.read_list(p) for p in args.pilot]).drop_duplicates("sid")
        assert (lst["rep"].str[1:].astype(int) < 100).all(), "pilot kipinde dogrulayici oturum"
        args.out += "_pilot"
        print("PILOT VERI: yalniz betigin calistigini gosterir. HUKUM YAZILMAZ.\n")
    else:
        fz = read_freeze(args.freeze)
        commit = fz.get("commit") or sys.exit("dondurma dosyasinda commit yok")
        lst = core.read_list(args.list)
        with open(args.list, "rb") as f:
            h = hashlib.sha256(f.read().replace(b"\r", b"")).hexdigest()
        if h != fz.get("confirmatory.txt"):
            sys.exit(f"liste SHA-256 dondurulanla uyusmuyor: {h}")
        assert (lst["rep"].str[1:].astype(int) > 100).all(), "listede pilot REP"
    st = select(lst, args.data, commit)
    ok = st[st["durum"] == "tamam"]
    miss = st[st["durum"] != "tamam"]
    print(f"EKSIK OTURUM: {len(miss)}/{len(st)}" + (f"  {miss['durum'].value_counts().to_dict()}" if len(miss) else ""))
    if (miss["durum"] == "done yok").any() and not args.pilot:
        print("KOSU BITMEDI: asagidaki sonuclar ara durumdur, karar degildir.")
    if len(miss):
        print(miss.groupby(["attack", "profile", "stack", "mode"]).size().rename("eksik").to_string())
    if commit:
        print(f"dondurulan commit={commit[:12]}")
    use = ok[(ok["stack"] == "aiocoap") & ok["profile"].isin(["p2", "p3"])]
    use = use[(use["profile"] == "p2") | (use["attack"] == "reject")]
    if use.empty:
        sys.exit("analize girecek oturum yok")
    print(f"kurallara giren oturum: {len(use)} (aiocoap, p2 ve reject p3); RF, seed={core.SEED}, bootstrap={BOOT}\n")

    auc = compute(load(use, args.data), core.SEED)
    verdict, q = decide(auc)
    os.makedirs(args.out, exist_ok=True)
    rows = [dict(hipotez=h, kurala_girer=i == 0, nicelik=k, **v) for h in q for i in (0, 1) for k, v in q[h][i].items()]
    pd.DataFrame(rows).to_csv(os.path.join(args.out, "nicelikler.tsv"), sep="\t", index=False, float_format="%.4f")
    pd.DataFrame([dict(attack=k[0], mode=k[1], profile=k[2], group=k[3], protocol=k[4], rep=r, auroc=v)
                  for k, s in auc.items() for r, v in s.items()]).to_csv(
        os.path.join(args.out, "oturum_auroc.tsv"), sep="\t", index=False, float_format="%.6f")
    for h, (_, text) in RULES.items():
        print(f"{h}: {'(pilot, hukum yok)' if args.pilot else verdict[h]}\n   kural: {text}")
        for i in (0, 1):
            for k, v in q[h][i].items():
                extra = f"  %90 [{v['lo90']:.4f}, {v['hi90']:.4f}]" if h == "H1a" and i == 0 else ""
                print(f"   {'kural' if i == 0 else 'rapor'}  {k:26s} n={v['n']:2d}  {v['ort']:+.4f}  %95 [{v['lo95']:.4f}, {v['hi95']:.4f}]{extra}")
        print()
    if not args.pilot:
        pd.DataFrame([dict(hipotez=h, sonuc=v, kural=RULES[h][1], eksik_oturum=len(miss)) for h, v in verdict.items()]).to_csv(
            os.path.join(args.out, "karar.tsv"), sep="\t", index=False)
    print(f"Ciktilar: {args.out}")


if __name__ == "__main__":
    main()
