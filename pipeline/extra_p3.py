"""Keşifsel inceleme: reject p3'teki 1 baytlık yanıt farkı (RQ5). Hipotez kararına GİRMEZ.

Dondurulan imaj ezilmez; betik salt okunur bağlanır, model ve metrik imajdaki evalcore.py'dedir:
  cd testbed && docker compose --profile analysis run --rm -T -v ../pipeline/extra_p3.py:/app/extra_p3.py:ro \\
      --entrypoint python evaluate -u extra_p3.py

Yalnız confirmatory.txt'deki aiocoap oturumları. Paketler pcap'ten ham bayt olarak okunur ve paket
CSV'siyle satır satır karşılaştırılır (zaman, boyut, yön aynı olmalı; sınıf CSV'den alınır).
  1) Observe'suz isteğe verilen yanıtlar: kısa / uzun (hücredeki en küçük boy / +1), trafik sınıfı ve kip başına.
  2) Yanıtın alanları (token, option'lar, payload). OSCORE'da dış alanlar. DTLS'te alanlar görünmez: token
     uzunluğu, aynı REP ve düğümün NoSec'teki aynı sıradaki İSTEĞİYLE boy farkından çıkarılır ve YANIT
     boyuyla sınanır.
  3) Yanıt -> istek eşlemesi: önceki son istek yerine token.
  4) Reject p3, A2 pencereleri, RF, leave-one-REP-out, oturum başına AUROC [%95 GA]:
       a     olduğu gibi (confirm.py'nin oturum değerlerini birebir vermeli)
       b     Observe'lu istek ya da ona verilen yanıt içeren pencereler çıkarılmış (eğitim ve sınama)
       c1    yanıt boyundan yalnız 2 bayttan uzun token'ın fazlası çıkarılmış
       c2    kipteki bütün yanıtlar aynı boya getirilmiş (token ve Observe farkı birlikte)
       b+c2  ikisi birlikte
     Tek öznitelik AUROC'u ham değerle (0,5'in altı: saldırıda küçük); çoklu karşılaştırma düzeltmesi YOK.
"""
import argparse
import json
import os
import struct

import evalcore as core   # numpy'den önce: iş parçacığı sayısını sabitler
import numpy as np
import pandas as pd
from sklearn.metrics import roc_auc_score

BOOT = 10000
N, O, D = core.MODES
KEY = ["profile", "attack", "mode"]


def records(path):
    """pcap kayıtları: (zaman, çerçeve)."""
    b = open(path, "rb").read()
    en = "<" if b[:4] in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"
    div = 1e9 if b[:4] in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d") else 1e6
    o = 24
    while o < len(b):
        s, u, c, _ = struct.unpack(en + "IIII", b[o:o + 16])
        yield s + u / div, b[o + 16:o + 16 + c]
        o += 16 + c


def coap(p):
    """CoAP alanları: token, option'lar [(numara, kodlanmış uzunluk)], payload uzunluğu (0xFF hariç)."""
    tkl = p[0] & 15
    i, num, opts = 4 + tkl, 0, []

    def ext(v, i):
        if v == 13:
            return p[i] + 13, i + 1
        if v == 14:
            return int.from_bytes(p[i:i + 2], "big") + 269, i + 2
        return v, i
    while i < len(p) and p[i] != 0xFF:
        st, d, ln = i, p[i] >> 4, p[i] & 15
        d, i = ext(d, i + 1)
        ln, i = ext(ln, i)
        num += d
        i += ln
        opts.append((num, i - st))
    return dict(tok=p[4:4 + tkl].hex(), tkl=tkl, opt_bayt=sum(x for _, x in opts),
                optlar=" ".join(f"{n}:{x}" for n, x in opts), payload=max(0, len(p) - i - 1))


def udp(frame):
    if frame[12:14] != b"\x08\0" or frame[23] != 17:
        return None
    u = 14 + (frame[14] & 15) * 4
    sp, dp, ln = struct.unpack(">HHH", frame[u:u + 6])
    return sp, dp, frame[u + 8:u + ln]


def read_session(data, x):
    sess = json.load(open(f"{data}/session_{x.sid}.json"))
    port, t0, t1 = int(sess["server_port"]), sess["start_ts"], sess["end_ts"]
    rows = []
    for t, f in records(f"{data}/pcap_{x.sid}.pcap"):
        q = udp(f)
        if q is None or port not in q[:2] or not t0 <= t < t1:
            continue
        p = q[2]
        if x.mode == D and p[0] == 21:            # DTLS alert: öznitelik çıkarımında da dışarıda
            continue
        rows.append(dict(t=t - t0, dir="req" if q[1] == port else "resp", boy=len(f),
                         **(coap(p) if x.mode != D else dict(tok="", tkl=np.nan, opt_bayt=np.nan, optlar="", payload=np.nan))))
    a = pd.DataFrame(rows)
    c = pd.read_csv(f"{data}/packets_{x.sid}.csv", dtype={"code": str})
    assert len(a) == len(c) and (a["boy"] == c["wire"]).all() and (a["dir"] == c["dir"]).all(), x.sid
    assert np.allclose(a["t"], c["t_rel"], atol=2e-6) and not c["handshake"].any(), x.sid
    a = a.assign(cls=c["cls"], code=c["code"], obs=c["observe"], src=np.where(c["cls"] == "benign", "benign", "A2"),
                 sid=x.sid, attack=x.attack, mode=x.mode, profile=x.profile, rep=x.rep, w=(c["t_rel"] // 1).astype(int))
    q = a["dir"] == "req"
    a["k"] = q.groupby(a["src"]).cumsum() - 1     # yanıtta: aynı düğümün önceki son isteği
    return a


def first_tokens(data, x):
    """Düğüm başına ilk (ısınmadaki) istek token'ı ve oturum içindeki ilk token."""
    sess = json.load(open(f"{data}/session_{x.sid}.json"))
    port, t0 = int(sess["server_port"]), sess["start_ts"]
    ilk, ot, n = {}, {}, {}
    for t, f in records(f"{data}/pcap_{x.sid}.pcap"):
        q = udp(f)
        if q is None or q[1] != port:
            continue
        ip = f[29]
        ilk.setdefault(ip, coap(q[2])["tok"])
        if t >= t0:
            ot.setdefault(ip, coap(q[2])["tok"])
            if len(ot) == 2:
                break
        else:
            n[ip] = n.get(ip, 0) + 1
    return [dict(attack=x.attack, mode=x.mode, profile=x.profile, rep=x.rep, ip=i, ilk=int(ilk[i], 16),
                 oturum_tkl=len(ot[i]) // 2, isinma_istek=n.get(i, 0)) for i in ot]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", default="/data")
    ap.add_argument("--list", default="/lists/confirmatory.txt")
    ap.add_argument("--confirm", default="/data/results/confirm/oturum_auroc.tsv")
    ap.add_argument("--out", default="/data/results/extra_p3")
    args = ap.parse_args()
    os.makedirs(args.out, exist_ok=True)
    print(f"KESIFSEL: hipotez kararina girmez. SEED={core.SEED}\n")

    def save(t, name, title, show=None):
        t.to_csv(os.path.join(args.out, f"{name}.tsv"), sep="\t", index=False, float_format="%.6g")
        s = t if show is None else show
        print(f"=== [KESIFSEL] {title} ===\n{s.to_string(index=show is not None, float_format=lambda v: f'{v:.4g}')}\n", flush=True)

    lst = core.read_list(args.list)
    lst = lst[lst["stack"] == "aiocoap"].reset_index(drop=True)
    use = lst[((lst["attack"] == "reject") & lst["profile"].isin(["p1", "p3"])) | ((lst["attack"] == "observe") & (lst["profile"] == "p1"))]
    P = pd.concat(core.pmap(lambda x: read_session(args.data, x), list(use.itertuples())), ignore_index=True)
    print(f"{use.shape[0]} oturum, {len(P)} paket; pcap ile paket CSV'si satir satir ayni\n")

    # --- istek Observe'u ve DTLS token uzunluğu ---------------------------------------
    ID = ["profile", "attack", "rep", "src", "k"]
    rq = P[P["dir"] == "req"]
    ref = rq[rq["mode"] == N].set_index(ID)[["obs", "boy", "tkl", "cls"]].add_prefix("ns_")
    rq = rq.join(ref, on=ID)
    rq["req_obs"] = np.where(rq["obs"] >= 0, rq["obs"], rq["ns_obs"])
    rq["cikan_tkl"] = np.where(rq["mode"] == D, rq["boy"] - rq["ns_boy"] - 29 + rq["ns_tkl"], rq["tkl"])
    P = P.join(rq.set_index(["sid", "src", "k"])[["req_obs", "cikan_tkl", "ns_cls"]], on=["sid", "src", "k"])
    R = P[P["dir"] == "resp"].copy()
    print("istegi bulunamayan / Observe'u bilinmeyen yanit:", int(R["req_obs"].isna().sum()), "/", len(R), "\n")

    # --- 1) sayım ------------------------------------------------------------------------
    r0 = R[R["req_obs"] == 0].copy()
    r0["fazla"] = r0["boy"] - r0.groupby(KEY + ["cls"])["boy"].transform("min")
    assert r0["fazla"].isin([0, 1]).all()
    node = r0.groupby(KEY + ["cls", "sid"])["fazla"].mean()

    def count(g):
        return pd.Series(dict(n=len(g), kisa_boy=g["boy"].min(), uzun=int(g["fazla"].sum()), uzun_yuzde=100 * g["fazla"].mean()))
    t1 = r0.groupby(KEY + ["cls"])[["boy", "fazla"]].apply(count).reset_index()
    nd = node.groupby(KEY + ["cls"]).agg(oturum="size", hepsi_uzun=lambda v: int((v == 1).sum()),
                                         karisik=lambda v: int(((v > 0) & (v < 1)).sum())).reset_index()
    t1 = t1.merge(nd, on=KEY + ["cls"])
    save(t1, "1_sinif", "1) Observe'suz istege verilen yanitlar, trafik sinifi basina; hepsi_uzun/karisik = oturum sayisi")
    save(r0.groupby(KEY)["fazla"].agg(n="size", uzun="sum", uzun_yuzde=lambda v: 100 * v.mean()).reset_index(), "1_kip", "1) kip basina")

    # --- 2) alanlar -------------------------------------------------------------------------
    z = r0[(r0["mode"] == N) & (r0["profile"] == "p3") & (r0["attack"] == "reject") & (r0["cls"] == "benign")]
    ex = pd.concat([z[z["fazla"] == 0].head(1), z[z["fazla"] == 1].head(1)])
    ex = ex.assign(eth_ip_udp=42, coap_baslik=4, isaret=1)[["sid", "k", "code", "boy", "eth_ip_udp", "coap_baslik", "tok", "tkl",
                                                          "optlar", "opt_bayt", "isaret", "payload"]]
    assert (ex["boy"] == 42 + 4 + ex["tkl"] + ex["opt_bayt"] + 1 + ex["payload"]).all()
    save(ex, "2_ornek", "2) NoSec reject p3, birer kisa ve uzun yanit, alan alan (bayt)")
    v = R[R["mode"] != D]
    save(v.groupby(KEY + ["cls", "req_obs", "tkl", "boy", "optlar", "payload"]).size().rename("n").reset_index(), "2_alanlar",
         "2) NoSec ve OSCORE: butun yanitlarin alanlari (option numara:kodlanmis bayt; OSCORE'da dis alanlar)")
    v0 = r0[r0["mode"] != D]
    print("NoSec+OSCORE, Observe'suz istek: uzun <=> token 3 B:", int(((v0["fazla"] == 1) == (v0["tkl"] == 3)).sum()), "/", len(v0))
    d0 = r0[(r0["mode"] == D) & r0["cikan_tkl"].notna()]
    print("DTLS, Observe'suz istek: istekten cikan token uzunlugu:", d0["cikan_tkl"].value_counts().to_dict())
    print("DTLS: uzun yanit <=> istekten cikan token 3 B:", int(((d0["fazla"] == 1) == (d0["cikan_tkl"] == 3)).sum()), "/", len(d0))
    # aynı sıradaki isteğin yanıtı, kip - NoSec, token farkı çıkarılmış
    nr = R[R["mode"] == N].drop_duplicates(ID).set_index(ID)[["boy", "tkl", "cls"]].add_prefix("n_")
    j = R[R["mode"] != N].join(nr, on=ID)
    j = j[j["n_cls"] == j["cls"]].copy()
    j["fark"] = j["boy"] - j["n_boy"]
    j["fark_tokensiz"] = j["fark"] - (j["cikan_tkl"] - j["n_tkl"])
    save(j.groupby(KEY + ["cls", "req_obs"]).agg(n=("fark", "size"), fark=("fark", lambda s: str(s.value_counts().sort_index().to_dict())),
                                              fark_tokensiz=("fark_tokensiz", lambda s: str(s.value_counts().sort_index().to_dict()))).reset_index(),
         "2_kipler", "2) ayni siradaki istegin yaniti: kip - NoSec boy farki; ham ve token farki cikarilmis")

    ft = pd.DataFrame([r for x in core.pmap(lambda x: first_tokens(args.data, x), [y for y in lst.itertuples() if y.mode != D]) for r in x])
    ft["gecti"] = (ft["oturum_tkl"] == 3).astype(int)
    print("Isinmadaki ilk token'a gore tahmin (ilk + isinma istek sayisi > 0xFFFF) <=> oturum basinda 3 B:",
          int(((ft["ilk"] + ft["isinma_istek"] > 0xFFFF) == (ft["gecti"] == 1)).sum()), "/", len(ft))
    print(f"NoSec+OSCORE, butun siniflar: 3 B token'li dugum-oturum {ft['gecti'].sum()}/{len(ft)} = {100 * ft['gecti'].mean():.2f}%;"
          f" 16 bit duzgun baslangicta beklenen {100 * ft['isinma_istek'].mean() / 65536:.2f}%\n")
    save(ft.groupby(KEY)["gecti"].agg(dugum_oturum="size", uc_bayt="sum").reset_index(), "2_token_baslangic",
         "2) token'i oturum basinda 3 bayt olan dugum-oturum sayisi")

    # --- 3) eşleme ---------------------------------------------------------------------------
    rows = []
    for (p, a, m), g in P[P["mode"] != D].groupby(KEY):
        q, s = g[g["dir"] == "req"], g[g["dir"] == "resp"]
        assert not q.duplicated(["sid", "src", "tok"]).any(), "token oturum icinde yineleniyor"
        e = s.merge(q[["sid", "src", "tok", "k", "obs"]], on=["sid", "src", "tok"], how="left", suffixes=("", "_tok"))
        u = lambda c: int(((e[c] == 0) & (e["boy"] == e.loc[e[c] == 0].groupby("cls")["boy"].transform("min").reindex(e.index) + 1)).sum())
        rows.append(dict(profile=p, attack=a, mode=m, yanit=len(e), token_bulunamadi=int(e["k_tok"].isna().sum()),
                         farkli_istek=int((e["k_tok"].notna() & (e["k_tok"] != e["k"])).sum()),
                         obs_suz_son_istek=int((e["req_obs"] == 0).sum()), uzun_son_istek=u("req_obs"),
                         obs_suz_token=int((e["obs_tok"] == 0).sum()), uzun_token=u("obs_tok")))
    save(pd.DataFrame(rows), "3_esleme", "3) esleme: onceki son istek ile token karsilastirmasi")

    # --- 4) AUROC ----------------------------------------------------------------------------
    s3 = use[(use["attack"] == "reject") & (use["profile"] == "p3")]
    F = pd.concat([pd.read_csv(f"{args.data}/features_{s}.csv", dtype={"code": str}) for s in s3["sid"]], ignore_index=True)
    F["y"] = (F["label"] == "attack").astype(int)
    feats = core.feature_groups(F.columns)
    A = feats["A"]
    F = F[(F["source"] == "A2") & (F["near_boundary"] == 0)].reset_index(drop=True)
    G = P[(P["attack"] == "reject") & (P["profile"] == "p3") & (P["src"] == "A2")].copy()
    base = G[G["dir"] == "resp"].groupby("mode")["boy"].min()
    resp = G["dir"] == "resp"
    print("4) token uzunlugu bilinmeyen A2 yaniti (c1'de duzeltilmedi):", int((resp & G["cikan_tkl"].isna()).sum()))
    bad = G[resp & ~G["cikan_tkl"].isin([2, 3]) & G["cikan_tkl"].notna()]
    print("4) cikan token uzunlugu 2/3 disinda:", len(bad), "\n")
    G["s_a"] = G["boy"]
    G["s_c1"] = np.where(resp & G["cikan_tkl"].isin([2, 3]), G["boy"] - (G["cikan_tkl"] - 2), G["boy"])
    G["s_c2"] = np.where(resp, G["mode"].map(base), G["boy"])

    def sizes(col):
        """Boyut öznitelikleri extract_features.a_features ile aynı tanımla; süre öznitelikleri CSV'den."""
        g = G.assign(s=G[col].astype(float), f=G[col].where(~resp, 0).astype(float), b=G[col].where(resp, 0).astype(float)).groupby(["sid", "w"])
        t = pd.DataFrame({"A_byte_count": g["s"].sum(), "A_size_mean": g["s"].mean(), "A_size_std": g["s"].std(ddof=0),
                          "A_size_max": g["s"].max(), "A_fwd_bytes": g["f"].sum(), "A_bwd_bytes": g["b"].sum()})
        t = t.loc[pd.MultiIndex.from_frame(F[["session_id", "window_index"]])].reset_index(drop=True)
        return F.assign(**{c: t[c] for c in t})
    chk = sizes("s_a")
    assert np.allclose(chk[A].to_numpy(float), F[A].to_numpy(float), atol=1e-6), "A oznitelikleri CSV'yi vermiyor"
    ow = G.assign(o=~(G["req_obs"] == 0)).groupby(["sid", "w"])["o"].any()      # bilinmeyen de çıkarılır
    keep = ~ow.loc[pd.MultiIndex.from_frame(F[["session_id", "window_index"]])].to_numpy()
    c1, c2 = sizes("s_c1"), sizes("s_c2")
    V = {"a": F, "b": F[keep], "c1": c1, "c2": c2, "b+c2": c2[keep]}
    reps = sorted(F["repetition"].unique(), key=lambda r: int(r[1:]))

    def auc(k):
        v, m, cols = k
        d = V[v][V[v]["mode"] == m]
        return core.session_table(core.cv_predict(d, list(cols), "rf", "rep", core.SEED, reps))["auroc"]

    def ci(s):
        lo, hi = core.boot_ci(s.to_numpy(), core.SEED, BOOT)[0]
        return dict(n_oturum=len(s), auroc=s.mean(), lo95=lo, hi95=hi)
    GR = {"A": A, "A_boyut": feats["A_boyut"], "A_zaman": feats["A_zaman"]}
    keys = [(v, m, tuple(GR[g])) for v in V for m in core.MODES for g in GR]
    drop = [(v, m, tuple(x for x in A if x != c)) for v in ("a", "b") for m in core.MODES for c in A]
    res = dict(zip(keys + drop, core.pmap(auc, keys + drop)))
    conf = pd.read_csv(args.confirm, sep="\t")
    for m in (O, D):
        c = conf[(conf["attack"] == "reject") & (conf["profile"] == "p3") & (conf["group"] == "A") & (conf["mode"] == m)].set_index("rep")["auroc"]
        s = res["a", m, tuple(A)]
        s = s.rename(index=lambda i: i.rsplit("_", 1)[1])
        assert np.allclose(s.loc[c.index], c, atol=1e-6), m
    print("4) (a), confirm.py'nin reject p3 A oturum degerleriyle ayni (OSCORE, DTLS)\n")
    t = pd.DataFrame([dict(kosul=v, mode=m, grup=g, pencere=int((V[v]["mode"] == m).sum()),
                           saldiri=int(V[v].loc[V[v]["mode"] == m, "y"].sum()), **ci(res[v, m, tuple(GR[g])])) for v in V for m in core.MODES for g in GR])
    cellf = lambda r: f"{r['auroc']:.3f} [{r['lo95']:.3f}, {r['hi95']:.3f}]"
    save(t, "4_auroc", "4) reject p3, RF, ayni dugum: AUROC [%95 GA]",
         t.assign(h=t.apply(cellf, axis=1)).pivot_table(index=["mode", "kosul"], columns="grup", values="h", aggfunc="first", sort=False)
         .join(t.groupby(["mode", "kosul"])[["pencere", "saldiri", "n_oturum"]].first()))
    rows = [dict(kosul=v, mode=m, cikarilan=c, fark_auroc=(res[v, m, tuple(A)] - res[v, m, tuple(x for x in A if x != c)]).mean(),
                 **ci(res[v, m, tuple(x for x in A if x != c)])) for v in ("a", "b") for m in core.MODES for c in A]
    t = pd.DataFrame(rows)
    save(t, "4_cikarma", "4) A'dan tek oznitelik cikarilinca RF AUROC dususu (pozitif: oznitelik katki veriyor)",
         t.pivot_table(index="cikarilan", columns=["kosul", "mode"], values="fark_auroc", sort=False).round(3))

    rows = []
    for v in V:
        for m in core.MODES:
            d = V[v][V[v]["mode"] == m]
            for c in A:
                s = pd.Series({i: roc_auc_score(g["y"], g[c]) for i, g in d.groupby("session_id") if g["y"].nunique() == 2})
                rows.append(dict(kosul=v, mode=m, oznitelik=c, **ci(s)))
    t = pd.DataFrame(rows)
    t["h"] = t.apply(cellf, axis=1) + np.where((t["lo95"] > .5) | (t["hi95"] < .5), " *", "")
    for m in core.MODES:
        save(t.drop(columns="h"), "4_tek_oznitelik", f"4) tek oznitelik, oturum AUROC'u, {m} (* = GA 0,5'i icermiyor; duzeltmesiz)",
             t[t["mode"] == m].pivot_table(index="oznitelik", columns="kosul", values="h", aggfunc="first", sort=False))
    # Kalan izin yeri: istek ve yanıt baytı ayrı, paket düzeyinde
    pk = G.assign(grup=np.where(G["cls"] == "attack", "saldiri", "a2b"))
    pk = pk[pk["req_obs"].notna()]
    save(pk.groupby(["mode", "dir", "req_obs", "grup"])["boy"].agg(n="size", ort="mean", std="std", en_az="min", en_cok="max").reset_index(),
         "4_paket_boylari", "4) reject p3, A2 paket boylari: istek Observe'una ve etikete gore")
    print(f"Ciktilar: {args.out}")


if __name__ == "__main__":
    main()
