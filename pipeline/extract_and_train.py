"""Öznitelik çıkarma + ablasyon (yalnızca hattın çalıştığını gösterir).

Oturum metadata'sı session.sh'ın türettiği ortam değişkenlerinden ve yakalama
konteynerinin yazdığı session_<id>.json'dan gelir; SESSION_ID parçalanmaz.

Etiketleme zaman pencerelidir (contracts/decisions.md, tehdit modeli):
  pencere "attack"  <=> A2 kaynağının saldırı aralığına düşen trafiğini içerir
  aksi halde        "benign"  (A2'nin benign fazı dahil)
MAC yalnızca paketi kaynağa eşlemek için kullanılır; özniteliğe girmez.

İki öznitelik kümesi:
  A_ : jenerik akış (hacim/zamanlama/yön). Her modda hesaplanır.
  B_ : CoAP option YAPISI/semantiği. UDP payload aiocoap ile parse EDİLMEYE çalışılır;
       şifreli modda (DTLS) parse başarısız olur ve B dejenere olur (B_parse_ok=0,
       diğerleri 0). Bu kasıtlıdır: "şifreleme B'yi maskeler" tezinin ölçümü.
Hiçbir B özniteliği kimlik/sayaç taşımaz: token, token-length, Message-ID,
Partial IV, sıra numarası HARİÇ (yalnızca option numarası/uzunluğu/yapısı).
"""
import json
import os
import statistics as st
import sys
from collections import defaultdict

import aiocoap
import pandas as pd
from aiocoap.numbers.optionnumbers import OptionNumber
from scapy.all import IP, UDP, Ether, PcapReader
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix, f1_score
from sklearn.model_selection import train_test_split


def env(name):
    value = os.environ.get(name)
    if value is None:
        sys.exit(f"{name} yok: pipeline common/session.sh ile baslatilmali")
    return value


SESSION_ID = env("SESSION_ID")
with open(env("SESSION_FILE")) as f:
    sess = json.load(f)
with open(env("LABELS_FILE")) as f:
    labels = json.load(f)

# --- Metadata tutarlılığı ------------------------------------------------------
assert sess["session_id"] == SESSION_ID, (sess["session_id"], SESSION_ID)
assert sess["mode_tag"] == env("MODE_TAG")
assert sess["attack"] == env("ATTACK")
assert int(sess["server_port"]) == int(env("SERVER_PORT"))
for r in labels:
    assert r["session_id"] == SESSION_ID, "etiket baska oturuma ait"
    assert r["session_start_ts"] == sess["start_ts"], "etiket bu koşunun zaman çizelgesine ait değil"
    assert r["attack_class"] == sess["attack"], "etiket attack_class'i ATTACK ile tutarsiz"
    # Saldırı başlangıcı yalnız session.sh'ta türetilir; etiket ve oturum aynı değeri taşımalı
    assert int(r["attack_start_offset_s"]) == int(sess["attack_start_offset_s"]), "etiket ofseti oturumla tutarsiz"

SERVER_PORT = int(sess["server_port"])   # YALNIZCA yön/rol ayrımı; öznitelik değil
WINDOW = float(sess["window_s"])
T0, T1 = float(sess["start_ts"]), float(sess["end_ts"])
N_GRID = int(round((T1 - T0) / WINDOW))

# Kaynak eşleme: MAC -> saldırı aralıkları
attack_intervals = defaultdict(list)
for r in labels:
    attack_intervals[r["attacker_mac"].lower()].append((float(r["start_ts"]), float(r["end_ts"])))

# --- B-öznitelik yardımcıları: CoAP option yapısı ------------------------------
# Bilinen option numaraları (RFC 7252 + yaygın uzantılar). Bu kümede OLMAYAN her
# numara "bilinmeyen option" sayılır (kritik/elective ayrımı yapılmaz: fuzz,
# yanıt boyutunu benign'le eşlemek için tolere edilen ELECTIVE anomaliler kullanır).
KNOWN_OPTS = {int(n) for n in OptionNumber}
# RFC 7252 §5.10 option değer uzunluğu sınırları (numara -> (min, max)).
OPT_LEN = {1: (0, 8), 3: (1, 255), 4: (1, 8), 5: (0, 0), 6: (0, 3), 7: (0, 2),
           8: (0, 255), 11: (0, 255), 12: (0, 2), 14: (0, 4), 15: (0, 255),
           17: (0, 2), 20: (0, 255), 23: (0, 3), 27: (0, 3), 28: (0, 4),
           35: (1, 1034), 39: (1, 255), 60: (0, 4), 252: (1, 40), 258: (0, 1), 292: (0, 8)}
# Tekrarlanamaz (tekil olması gereken) option'lar; tekrarları anomalidir.
NONREPEATABLE = {1: False, 3: True, 5: True, 6: True, 7: True, 12: True, 14: True,
                 16: True, 17: True, 28: True, 35: True, 39: True, 60: True}
NONREPEATABLE = {k for k, v in NONREPEATABLE.items() if v}

B_FEATURES = [
    "B_parse_ok", "B_code", "B_type", "B_opt_count", "B_opt_unknown_count",
    "B_opt_repeat_count", "B_opt_badlen_count", "B_uri_path_depth",
    "B_uri_path_len", "B_query_count", "B_payload_len",
    "B_observe_present", "B_block_present",
]
# Observe(6) ve Block1/Block2(27/23) için YALNIZ VARLIK okunur. Değerleri (Observe
# sıra numarası, blok numarası) sayaç niteliğindedir ve H4 gereği OKUNMAZ.
OBSERVE_OPT = 6
BLOCK_OPTS = {23, 27}


def parse_coap(payload):
    """UDP payload'unu CoAP mesajı olarak parse etmeyi dener. Şifreli (DTLS)
    payload'da başarısız olur ve None döner (B_parse_ok=0). Mod'a BAKMAZ."""
    try:
        m = aiocoap.Message.decode(bytes(payload))
    except Exception:
        return None
    unknown = repeat = badlen = path_depth = path_len = query = 0
    observe = block = 0
    seen = defaultdict(int)
    for o in m.opt.option_list():
        num = int(o.number)
        vlen = len(o.encode())
        seen[num] += 1
        if num not in KNOWN_OPTS:   # bilinmeyen option (kritik veya elective)
            unknown += 1
        lo_hi = OPT_LEN.get(num)
        if lo_hi and not (lo_hi[0] <= vlen <= lo_hi[1]):
            badlen += 1
        if num == 11:   # URI_PATH
            path_depth += 1
            path_len += vlen
        elif num == 15:  # URI_QUERY
            query += 1
        if num == OBSERVE_OPT:   # yalnız varlık; değer (sayaç) okunmaz
            observe = 1
        if num in BLOCK_OPTS:    # yalnız varlık; blok numarası okunmaz
            block = 1
    repeat = sum(c - 1 for n, c in seen.items() if c > 1 and n in NONREPEATABLE)
    # Token (değer VE uzunluk) hiçbir alana girmez: m.token okunmaz (charter, H4).
    return {"code": int(m.code), "type": int(m.mtype),
            "opt_count": sum(seen.values()), "opt_unknown": unknown,
            "opt_repeat": repeat, "opt_badlen": badlen,
            "uri_path_depth": path_depth, "uri_path_len": path_len,
            "query_count": query, "payload_len": len(m.payload),
            "observe": observe, "block": block}


def b_features(n_pkts, parsed):
    # Kova (akış×pencere) başına B. parsed: başarıyla çözülmüş mesajların listesi.
    # Yapı/sayım anomalileri MAX ile toplanır (kovada tek fuzz mesajı pencereyi işaretler);
    # "tipik" alanlar (code/type/opt_count/payload) ortalama ile.
    ok = len(parsed)
    if ok == 0:   # DTLS: hiç parse yok -> B dejenere
        return {k: 0 for k in B_FEATURES}
    mean = lambda k: st.mean(p[k] for p in parsed)
    mx = lambda k: max(p[k] for p in parsed)
    return {
        "B_parse_ok": ok / n_pkts,
        "B_code": mean("code"),
        "B_type": mean("type"),
        "B_opt_count": mean("opt_count"),
        "B_opt_unknown_count": mx("opt_unknown"),
        "B_opt_repeat_count": mx("opt_repeat"),
        "B_opt_badlen_count": mx("opt_badlen"),
        "B_uri_path_depth": mx("uri_path_depth"),
        "B_uri_path_len": mx("uri_path_len"),
        "B_query_count": mx("query_count"),
        "B_payload_len": mx("payload_len"),
        "B_observe_present": mx("observe"),
        "B_block_present": mx("block"),
    }


# --- pcap -> (akış, pencere) kovaları ------------------------------------------
buckets = defaultdict(lambda: {"ts": [], "size": [], "fwd": [], "parsed": [],
                               "attack": False, "source": "benign", "handshake": False})


def is_dtls_handshake(payload):
    """DTLS kayıt başlığı: içerik tipi 22 (handshake) veya 20 (ChangeCipherSpec),
    sürüm baytı 0xFE (DTLS 1.0/1.2). Geçerli CoAP'ın ilk baytı 0x40-0x7F olduğundan
    NoSec/OSCORE'da asla eşleşmez; mod'a bakmadan uygulanır."""
    return len(payload) >= 13 and payload[0] in (20, 22) and payload[1] == 0xFE
n_in, n_out = 0, 0
with PcapReader(env("PCAP_FILE")) as reader:
    for pkt in reader:
        if not (pkt.haslayer(Ether) and pkt.haslayer(IP) and pkt.haslayer(UDP)):
            continue
        eth, ip, udp = pkt[Ether], pkt[IP], pkt[UDP]
        if SERVER_PORT not in (udp.sport, udp.dport):
            continue
        ts = float(pkt.time)
        if not (T0 <= ts < T1):
            n_out += 1
            continue
        fwd = udp.dport == SERVER_PORT                       # istemci -> sunucu
        client = (ip.src, udp.sport) if fwd else (ip.dst, udp.dport)
        client_mac = (eth.src if fwd else eth.dst).lower()
        # IP/port/MAC yalnızca gruplama ve kaynak eşleme için; öznitelik DEĞİL
        bk = buckets[(client, int((ts - T0) // WINDOW))]
        bk["ts"].append(ts)
        bk["size"].append(len(pkt))
        bk["fwd"].append(fwd)
        if is_dtls_handshake(bytes(udp.payload)):
            bk["handshake"] = True
        parsed = parse_coap(bytes(udp.payload))   # mod'a bakmadan dener
        if parsed is not None:
            bk["parsed"].append(parsed)
        if client_mac in attack_intervals:
            bk["source"] = "A2"
            if any(s <= ts <= e for s, e in attack_intervals[client_mac]):
                bk["attack"] = True
        n_in += 1

print(f"{SESSION_ID}: {n_in} paket oturum icinde, {n_out} paket izgara disinda (atlandi)")
print(f"{len(buckets)} pencere olustu (izgara: akis basina {N_GRID} pencere)", flush=True)

A_FEATURES = [
    "A_pkt_count", "A_byte_count", "A_duration", "A_iat_mean", "A_iat_std",
    "A_size_mean", "A_size_std", "A_size_max", "A_fwd_pkts", "A_bwd_pkts",
    "A_fwd_bytes", "A_bwd_bytes", "A_dir_ratio",
]


def a_features(ts, sizes, fwd):
    # A kümesi: jenerik akış öznitelikleri. Girdi yalnızca göreli zamanlar,
    # boyutlar ve yön: IP, port, MAC, mutlak zaman, TTL bu fonksiyona hiç girmiyor.
    ts = sorted(ts)
    iats = [j - i for i, j in zip(ts, ts[1:])] or [0.0]
    nf = sum(fwd)
    nb = len(fwd) - nf
    return {
        "A_pkt_count": len(sizes),
        "A_byte_count": sum(sizes),
        "A_duration": ts[-1] - ts[0],
        "A_iat_mean": st.mean(iats),
        "A_iat_std": st.pstdev(iats),
        "A_size_mean": st.mean(sizes),
        "A_size_std": st.pstdev(sizes),
        "A_size_max": max(sizes),
        "A_fwd_pkts": nf,
        "A_bwd_pkts": nb,
        "A_fwd_bytes": sum(s for s, f in zip(sizes, fwd) if f),
        "A_bwd_bytes": sum(s for s, f in zip(sizes, fwd) if not f),
        "A_dir_ratio": nf / (nb + 1),
    }


# --- DTLS el sıkışması içeren pencereler değerlendirme DIŞI ----------------------
# El sıkışma oturum başında (benign fazda) olur; tutulursa etiketi ele veren bir
# kısayoldur. TÜM sınıflarda dışlanır, sayısı raporlanır, CSV'ye de yazılmaz.
hs_excluded = defaultdict(int)
for bk in buckets.values():
    if bk["handshake"]:
        hs_excluded["attack" if bk["attack"] else "benign"] += 1
print(f"DTLS el sikismasi iceren pencere (disarida): benign={hs_excluded['benign']} "
      f"attack={hs_excluded['attack']}", flush=True)

rows = []
size_by_class = {"benign": {"req": [], "resp": []}, "attack": {"req": [], "resp": []}}
for (_client, win), bk in sorted(buckets.items(), key=lambda kv: kv[0][1]):
    if bk["handshake"]:
        continue
    cls = "attack" if bk["attack"] else "benign"
    for s_, f_ in zip(bk["size"], bk["fwd"]):
        size_by_class[cls]["req" if f_ else "resp"].append(s_)
    r = {"session_id": SESSION_ID, "attack": sess["attack"], "mode": sess["mode_tag"],
         "profile": sess["profile"], "repetition": sess["repetition"],
         "granularity": f"window_{WINDOW}s", "window_index": win, "source": bk["source"]}
    r.update(a_features(bk["ts"], bk["size"], bk["fwd"]))
    r.update(b_features(len(bk["size"]), bk["parsed"]))
    r["label"] = "attack" if bk["attack"] else "benign"
    rows.append(r)
df = pd.DataFrame(rows)

# --- Öznitelik izin listesi: kimlik/konum/zaman/sayaç sızıntısı yok --------------
FORBIDDEN_TOKENS = {"ip", "port", "mac", "ttl", "ts", "time", "timestamp", "epoch",
                    "src", "dst", "addr", "flow", "window", "index", "source",
                    "token", "tkl", "mid", "msgid", "seq", "piv"}
feature_cols = [c for c in df.columns if c.startswith("A_") or c.startswith("B_")]
assert feature_cols == A_FEATURES + B_FEATURES, f"beklenmeyen öznitelik sütunları: {feature_cols}"
leaky = [c for c in feature_cols if FORBIDDEN_TOKENS & set(c.lower().split("_")[1:])]
assert not leaky, f"yasak öznitelik: {leaky}"
# Token uzunluğu (gerçekleştirim izi, charter kapsam dışı) hiçbir öznitelikte yok:
# ne ad olarak ne de parse_coap çıktısında.
assert not [c for c in feature_cols if "tok" in c.lower() or "tkl" in c.lower()], feature_cols
_probe = parse_coap(aiocoap.Message(code=aiocoap.GET, mtype=aiocoap.CON, mid=1, token=b"\x01\x02\x03\x04", uri="coap://x/time").encode())
_probe_short = parse_coap(aiocoap.Message(code=aiocoap.GET, mtype=aiocoap.CON, mid=1, token=b"", uri="coap://x/time").encode())
assert _probe == _probe_short, "token uzunlugu parse_coap ciktisini degistiriyor"

df.to_csv(env("FEATURES_FILE"), index=False)
print(f"CSV yazildi: {env('FEATURES_FILE')}")
print(pd.crosstab(df["source"], df["label"]).to_string())
print(f"B_parse_ok: ort={df['B_parse_ok'].mean():.2f} "
      f"(bu mod {'parse EDILIR' if df['B_parse_ok'].mean() > 0.5 else 'parse EDILEMEZ -> B dejenere'})")

# --- Sınıf-başı A-boyut dağılımı: A artık benign vs attack'i ayırabiliyor mu? ----
# Boyut-eşleme çalıştıysa iki sınıfın A_size_mean/std dağılımları örtüşmeli.
for col in ("A_size_mean", "A_size_std", "A_pkt_count", "A_iat_mean"):
    b = df[df["label"] == "benign"][col]
    a = df[df["label"] == "attack"][col]
    print(f"  {col:12} benign {b.mean():8.2f}±{b.std():6.2f}  attack {a.mean():8.2f}±{a.std():6.2f}")
print(flush=True)

# --- TANI (öznitelik DEĞİL): sınıf başına istek ve yanıt boyutu, AYRI ---------------
# Paket başına on-wire bayt; pencere kovası etiketiyle sınıflanır. Yalnız teşhis içindir
# (ör. yanıt boyutu yan-kanalı, RQ5); modele girmez.
print("Sinif-basi paket boyutu (bayt/paket; ort±std; en sik degerler [adet]):")
for cls in ("benign", "attack"):
    for d, ad in (("req", "istek"), ("resp", "yanit")):
        v = size_by_class[cls][d]
        if not v:
            print(f"  {cls:6} {ad:5} n=0")
            continue
        top = pd.Series(v).value_counts().head(4)
        top_s = " ".join(f"{int(k)}[{c}]" for k, c in top.items())
        print(f"  {cls:6} {ad:5} n={len(v):5d}  {st.mean(v):7.2f}±{st.pstdev(v):6.2f}"
              f"  [{min(v)}..{max(v)}]  en sik: {top_s}")
        print(f"SIZEDIAG\t{sess['attack']}\t{sess['mode_tag']}\t{sess['profile']}\t{cls}\t{d}\t{len(v)}"
              f"\t{st.mean(v):.2f}\t{st.pstdev(v):.2f}\t{min(v)}\t{max(v)}\t{top_s}")
print(flush=True)

# --- Ablasyon: A_ only vs A_+B_. TEK OTURUM, BULGU DEĞİL. -------------------------
# Modlar ASLA tek eğitim setinde havuzlanmaz (B_parse_ok modu ele verir); her oturum
# kendi (saldiri, mod) çiftinde değerlendirilir.
y = df["label"]
if y.nunique() < 2:
    raise SystemExit("UYARI: tek sinif var; etiketlemeyi kontrol edin")


def macro_f1(cols):
    Xtr, Xte, ytr, yte = train_test_split(df[cols], y, test_size=0.3, stratify=y, random_state=42)
    clf = RandomForestClassifier(n_estimators=200, random_state=42).fit(Xtr, ytr)
    return f1_score(yte, clf.predict(Xte), average="macro")


f1_a = macro_f1(A_FEATURES)
f1_b = macro_f1(B_FEATURES)
f1_ab = macro_f1(A_FEATURES + B_FEATURES)
print("\n=== Ablasyon (Macro-F1) — TEK OTURUM, BULGU DEĞİL ===")
print(f"  oturum   : {SESSION_ID}")
print(f"  A_ only  : {f1_a:.4f}   (jenerik akış: hacim/zaman/yön)")
print(f"  B_ only  : {f1_b:.4f}   (CoAP option yapısı; DTLS'te dejenere)")
print(f"  A_ + B_  : {f1_ab:.4f}")
print("  Uyari: tek oturumda sentetik benign'in boyut varyansi ~0; RF sabit farki ")
print("  ezberler, bu yuzden A_only bir tespit-edilebilirlik olcusu DEGIL. Asil sinyal")
print("  B_only'nin sifreleme siniriyla degisimi: NoSec'te bilgilendirici, DTLS'te dejenere.")
# Makine-okunur özet satırı (matris koşusunda toplanır)
print(f"ABLATION\t{sess['attack']}\t{sess['mode_tag']}\t{sess['profile']}\t{sess['repetition']}"
      f"\t{f1_a:.4f}\t{f1_b:.4f}\t{f1_ab:.4f}\t{df['B_parse_ok'].mean():.3f}"
      f"\ths_excl={hs_excluded['benign']}/{hs_excluded['attack']}", flush=True)
