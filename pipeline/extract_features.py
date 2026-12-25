"""Oturum başına öznitelik çıkarımı (iter 9; eğitim YOK, değerlendirme -> evaluate.py).

Oturum metadata'sı session.sh'ın türettiği ortam değişkenlerinden ve yakalama
konteynerinin yazdığı session_<id>.json'dan gelir; SESSION_ID parçalanmaz.

Etiketleme (iter 12, bloklu çizelge; contracts/decisions.md):
  120 s = 10 s'lik 12 blok; S blokları etiket dosyasında aralık listesi (bitişik S'ler tek
  aralık). A2 isteği gönderildiği bloğun etiketini alır; yanıt kendi isteğinin etiketini
  (aynı akışta kendinden önceki son A2 isteği). pencere "attack" <=> böyle bir A2 paketi
  içerir; aksi halde "benign". near_boundary: her etiket sınırının iki yanındaki A2 penceresi.
MAC yalnızca paketi kaynağa eşlemek için kullanılır; özniteliğe girmez.

Öznitelik grupları (makale Tablo 4; charter "Değerlendirme değişmezleri"):
  A_ : akış (boyut, zaman, yön). Her kipte.
  M_ : CoAP kodu ve tipi (dış/görünür mesaj); DTLS'te kayıt başlığından YALNIZ
       içerik tipi. Epoch, sıra no, açık nonce, kayıt uzunluğu GİRMEZ (tinydtls açık
       nonce'a sıra numarasını kopyalıyor -> o da sayaç).
  B_ : YALNIZ option yapısı. Payload uzunluğu GİRMEZ (OSCORE'da şifreli metnin
       boyutunu taşır; boyut zaten A'da).
  S_ : sayaç/kimlik alanları, YALNIZ saf protokol (H4, RQ4): MID, token, Partial IV,
       DTLS sıra no, kaynak portu, IP id. Denetimli protokol S_'yi görürse durur
       (evaluate.py assert).

Çıktılar:
  features_<id>.csv         : (akış, pencere) satırları. Pencere 1 s'ye sabit (iter 12).
  packets_<id>.csv          : paket düzeyi denetim verisi (eşleme denetimi, K-kontrolleri).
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
    # Blok deseni yalnız session.sh'ta türetilir; etiket ve oturum aynı deseni taşımalı
    assert r["block_pattern"] == sess["block_pattern"], "etiket blok deseni oturumla tutarsiz"
    assert int(r["block_s"]) == int(sess["block_s"]), "etiket blok suresi oturumla tutarsiz"

SERVER_PORT = int(sess["server_port"])   # YALNIZCA yön/rol ayrımı; öznitelik değil
WINDOW = float(sess["window_s"])
assert WINDOW == 1.0 and not os.environ.get("FEATURE_WINDOW_S"), "pencere 1 s'ye sabit (iter 12)"
T0, T1 = float(sess["start_ts"]), float(sess["end_ts"])
FEATURES_FILE = env("FEATURES_FILE")
PACKETS_FILE = env("FEATURES_FILE").replace("/features_", "/packets_")

# Bloklu çizelge: S aralıkları (bitişik S'ler tek aralık) ve etiket sınırları desenden.
PAT, BS = sess["block_pattern"], float(sess["block_s"])
assert len(PAT) * BS == T1 - T0, (PAT, BS, T0, T1)
S_IVS = []
for k, c in enumerate(PAT):
    if c == "S":
        a, b = T0 + k * BS, T0 + (k + 1) * BS
        if S_IVS and S_IVS[-1][1] == a:
            S_IVS[-1] = (S_IVS[-1][0], b)
        else:
            S_IVS.append((a, b))
BOUNDARIES = [T0 + k * BS for k in range(1, len(PAT)) if PAT[k] != PAT[k - 1]]
assert sorted((float(r["start_ts"]), float(r["end_ts"])) for r in labels) == S_IVS, "etiket araliklari desenle tutarsiz"
A2_MACS = {r["attacker_mac"].lower() for r in labels}
assert len(A2_MACS) == 1, A2_MACS


def in_s(ts):
    return any(a <= ts < b for a, b in S_IVS)

# --- B: CoAP option yapısı -------------------------------------------------------
KNOWN_OPTS = {int(n) for n in OptionNumber}
OPT_LEN = {1: (0, 8), 3: (1, 255), 4: (1, 8), 5: (0, 0), 6: (0, 3), 7: (0, 2),
           8: (0, 255), 11: (0, 255), 12: (0, 2), 14: (0, 4), 15: (0, 255),
           17: (0, 2), 20: (0, 255), 23: (0, 3), 27: (0, 3), 28: (0, 4),
           35: (1, 1034), 39: (1, 255), 60: (0, 4), 252: (1, 40), 258: (0, 1), 292: (0, 8)}
NONREPEATABLE = {3, 5, 6, 7, 12, 14, 16, 17, 28, 35, 39, 60}
OBSERVE_OPT = 6        # yalnız varlık; değer (sayaç) okunmaz
BLOCK_OPTS = {23, 27}  # yalnız varlık; blok numarası okunmaz
OSCORE_OPT = 9

A_FEATURES = [
    "A_pkt_count", "A_byte_count", "A_duration", "A_iat_mean", "A_iat_std",
    "A_size_mean", "A_size_std", "A_size_max", "A_fwd_pkts", "A_bwd_pkts",
    "A_fwd_bytes", "A_bwd_bytes", "A_dir_ratio",
]
M_FEATURES = ["M_code", "M_type", "M_ctype"]
B_FEATURES = [
    "B_parse_ok", "B_opt_count", "B_opt_unknown_count", "B_opt_repeat_count",
    "B_opt_badlen_count", "B_uri_path_depth", "B_uri_path_len", "B_query_count",
    "B_observe_present", "B_block_present",
]
S_FEATURES = ["S_mid", "S_token", "S_piv", "S_dtls_seq", "S_sport", "S_ipid"]


def parse_coap(payload):
    """UDP payload'unu CoAP olarak çözmeyi dener (kipe BAKMAZ). DTLS'te başarısız ->
    None. Döner: (görünür alanlar, sayaç alanları). Token uzunluğu hiçbir yere girmez."""
    try:
        m = aiocoap.Message.decode(bytes(payload))
    except Exception:
        return None, None
    unknown = repeat = badlen = path_depth = path_len = query = observe = block = 0
    piv = None
    seen = defaultdict(int)
    for o in m.opt.option_list():
        num = int(o.number)
        val = o.encode()
        vlen = len(val)
        seen[num] += 1
        if num not in KNOWN_OPTS:
            unknown += 1
        lo_hi = OPT_LEN.get(num)
        if lo_hi and not (lo_hi[0] <= vlen <= lo_hi[1]):
            badlen += 1
        if num == 11:
            path_depth += 1
            path_len += vlen
        elif num == 15:
            query += 1
        if num == OBSERVE_OPT:
            observe = 1
        if num in BLOCK_OPTS:
            block = 1
        if num == OSCORE_OPT and vlen >= 1:   # Partial IV: yalnız S_ grubuna
            n = val[0] & 0x07
            if n and vlen >= 1 + n:
                piv = int.from_bytes(val[1:1 + n], "big")
    repeat = sum(c - 1 for n, c in seen.items() if c > 1 and n in NONREPEATABLE)
    vis = {"code": int(m.code), "type": int(m.mtype),
           "opt_count": sum(seen.values()), "opt_unknown": unknown,
           "opt_repeat": repeat, "opt_badlen": badlen,
           "uri_path_depth": path_depth, "uri_path_len": path_len,
           "query_count": query, "observe": observe, "block": block,
           "oscore": int(OSCORE_OPT in seen)}
    cnt = {"mid": m.mid, "token": int.from_bytes(m.token, "big") if m.token else 0, "piv": piv}
    return vis, cnt


def dtls_record(payload):
    """DTLS kayıt başlığı: (içerik tipi, 48-bit sıra no) ya da None. Sürüm baytı 0xFE.
    İçerik tipi M'ye, sıra no YALNIZ S_'ye gider; epoch, açık nonce, uzunluk okunmaz."""
    if len(payload) >= 13 and payload[0] in (20, 21, 22, 23) and payload[1] == 0xFE:
        return payload[0], int.from_bytes(payload[5:11], "big")
    return None


def is_dtls_handshake(rec):
    return rec is not None and rec[0] in (20, 22)


# --- pcap -> paketler ------------------------------------------------------------
pkts = []
n_out = 0
n_alert = 0
last_req_s = {}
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
        fwd = udp.dport == SERVER_PORT
        client = (ip.src, udp.sport) if fwd else (ip.dst, udp.dport)
        mac = (eth.src if fwd else eth.dst).lower()
        payload = bytes(udp.payload)
        vis, cnt = parse_coap(payload)
        rec = dtls_record(payload)
        if rec is not None and rec[0] == 21:   # DTLS alert (ör. libcoap close_notify): özniteliğe girmez
            n_alert += 1
            continue
        is_a2 = mac in A2_MACS
        # İstek: gönderildiği blok. Yanıt: aynı akıştaki son A2 isteğinin etiketi (yoksa kendi bloğu).
        if is_a2 and fwd:
            in_attack = last_req_s[client] = in_s(ts)
        elif is_a2:
            in_attack = last_req_s.get(client, in_s(ts))
        else:
            in_attack = False
        pkts.append({"ts": ts, "client": client, "fwd": fwd, "size": len(pkt),
                     "vis": vis, "cnt": cnt, "rec": rec, "is_a2": is_a2,
                     "in_attack": in_attack, "ipid": int(ip.id), "sport": client[1]})

STACK = sess.get("stack", "aiocoap")
print(f"{SESSION_ID}: {len(pkts)} paket oturum icinde, {n_out} izgara disinda, {n_alert} DTLS alert disarida; "
      f"pencere={WINDOW:g}s yigin={STACK}")

# --- Paket düzeyi denetim CSV'si (öznitelik DEĞİL) ---------------------------------
prow = []
for p in pkts:
    cls = "attack" if p["in_attack"] else ("a2b" if p["is_a2"] else "benign")
    v = p["vis"]
    prow.append({"session_id": SESSION_ID, "attack": sess["attack"], "mode": sess["mode_tag"], "stack": STACK,
                 "profile": sess["profile"], "repetition": sess["repetition"],
                 "t_rel": round(p["ts"] - T0, 6), "block": int((p["ts"] - T0) // BS), "cls": cls,
                 "dir": "req" if p["fwd"] else "resp", "wire": p["size"],
                 "code": (f"{v['code'] >> 5}.{v['code'] & 31:02d}" if v else ""),
                 "observe": (v["observe"] if v else -1), "oscore": (v["oscore"] if v else -1),
                 "handshake": int(is_dtls_handshake(p["rec"]))})
pd.DataFrame(prow).to_csv(PACKETS_FILE, index=False)

# --- (akış, pencere) kovaları ------------------------------------------------------
buckets = defaultdict(list)
for p in pkts:
    buckets[(p["client"], int((p["ts"] - T0) // WINDOW))].append(p)


def a_features(ps):
    ts = sorted(p["ts"] for p in ps)
    sizes = [p["size"] for p in ps]
    fwd = [p["fwd"] for p in ps]
    iats = [j - i for i, j in zip(ts, ts[1:])] or [0.0]
    nf = sum(fwd)
    nb = len(fwd) - nf
    return {
        "A_pkt_count": len(sizes), "A_byte_count": sum(sizes), "A_duration": ts[-1] - ts[0],
        "A_iat_mean": st.mean(iats), "A_iat_std": st.pstdev(iats),
        "A_size_mean": st.mean(sizes), "A_size_std": st.pstdev(sizes), "A_size_max": max(sizes),
        "A_fwd_pkts": nf, "A_bwd_pkts": nb,
        "A_fwd_bytes": sum(s for s, f in zip(sizes, fwd) if f),
        "A_bwd_bytes": sum(s for s, f in zip(sizes, fwd) if not f),
        "A_dir_ratio": nf / (nb + 1),
    }


def m_features(ps):
    vis = [p["vis"] for p in ps if p["vis"]]
    recs = [p["rec"] for p in ps if p["rec"]]
    return {
        "M_code": st.mean(v["code"] for v in vis) if vis else 0.0,
        "M_type": st.mean(v["type"] for v in vis) if vis else 0.0,
        "M_ctype": st.mean(r[0] for r in recs) if recs else 0.0,
    }


def b_features(ps):
    vis = [p["vis"] for p in ps if p["vis"]]
    if not vis:   # DTLS: hiç parse yok -> B dejenere
        return {k: 0 for k in B_FEATURES}
    mx = lambda k: max(v[k] for v in vis)
    return {
        "B_parse_ok": len(vis) / len(ps),
        "B_opt_count": st.mean(v["opt_count"] for v in vis),
        "B_opt_unknown_count": mx("opt_unknown"), "B_opt_repeat_count": mx("opt_repeat"),
        "B_opt_badlen_count": mx("opt_badlen"), "B_uri_path_depth": mx("uri_path_depth"),
        "B_uri_path_len": mx("uri_path_len"), "B_query_count": mx("query_count"),
        "B_observe_present": mx("observe"), "B_block_present": mx("block"),
    }


def s_features(ps):
    """YALNIZ saf protokol. Pencere ortalaması; alan yoksa -1."""
    def avg(xs):
        xs = [x for x in xs if x is not None]
        return float(st.mean(xs)) if xs else -1.0
    return {
        "S_mid": avg(p["cnt"]["mid"] if p["cnt"] else None for p in ps),
        "S_token": avg(p["cnt"]["token"] if p["cnt"] else None for p in ps),
        "S_piv": avg(p["cnt"]["piv"] if p["cnt"] else None for p in ps),
        "S_dtls_seq": avg(p["rec"][1] if p["rec"] else None for p in ps),
        "S_sport": avg(p["sport"] for p in ps),
        "S_ipid": avg(p["ipid"] for p in ps),
    }


# DTLS el sıkışması içeren pencereler TÜM sınıflarda dışarıda (csv_schema.md).
hs_excluded = defaultdict(int)
rows = []
for (_client, win), ps in sorted(buckets.items(), key=lambda kv: kv[0][1]):
    attack = any(p["in_attack"] for p in ps)
    if any(is_dtls_handshake(p["rec"]) for p in ps):
        hs_excluded["attack" if attack else "benign"] += 1
        continue
    is_a2 = any(p["is_a2"] for p in ps)
    ws, we = T0 + win * WINDOW, T0 + (win + 1) * WINDOW
    # Bir etiket sınırının iki yanındaki A2 penceresi: etiket belirsiz -> evaluate dışlar
    near = is_a2 and any(ws < b + WINDOW and we > b - WINDOW for b in BOUNDARIES)
    r = {"session_id": SESSION_ID, "attack": sess["attack"], "mode": sess["mode_tag"], "stack": STACK,
         "profile": sess["profile"], "repetition": sess["repetition"],
         "granularity": f"window_{WINDOW:g}s", "window_index": win,
         "source": "A2" if is_a2 else "benign", "near_boundary": int(near)}
    r.update(a_features(ps))
    r.update(m_features(ps))
    r.update(b_features(ps))
    r.update(s_features(ps))
    r["label"] = "attack" if attack else "benign"
    rows.append(r)
df = pd.DataFrame(rows)
print(f"DTLS el sikismasi iceren pencere (disarida): benign={hs_excluded['benign']} "
      f"attack={hs_excluded['attack']}")

# --- Öznitelik izin listesi --------------------------------------------------------
FORBIDDEN_TOKENS = {"ip", "port", "mac", "ttl", "ts", "time", "timestamp", "epoch",
                    "src", "dst", "addr", "flow", "window", "index", "source",
                    "token", "tkl", "mid", "msgid", "seq", "piv", "nonce", "payload"}
feature_cols = [c for c in df.columns if c[:2] in ("A_", "M_", "B_", "S_")]
assert feature_cols == A_FEATURES + M_FEATURES + B_FEATURES + S_FEATURES, feature_cols
supervised = A_FEATURES + M_FEATURES + B_FEATURES
leaky = [c for c in supervised if FORBIDDEN_TOKENS & set(c.lower().split("_")[1:])]
assert not leaky, f"yasak öznitelik (denetimli gruplarda): {leaky}"
assert not [c for c in supervised if "tok" in c.lower() or "tkl" in c.lower()], supervised
# Token uzunluğu görünür alanları değiştirmez (charter: token uzunluğu kapsam dışı)
import warnings
warnings.filterwarnings("ignore", category=DeprecationWarning)   # yalnız aşağıdaki probe için
_mk = lambda tok: aiocoap.Message(code=aiocoap.GET, mtype=aiocoap.CON, mid=1, token=tok,
                                  uri="coap://x/time").encode()
assert parse_coap(_mk(b"\x01\x02\x03\x04"))[0] == parse_coap(_mk(b""))[0], "token uzunlugu gorunur alanlara sizdi"

df.to_csv(FEATURES_FILE, index=False)
print(f"CSV yazildi: {FEATURES_FILE} ({len(df)} satir); paketler: {PACKETS_FILE}")
print(pd.crosstab(df["source"], df["label"]).to_string())
print(f"B_parse_ok ort={df['B_parse_ok'].mean():.2f}  near_boundary={int(df['near_boundary'].sum())}"
      f"  sinir={len(BOUNDARIES)} desen={PAT}")
print(f"EXTRACT\t{sess['attack']}\t{sess['mode_tag']}\t{sess['profile']}\t{sess['repetition']}"
      f"\tW={WINDOW:g}\trows={len(df)}\ths_excl={hs_excluded['benign']}/{hs_excluded['attack']}", flush=True)
