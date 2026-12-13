"""Öznitelik çıkarma + tek model (yalnızca hattın çalıştığını gösterir).

Oturum metadata'sı session.sh'ın türettiği ortam değişkenlerinden ve yakalama
konteynerinin yazdığı session_<id>.json'dan gelir; SESSION_ID parçalanmaz.

Etiketleme zaman pencerelidir (contracts/decisions.md, tehdit modeli):
  pencere "attack"  <=> A2 kaynağının saldırı aralığına düşen trafiğini içerir
  aksi halde        "benign"  (A2'nin benign fazı dahil)
MAC yalnızca paketi kaynağa eşlemek için kullanılır; özniteliğe girmez.
"""
import json
import os
import statistics as st
import sys
from collections import defaultdict

import pandas as pd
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
assert int(sess["server_port"]) == int(env("SERVER_PORT"))
for r in labels:
    assert r["session_id"] == SESSION_ID, "etiket baska oturuma ait"
    assert r["session_start_ts"] == sess["start_ts"], "etiket bu koşunun zaman çizelgesine ait değil"

SERVER_PORT = int(sess["server_port"])   # YALNIZCA yön/rol ayrımı; öznitelik değil
WINDOW = float(sess["window_s"])
T0, T1 = float(sess["start_ts"]), float(sess["end_ts"])
N_GRID = int(round((T1 - T0) / WINDOW))

# Kaynak eşleme: MAC -> saldırı aralıkları
attack_intervals = defaultdict(list)
for r in labels:
    attack_intervals[r["attacker_mac"].lower()].append((float(r["start_ts"]), float(r["end_ts"])))

# --- pcap -> (akış, pencere) kovaları ------------------------------------------
buckets = defaultdict(lambda: {"ts": [], "size": [], "fwd": [], "attack": False, "source": "benign"})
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


rows = []
for (_client, win), bk in sorted(buckets.items(), key=lambda kv: kv[0][1]):
    r = {"session_id": SESSION_ID, "mode": sess["mode_tag"], "profile": sess["profile"],
         "repetition": sess["repetition"], "granularity": f"window_{WINDOW}s",
         "window_index": win, "source": bk["source"]}
    r.update(a_features(bk["ts"], bk["size"], bk["fwd"]))
    r["label"] = "attack" if bk["attack"] else "benign"
    rows.append(r)
df = pd.DataFrame(rows)

# --- Öznitelik izin listesi: IP/port/zaman/TTL sızıntısı yok ---------------------
FORBIDDEN_TOKENS = {"ip", "port", "mac", "ttl", "ts", "time", "timestamp", "epoch",
                    "src", "dst", "addr", "flow", "window", "index", "source"}
feature_cols = [c for c in df.columns if c.startswith("A_")]
assert feature_cols == A_FEATURES, f"beklenmeyen A_ sütunları: {feature_cols}"
leaky = [c for c in feature_cols if FORBIDDEN_TOKENS & set(c.lower().split("_")[1:])]
assert not leaky, f"yasak öznitelik: {leaky}"

df.to_csv(env("FEATURES_FILE"), index=False)
print(f"CSV yazildi: {env('FEATURES_FILE')}")
print(pd.crosstab(df["source"], df["label"]).to_string(), flush=True)

# --- Tek model, tek sayı: TEK OTURUM, BULGU DEĞİL --------------------------------
X, y = df[A_FEATURES], df["label"]
if y.nunique() < 2:
    raise SystemExit("UYARI: tek sinif var; etiketlemeyi kontrol edin")
Xtr, Xte, ytr, yte = train_test_split(X, y, test_size=0.3, stratify=y, random_state=42)
clf = RandomForestClassifier(n_estimators=200, random_state=42).fit(Xtr, ytr)
pred = clf.predict(Xte)
print("\nMacro-F1:", round(f1_score(yte, pred, average="macro"), 4), "(tek oturum, bulgu degil)")
print("Karmasiklik matrisi [benign, attack]:")
print(confusion_matrix(yte, pred, labels=["benign", "attack"]))
print(classification_report(yte, pred))
