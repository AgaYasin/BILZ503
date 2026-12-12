import os, json, statistics as st
from collections import defaultdict
import pandas as pd
from scapy.all import PcapReader, Ether, IP, UDP
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import f1_score, classification_report, confusion_matrix

DATA = "/data"
SESSION = os.environ.get("SESSION_ID", "nosec_p1_r1")
PCAP = f"{DATA}/pcap_{SESSION}.pcap"
LABELS = f"{DATA}/labels_{SESSION}.json"
WINDOW = float(os.environ.get("WINDOW", "1.0"))
COAP_PORT = 5683
mode, profile, rep = SESSION.split("_")

# --- Etiket kaynağı: saldırganın MAC adresi ---
with open(LABELS) as f:
    attacker_macs = {r["attacker_mac"].lower() for r in json.load(f)}

# --- pcap -> (akış, zaman penceresi) kovaları ---
buckets = defaultdict(lambda: {"ts": [], "size": [], "fwd": [], "attack": False})
t0, n = None, 0
with PcapReader(PCAP) as reader:
    for pkt in reader:
        if not (pkt.haslayer(Ether) and pkt.haslayer(IP) and pkt.haslayer(UDP)):
            continue
        ts = float(pkt.time)
        t0 = ts if t0 is None else t0
        eth, ip, udp = pkt[Ether], pkt[IP], pkt[UDP]
        # IP/port yalnızca akışı gruplamak için; öznitelik DEĞİL
        flow = tuple(sorted([(ip.src, udp.sport), (ip.dst, udp.dport)]))
        bk = buckets[(flow, int((ts - t0) // WINDOW))]
        bk["ts"].append(ts)
        bk["size"].append(len(pkt))
        bk["fwd"].append(udp.dport == COAP_PORT)   # istemci -> sunucu
        if eth.src.lower() in attacker_macs or eth.dst.lower() in attacker_macs:
            bk["attack"] = True
        n += 1
print(f"{n} paket okundu, {len(buckets)} pencere olustu", flush=True)


def a_features(bk):
    # A kümesi: jenerik akış öznitelikleri. IP, port, mutlak zaman, TTL YOK.
    ts, sizes, fwd = sorted(bk["ts"]), bk["size"], bk["fwd"]
    iats = [j - i for i, j in zip(ts, ts[1:])] or [0.0]
    nf = sum(fwd); nb = len(fwd) - nf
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
for (flow, win), bk in buckets.items():
    r = {"session_id": SESSION, "mode": mode, "profile": profile,
         "repetition": rep, "granularity": f"window_{WINDOW}s"}
    r.update(a_features(bk))
    r["label"] = "attack" if bk["attack"] else "benign"
    rows.append(r)

df = pd.DataFrame(rows)
out = f"{DATA}/features_{SESSION}.csv"
df.to_csv(out, index=False)
print(f"CSV yazildi: {out}")
print(df["label"].value_counts().to_string(), flush=True)

# --- Tek model, tek sayı: yalnızca hattın çalıştığını gösterir ---
X = df[[c for c in df.columns if c.startswith("A_")]]
y = df["label"]
if y.nunique() < 2:
    raise SystemExit("UYARI: tek sinif var; etiketlemeyi kontrol edin")
Xtr, Xte, ytr, yte = train_test_split(X, y, test_size=0.3, stratify=y, random_state=42)
clf = RandomForestClassifier(n_estimators=200, random_state=42).fit(Xtr, ytr)
pred = clf.predict(Xte)
print("\nMacro-F1:", round(f1_score(yte, pred, average="macro"), 4))
print("Karmasiklik matrisi [benign, attack]:")
print(confusion_matrix(yte, pred, labels=["benign", "attack"]))
print(classification_report(yte, pred))