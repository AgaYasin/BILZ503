"""Doğrulayıcı listenin pilotla çakışma denetimi (iter 14.1d, kural 5). Koşu BAŞLAMADAN çalıştırılır.

    python testbed/lists/check_confirmatory.py

Listedeki hiçbir oturumun data/ altında (arşivler dahil) dosyası ya da done işareti yok; hiçbir pilot
listesiyle ortak oturum yok; hiçbir istek tohumu ya da blok deseni anahtarı (ATTACK|PROFILE|REP) ortak değil.
"""
import pathlib
import re
import sys

HERE = pathlib.Path(__file__).parent


def read(path):
    out = {}
    for ln in path.read_text(encoding="utf-8").splitlines():
        f = ln.split("#")[0].split()
        if f:
            a, m, c, p, r = f[:5]
            st = f[5] if len(f) > 5 else "aiocoap"
            tag = (f"dtls-cookie-{c}" if m == "dtls" else m) + ("_libcoap" if st == "libcoap" else "")
            out[f"{a}_{tag}_{p}_{r}"] = f"{a}|{p}|{r}"
    return out


conf = read(HERE / "confirmatory.txt")
print(f"liste: {len(conf)} oturum, {len(set(conf.values()))} tohum anahtari")
bad = 0
for f in sorted(HERE.glob("*.txt")):
    if f.name != "confirmatory.txt":
        o = read(f)
        s, k = set(conf) & set(o), set(conf.values()) & set(o.values())
        bad += len(s) + len(k)
        print(f"  {f.name:26s} oturum={len(o):3d}  ortak ad={len(s)}  ortak tohum={len(k)}")
rx = re.compile("(" + "|".join(sorted(map(re.escape, conf), key=len, reverse=True)) + r")(?!\d)")
files = [p for p in (HERE.parent / "data").rglob("*") if p.is_file()]
hits = [p for p in files if rx.search(p.name)]
hits += [p for p in (HERE.parent / "data").rglob("*") if p.is_dir() and p.name in conf]
bad += len(hits)
print(f"data/: {len(files)} dosya tarandi (arsivler dahil), listedeki oturuma ait {len(hits)}")
for p in hits[:10]:
    print("   ", p)
print("DENETIM", "KALDI" if bad else "GECTI")
sys.exit(bool(bad))
