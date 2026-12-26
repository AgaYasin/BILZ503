"""Doğrulayıcı koşunun 720 satırlık listesi (iter 13.4; charter matrisi).

    python testbed/lists/make_confirmatory.py   ->  testbed/lists/confirmatory.txt

Sıra tohumlu ve karıştırılmış: art arda iki oturum ne aynı kipte ne aynı sınıfta. Seçim ağırlığı kalan
oturum sayısı, böylece her hücre koşuya yayılır (makinenin zamanla değişmesi hücreyle örtüşmesin).
"""
import collections
import hashlib
import pathlib
import random

SEED = "CONFIRMATORY-v1"
MODES = ("nosec", "oscore", "dtls")
CELLS = (  # sınıf, profil, yığın, tekrar sayısı
    ("amplification", "p2", "aiocoap", 30), ("fuzzing", "p2", "aiocoap", 30),
    ("reject", "p2", "aiocoap", 30), ("observe", "p2", "aiocoap", 30),        # ana: 360
    ("reject", "p3", "aiocoap", 30),                                          # dolgu: 90
    ("reject", "p1", "aiocoap", 10), ("observe", "p1", "aiocoap", 10),        # sabit yanıt: 60
    ("fuzzing", "p2", "libcoap", 30), ("reject", "p2", "libcoap", 30),        # çapraz yığın: 180
    ("sham", "p2", "aiocoap", 10),                                            # sham: 30
)


def build(rng):
    pool = collections.defaultdict(list)                  # (sınıf, kip) -> oturumlar
    for a, p, st, n in CELLS:
        for m in MODES:
            pool[a, m] += [(a, m, p, r, st) for r in range(1, n + 1)]
    for v in pool.values():
        rng.shuffle(v)
    out = []
    while any(pool.values()):
        ok = [k for k, v in pool.items() if v and (not out or (k[0] != out[-1][0] and k[1] != out[-1][1]))]
        if not ok:
            break                                         # sonda kalanlar aşağıda araya yerleşir
        out.append(pool[rng.choices(ok, [len(pool[k]) for k in ok])[0]].pop())
    rest = [x for v in pool.values() for x in v]
    rng.shuffle(rest)
    fits = lambda x, y: x[0] != y[0] and x[1] != y[1]
    for x in rest:                                        # kuralı bozmayan rastgele bir araya
        slots = [i for i in range(1, len(out)) if fits(out[i - 1], x) and fits(x, out[i])]
        out.insert(rng.choice(slots), x)
    return out, len(rest)


rng = random.Random(int(hashlib.sha256(SEED.encode()).hexdigest()[:16], 16))
rows, n_rest = build(rng)
assert len(rows) == 720 == len(set(rows))
assert all(x[0] != y[0] and x[1] != y[1] for x, y in zip(rows, rows[1:]))
path = pathlib.Path(__file__).with_name("confirmatory.txt")
with open(path, "w", newline="\n", encoding="ascii") as f:
    f.write(f"# dogrulayici kosu, 720 oturum; make_confirmatory.py uretir, elle degistirme. tohum={SEED}\n")
    f.write("# ATTACK MODE COOKIE PROFILE REP STACK\n")
    for a, m, p, r, st in rows:
        f.write(f"{a} {m} {'on' if m == 'dtls' else '-'} {p} r{r} {st}\n")
print(f"{path}: 720 satir, sona kalip araya yerlesen={n_rest}")
for q in range(4):
    c = collections.Counter((x[0], x[1]) for x in rows[q * 180:(q + 1) * 180])
    print(f"ceyrek {q + 1}:", " ".join(f"{k[0][:6]}/{k[1]}={v}" for k, v in sorted(c.items())))
