"""confirm.py sınamaları (iter 14.3): sentetik skorlar, gerçek veri yok.

  docker compose --profile analysis run --rm --entrypoint python confirm test_confirm.py
"""
import json
import os
import statistics
import tempfile
import unittest

import confirm as c
import evalcore as core
import numpy as np
import pandas as pd

N, O, D = core.MODES
BASE = {"fuzzing": (.97, .50, .50), "observe": (.97, .97, .50), "amplification": (.99, .99, .99)}


def synth(target, rng, reps=30, n=54):
    """Beklenen AUROC'u target olan pencere skorları -> gerçek metrik koduyla oturum AUROC'ları."""
    shift = 2 ** .5 * statistics.NormalDist().inv_cdf(target)
    pred = pd.concat([pd.DataFrame({"session_id": f"r{r}", "y": np.repeat([0, 1], n),
                                    "score": rng.normal(size=2 * n) + shift * np.repeat([0, 1], n)})
                      for r in range(101, 101 + reps)], ignore_index=True)
    return core.session_table(pred)["auroc"]


def verdicts(drop=(), **over):
    """Bütün hipotezler sağlanan temel düzen; over ile tek hücrenin hedef AUROC'u değişir."""
    rng = np.random.default_rng(1)
    auc = {}
    for k in c.NEED:
        a, m, p, g, proto = k
        if a == "reject":
            t = .95 if p == "p2" else .55
        elif a == "sham":
            t = .5
        else:
            t = BASE[a][core.MODES.index(m)]
        if proto == "saf":
            t = .9
        short = {N: "n", O: "o", D: "d"}[m]
        t = over.get(f"{a}_{short}" + ("_saf" if proto == "saf" else "") + ("_p3" if p == "p3" else ""), t)
        auc[k] = synth(t, rng)
    for k in drop:
        auc.pop(k)
    return c.decide(auc, boot=2000)[0]


class SyntheticScores(unittest.TestCase):
    def check(self, h, want, **over):
        self.assertEqual(verdicts(**over)[h], want, (h, over))

    def test_all_supported(self):
        self.assertEqual(set(verdicts().values()), {c.S_})

    def test_h1a(self):
        self.check("H1a", c.U_, fuzzing_n=.50)                    # düşüş yok
        self.check("H1a", c.U_, fuzzing_o=.65)                    # OSCORE > DTLS, ±0,05 dışında
        self.check("H1a", c.U_, fuzzing_d=.65)                    # öbür yönde
        self.check("H1a", c.U_, fuzzing_n=.50, fuzzing_o=.95)     # tersi: yine çürütme tanımlı değil

    def test_h1b(self):
        self.check("H1b", c.U_, observe_d=.97)
        self.check("H1b", c.U_, observe_o=.80)                    # NoSec-OSCORE üst sınırı 0,05'i aşar
        self.check("H1b", c.S_, observe_n=.80)                    # OSCORE daha yüksek: üst sınır kuralı sağlanır

    def test_h2(self):
        for k in "nod":
            self.check("H2", c.U_, **{f"amplification_{k}": .85})
        self.check("H2", c.U_, amplification_n=.5, amplification_o=.5, amplification_d=.5)

    def test_h3(self):
        self.check("H3", c.R_, fuzzing_o=.65)
        self.check("H3", c.R_, fuzzing_d=.65)
        self.check("H3", c.U_, fuzzing_o=.55)                     # GA 0,55'i içerir
        self.check("H3", c.S_, fuzzing_n=.50)                     # NoSec kurala girmez

    def test_h4(self):
        self.check("H4", c.U_, fuzzing_o_saf=.50)
        self.check("H4", c.U_, fuzzing_d_saf=.30)                 # saf daha düşük: çürütme tanımlı değil

    def test_h5(self):
        self.check("H5", c.U_, reject_o=.55, reject_o_p3=.50)     # p2 yeterince yüksek değil
        self.check("H5", c.U_, reject_d_p3=.95)                   # dolgu düşürmüyor
        self.check("H5", c.U_, reject_o=.3, reject_d=.3)

    def test_missing_cell(self):
        f = lambda m: ("fuzzing", m, "p2", "A+M+B", "denetimli")
        self.assertEqual(verdicts(drop=[f(O)])["H3"], c.U_)
        self.assertEqual(verdicts(drop=[f(O)])["H1a"], c.U_)
        self.assertEqual(verdicts(drop=[f(O)], fuzzing_d=.65)["H3"], c.R_)   # birinde alt > 0,55 yeter


class Boundaries(unittest.TestCase):
    """Sınır değerleri: kural metnindeki eşitlikler."""
    q = staticmethod(lambda lo, hi, lo90=None, hi90=None: dict(lo95=lo, hi95=hi, lo90=lo90, hi90=hi90))

    def test_h3(self):
        q = self.q
        self.assertEqual(c.rule_h3({"OSCORE": q(.45, .55), "DTLS": q(.45, .55)}), c.S_)        # <= 0,55
        self.assertEqual(c.rule_h3({"OSCORE": q(.45, .5501), "DTLS": q(.45, .55)}), c.U_)
        self.assertEqual(c.rule_h3({"OSCORE": q(.55, .60), "DTLS": q(.45, .55)}), c.U_)        # alt > 0,55 değil
        self.assertEqual(c.rule_h3({"OSCORE": q(.5501, .60), "DTLS": q(.45, .55)}), c.R_)

    def test_others(self):
        q = self.q
        eq = q(-.06, .06, -.049, .049)                                                        # %90 içerde, %95 dışarda
        self.assertEqual(c.rule_h1a({"NoSec-OSCORE": q(.001, 1), "OSCORE-DTLS": eq}), c.S_)
        self.assertEqual(c.rule_h1a({"NoSec-OSCORE": q(0, 1), "OSCORE-DTLS": eq}), c.U_)
        self.assertEqual(c.rule_h1a({"NoSec-OSCORE": q(.1, 1), "OSCORE-DTLS": q(0, 0, -.051, .01)}), c.U_)
        self.assertEqual(c.rule_h1b({"OSCORE-DTLS": q(.1, 1), "NoSec-OSCORE": q(-1, .05)}), c.U_)   # < 0,05
        self.assertEqual(c.rule_h2({m: q(.90, 1) for m in ("NoSec", "OSCORE", "DTLS")}), c.U_)     # > 0,90
        self.assertEqual(c.rule_h4({f"{m} saf-denetimli": q(0, 1) for m in ("OSCORE", "DTLS")}), c.U_)


class Bootstrap(unittest.TestCase):
    def test_paired_by_rep(self):
        """Fark REP'e göre eşlenir: sıra karışık ve bir REP eksik olsa da sabit fark aynen çıkar."""
        a = pd.Series(np.linspace(.5, .9, 30), index=[f"r{i}" for i in range(101, 131)])
        b = (a - .1).sample(frac=1, random_state=0).drop("r105")
        auc = {("fuzzing", N, "p2", "A+M+B", "denetimli"): a, ("fuzzing", O, "p2", "A+M+B", "denetimli"): b}
        x = c.quantities(auc, boot=200)["H1a"][0]["NoSec-OSCORE"]
        self.assertEqual(x["n"], 29)
        for k in ("ort", "lo95", "hi95"):
            self.assertAlmostEqual(x[k], .1)


class Selection(unittest.TestCase):
    def test_only_listed_done_frozen(self):
        with tempfile.TemporaryDirectory() as t:
            lst = os.path.join(t, "l.txt")
            with open(lst, "w") as f:
                f.write("# x\n" + "".join(f"sham nosec - p2 r{r} aiocoap\n" for r in (101, 102, 103, 104))
                        + "fuzzing dtls on p2 r101 libcoap\n")
            for r, done, commit in ((101, 1, "a" * 12), (102, 0, "a" * 12), (103, 1, "b" * 12), (1, 1, "a" * 12)):
                sid = f"sham_nosec_p2_r{r}"
                with open(os.path.join(t, f"session_{sid}.json"), "w") as f:
                    json.dump(dict(session_id=sid, git_commit=commit), f)
                if done:
                    open(os.path.join(t, f"done_{sid}.ok"), "w").close()
            os.makedirs(os.path.join(t, "failed", "sham_nosec_p2_r104", "try3"))
            s = c.select(core.read_list(lst), t, "a" * 40).set_index("sid")["durum"].to_dict()
        self.assertEqual(s, {"sham_nosec_p2_r101": "tamam", "sham_nosec_p2_r102": "done yok",
                             "sham_nosec_p2_r103": "commit farkli", "sham_nosec_p2_r104": "vazgecilmis",
                             "fuzzing_dtls-cookie-on_libcoap_p2_r101": "done yok"})


if __name__ == "__main__":
    unittest.main(verbosity=2)
