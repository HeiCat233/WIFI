"""核心模块自检（不依赖数据集）。

运行：
    python -m unittest discover -s tests -v
"""
from __future__ import annotations

import unittest

from scapy.layers.dot11 import Dot11, Dot11Auth, Dot11Elt
from scapy.packet import Raw

from src.detect.cusum import CusumDetector, fit_normal_params
from src.eval.metrics import (
    Confusion, confusion, f1, mcc, precision, tpr, fpr, tpr_at_fpr,
)
from src.eval.stats import mcnemar
from src.features.rsn import AKM_PSK, AKM_SAE, parse_rsn
from src.features.sae import parse_sae


class TestMetrics(unittest.TestCase):
    def test_confusion_and_derived(self):
        c = confusion([1, 1, 0, 0, 1, 0], [1, 0, 1, 0, 1, 0])
        self.assertEqual((c.tp, c.fp, c.tn, c.fn), (2, 1, 2, 1))
        self.assertAlmostEqual(tpr(c), 2 / 3)
        self.assertAlmostEqual(fpr(c), 1 / 3)
        self.assertAlmostEqual(precision(c), 2 / 3)
        self.assertAlmostEqual(f1(c), 2 / 3)
        self.assertTrue(-1.0 <= mcc(c) <= 1.0)

    def test_tpr_at_fpr(self):
        y = [1, 1, 1, 0, 0, 0]
        s = [0.9, 0.4, 0.3, 0.8, 0.2, 0.1]
        # 降序：0.9(1) 0.8(0) 0.4(1) 0.3(1) 0.2(0) 0.1(0)
        # FPR<=0 时只能取 0.9，命中 1 个正例
        self.assertAlmostEqual(tpr_at_fpr(y, s, 0.0), 1 / 3)
        # FPR<=1/3 时可以纳入 0.8 这个负例，并继续取到 0.3 的正例，命中 3 个正例
        self.assertAlmostEqual(tpr_at_fpr(y, s, 1 / 3), 1.0)

    def test_mcnemar(self):
        y = [1, 1, 0, 0, 1, 0, 1, 0]
        a = [1, 1, 0, 0, 1, 0, 1, 0]   # 全对
        b = [0, 0, 0, 0, 0, 0, 0, 0]   # 全 0
        r = mcnemar(y, a, b)
        self.assertEqual(r["a_right_b_wrong"], 4)
        self.assertLess(r["p_value"], 0.2)


class TestCusum(unittest.TestCase):
    def test_detects_shift(self):
        normal = [0.0, 0.1, -0.1, 0.05, -0.05] * 20
        mu, sd = fit_normal_params(normal)
        det = CusumDetector(mu, sd, k=0.5, h=5.0, alpha=0.2)
        det.warmup(normal)
        alerts = 0
        for v in normal:
            _, hit = det.update(v)
            alerts += int(hit)
        self.assertEqual(alerts, 0, "正常序列不应报警")

        det.reset()
        fired = False
        for v in [10.0] * 20:
            _, hit = det.update(v)
            if hit:
                fired = True
                break
        self.assertTrue(fired, "10σ 突变应触发报警")


class TestRsn(unittest.TestCase):
    def test_parse_transition_akm(self):
        def akm(suite: int) -> bytes:
            return bytes.fromhex("000fac") + bytes([suite])

        body = (
            b"\x01\x00"                    # version
            + akm(4)                        # group cipher CCMP
            + b"\x01\x00" + akm(4)          # pairwise count + CCMP
            + b"\x02\x00" + akm(2) + akm(8) # AKM count + PSK + SAE
            + b"\xc0\x00"                   # caps: MFPR|MFPC
        )
        akms, mfpc, mfpr = parse_rsn(body)
        self.assertIn(AKM_PSK, akms)
        self.assertIn(AKM_SAE, akms)
        self.assertTrue(mfpc)
        self.assertTrue(mfpr)


class TestSae(unittest.TestCase):
    def _pkt(self, seq: int, body: bytes):
        return (
            Dot11(type=0, subtype=11, addr1="aa:bb:cc:dd:ee:ff",
                  addr2="11:22:33:44:55:66", addr3="aa:bb:cc:dd:ee:ff")
            / Dot11Auth(algo=3, seqnum=seq, status=0)
            / Raw(body)
        )

    def test_commit(self):
        body = (19).to_bytes(2, "little") + b"\x01" * 32 + b"\x02" * 64
        f = parse_sae(self._pkt(1, body))
        self.assertIsNotNone(f)
        self.assertEqual(f.kind, "commit")
        self.assertEqual(f.group, 19)
        self.assertEqual(f.scalar_len, 32)
        self.assertEqual(f.element_len, 64)

    def test_confirm(self):
        body = (7).to_bytes(2, "little") + b"\x03" * 32
        f = parse_sae(self._pkt(2, body))
        self.assertIsNotNone(f)
        self.assertEqual(f.kind, "confirm")
        self.assertEqual(f.send_confirm, 7)


if __name__ == "__main__":
    unittest.main()
