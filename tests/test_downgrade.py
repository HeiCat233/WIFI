"""降级检测自检：状态机、单帧规则、RSN 解析、快速 Beacon 读取（不依赖数据集）。

运行：
    python -m unittest discover -s tests -v
"""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from scapy.layers.dot11 import Dot11, Dot11Beacon, Dot11Elt, RadioTap
from scapy.utils import wrpcap

from src.detect.downgrade import BssidShapeCheck, DowngradeStateMachine, single_frame_rule
from src.features.rsn import (
    AKM_PSK, AKM_SAE, BeaconInfo, bssid_populations, mixed_bssids, parse_beacon, parse_rsn,
)
from src.io.beacon_reader import iter_beacons

SSID = "Karim"
TRANS = "aa:00:00:00:00:01"
ROGUE = "aa:00:00:00:00:02"
TRANSITION = frozenset({AKM_SAE, AKM_PSK})
WPA2_ONLY = frozenset({AKM_PSK})


def _beacon(ts, bssid=ROGUE, ssid=SSID, akms=WPA2_ONLY, mfpc=True, mfpr=False, rssi=-45.0):
    return BeaconInfo(ts=ts, bssid=bssid, ssid=ssid, akms=akms, mfpc=mfpc, mfpr=mfpr, rssi=rssi)


def _transition(ts, rssi=-45.0, mfpr=True):
    return _beacon(ts, bssid=TRANS, akms=TRANSITION, mfpc=True, mfpr=mfpr, rssi=rssi)


def _akm(suite: int) -> bytes:
    return bytes.fromhex("000fac") + bytes([suite])


def _rsn_body(*akm_suites: int, caps: int = 0x00C0) -> bytes:
    """RSN IE 体：版本 + CCMP + 1 个成对套件 + AKM 列表 + RSN Capabilities。"""
    akms = b"".join(_akm(s) for s in akm_suites)
    return (
        b"\x01\x00"
        + _akm(4)
        + b"\x01\x00" + _akm(4)
        + len(akm_suites).to_bytes(2, "little") + akms
        + caps.to_bytes(2, "little")
    )


def _beacon_pkt(ssid: str, rsn: bytes, ts: float, cap: int = 0x1104):
    # scapy 按大端写 cap：给它 0x1104，线上字节是 11 04，按小端读就是 0x0411（ESS + privacy + short-slot）
    pkt = (RadioTap()
           / Dot11(type=0, subtype=8, addr1="ff:ff:ff:ff:ff:ff", addr2=TRANS, addr3=TRANS)
           / Dot11Beacon(cap=cap)
           / Dot11Elt(ID=0, info=ssid.encode())
           / Dot11Elt(ID=1, info=b"\x82\x84\x0b\x96")
           / Dot11Elt(ID=48, info=rsn))
    pkt.time = ts
    return pkt


class TestDowngradeStateMachine(unittest.TestCase):
    def test_alert_on_adjacent_pair(self):
        sm = DowngradeStateMachine()
        self.assertIsNone(sm.update(_transition(0.0)))
        a = sm.update(_beacon(0.1))
        self.assertIsNotNone(a)
        self.assertEqual((a.ssid, a.transition_bssid, a.wpa2_bssid), (SSID, TRANS, ROGUE))
        self.assertAlmostEqual(a.dt, 0.1)
        self.assertAlmostEqual(a.rssi_delta, 0.0)
        self.assertEqual(a.pmf_delta, 1)

    def test_no_alert_when_rssi_too_weak(self):
        sm = DowngradeStateMachine(rssi_margin_db=10.0)
        sm.update(_transition(0.0, rssi=-45.0))
        self.assertIsNone(sm.update(_beacon(0.1, rssi=-60.0)))   # 弱 15 dB，超过门限

    def test_no_alert_after_gap(self):
        sm = DowngradeStateMachine(delta_t_sec=120.0)
        sm.update(_transition(0.0))
        self.assertIsNone(sm.update(_beacon(200.0)))            # 过渡 AP 已离线 200 s

    def test_min_frames_filters_single_beacon(self):
        sm = DowngradeStateMachine(min_frames=2)
        sm.update(_transition(0.0))
        sm.update(_transition(0.05))
        self.assertIsNone(sm.update(_beacon(0.1)))              # WPA2-only 才观测到 1 帧
        self.assertIsNotNone(sm.update(_beacon(0.2)))           # 第 2 帧才参与配对

    def test_min_frames_applies_to_transition_ap_too(self):
        sm = DowngradeStateMachine(min_frames=2)
        sm.update(_transition(0.0))                             # 过渡 AP 也只有 1 帧
        self.assertIsNone(sm.update(_beacon(0.1)))
        self.assertIsNone(sm.update(_beacon(0.2)))
        a = sm.update(_transition(0.25))                        # 过渡 AP 第 2 帧到了才配对
        self.assertIsNotNone(a)

    def test_rssi_missing_skips_rssi_check(self):
        sm = DowngradeStateMachine()
        sm.update(_transition(0.0, rssi=None))
        a = sm.update(_beacon(0.1, rssi=None))
        self.assertIsNotNone(a)
        self.assertIsNone(a.rssi_delta)

    def test_rssi_window_averages_recent_frames(self):
        frames = ((0.1, -62.0), (0.2, -50.0), (0.3, -50.0), (0.4, -50.0))

        def first_alarm(window: int) -> float | None:
            sm = DowngradeStateMachine(rssi_window=window)
            sm.update(_transition(0.0, rssi=-45.0))
            sm.update(_transition(0.05, rssi=-45.0))
            for t, r in frames:
                alert = sm.update(_beacon(t, rssi=r))
                if alert is not None:
                    return alert.ts
            return None

        self.assertEqual(first_alarm(1), 0.2)      # 只看最后一帧：一帧越线就报警
        self.assertEqual(first_alarm(5), 0.3)      # 取最近 5 帧均值：要持续越线

    def test_pmf_delta_zero_when_same_mfpr(self):
        sm = DowngradeStateMachine()
        sm.update(_transition(0.0, mfpr=False))
        a = sm.update(_beacon(0.1, mfpr=False))
        self.assertIsNotNone(a)
        self.assertEqual(a.pmf_delta, 0)

    def test_alert_suppressed_within_delta_t(self):
        sm = DowngradeStateMachine(delta_t_sec=120.0)
        sm.update(_transition(0.0))
        self.assertIsNotNone(sm.update(_beacon(0.1)))
        sm.update(_transition(0.2))
        self.assertIsNone(sm.update(_beacon(0.3)))              # 同一对，距上次报警 0.2 s
        sm.update(_transition(200.2))
        self.assertIsNotNone(sm.update(_beacon(200.3)))         # 超过 Δt 后可以再次报警

    def test_other_ssid_not_paired(self):
        sm = DowngradeStateMachine()
        sm.update(_transition(0.0))
        self.assertIsNone(sm.update(_beacon(0.1, ssid="Other")))

    def test_empty_ssid_ignored(self):
        sm = DowngradeStateMachine()
        self.assertIsNone(sm.update(_beacon(0.0, ssid="")))
        self.assertEqual(sm.views, {})

    def test_expired_view_removed(self):
        sm = DowngradeStateMachine(delta_t_sec=120.0)
        sm.update(_transition(0.0))
        self.assertIn(TRANS, sm.views[SSID])
        sm.update(_beacon(200.0))
        self.assertNotIn(TRANS, sm.views[SSID])
        self.assertNotIn((SSID, TRANS), sm.obs)


class TestSingleFrameRule(unittest.TestCase):
    def test_rule(self):
        known = {SSID}
        self.assertTrue(single_frame_rule(_beacon(0.0), known))        # 已知 WPA3 SSID 下的 WPA2-only Beacon
        self.assertFalse(single_frame_rule(_transition(0.0), known))   # 过渡模式自身不算
        self.assertFalse(single_frame_rule(_beacon(0.0, ssid="Other"), known))


def _shaped(ts, bssid=TRANS, ssid=SSID, akms=TRANSITION, beacon_int=100, cap=0x1431,
            mfpc=True, mfpr=True, rssi=-43.0):
    return BeaconInfo(ts=ts, bssid=bssid, ssid=ssid, akms=akms, mfpc=mfpc, mfpr=mfpr, rssi=rssi,
                      beacon_int=beacon_int, cap_info=cap, frame_len=None)


def _clone(ts, rssi=-26.0, bssid=TRANS):
    # 真实抓包里疑似攻击 AP 的形态：同一个 BSSID，隐藏 SSID、没有 RSN、间隔 16 TU
    return _shaped(ts, bssid=bssid, ssid="", akms=frozenset(), beacon_int=16, cap=0x0411,
                   mfpc=False, mfpr=False, rssi=rssi)


class TestBssidShapeCheck(unittest.TestCase):
    def test_alert_when_second_shape_reaches_min_frames(self):
        chk = BssidShapeCheck(min_frames=5)
        for i in range(5):
            self.assertIsNone(chk.update(_shaped(1.0 * i)))           # 合法形态先凑够 5 帧
        for i in range(4):
            self.assertIsNone(chk.update(_clone(10.0 + 0.016 * i)))   # 另一种形态才 4 帧
        a = chk.update(_clone(10.0 + 0.016 * 4))                      # 第 5 帧到了
        self.assertIsNotNone(a)
        self.assertEqual(a.bssid, TRANS)
        self.assertEqual(a.frames, 5)
        self.assertEqual(a.other_frames, 5)
        self.assertEqual((a.shape[0], a.shape[1], a.shape[2]), ("", (), 16))
        self.assertEqual((a.other[0], a.other[1]), (SSID, tuple(sorted(TRANSITION))))
        self.assertAlmostEqual(a.rssi_delta, 17.0)
        row = a.row()
        self.assertEqual((row["shape"]["ssid_hidden"], row["shape"]["akms"]), (True, ["(none)"]))

    def test_alert_waits_until_both_shapes_have_enough_frames(self):
        # 抓包刚开始，合法 AP 才 1 帧时另一种形态就来了：要等合法形态也凑够才报
        chk = BssidShapeCheck(min_frames=5)
        self.assertIsNone(chk.update(_shaped(0.0)))
        for i in range(8):
            self.assertIsNone(chk.update(_clone(1.0 + 0.016 * i)))
        for i in range(1, 4):
            self.assertIsNone(chk.update(_shaped(10.0 * i)))
        a = chk.update(_shaped(40.0))
        self.assertIsNotNone(a)
        self.assertEqual(a.frames, 5)                                 # 这次是合法形态凑够
        self.assertEqual(a.other_frames, 8)
        self.assertEqual(a.shape[0], SSID)

    def test_few_odd_frames_do_not_alert(self):
        chk = BssidShapeCheck(min_frames=5)
        for i in range(20):
            chk.update(_shaped(1.0 * i))
        for i in range(4):
            self.assertIsNone(chk.update(_clone(30.0 + 0.016 * i)))
        self.assertIsNone(chk.update(_shaped(50.0)))
        self.assertEqual(chk.alerted, set())

    def test_one_alert_per_pair(self):
        chk = BssidShapeCheck(min_frames=2)
        chk.update(_shaped(0.0))
        chk.update(_shaped(0.1))
        chk.update(_clone(1.0))
        self.assertIsNotNone(chk.update(_clone(1.1)))
        for t in (1.2, 1.3, 1.4):
            self.assertIsNone(chk.update(_clone(t)))
        self.assertIsNone(chk.update(_shaped(2.0)))

    def test_min_frames_one_alerts_immediately(self):
        chk = BssidShapeCheck(min_frames=1)
        chk.update(_shaped(0.0))
        self.assertIsNotNone(chk.update(_clone(0.1)))

    def test_different_bssids_are_independent(self):
        chk = BssidShapeCheck(min_frames=2)
        chk.update(_shaped(0.0, bssid=TRANS))
        chk.update(_shaped(0.1, bssid=ROGUE))                         # 另一个 BSSID 同样形态：不算
        self.assertIsNone(chk.update(_clone(0.2, bssid=ROGUE)))
        self.assertIsNone(chk.update(_clone(0.3, bssid=ROGUE)))

    def test_shapes_differ_in_akm_only(self):
        # AP 被重新配置：SSID、间隔、PMF 都没变，只有 AKM 变了，也算形态不一致
        chk = BssidShapeCheck(min_frames=2)
        chk.update(_shaped(0.0))
        chk.update(_shaped(0.1))
        self.assertIsNone(chk.update(_shaped(0.2, akms=frozenset({AKM_SAE}))))
        a = chk.update(_shaped(0.3, akms=frozenset({AKM_SAE})))
        self.assertIsNotNone(a)
        self.assertEqual(a.rssi_delta, 0.0)

    def test_rssi_missing_gives_none(self):
        chk = BssidShapeCheck(min_frames=1)
        chk.update(_shaped(0.0, rssi=None))
        self.assertIsNone(chk.update(_clone(0.1, rssi=None)).rssi_delta)


class TestRsnParsing(unittest.TestCase):
    def test_parse_wpa2_only_akm(self):
        akms, mfpc, mfpr = parse_rsn(_rsn_body(2, caps=0x0080))
        self.assertEqual(akms, WPA2_ONLY)
        self.assertTrue(mfpc)
        self.assertFalse(mfpr)

    def test_parse_rsn_too_short(self):
        self.assertIsNone(parse_rsn(b"\x01\x00\x00\x0f\xac\x04"))

    def test_parse_beacon_from_packet(self):
        b = parse_beacon(_beacon_pkt("Net", _rsn_body(2, 8), 1000.5))
        self.assertIsNotNone(b)
        self.assertEqual((b.bssid, b.ssid), (TRANS, "Net"))
        self.assertEqual(b.akms, TRANSITION)
        self.assertTrue(b.mfpc and b.mfpr)
        self.assertAlmostEqual(b.ts, 1000.5)
        self.assertEqual(b.beacon_int, 100)
        self.assertEqual(b.cap_info, 0x0411)          # 按小端读原始字节，不是 scapy 的大端值
        self.assertTrue(b.frame_len and b.frame_len > 0)

    def test_bssid_populations_and_mixed(self):
        legit = _beacon(0.0, bssid=TRANS, akms=TRANSITION, rssi=-43.0)
        legit.beacon_int, legit.cap_info = 100, 0x1431
        rogue = []
        for t in (0.1, 0.2):
            b = _beacon(t, bssid=TRANS, ssid="", akms=frozenset(), rssi=-26.0)
            b.beacon_int, b.cap_info = 16, 0x0411
            rogue.append(b)
        pops = bssid_populations([legit] + rogue)
        self.assertEqual([r["frames"] for r in pops[TRANS]], [2, 1])   # 按帧数降序
        self.assertEqual((pops[TRANS][0]["beacon_int"], pops[TRANS][0]["ssid_hidden"]), (16, True))
        self.assertEqual((pops[TRANS][0]["ssid"], pops[TRANS][0]["akms"]), ("", ["(none)"]))
        self.assertEqual(pops[TRANS][1]["pmf_required"], False)        # 测试帧的 mfpr 默认值
        self.assertEqual(mixed_bssids(pops, min_frames=1), [TRANS])
        self.assertEqual(mixed_bssids(pops), [])                       # 每种形态不足 5 帧，不报


class TestBeaconReader(unittest.TestCase):
    def test_fast_reader_matches_scapy_path(self):
        beacons = [_beacon_pkt("Net", _rsn_body(2, 8), 1000.0),
                   _beacon_pkt("Net", _rsn_body(8), 1010.24)]
        data = RadioTap() / Dot11(type=2, subtype=0, addr1="ff:ff:ff:ff:ff:ff",
                                  addr2=ROGUE, addr3=TRANS) / b"\xaa\xaa\x03\x00\x00\x00\x08\x00"
        data.time = 1005.0
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "t.pcap"
            wrpcap(str(path), [beacons[0], data, beacons[1]])
            got = list(iter_beacons(path))
            self.assertEqual([n for n, _ in got], [1, 3])          # 帧号与 tshark 一致
            self.assertEqual([sorted(b.akms) for _, b in got],
                             [[AKM_PSK, AKM_SAE], [AKM_SAE]])
            self.assertAlmostEqual(got[1][1].ts, 1010.24)

    def test_fast_reader_pcapng_falls_back(self):
        try:
            from scapy.utils import wrpcapng
        except ImportError:
            self.skipTest("wrpcapng not available")
        pkt = _beacon_pkt("Net", _rsn_body(2), 1000.0)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "t.pcapng"
            wrpcapng(str(path), [pkt])
            got = list(iter_beacons(path))
            self.assertEqual([(n, b.ssid) for n, b in got], [(1, "Net")])


if __name__ == "__main__":
    unittest.main()
