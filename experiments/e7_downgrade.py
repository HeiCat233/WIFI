"""E7 过渡模式降级检测：单帧 RSN 规则 vs Beacon 序列状态机。

数据来源说明：
官方 WPA3_Trans_Downgrade 会话只有正常流量（Readme 明确说明攻击未成功），
ForcedWPA2 的 Beacon 也没有 WPA2-only 序列，因此本实验用“真实 Beacon 模板 +
注入 WPA2-only Beacon”的半合成序列，报告中必须声明。

场景（同一 SSID 下）：
  attack_strong  过渡 BSSID(-45 dBm) 在线，WPA2-only BSSID 以 -45 dBm 出现
  attack_mid     同上，WPA2-only 弱 7 dB（-52 dBm）
  benign_far     合法 WPA2-only 邻区/访客 AP，弱 33 dB（-78 dBm）
  benign_gap     过渡 BSSID 早已离线（>Δt），之后才出现 WPA2-only AP
  benign_spike   单帧 WPA2-only 噪声/伪造，仅 1 个 Beacon

输出：results/E7/metrics.json
"""
from __future__ import annotations

import argparse
import random
from pathlib import Path

from src.detect.downgrade import DowngradeStateMachine, single_frame_rule
from src.features.rsn import AKM_PSK, AKM_SAE, BeaconInfo

from . import common as C


SSID = "Karim"
TRANSITION = frozenset({AKM_SAE, AKM_PSK})
WPA2_ONLY = frozenset({AKM_PSK})
TRANS_BSSID = "aa:00:00:00:00:01"
ROGUE_BSSID = "aa:00:00:00:00:02"

KINDS = ("attack_strong", "attack_mid", "benign_far", "benign_gap", "benign_spike")
ATTACK_KINDS = {"attack_strong", "attack_mid"}


def make_trial(kind: str, seed: int) -> tuple[list[BeaconInfo], float]:
    rng = random.Random(seed)
    out: list[BeaconInfo] = []
    if kind == "benign_gap":
        trans_stop, t_end = 5.0, 170.0
    else:
        trans_stop, t_end = 60.0, 60.0

    t = 0.0
    while t < trans_stop:
        out.append(BeaconInfo(t, TRANS_BSSID, SSID, TRANSITION, True, True, -45.0))
        t += 0.1

    if kind == "benign_gap":
        rogue_t, rssi, n = 150.0, -45.0, 10
    else:
        rogue_t = 30.0 + rng.uniform(-2.0, 2.0)
        rssi = {
            "attack_strong": -45.0,
            "attack_mid": -52.0,
            "benign_far": -78.0,
            "benign_spike": -45.0,
        }[kind]
        n = 1 if kind == "benign_spike" else 10
    for i in range(n):
        out.append(BeaconInfo(rogue_t + i * 0.1, ROGUE_BSSID, SSID, WPA2_ONLY, True, False, rssi))
    out.sort(key=lambda b: b.ts)
    return out, rogue_t


def run_single(beacons: list[BeaconInfo], known: set[str]) -> float | None:
    for b in beacons:
        if single_frame_rule(b, known):
            return b.ts
    return None


def run_sm(beacons: list[BeaconInfo], **kw) -> float | None:
    sm = DowngradeStateMachine(**kw)
    for b in beacons:
        alert = sm.update(b)
        if alert is not None:
            return alert.ts
    return None


def evaluate(kind: str, detector: str, n: int, **kw) -> dict:
    alarms, lat = 0, []
    for s in range(n):
        beacons, rogue_t = make_trial(kind, seed=5000 + s)
        if detector == "single":
            hit = run_single(beacons, {SSID})
        else:
            hit = run_sm(beacons, **kw)
        if hit is not None:
            alarms += 1
            lat.append(hit - rogue_t)
    return {
        "kind": kind,
        "trials": n,
        "alarms": alarms,
        "rate": alarms / n,
        "wilson95": C.wilson_ci(alarms, n),
        "latency_mean_sec": sum(lat) / len(lat) if lat else None,
        "latency_max_sec": max(lat) if lat else None,
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="results/E7")
    ap.add_argument("--trials", type=int, default=200)
    args = ap.parse_args()

    detectors = {
        "single_frame": ("single", {}),
        "sm_min1": ("sm", dict(delta_t_sec=120.0, rssi_margin_db=10.0, min_frames=1)),
        "sm_min2": ("sm", dict(delta_t_sec=120.0, rssi_margin_db=10.0, min_frames=2)),
    }
    main_table = {}
    for name, (kind_det, kw) in detectors.items():
        main_table[name] = {
            k: evaluate(k, kind_det, args.trials, **kw) for k in KINDS
        }

    # Δt 敏感性（benign_gap 的误报 vs attack_strong 的检出）
    dt_sens = {}
    for dt in (30.0, 60.0, 120.0, 300.0):
        dt_sens[f"{dt:g}"] = {
            "attack_strong": evaluate(
                "attack_strong", "sm", args.trials // 2,
                delta_t_sec=dt, rssi_margin_db=10.0, min_frames=2,
            )["rate"],
            "benign_gap": evaluate(
                "benign_gap", "sm", args.trials // 2,
                delta_t_sec=dt, rssi_margin_db=10.0, min_frames=2,
            )["rate"],
        }

    # RSSI margin 敏感性（benign_far 的误报 vs attack_mid 的检出）
    margin_sens = {}
    for m in (0.0, 5.0, 10.0, 15.0):
        margin_sens[f"{m:g}"] = {
            "attack_mid": evaluate(
                "attack_mid", "sm", args.trials // 2,
                delta_t_sec=120.0, rssi_margin_db=m, min_frames=2,
            )["rate"],
            "benign_far": evaluate(
                "benign_far", "sm", args.trials // 2,
                delta_t_sec=120.0, rssi_margin_db=m, min_frames=2,
            )["rate"],
        }

    out = {
        "protocol": {
            "semi_synthetic": True,
            "reason": "官方降级会话无攻击流量；ForcedWPA2 无 WPA2-only Beacon",
            "trials_per_kind": args.trials,
            "beacon_interval_sec": 0.1,
            "ssid": SSID,
            "delta_t_sec": 120.0,
            "rssi_margin_db": 10.0,
        },
        "detectors": main_table,
        "delta_t_sensitivity": dt_sens,
        "rssi_margin_sensitivity": margin_sens,
    }
    C.save_json(Path(args.out) / "metrics.json", out)

    for name, rows in main_table.items():
        line = "  ".join(f"{k}={v['rate']:.2f}" for k, v in rows.items())
        print(f"{name:12s} {line}")
    print(f"written: {Path(args.out) / 'metrics.json'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
