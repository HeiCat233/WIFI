"""E7 过渡模式降级检测：单帧 RSN 规则 vs Beacon 序列状态机 vs BSSID 形态检查（随机化仿真）。

数据来源说明：
两个真实抓包（ForcedWPA2_WPA3Only、WPA3_Trans_Downgrade）里都没有 WPA2-only 的 Beacon 序列
（Readme 也说明攻击未成功），所以“另一只 WPA2-only AP”的攻击序列是仿真的，参数逐次随机抽取；
真实 Beacon 背景下的结果见 e7b_real_background.py，报告中必须声明。
两个抓包里都有克隆 BSSID 的疑似攻击 AP（隐藏 SSID、没有 RSN、间隔 16 TU），这种形态按实测值仿真。

Beacon 间隔：
合法 AP 按 100 TU（0.1024 s）发送；伪造 AP 取官方攻击配置
（data/meta/Readme.txt，hostapd-2.9）的 beacon_int=9999 TU，约 10.24 s 一帧；
克隆 BSSID 的伪造 AP 取实测值 16 TU（16.4 ms）。

场景（观测 300 s；除 benign_other_ssid 外 SSID 相同，相对信号以过渡 AP 为基准）：
  attack_strong             WPA2-only AP，强 5 dB 到弱 5 dB          -> 应报警
  attack_mid                同上，弱 5..9 dB                          -> 应报警
  attack_clone              伪造 AP 克隆过渡 AP 的 BSSID，强 12..30 dB  -> 应报警（只有形态检查能报）
  attack_weak               弱 12..30 dB                              -> 已知局限：绕过 RSSI 条件
  attack_transition_advert  伪造 AP 同时广播 SAE+PSK，强 5 到弱 5 dB   -> 已知局限：不满足配对条件
  benign_reconfig           合法 AP 中途被重新配置（过渡模式改成 WPA3-only） -> 已知局限：形态检查分不清
  benign_far                远处的合法 WPA2-only AP（邻区/访客），弱 10..30 dB
  benign_gap                过渡 AP 先离线，30..300 s 后才出现 WPA2-only AP
  benign_spike              只有 1 帧 WPA2-only Beacon（噪声/单帧伪造）
  benign_shape_spike        过渡 AP 的 BSSID 下出现 1..4 帧形态异常的 Beacon
  benign_other_ssid         WPA2-only AP 使用另一个 SSID
  benign_only               只有过渡 AP

每次试验独立随机：逐帧 RSSI 抖动、Beacon 间隔抖动、过渡 AP 的信号与 PMF 配置、
第二只 AP 的出现时刻、相对信号与 PMF 配置。

输出：results/E7/metrics.json
"""
from __future__ import annotations

import argparse
import random
import time
from dataclasses import dataclass
from pathlib import Path

from src.config import CONFIG
from src.detect.downgrade import BssidShapeCheck, DowngradeStateMachine, single_frame_rule
from src.features.rsn import AKM_PSK, AKM_SAE, BeaconInfo

from . import common as C

DG = CONFIG.downgrade

SSID = "Karim"
OTHER_SSID = "Karim-Guest"
TRANS_BSSID = "aa:00:00:00:00:01"
ROGUE_BSSID = "aa:00:00:00:00:02"
TRANSITION = frozenset({AKM_SAE, AKM_PSK})
WPA2_ONLY = frozenset({AKM_PSK})

DURATION_SEC = 300.0
BASE_RSSI_DBM = -45.0
RSSI_JITTER_DB = 1.5

# 与过渡 AP 同一个 BSSID 时，另一种形态的 Beacon：(ssid, akms, beacon_int, mfpc, mfpr)
CLONE_SHAPE = ("", frozenset(), 16, False, False)                      # 疑似攻击 AP 的实测形态
RECONFIG_SHAPE = (SSID, frozenset({AKM_SAE}), 100, True, True)         # 重新配置成 WPA3-only


@dataclass(frozen=True)
class Scenario:
    """第二只 AP（或同一 BSSID 的另一种形态）的设定。"""
    drssi_db: tuple[float, float]                   # 相对过渡 AP 的信号差（dB）
    ssid: str = SSID
    akms: frozenset[str] = WPA2_ONLY
    frames: int | None = None                       # 只发这么多帧；None 表示发到观测结束
    gap_sec: tuple[float, float] | None = None      # 过渡 AP 离线后多久出现
    same_bssid: bool = False                        # 与过渡 AP 用同一个 BSSID（克隆 / 形态异常 / 重配置）
    shape: tuple | None = None                      # same_bssid 时的 Beacon 形态
    interval_sec: float | None = None               # 第二只 AP 的 Beacon 间隔；None 表示用伪造 AP 的默认值
    frames_range: tuple[int, int] | None = None     # 只发这么多帧，次数在这个范围内随机
    replace: bool = False                           # True：过渡 AP 在第二形态出现的同一时刻停止
    note: str = ""


SCENARIOS: dict[str, Scenario | None] = {
    "attack_strong": Scenario((-5.0, 5.0), note="同 SSID，信号与过渡 AP 相当"),
    "attack_mid": Scenario((-9.0, -5.0), note="同 SSID，弱 5..9 dB"),
    "attack_clone": Scenario(
        DG.clone_drssi_db, same_bssid=True, shape=CLONE_SHAPE, interval_sec=DG.clone_beacon_int_sec,
        note="克隆过渡 AP 的 BSSID：隐藏 SSID、没有 RSN、间隔 16 TU，强 12..30 dB"),
    "attack_weak": Scenario((-30.0, -12.0), note="同 SSID，弱 12..30 dB，信号弱于 RSSI 门限"),
    "attack_transition_advert": Scenario(
        (-5.0, 5.0), akms=TRANSITION, note="伪造 AP 同时广播 SAE+PSK，不满足配对条件"),
    "benign_reconfig": Scenario(
        (0.0, 0.0), same_bssid=True, shape=RECONFIG_SHAPE, replace=True,
        interval_sec=DG.legit_beacon_int_sec, note="合法 AP 中途被重新配置：过渡模式改成 WPA3-only"),
    "benign_far": Scenario((-30.0, -10.0), note="远处的合法 WPA2-only AP"),
    "benign_gap": Scenario((-5.0, 5.0), gap_sec=(30.0, 300.0),
                           note="过渡 AP 先离线，30..300 s 后才出现 WPA2-only AP"),
    "benign_spike": Scenario((-5.0, 5.0), frames=1, note="只有 1 帧 WPA2-only Beacon"),
    "benign_shape_spike": Scenario(
        (0.0, 0.0), same_bssid=True, shape=CLONE_SHAPE, interval_sec=DG.clone_beacon_int_sec,
        frames_range=(1, 4), note="过渡 AP 的 BSSID 下出现 1..4 帧形态异常的 Beacon"),
    "benign_other_ssid": Scenario((-5.0, 5.0), ssid=OTHER_SSID, note="WPA2-only AP 用另一个 SSID"),
    "benign_only": None,
}
GROUPS = {
    "attack": ("attack_strong", "attack_mid", "attack_clone"),
    "limitation": ("attack_weak", "attack_transition_advert", "benign_reconfig"),
    "benign": ("benign_far", "benign_gap", "benign_spike", "benign_shape_spike", "benign_other_ssid",
               "benign_only"),
}
KINDS = GROUPS["attack"] + GROUPS["limitation"] + GROUPS["benign"]
# 与 BSSID 形态有关的三个场景，单独画一张图
SHAPE_KINDS = ("attack_clone", "benign_shape_spike", "benign_reconfig")

# 检测器：single 用单帧规则；sm 用状态机；shape 用形态检查；kw 是覆盖默认参数的字段
DETECTORS = {
    "single_frame": ("single", {}),
    "sm_min1": ("sm", {"min_frames": 1}),
    "sm_min2": ("sm", {"min_frames": 2}),
    "shape_min5": ("shape", {"min_frames": DG.shape_min_frames}),
}


def _jitter(rng: random.Random, base: float) -> float:
    return base + rng.gauss(0.0, RSSI_JITTER_DB)


def make_trial(kind: str, seed: int, rogue_interval: float | None = None,
               drssi: tuple[float, float] | None = None
               ) -> tuple[list[BeaconInfo], float | None]:
    """生成一次试验；返回 Beacon 序列和第二只 AP 的首帧时刻（没出现则为 None）。

    rogue_interval 覆盖伪造 AP 的 Beacon 间隔；不给时用场景自己的值，场景也没有就用 Readme 配置值。
    drssi 可覆盖场景默认的相对信号范围，用来画报警率随信号差变化的曲线。
    """
    rng = random.Random(seed)
    sc = SCENARIOS[kind]
    if sc and sc.gap_sec:
        trans_stop = rng.uniform(5.0, 60.0)
    else:
        trans_stop = DURATION_SEC
    trans_rssi = BASE_RSSI_DBM + rng.uniform(-5.0, 5.0)
    trans_mfpr = rng.random() < 0.8
    # 同一 BSSID 的场景要比较 Beacon 形态，合法 AP 的 Beacon 也要带上间隔和 Capability
    legit_extra = {"beacon_int": 100, "cap_info": 0x1431} if sc and sc.same_bssid else {}

    out: list[BeaconInfo] = []
    t = 0.0
    while t < trans_stop:
        out.append(BeaconInfo(round(t, 6), TRANS_BSSID, SSID, TRANSITION, True,
                              trans_mfpr, _jitter(rng, trans_rssi), **legit_extra))
        t += DG.legit_beacon_int_sec * rng.uniform(0.9, 1.1)
    if sc is None:
        return out, None

    if sc.gap_sec:
        second_t = trans_stop + rng.uniform(*sc.gap_sec)
    else:
        second_t = rng.uniform(20.0, 200.0)
        if sc.replace:                     # 重新配置：过渡 AP 在同一时刻停止
            out = [b for b in out if b.ts < second_t]
    second_rssi = trans_rssi + rng.uniform(*(drssi or sc.drssi_db))
    second_mfpr = rng.random() < 0.1
    n_max = rng.randint(*sc.frames_range) if sc.frames_range else sc.frames
    interval = (rogue_interval if rogue_interval is not None
                else (sc.interval_sec if sc.interval_sec is not None else DG.rogue_beacon_int_sec))
    bssid = TRANS_BSSID if sc.same_bssid else ROGUE_BSSID
    if sc.shape:
        ssid, akms, mfpc, second_mfpr = sc.shape[0], sc.shape[1], sc.shape[3], sc.shape[4]
        extra = {"beacon_int": sc.shape[2], "cap_info": 0x0411}
    else:
        ssid, akms, mfpc, extra = sc.ssid, sc.akms, True, {}
    t, n = second_t, 0
    while t < DURATION_SEC and (n_max is None or n < n_max):
        out.append(BeaconInfo(round(t, 6), bssid, ssid, akms, mfpc,
                              second_mfpr, _jitter(rng, second_rssi), **extra))
        t += interval * rng.uniform(0.99, 1.01)
        n += 1
    out.sort(key=lambda b: b.ts)
    return out, (second_t if n else None)


def _first_alarm(beacons: list[BeaconInfo], mode: str, kw: dict) -> float | None:
    """返回首次报警时刻；没有报警返回 None。"""
    if mode == "single":
        for b in beacons:
            if single_frame_rule(b, {SSID}):
                return b.ts
        return None
    det = DowngradeStateMachine(**kw) if mode == "sm" else BssidShapeCheck(**kw)
    for b in beacons:
        if det.update(b) is not None:
            return b.ts
    return None


def _pct(values: list[float], q: float) -> float | None:
    return round(C.percentile(values, q), 3) + 0.0 if values else None   # +0.0 去掉 -0.0


def evaluate(kind: str, detector: str, trials: int, seed0: int, **override) -> dict:
    """跑 trials 次随机试验；override 覆盖检测器参数，或 rogue_interval / drssi。"""
    override = dict(override)
    interval = override.pop("rogue_interval", None)
    drssi = override.pop("drssi", None)
    mode, base = DETECTORS[detector]
    kw = {**base, **override}
    if mode == "sm":
        kw = {"delta_t_sec": DG.delta_t_sec, "rssi_margin_db": DG.rssi_margin_db,
              "rssi_window": DG.rssi_window, **kw}
    alarms, lat = 0, []
    for s in range(trials):
        beacons, t0 = make_trial(kind, seed0 + s, interval, drssi)
        hit = _first_alarm(beacons, mode, kw)
        if hit is not None:
            alarms += 1
            if t0 is not None:
                lat.append(hit - t0)
    hours = trials * DURATION_SEC / 3600
    return {
        "kind": kind,
        "trials": trials,
        "alarms": alarms,
        "rate": alarms / trials,
        "wilson95": list(C.wilson_ci(alarms, trials)),
        "latency_mean_sec": round(sum(lat) / len(lat), 3) + 0.0 if lat else None,
        "latency_p50_sec": _pct(lat, 0.5),
        "latency_p90_sec": _pct(lat, 0.9),
        "latency_max_sec": round(max(lat), 3) if lat else None,
        "alarms_per_hour": round(alarms / hours, 3),
    }


def _brief(r: dict) -> dict:
    return {"rate": r["rate"], "wilson95": r["wilson95"], "latency_p50_sec": r["latency_p50_sec"]}


def _sensitivity(param: str, values: tuple[float, ...], kinds: tuple[str, ...],
                 trials: int, seed: int, detector: str = "sm_min2") -> dict:
    """对一组参数值，各跑若干场景，只保留报警率与区间。"""
    out = {}
    for v in values:
        out[f"{v:g}"] = {
            kind: _brief(evaluate(kind, detector, trials, seed, **{param: v})) for kind in kinds
        }
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="results/E7")
    ap.add_argument("--trials", type=int, default=200)
    ap.add_argument("--sensitivity-trials", type=int, default=100)
    ap.add_argument("--seed", type=int, default=20261219)
    args = ap.parse_args()
    t_start = time.time()
    n_sens = args.sensitivity_trials

    main_table = {
        name: {kind: evaluate(kind, name, args.trials, args.seed) for kind in KINDS}
        for name in DETECTORS
    }

    # Δt：过渡 AP 离线多久之后出现的 WPA2-only AP 才不算降级
    dt_sens = _sensitivity("delta_t_sec", DG.delta_t_sensitivity,
                           ("attack_strong", "benign_gap"), n_sens, args.seed + 1)
    # RSSI 门限：攻击 AP 与远处邻区 AP 的相对信号
    margin_sens = _sensitivity("rssi_margin_db", DG.rssi_margin_sensitivity,
                               ("attack_mid", "benign_far"), n_sens, args.seed + 2)
    # RSSI 平均窗口：只用最后一帧（1）到取 10 帧均值
    window_sens = _sensitivity("rssi_window", DG.rssi_window_sensitivity,
                               ("attack_mid", "benign_far"), n_sens, args.seed + 3)
    # 伪造 AP 的 Beacon 间隔：决定 min_frames=2 要等多久
    interval_sens = {
        f"{iv:g}": {
            name: {k: v for k, v in evaluate("attack_strong", name, n_sens,
                                             args.seed + 4, rogue_interval=iv).items()
                   if k.startswith("latency")}
            for name in ("sm_min1", "sm_min2")
        }
        for iv in DG.rogue_beacon_int_sensitivity
    }
    # 有效判决边界：报警率随真实信号差的变化，门限附近越陡越好
    boundary_drssi = tuple(float(d) for d in range(-24, -3, 2))
    boundary = {
        "drssi_db": list(boundary_drssi),
        "rates": {
            str(w): [evaluate("attack_mid", "sm_min2", n_sens, args.seed + 5,
                              drssi=(d, d), rssi_window=w)["rate"] for d in boundary_drssi]
            for w in sorted({1, DG.rssi_window})
        },
    }
    # 形态检查：min_frames 要同时满足“凑够帧才报”和“不被个别异常帧触发”
    shape_sens = _sensitivity("min_frames", DG.shape_min_frames_sensitivity, SHAPE_KINDS,
                              n_sens, args.seed + 6, detector="shape_min5")
    # 克隆 BSSID 的伪造 AP 的 Beacon 间隔：决定形态检查要等多久
    clone_interval_sens = {
        f"{iv:g}": {k: v for k, v in evaluate("attack_clone", "shape_min5", n_sens, args.seed + 7,
                                              rogue_interval=iv).items()
                    if k.startswith("latency") or k == "rate"}
        for iv in DG.rogue_beacon_int_sensitivity
    }

    out = {
        "protocol": {
            "semi_synthetic": True,
            "reason": "两个真实抓包都没有 WPA2-only 的 Beacon 序列；克隆 BSSID 的形态按实测值仿真，序列仍是仿真的",
            "seed": args.seed,
            "trials_per_kind": args.trials,
            "sensitivity_trials": n_sens,
            "duration_sec": DURATION_SEC,
            "legit_beacon_int_sec": DG.legit_beacon_int_sec,
            "rogue_beacon_int_sec": DG.rogue_beacon_int_sec,
            "rogue_beacon_int_source": "data/meta/Readme.txt: hostapd beacon_int=9999 TU",
            "clone_beacon_int_sec": DG.clone_beacon_int_sec,
            "clone_drssi_db": list(DG.clone_drssi_db),
            "base_rssi_dbm": BASE_RSSI_DBM,
            "rssi_jitter_db": RSSI_JITTER_DB,
            "delta_t_sec": DG.delta_t_sec,
            "rssi_margin_db": DG.rssi_margin_db,
            "rssi_window": DG.rssi_window,
            "shape_min_frames": DG.shape_min_frames,
            "groups": GROUPS,
            "shape_kinds": SHAPE_KINDS,
            "scenarios": {
                kind: (None if sc is None else {
                    "drssi_db": list(sc.drssi_db), "ssid": sc.ssid,
                    "akms": sorted(sc.akms), "frames": sc.frames, "same_bssid": sc.same_bssid,
                    "shape": None if sc.shape is None else {
                        "ssid": sc.shape[0], "akms": sorted(sc.shape[1]), "beacon_int": sc.shape[2]},
                    "gap_sec": list(sc.gap_sec) if sc.gap_sec else None, "note": sc.note,
                })
                for kind, sc in SCENARIOS.items()
            },
        },
        "detectors": main_table,
        "delta_t_sensitivity": dt_sens,
        "rssi_margin_sensitivity": margin_sens,
        "rssi_window_sensitivity": window_sens,
        "beacon_interval_sensitivity": interval_sens,
        "rssi_boundary": boundary,
        "shape_min_frames_sensitivity": shape_sens,
        "clone_beacon_interval_sensitivity": clone_interval_sens,
        "elapsed_sec": round(time.time() - t_start, 1),
    }
    C.save_json(Path(args.out) / "metrics.json", out)

    for name, rows in main_table.items():
        line = "  ".join(f"{k}={v['rate']:.2f}" for k, v in rows.items())
        print(f"{name:12s} {line}")
    print(f"written: {Path(args.out) / 'metrics.json'}  ({out['elapsed_sec']}s)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
