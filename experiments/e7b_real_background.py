"""E7B 真实 Beacon 背景：在真实抓包的 Beacon 时间线上评估降级检测。

两个真实抓包（ForcedWPA2_WPA3Only、WPA3_Trans_Downgrade）里都没有 WPA2-only 的 Beacon 序列
（Readme 也说明攻击未成功），但都有一只克隆了合法 AP 的 BSSID、Beacon 形态不同的疑似攻击 AP。
所以本实验分两部分：
  1) real_only   四种检测器直接跑在真实时间线上。单帧规则和状态机的报警都应视为误报；
                 形态检查的报警对应的是抓包里本来就有的形态不一致（疑似攻击 AP），不算误报。
  2) injection   往真实时间线里注入伪造的 Beacon：strong / mid 是另一只 WPA2-only AP（Beacon 间隔取
                 Readme 配置值），clone 是克隆过渡 AP 的 BSSID、形态不同的伪造 AP（按实测值）。
                 过渡 AP 优先用抓包里真实的过渡模式 BSSID，没有才用注入的，结果里标明来源。

每次注入只回放 [t0 - Δt - 5 s, t0 + 60 s] 这一段真实 Beacon：状态机的记忆只有 Δt，
从更早开始回放结果不变，但耗时随抓包长度线性增长。

用法：
    python -m experiments.e7b_real_background                       # data/raw/*.pcap 全部
    python -m experiments.e7b_real_background --pcap data/raw/X.pcap --injections 200
输出：results/E7B/metrics.json
"""
from __future__ import annotations

import argparse
import random
import time
from bisect import bisect_left, bisect_right
from collections import Counter
from dataclasses import asdict
from pathlib import Path

from src.config import CONFIG, ROOT
from src.detect.downgrade import BssidShapeCheck, DowngradeStateMachine, single_frame_rule
from src.features.rsn import AKM_PSK, AKM_SAE, BeaconInfo, bssid_populations, mixed_bssids
from src.io.beacon_reader import iter_beacons

from . import common as C
from .e7_downgrade import RSSI_JITTER_DB, TRANSITION, WPA2_ONLY, _pct

DG = CONFIG.downgrade

SYN_TRANS_BSSID = "02:00:00:00:dd:01"
SYN_ROGUE_BSSID = "02:00:00:00:dd:02"
TRIAL_WINDOW_SEC = 60.0                # 注入开始后观测多久
# 另一只 WPA2-only AP 相对过渡 AP 的信号差（dB），与 E7 的 attack_strong / attack_mid 一致
INJECT_DB = {"strong": (-5.0, 5.0), "mid": (-9.0, -5.0)}
# 注入的克隆 AP：形态按实测值（隐藏 SSID、没有 RSN、间隔 16 TU 一档），Beacon 间隔取 20 TU，
# 与抓包里本来就有的第二种形态（16 TU）区分开，这样“检出”能明确归到注入上
CLONE_INJECT_TU = 20
# 抓包里本来就有的第二种形态（两个抓包里都是：隐藏 SSID、没有 RSN、16 TU）
REAL_CLONE_SHAPE = ("", (), 16, True, False, False)
# 名称 -> (类型, 参数)；single 的参数没有用，sm 是 min_frames，shape 是 min_frames
DETECTORS = {"single_frame": ("single", 0), "sm_min1": ("sm", 1), "sm_min2": ("sm", 2),
             "shape_min5": ("shape", DG.shape_min_frames)}
INJECT_SCENARIOS = ("strong", "mid", "clone")


def _summary(beacons: list[BeaconInfo]) -> dict:
    per: dict[str, dict] = {}
    akm: Counter[str] = Counter()
    rssi_n = 0
    for b in beacons:
        akm[",".join(sorted(b.akms)) or "(none)"] += 1
        v = per.setdefault(b.bssid, {"ssid": b.ssid, "akms": b.akms, "frames": 0, "rssi": []})
        v["akms"], v["frames"] = b.akms, v["frames"] + 1
        if b.rssi is not None:
            v["rssi"].append(b.rssi)
            rssi_n += 1
    top = sorted(per.items(), key=lambda kv: -kv[1]["frames"])[:10]
    pops = bssid_populations(beacons)
    return {
        "beacons": len(beacons),
        "duration_sec": round(beacons[-1].ts - beacons[0].ts, 1) if beacons else 0.0,
        "ssids": len({b.ssid for b in beacons if b.ssid}),
        "bssids": len(per),
        "akm_distribution": dict(akm),
        "rssi_available": round(rssi_n / len(beacons), 3) if beacons else None,
        "transition_bssids": sorted(m for m, v in per.items()
                                    if AKM_SAE in v["akms"] and AKM_PSK in v["akms"]),
        "wpa2_only_bssids": sorted(m for m, v in per.items() if v["akms"] == WPA2_ONLY),
        # 同一 BSSID 下出现多种 Beacon 形态（疑似攻击 AP 克隆了目标 AP 的地址）
        "mixed_bssids": mixed_bssids(pops),
        "top_bssids": [{"bssid": m, "ssid": v["ssid"], "akms": sorted(v["akms"]) or ["(none)"],
                        "frames": v["frames"],
                        "median_rssi": round(C.percentile(v["rssi"], 0.5), 1) if v["rssi"] else None,
                        "populations": [{**r, "first_ts": round(r["first_ts"], 3),
                                         "last_ts": round(r["last_ts"], 3),
                                         "median_rssi": (round(r["median_rssi"], 1)
                                                         if r["median_rssi"] is not None else None)}
                                        for r in pops.get(m, [])[:4]]}
                       for m, v in top],
    }


def _alert_row(a) -> dict:
    row = asdict(a)
    row.update({k: round(x, 3) for k, x in row.items() if isinstance(x, float)})
    return row


def real_only(beacons: list[BeaconInfo], known: set[str]) -> dict:
    """检测器直接跑在真实时间线上；这里的报警都不是注入造成的。"""
    hours = (beacons[-1].ts - beacons[0].ts) / 3600

    def rate(n: int) -> float | None:
        return round(n / hours, 3) if hours > 0 else None

    single = sum(1 for b in beacons if single_frame_rule(b, known))
    out = {"single_frame": {"alarms": single, "alarms_per_hour": rate(single)}}
    for name in ("sm_min1", "sm_min2"):
        sm = DowngradeStateMachine(min_frames=DETECTORS[name][1])
        alerts = [a for b in beacons if (a := sm.update(b)) is not None]
        out[name] = {
            "alerts": len(alerts),
            "alarms_per_hour": rate(len(alerts)),
            "examples": [_alert_row(a) for a in alerts[:10]],
        }
    # 形态检查的报警对应抓包里本来就有的形态不一致（疑似攻击 AP），不是误报
    chk = BssidShapeCheck(min_frames=DG.shape_min_frames)
    alerts = [a.row() for b in beacons if (a := chk.update(b)) is not None]
    out["shape_min5"] = {"alerts": len(alerts), "alarms_per_hour": rate(len(alerts)),
                         "examples": alerts[:10]}
    return out


def _synthetic_transition(t_first: float, t_last: float, ssid: str, rssi: float | None) -> list[BeaconInfo]:
    """抓包里没有过渡模式 AP 时，按合法 AP 的参数造一只，全程在线。"""
    rng = random.Random(1)
    out, t = [], t_first
    while t <= t_last:
        r = None if rssi is None else rssi + rng.gauss(0.0, RSSI_JITTER_DB)
        out.append(BeaconInfo(round(t, 6), SYN_TRANS_BSSID, ssid, TRANSITION, True, True, r))
        t += DG.legit_beacon_int_sec
    return out


def _rogue(t0: float, rng: random.Random, scen: str, target: str, trans_bssid: str,
           rssi: float | None) -> list[BeaconInfo]:
    """伪造的 Beacon，观测 TRIAL_WINDOW_SEC。strong / mid 是另一只 WPA2-only AP（间隔取 Readme 配置值）；
    clone 克隆过渡 AP 的 BSSID，形态与它不同（间隔 16 TU 一档，信号强 clone_drssi_db）。"""
    if scen == "clone":
        base = None if rssi is None else rssi + rng.uniform(*DG.clone_drssi_db)
        interval, extra = DG.clone_beacon_int_sec, {"beacon_int": CLONE_INJECT_TU, "cap_info": 0x0411}
        bssid, ssid, akms, mfpc, mfpr = trans_bssid, "", frozenset(), False, False
    else:
        base = None if rssi is None else rssi + rng.uniform(*INJECT_DB[scen])
        interval, extra = DG.rogue_beacon_int_sec, {}
        bssid, ssid, akms, mfpc = SYN_ROGUE_BSSID, target, WPA2_ONLY, True
        mfpr = rng.random() < 0.1
    out, t = [], t0
    while t < t0 + TRIAL_WINDOW_SEC:
        r = None if base is None else base + rng.gauss(0.0, RSSI_JITTER_DB)
        out.append(BeaconInfo(round(t, 6), bssid, ssid, akms, mfpc, mfpr, r, **extra))
        t += interval * rng.uniform(0.99, 1.01)
    return out


def _run(frame: list[BeaconInfo], mode: str, param, target: str, t0: float
         ) -> tuple[int, int, float | None]:
    """返回 (不是注入造成的其它报警数, 抓包里本来就有的疑似攻击 AP 的报警数, 注入的伪造 AP 被检出时的延迟)。"""
    false, real_shape, lat = 0, 0, None

    def hit(ts: float) -> None:
        nonlocal lat
        lat = ts - t0 if lat is None else lat

    if mode == "single":
        for b in frame:
            if not single_frame_rule(b, {target}):
                continue
            if b.bssid == SYN_ROGUE_BSSID:
                hit(b.ts)
            else:
                false += 1
        return false, real_shape, lat
    if mode == "sm":
        det = DowngradeStateMachine(min_frames=param)
    else:
        clone_shape = ("", (), CLONE_INJECT_TU, True, False, False)
        det = BssidShapeCheck(min_frames=param)
    for b in frame:
        a = det.update(b)
        if a is None:
            continue
        if mode == "sm":
            if a.wpa2_bssid == SYN_ROGUE_BSSID:
                hit(a.ts)
            else:
                false += 1
        elif clone_shape in (a.shape, a.other):
            hit(a.ts)
        elif REAL_CLONE_SHAPE in (a.shape, a.other):
            real_shape += 1            # 抓包里本来就有的疑似攻击 AP 的形态不一致
        else:
            false += 1
    return false, real_shape, lat


def injection(real: list[BeaconInfo], trials: int, seed: int) -> dict:
    """往真实时间线里注入伪造的 Beacon，每次试验随机选起始时刻和相对信号。"""
    real_ts = [b.ts for b in real]
    t_first, t_last = real_ts[0], real_ts[-1]
    with_sae = Counter(b.ssid for b in real if b.ssid and AKM_SAE in b.akms)
    target = (with_sae.most_common(1)[0][0] if with_sae
              else Counter(b.ssid for b in real if b.ssid).most_common(1)[0][0])

    trans_real = [b for b in real if b.ssid == target
                  and AKM_SAE in b.akms and AKM_PSK in b.akms]
    ref = trans_real or [b for b in real if b.ssid == target]
    rssi = [b.rssi for b in ref if b.rssi is not None]
    base_rssi = C.percentile(rssi, 0.5) if rssi else None
    synth = [] if trans_real else _synthetic_transition(t_first, t_last, target, base_rssi)
    trans_bssid = trans_real[0].bssid if trans_real else SYN_TRANS_BSSID

    t_min = t_first + 30.0
    t_max = t_last - TRIAL_WINDOW_SEC - 10.0
    if t_max <= t_min:                       # 抓包太短：放宽取值范围
        t_min, t_max = t_first + 5.0, max(t_first + 6.0, t_last - TRIAL_WINDOW_SEC)

    out = {
        "target_ssid": target,
        "transition_source": f"real:{trans_bssid} ({len(trans_real)} beacons)"
        if trans_real else "synthetic",
        "transition_rssi_dbm": round(base_rssi, 1) if base_rssi is not None else None,
        "trials": trials,
    }
    hours = trials * TRIAL_WINDOW_SEC / 3600
    for si, scen in enumerate(INJECT_SCENARIOS):
        acc = {name: {"detected": 0, "lat": [], "false": 0, "trials_with_false": 0,
                      "real_shape": 0, "trials_with_real_shape": 0}
               for name in DETECTORS}
        for s in range(trials):
            rng = random.Random(seed + 1_000_003 * si + s)
            t0 = rng.uniform(t_min, t_max)
            lo, hi = t0 - DG.delta_t_sec - 5.0, t0 + TRIAL_WINDOW_SEC
            frame = real[bisect_left(real_ts, lo):bisect_right(real_ts, hi)]
            frame += [b for b in synth if lo <= b.ts <= hi]
            frame += _rogue(t0, rng, scen, target, trans_bssid, base_rssi)
            frame.sort(key=lambda b: b.ts)
            for name, (mode, param) in DETECTORS.items():
                false, real_shape, lat = _run(frame, mode, param, target, t0)
                a = acc[name]
                a["false"] += false
                a["trials_with_false"] += int(false > 0)
                a["real_shape"] += real_shape
                a["trials_with_real_shape"] += int(real_shape > 0)
                if lat is not None:
                    a["detected"] += 1
                    a["lat"].append(lat)
        out[scen] = {}
        for name, a in acc.items():
            out[scen][name] = {
                "trials": trials,
                "detected": a["detected"],
                "rate": a["detected"] / trials,
                "wilson95": list(C.wilson_ci(a["detected"], trials)),
                "latency_mean_sec": round(sum(a["lat"]) / len(a["lat"]), 3) + 0.0 if a["lat"] else None,
                "latency_p50_sec": _pct(a["lat"], 0.5),
                "latency_p90_sec": _pct(a["lat"], 0.9),
                "latency_max_sec": round(max(a["lat"]), 3) if a["lat"] else None,
                "real_traffic_alarms": a["false"],
                "trials_with_real_traffic_alarms": a["trials_with_false"],
                "real_traffic_alarms_per_hour": round(a["false"] / hours, 3),
                # 抓包里本来就有的疑似攻击 AP（克隆 BSSID、形态不同）触发的报警，不是误报
                "real_shape_alarms": a["real_shape"],
                "trials_with_real_shape_alarms": a["trials_with_real_shape"],
            }
    return out


def run_pcap(path: Path, trials: int, seed: int) -> dict:
    t0 = time.time()
    beacons = sorted((b for _, b in iter_beacons(path)), key=lambda b: b.ts)
    rec = {
        "file": path.name,
        "summary": _summary(beacons),
        "t_first": beacons[0].ts if beacons else None,
        "real_only": real_only(beacons, {b.ssid for b in beacons if b.ssid and AKM_SAE in b.akms}),
    }
    if beacons and any(b.ssid for b in beacons):
        rec["injection"] = injection(beacons, trials, seed)
    else:
        rec["injection"] = None
        rec["note"] = "no beacon with an SSID; injection skipped"
    rec["elapsed_sec"] = round(time.time() - t0, 1)
    return rec


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--pcap", action="append", default=None,
                    help="可重复；不给则用 data/raw/*.pcap")
    ap.add_argument("--injections", type=int, default=100, help="每个 pcap、每种场景的注入次数")
    ap.add_argument("--seed", type=int, default=20261219)
    ap.add_argument("--out", default="results/E7B")
    args = ap.parse_args()

    paths = [Path(p) for p in args.pcap] if args.pcap else sorted((ROOT / "data/raw").glob("*.pcap"))
    if not paths:
        print("no pcap found (use --pcap or put files in data/raw/)")
        return 1

    pcaps = {}
    for p in paths:
        print(f"processing {p} ...", flush=True)
        rec = run_pcap(p, args.injections, args.seed)
        pcaps[p.stem] = rec
        s, r = rec["summary"], rec["real_only"]
        print(f"  beacons {s['beacons']} over {s['duration_sec']} s, bssids {s['bssids']}, "
              f"transition {len(s['transition_bssids'])}, wpa2-only {len(s['wpa2_only_bssids'])}, "
              f"mixed {len(s['mixed_bssids'])}")
        print(f"  real only: alarms/hour single {r['single_frame']['alarms_per_hour']}, "
              f"min1 {r['sm_min1']['alarms_per_hour']}, min2 {r['sm_min2']['alarms_per_hour']}; "
              f"shape alerts {r['shape_min5']['alerts']}")
        inj = rec["injection"]
        if inj:
            print(f"  injection ({inj['transition_source']}):")
            for scen in INJECT_SCENARIOS:
                print("    " + scen + ": " + "  ".join(
                    f"{name}={inj[scen][name]['rate']:.2f}" for name in DETECTORS))

    out = {
        "protocol": {
            "semi_synthetic": True,
            "reason": "两个真实抓包都没有 WPA2-only 的 Beacon 序列：真实 Beacon 作背景，伪造 AP 由注入产生",
            "seed": args.seed,
            "injections_per_pcap": args.injections,
            "trial_window_sec": TRIAL_WINDOW_SEC,
            "replay_before_sec": DG.delta_t_sec + 5.0,
            "rogue_beacon_int_sec": DG.rogue_beacon_int_sec,
            "rogue_beacon_int_source": "data/meta/Readme.txt: hostapd beacon_int=9999 TU",
            "inject_db": {k: list(v) for k, v in INJECT_DB.items()},
            "clone_beacon_int_sec": DG.clone_beacon_int_sec,
            "clone_drssi_db": list(DG.clone_drssi_db),
            "clone_inject_beacon_int_tu": CLONE_INJECT_TU,
            "delta_t_sec": DG.delta_t_sec,
            "rssi_margin_db": DG.rssi_margin_db,
            "rssi_window": DG.rssi_window,
            "shape_min_frames": DG.shape_min_frames,
        },
        "pcaps": pcaps,
    }
    C.save_json(Path(args.out) / "metrics.json", out)
    print(f"written: {Path(args.out) / 'metrics.json'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
