"""命令行入口。

用法（在项目根目录）：
    python -m src.cli scan  --pcap data/raw/SAE_Auth.pcap --out results/scan.json
    python -m src.cli detect --pcap data/raw/SAE_Auth.pcap --window 10 --out results/detect.json
    python -m src.cli scan-csv --csv data/raw/SAE_Auth.csv --out results/scan_csv.json
    python -m src.cli downgrade --pcap data/raw/ForcedWPA2_WPA3Only.pcap --out results/downgrade.json
"""
from __future__ import annotations

import argparse
import json
import time
from collections import Counter
from dataclasses import asdict
from pathlib import Path

from .detect.cusum import CusumDetector, fit_normal_params
from .config import CONFIG
from .detect.downgrade import BssidShapeCheck, DowngradeStateMachine, single_frame_rule
from .features.rsn import AKM_PSK, AKM_SAE, bssid_populations, mixed_bssids, parse_beacon
from .features.sae import parse_sae
from .features.windows import aggregate, series_by_bssid
from .io.beacon_reader import iter_beacons
from .io.csv_reader import aggregate_events, load_sae_events
from .io.pcap_fast import iter_sae_fast
from .io.pcap_reader import iter_packets


def _dump(obj, path: str | None) -> None:
    text = json.dumps(obj, ensure_ascii=False, indent=2)
    if path:
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
        print(f"written: {p}")
    else:
        print(text)


def cmd_scan(args) -> int:
    sae = []
    beacons = []
    total = 0
    if args.fast:
        sae = list(iter_sae_fast(args.pcap))
        if args.limit:
            sae = sae[:args.limit]
    else:
        for pkt in iter_packets(args.pcap, limit=args.limit):
            total += 1
            f = parse_sae(pkt)
            if f is not None:
                sae.append(f)
            b = parse_beacon(pkt)
            if b is not None:
                beacons.append(b)

    akm_counter = Counter()
    for b in beacons:
        akm_counter[",".join(sorted(b.akms)) or "(none)"] += 1

    out = {
        "pcap": str(args.pcap),
        "packets_scanned": total,
        "sae_frames": len(sae),
        "sae_commit": sum(1 for f in sae if f.kind == "commit"),
        "sae_confirm": sum(1 for f in sae if f.kind == "confirm"),
        "sae_bssids": len({f.bssid for f in sae}),
        "sae_sources": len({f.src for f in sae}),
        "sae_groups": dict(Counter(f.group for f in sae if f.group is not None)),
        "beacons": len(beacons),
        "ssids": len({b.ssid for b in beacons if b.ssid}),
        "bssids": len({b.bssid for b in beacons}),
        "akm_distribution": dict(akm_counter),
        "has_sae_akm": sum(1 for b in beacons if AKM_SAE in b.akms),
        "has_psk_akm": sum(1 for b in beacons if AKM_PSK in b.akms),
        "wpa2_only": sum(1 for b in beacons if b.akms == frozenset({AKM_PSK})),
    }
    _dump(out, args.out)
    return 0


def cmd_detect(args) -> int:
    if args.fast:
        sae = list(iter_sae_fast(args.pcap))
        if args.limit:
            sae = sae[:args.limit]
    else:
        sae = []
        for pkt in iter_packets(args.pcap, limit=args.limit):
            f = parse_sae(pkt)
            if f is not None:
                sae.append(f)

    windows = aggregate(sae, window_sec=args.window)
    by_bssid = series_by_bssid(windows)
    results = []
    for bssid, series in by_bssid.items():
        counts = [w.commit_count for w in series]
        if len(counts) < args.min_windows:
            continue
        split = max(1, int(len(counts) * args.train_ratio))
        train = counts[:split]
        mu, sd = fit_normal_params(train)
        det = CusumDetector(mu, sd, k=args.k, h=args.h, alpha=args.alpha)
        det.warmup(train)
        for w in series:
            stat, alert = det.update(w.commit_count)
            results.append({
                "bssid": bssid,
                "start": round(w.start, 3),
                "commit": w.commit_count,
                "confirm": w.confirm_count,
                "macs": w.distinct_macs,
                "stat": round(stat, 4),
                "alert": bool(alert),
            })

    out = {
        "pcap": str(args.pcap),
        "window_sec": args.window,
        "sae_frames": len(sae),
        "bssids": len(by_bssid),
        "windows": len(results),
        "alerts": sum(1 for r in results if r["alert"]),
        "rows": results,
    }
    _dump(out, args.out)
    return 0


def cmd_downgrade(args) -> int:
    """Beacon 序列状态机 + 同一 BSSID 下 Beacon 形态不一致的检查。

    单帧规则需要已知 WPA3 SSID 集合，这里取抓包里出现过 SAE AKM 的 SSID。
    """
    t0 = time.time()
    beacons = list(iter_beacons(args.pcap, limit=args.limit))
    if not beacons:
        print("no beacon frames found")
        return 1

    akm_counter = Counter()
    per_bssid: dict[str, dict] = {}
    for _, b in beacons:
        akm_counter[",".join(sorted(b.akms)) or "(none)"] += 1
        v = per_bssid.setdefault(b.bssid, {"ssid": b.ssid, "akms": b.akms, "frames": 0,
                                           "first_ts": b.ts, "last_ts": b.ts,
                                           "rssi_sum": 0.0, "rssi_n": 0})
        v["akms"], v["frames"], v["last_ts"] = b.akms, v["frames"] + 1, b.ts
        if b.rssi is not None:
            v["rssi_sum"] += b.rssi
            v["rssi_n"] += 1

    def view(bssid: str, v: dict) -> dict:
        return {
            "bssid": bssid,
            "ssid": v["ssid"],
            "akms": sorted(v["akms"]) or ["(none)"],
            "frames": v["frames"],
            "first_ts": round(v["first_ts"], 3),
            "last_ts": round(v["last_ts"], 3),
            "mean_rssi": round(v["rssi_sum"] / v["rssi_n"], 1) if v["rssi_n"] else None,
        }

    transition = [view(m, v) for m, v in per_bssid.items()
                  if AKM_SAE in v["akms"] and AKM_PSK in v["akms"]]
    wpa2_only = [view(m, v) for m, v in per_bssid.items()
                 if v["akms"] == frozenset({AKM_PSK})]
    ranked = sorted(per_bssid.items(), key=lambda kv: -kv[1]["frames"])
    known = {b.ssid for _, b in beacons if AKM_SAE in b.akms and b.ssid}
    pops = bssid_populations([b for _, b in beacons])

    sm = DowngradeStateMachine(delta_t_sec=args.delta_t, rssi_margin_db=args.rssi_margin,
                               min_frames=args.min_frames)
    chk = BssidShapeCheck(min_frames=args.shape_min_frames)
    alerts, single, shape_alerts = [], 0, []
    for _, b in beacons:
        if single_frame_rule(b, known):
            single += 1
        a = sm.update(b)
        if a is not None:
            row = asdict(a)
            row.update({k: round(x, 3) for k, x in row.items() if isinstance(x, float)})
            alerts.append(row)
        s = chk.update(b)
        if s is not None:
            shape_alerts.append(s.row())

    duration = beacons[-1][1].ts - beacons[0][1].ts
    hours = duration / 3600

    def per_hour(n: int) -> float | None:
        return round(n / hours, 3) if hours > 0 else None

    out = {
        "pcap": str(args.pcap),
        "params": {"delta_t_sec": args.delta_t, "rssi_margin_db": args.rssi_margin,
                   "min_frames": args.min_frames, "shape_min_frames": args.shape_min_frames},
        "beacons": len(beacons),
        "duration_sec": round(duration, 3),
        "ssids": sorted({b.ssid for _, b in beacons if b.ssid}),
        "bssids": len(per_bssid),
        "akm_distribution": dict(akm_counter),
        "known_wpa3_ssids": sorted(known),
        "transition_bssids": transition,
        "wpa2_only_bssids": wpa2_only,
        "top_bssids": [{**view(m, v), "populations": pops.get(m, [])[:3]}
                       for m, v in ranked[:args.top]],
        # 同一 BSSID 下出现多种 Beacon 形态：伪造 AP 克隆了目标 AP 的地址
        "mixed_bssids": mixed_bssids(pops),
        "n_alerts": len(alerts),
        "alerts_per_hour": per_hour(len(alerts)),
        "alerts": alerts[:args.top],
        "single_frame_alarms": single,
        "single_frame_alarms_per_hour": per_hour(single),
        # 同一 BSSID 下两种及以上 Beacon 形态各自凑够 shape_min_frames 帧；每种组合只报一次
        "n_shape_alerts": len(shape_alerts),
        "shape_alerts": shape_alerts[:args.top],
        "elapsed_sec": round(time.time() - t0, 2),
    }
    _dump(out, args.out)
    return 0


def cmd_scan_csv(args) -> int:
    events, meta = load_sae_events(args.csv)
    out = {"csv": str(args.csv), **meta}
    _dump(out, args.out)
    return 0


def cmd_detect_csv(args) -> int:
    events, meta = load_sae_events(args.csv)
    windows = aggregate_events(events, window_sec=args.window)
    counts = [w["commit"] for w in windows]
    if len(counts) < args.min_windows:
        print(f"too few windows: {len(counts)}")
        return 1
    split = max(1, int(len(counts) * args.train_ratio))
    train = counts[:split]
    mu, sd = fit_normal_params(train)
    det = CusumDetector(mu, sd, k=args.k, h=args.h, alpha=args.alpha)
    det.warmup(train)
    rows = []
    for w in windows:
        stat, alert = det.update(w["commit"])
        rows.append({
            "start": round(w["start"], 3),
            "commit": w["commit"],
            "confirm": w["confirm"],
            "stat": round(stat, 4),
            "alert": bool(alert),
        })
    out = {
        "csv": str(args.csv),
        "window_sec": args.window,
        "meta": meta,
        "windows": len(rows),
        "alerts": sum(1 for r in rows if r["alert"]),
        "rows": rows,
    }
    _dump(out, args.out)
    return 0


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="wpa3-guard")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p1 = sub.add_parser("scan", help="解析 pcap，统计 SAE/Beacon")
    p1.add_argument("--pcap", required=True)
    p1.add_argument("--limit", type=int, default=None)
    p1.add_argument("--fast", action="store_true", help="纯字节解析（快，不支持 Beacon 统计）")
    p1.add_argument("--out", default=None)
    p1.set_defaults(func=cmd_scan)

    p2 = sub.add_parser("detect", help="窗口聚合 + CUSUM 检测")
    p2.add_argument("--pcap", required=True)
    p2.add_argument("--window", type=float, default=10.0)
    p2.add_argument("--k", type=float, default=0.5)
    p2.add_argument("--h", type=float, default=5.0)
    p2.add_argument("--alpha", type=float, default=0.05)
    p2.add_argument("--train-ratio", type=float, default=0.6)
    p2.add_argument("--min-windows", type=int, default=10)
    p2.add_argument("--limit", type=int, default=None)
    p2.add_argument("--fast", action="store_true", help="纯字节解析（快）")
    p2.add_argument("--out", default=None)
    p2.set_defaults(func=cmd_detect)

    p3 = sub.add_parser("scan-csv", help="快速统计官方 CSV")
    p3.add_argument("--csv", required=True)
    p3.add_argument("--out", default=None)
    p3.set_defaults(func=cmd_scan_csv)

    p4 = sub.add_parser("detect-csv", help="CSV 版窗口聚合 + CUSUM")
    p4.add_argument("--csv", required=True)
    p4.add_argument("--window", type=float, default=10.0)
    p4.add_argument("--k", type=float, default=0.5)
    p4.add_argument("--h", type=float, default=5.0)
    p4.add_argument("--alpha", type=float, default=0.05)
    p4.add_argument("--train-ratio", type=float, default=0.6)
    p4.add_argument("--min-windows", type=int, default=10)
    p4.add_argument("--out", default=None)
    p4.set_defaults(func=cmd_detect_csv)

    p5 = sub.add_parser("downgrade", help="Beacon 序列状态机：过渡模式降级检测")
    p5.add_argument("--pcap", required=True)
    p5.add_argument("--delta-t", type=float, default=CONFIG.downgrade.delta_t_sec)
    p5.add_argument("--rssi-margin", type=float, default=CONFIG.downgrade.rssi_margin_db)
    p5.add_argument("--min-frames", type=int, default=2)
    p5.add_argument("--shape-min-frames", type=int, default=CONFIG.downgrade.shape_min_frames,
                    help="形态检查：同一 BSSID 下每种形态至少几帧才参与比较")
    p5.add_argument("--limit", type=int, default=None)
    p5.add_argument("--top", type=int, default=50, help="JSON 里最多列出的 BSSID / 报警条数")
    p5.add_argument("--out", default=None)
    p5.set_defaults(func=cmd_downgrade)

    return ap


def main() -> int:
    args = build_parser().parse_args()
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())


