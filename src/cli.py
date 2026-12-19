"""命令行入口。

用法（在项目根目录）：
    python -m src.cli scan  --pcap data/raw/SAE_Auth.pcap --out results/scan.json
    python -m src.cli detect --pcap data/raw/SAE_Auth.pcap --window 10 --out results/detect.json
    python -m src.cli scan-csv --csv data/raw/SAE_Auth.csv --out results/scan_csv.json
"""
from __future__ import annotations

import argparse
import json
from collections import Counter
from pathlib import Path

from .detect.cusum import CusumDetector, fit_normal_params
from .features.rsn import AKM_PSK, AKM_SAE, parse_beacon
from .features.sae import parse_sae
from .features.windows import aggregate, series_by_bssid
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

    return ap


def main() -> int:
    args = build_parser().parse_args()
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())


