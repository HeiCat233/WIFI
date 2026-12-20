"""RSN 解析核对：把本项目的 parse_beacon 与 tshark 的解析结果按帧号逐帧比较。

用法：
    # 1) 在虚拟机里导出参考答案（pcap 与脚本都放在共享文件夹里）
    bash tshark_reference.sh ForcedWPA2_WPA3Only.pcap ForcedWPA2_WPA3Only.csv
    # 2) 本机
    python tools/check_rsn_parser.py --pcap data/raw/ForcedWPA2_WPA3Only.pcap \
        --tshark-csv data/derived/tshark/ForcedWPA2_WPA3Only.csv --out results/rsn_check.json

输出：一致率、不一致的分类计数和若干例子。
"""
from __future__ import annotations

import argparse
import csv
import json
import re
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.features.rsn import BeaconInfo  # noqa: E402
from src.io.beacon_reader import iter_beacons  # noqa: E402


def _oui(text: str) -> str:
    """把 tshark 的 OUI 写法统一成本项目的 00-0f-ac。

    tshark -T fields 把 24 位 OUI 输出成十进制整数（00:0f:ac -> 4012）；
    图形界面里的写法是冒号分隔的十六进制。
    """
    t = text.strip().lower()
    hexs = f"{int(t):06x}" if t.isdigit() else re.sub(r"[^0-9a-f]", "", t)
    return f"{hexs[:2]}-{hexs[2:4]}-{hexs[4:6]}" if len(hexs) >= 6 else ""


def _akms(row: dict) -> frozenset[str]:
    types = [t.strip() for t in row["wlan.rsn.akms.type"].split(",") if t.strip()]
    ouis = [o.strip() for o in row["wlan.rsn.akms.oui"].split(",") if o.strip()]
    out = set()
    for i, t in enumerate(types):
        oui = _oui(ouis[i]) if i < len(ouis) else "00-0f-ac"
        out.add(f"{oui}:{t}")
    return frozenset(out)


def _flag(text: str) -> bool:
    return text.strip().lower() in ("1", "true")


def load_tshark(path: Path) -> dict[int, dict]:
    out = {}
    with path.open(encoding="utf-8", newline="") as f:
        for row in csv.DictReader(f):
            out[int(row["frame.number"])] = {
                "akms": _akms(row),
                "mfpc": _flag(row["wlan.rsn.capabilities.mfpc"]),
                "mfpr": _flag(row["wlan.rsn.capabilities.mfpr"]),
                "bssid": row["wlan.bssid"].strip().lower(),
                "ssid": row["wlan.ssid"],
                "truncated": int(row["frame.cap_len"] or 0) < int(row["frame.len"] or 0),
            }
    return out


def compare(pcap: Path, tshark_csv: Path) -> dict:
    ours: dict[int, BeaconInfo] = dict(iter_beacons(pcap))
    ref = load_tshark(tshark_csv)
    both = sorted(set(ours) & set(ref))
    cat: Counter[str] = Counter()
    diff_frames: list[dict] = []
    for n in both:
        o, r = ours[n], ref[n]
        if o.akms == r["akms"]:
            cat["both_none" if not o.akms else "akm_equal"] += 1
        elif not o.akms:
            cat["ours_none_tshark_has"] += 1
        elif not r["akms"]:
            cat["tshark_none_ours_has"] += 1
        else:
            cat["akm_set_differs"] += 1
        if o.akms != r["akms"] or o.mfpc != r["mfpc"] or o.mfpr != r["mfpr"] \
                or o.bssid != r["bssid"]:
            diff_frames.append({
                "frame": n, "ours": _view(o),
                "tshark": {k: (sorted(v) if isinstance(v, frozenset) else v) for k, v in r.items()},
            })
    n_beacon = len(ref)
    none_frames = [n for n in both if not ref[n]["akms"]]
    return {
        "pcap": str(pcap),
        "tshark_csv": str(tshark_csv),
        "beacons_ours": len(ours),
        "beacons_tshark": n_beacon,
        "only_ours": len(set(ours) - set(ref)),
        "only_tshark": len(set(ref) - set(ours)),
        "compared": len(both),
        "categories": dict(cat),
        "akm_agreement": round(cat["akm_equal"] + cat["both_none"], 0) / len(both) if both else None,
        "mfpc_agreement": round(sum(1 for n in both if ours[n].mfpc == ref[n]["mfpc"]) / len(both), 4) if both else None,
        "mfpr_agreement": round(sum(1 for n in both if ours[n].mfpr == ref[n]["mfpr"]) / len(both), 4) if both else None,
        "bssid_agreement": round(sum(1 for n in both if ours[n].bssid == ref[n]["bssid"]) / len(both), 4) if both else None,
        "no_akm_frames": len(none_frames),
        "no_akm_frames_truncated": sum(1 for n in none_frames if ref[n]["truncated"]),
        "all_frames_truncated": sum(1 for n in both if ref[n]["truncated"]),
        "mismatching_frames": len(diff_frames),
        "mismatch_examples": diff_frames[:20],
    }


def _view(b: BeaconInfo) -> dict:
    return {"akms": sorted(b.akms), "mfpc": b.mfpc, "mfpr": b.mfpr, "bssid": b.bssid}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--pcap", action="append", required=True,
                    help="可重复；与 --tshark-csv 一一对应")
    ap.add_argument("--tshark-csv", action="append", required=True,
                    help="可重复；与 --pcap 一一对应")
    ap.add_argument("--out", default=None)
    args = ap.parse_args()
    if len(args.pcap) != len(args.tshark_csv):
        ap.error("--pcap 与 --tshark-csv 的数量必须相同")

    results = []
    for pcap, csv in zip(args.pcap, args.tshark_csv):
        res = compare(Path(pcap), Path(csv))
        results.append(res)
        n = res["compared"]
        print(f"\n{pcap}")
        print(f"beacons: ours {res['beacons_ours']}, tshark {res['beacons_tshark']}, "
              f"only ours {res['only_ours']}, only tshark {res['only_tshark']}")
        print(f"compared {n} frames")
        for key in ("both_none", "akm_equal", "ours_none_tshark_has", "tshark_none_ours_has",
                    "akm_set_differs"):
            v = res["categories"].get(key, 0)
            print(f"  {key:24s} {v:7d}  {v / n:6.1%}" if n else f"  {key:24s} {v:7d}")
        print(f"no-AKM frames: {res['no_akm_frames']} "
              f"(truncated: {res['no_akm_frames_truncated']}); "
              f"truncated frames total: {res['all_frames_truncated']}")
        print(f"AKM agreement {res['akm_agreement']}, MFPC {res['mfpc_agreement']}, "
              f"MFPR {res['mfpr_agreement']}, BSSID {res['bssid_agreement']}")
        for ex in res["mismatch_examples"][:10]:
            print("  mismatch:", json.dumps(ex, ensure_ascii=False))

    if args.out:
        out = results[0] if len(results) == 1 else {"pcaps": results}
        p = Path(args.out)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(out, ensure_ascii=False, indent=2), encoding="utf-8")
        print(f"\nwritten: {p}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
