"""半合成 SAE Flood 注入。

用途：
- 数据集没有独立 normal pcap、也没有逐帧标签时，用正常段 + 已知速率注入，
  得到精确 ground truth，做逐帧敏感性分析；
- 注入速率与伪造 MAC 数按官方 Dragondrain 参数设定（见 Readme.txt）。

注意：半合成结果只作补充，不替代真实数据主结果。
"""
from __future__ import annotations

import argparse
import json
import os
import random
from pathlib import Path

from scapy.layers.dot11 import Dot11, Dot11Auth, RadioTap
from scapy.packet import Raw
from scapy.utils import PcapReader, PcapWriter


def make_commit(ts: float, bssid: str, src: str, group: int = 19) -> object:
    body = group.to_bytes(2, "little") + os.urandom(32) + os.urandom(64)
    pkt = (
        RadioTap()
        / Dot11(type=0, subtype=11, addr1=bssid, addr2=src, addr3=bssid)
        / Dot11Auth(algo=3, seqnum=1, status=0)
        / Raw(body)
    )
    pkt.time = ts
    return pkt


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--pcap-in", required=True)
    ap.add_argument("--pcap-out", required=True)
    ap.add_argument("--bssid", default="aa:bb:cc:dd:ee:ff")
    ap.add_argument("--start", type=float, default=60.0, help="相对开始的秒数")
    ap.add_argument("--duration", type=float, default=60.0)
    ap.add_argument("--rate", type=float, default=100.0, help="每秒伪造 Commit 数")
    ap.add_argument("--mac-count", type=int, default=64)
    ap.add_argument("--max-packets", type=int, default=200000)
    ap.add_argument("--seed", type=int, default=20261209)
    ap.add_argument("--label-out", default=None)
    args = ap.parse_args()

    random.seed(args.seed)
    packets = []
    with PcapReader(args.pcap_in) as reader:
        for i, pkt in enumerate(reader):
            if i >= args.max_packets:
                break
            packets.append(pkt)
    if not packets:
        print("empty pcap")
        return 1

    t0 = float(packets[0].time)
    attack_start = t0 + args.start
    attack_end = attack_start + args.duration

    macs = [
        "02:00:00:%02x:%02x:%02x" % (i >> 16 & 0xFF, i >> 8 & 0xFF, i & 0xFF)
        for i in range(args.mac_count)
    ]

    injected = []
    n = int(args.duration * args.rate)
    for i in range(n):
        ts = attack_start + i / args.rate
        injected.append(make_commit(ts, args.bssid, random.choice(macs)))

    merged = sorted(packets + injected, key=lambda p: float(p.time))
    out = Path(args.pcap_out)
    out.parent.mkdir(parents=True, exist_ok=True)
    with PcapWriter(str(out), sync=True) as writer:
        for pkt in merged:
            writer.write(pkt)

    label = {
        "source_pcap": args.pcap_in,
        "output_pcap": args.pcap_out,
        "t0": t0,
        "attack_start": attack_start,
        "attack_end": attack_end,
        "rate": args.rate,
        "mac_count": args.mac_count,
        "injected": len(injected),
        "synthetic": True,
    }
    if args.label_out:
        Path(args.label_out).write_text(
            json.dumps(label, ensure_ascii=False, indent=2), encoding="utf-8"
        )
    print(json.dumps(label, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
