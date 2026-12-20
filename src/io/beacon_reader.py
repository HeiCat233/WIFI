"""快速 Beacon 读取（先按字节筛选，只对 Beacon 帧做 scapy 解析）。

scapy 逐包完整解析在 47 MB 上需要十几分钟，而 Beacon 只占其中一部分；
先用帧控制字节筛出 Beacon，再交给 parse_beacon，其余帧不经过 scapy。

支持的封装与 pcap_fast 相同：DLT_IEEE802_11_RADIO (127) 与 DLT_IEEE802_11 (105)。
pcapng 等不支持的格式退回 scapy 逐包读取。
"""
from __future__ import annotations

import struct
from pathlib import Path
from typing import Iterator

from scapy.layers.dot11 import Dot11, RadioTap

from ..features.rsn import BeaconInfo, parse_beacon
from .pcap_fast import _read_header
from .pcap_reader import iter_packets

BEACON_FC = 0x80      # Frame Control 首字节：管理帧(type=0) + Beacon(subtype=8)
LINKTYPE_RADIO = 127  # radiotap 头 + 802.11
LINKTYPE_DOT11 = 105  # 裸 802.11


def _beacon_from_record(data: bytes, linktype: int, ts: float) -> BeaconInfo | None:
    off = int.from_bytes(data[2:4], "little") if linktype == LINKTYPE_RADIO else 0
    if len(data) < off + 24 or data[off] != BEACON_FC:
        return None
    pkt = RadioTap(data) if linktype == LINKTYPE_RADIO else Dot11(data)
    pkt.time = ts
    return parse_beacon(pkt)


def _iter_beacons_scapy(path: str | Path, limit: int | None) -> Iterator[tuple[int, BeaconInfo]]:
    for n, pkt in enumerate(iter_packets(path, limit=limit), start=1):
        b = parse_beacon(pkt)
        if b is not None:
            yield n, b


def iter_beacons(path: str | Path, limit: int | None = None) -> Iterator[tuple[int, BeaconInfo]]:
    """逐帧产出 (帧号, BeaconInfo)；帧号与 tshark 的 frame.number 一致，从 1 起。"""
    try:
        with open(path, "rb") as f:
            endian, linktype, nano = _read_header(f)
    except ValueError:
        # pcapng 等 pcap_fast 不认的格式：退回 scapy 逐包读取
        yield from _iter_beacons_scapy(path, limit)
        return
    if linktype not in (LINKTYPE_RADIO, LINKTYPE_DOT11):
        yield from _iter_beacons_scapy(path, limit)
        return
    rec = struct.Struct(endian + "IIII")
    with open(path, "rb") as f:
        f.seek(24)
        n = 0
        while True:
            head = f.read(16)
            if len(head) < 16:
                return
            ts_sec, ts_frac, incl, _ = rec.unpack(head)
            data = f.read(incl)
            if len(data) < incl:
                return
            n += 1
            if limit is not None and n > limit:
                return
            ts = ts_sec + (ts_frac / 1e9 if nano else ts_frac / 1e6)
            b = _beacon_from_record(data, linktype, ts)
            if b is not None:
                yield n, b
