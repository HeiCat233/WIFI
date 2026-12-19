"""pcap / pcapng 逐包读取。"""
from __future__ import annotations

from pathlib import Path
from typing import Iterator

from scapy.utils import PcapReader


def iter_packets(path: str | Path, limit: int | None = None) -> Iterator:
    """逐包迭代，避免把 1 GB pcap 一次性读进内存。"""
    with PcapReader(str(path)) as reader:
        for i, pkt in enumerate(reader):
            if limit is not None and i >= limit:
                break
            yield pkt


def count_packets(path: str | Path) -> int:
    n = 0
    for _ in iter_packets(path):
        n += 1
    return n

