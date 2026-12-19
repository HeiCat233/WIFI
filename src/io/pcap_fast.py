"""纯字节 pcap 读取 + SAE 帧解析（不经过 scapy）。

scapy 逐包完整解析在 47 MB / 数十万包上需要十几分钟；本模块只读
pcap 记录头与 802.11 固定字段，实测快两个数量级，用于批量扫描。
正确性由 tests/test_smoke.py 与 scapy 版对拍保证。

支持的封装：DLT_IEEE802_11_RADIO (127) 与 DLT_IEEE802_11 (105)。
"""
from __future__ import annotations

import struct
from pathlib import Path
from typing import Iterator

from ..features.sae import GROUP_LEN, SaeFrame


def _read_header(f) -> tuple[str, int, bool]:
    hdr = f.read(24)
    if len(hdr) < 24:
        raise ValueError("not a pcap file")
    magic = hdr[:4]
    if magic == b"\xd4\xc3\xb2\xa1":
        endian, nano = "<", False
    elif magic == b"\xa1\xb2\xc3\xd4":
        endian, nano = ">", False
    elif magic == b"\x4d\x3c\xb2\xa1":
        endian, nano = "<", True
    elif magic == b"\xa1\xb2\x3c\x4d":
        endian, nano = ">", True
    else:
        raise ValueError(f"unsupported pcap magic: {magic.hex()}")
    linktype = struct.unpack(endian + "I", hdr[20:24])[0]
    return endian, linktype, nano


def _mac(b: bytes) -> str:
    return ":".join(f"{x:02x}" for x in b)


def iter_sae_fast(path: str | Path) -> Iterator[SaeFrame]:
    """逐包产出 SAE Commit/Confirm；非 SAE 帧直接跳过。"""
    with open(path, "rb") as f:
        endian, linktype, nano = _read_header(f)
        rec = struct.Struct(endian + "IIII")
        while True:
            head = f.read(16)
            if len(head) < 16:
                return
            ts_sec, ts_frac, incl, _orig = rec.unpack(head)
            data = f.read(incl)
            if len(data) < incl:
                return
            if linktype == 127:
                if len(data) < 4:
                    continue
                off = int.from_bytes(data[2:4], "little")
            elif linktype == 105:
                off = 0
            else:
                continue
            if len(data) < off + 24:
                continue
            fc = data[off]
            ftype = (fc >> 2) & 0x3
            subtype = (fc >> 4) & 0xF
            if ftype != 0 or subtype != 11:
                continue
            body_off = off + 24
            if len(data) < body_off + 6:
                continue
            alg = int.from_bytes(data[body_off:body_off + 2], "little")
            if alg != 3:
                continue
            seq = int.from_bytes(data[body_off + 2:body_off + 4], "little")
            if seq not in (1, 2):
                continue
            addr1 = _mac(data[off + 4:off + 10])
            addr2 = _mac(data[off + 10:off + 16])
            bssid, src = (addr1, addr2) if seq == 1 else (addr2, addr1)
            body = data[body_off + 6:]
            ts = ts_sec + (ts_frac / 1e9 if nano else ts_frac / 1e6)
            if seq == 1:
                group = int.from_bytes(body[0:2], "little") if len(body) >= 2 else None
                scalar = GROUP_LEN.get(group) if group is not None else None
                yield SaeFrame(
                    ts=ts, bssid=bssid, src=src, kind="commit",
                    group=group, scalar_len=scalar,
                    element_len=scalar * 2 if scalar else None,
                    send_confirm=None, raw_len=len(body),
                )
            else:
                send = int.from_bytes(body[0:2], "little") if len(body) >= 2 else None
                yield SaeFrame(
                    ts=ts, bssid=bssid, src=src, kind="confirm",
                    group=None, scalar_len=None, element_len=None,
                    send_confirm=send, raw_len=len(body),
                )
