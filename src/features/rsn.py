"""Beacon / RSN IE 解析，用于过渡模式降级检测。

RSN IE (EID 48) 结构：
    Version(2) GroupCipher(4) PairwiseCount(2) Pairwise(4*n)
    AKMCount(2) AKM(4*m) RSNCapabilities(2)

AKM suite：
    00-0F-AC:2 -> PSK
    00-0F-AC:8 -> SAE

RSN Capabilities：
    bit 6 -> MFPR（PMF required）
    bit 7 -> MFPC（PMF capable）
"""
from __future__ import annotations

from dataclasses import dataclass

from scapy.layers.dot11 import Dot11, Dot11Beacon, Dot11Elt


AKM_PSK = "00-0f-ac:2"
AKM_SAE = "00-0f-ac:8"


@dataclass
class BeaconInfo:
    ts: float
    bssid: str
    ssid: str
    akms: frozenset[str]
    mfpc: bool
    mfpr: bool
    rssi: float | None


def iter_elts(pkt) -> list[tuple[int, bytes]]:
    out: list[tuple[int, bytes]] = []
    elt = pkt.getlayer(Dot11Elt)
    while elt is not None:
        out.append((int(elt.ID), bytes(elt.info)))
        nxt = elt.payload
        elt = nxt.getlayer(Dot11Elt) if nxt is not None else None
    return out


def parse_rsn(body: bytes) -> tuple[frozenset[str], bool, bool] | None:
    if len(body) < 8:
        return None
    pos = 2  # version
    pos += 4  # group cipher
    if pos + 2 > len(body):
        return None
    pairwise_count = int.from_bytes(body[pos:pos + 2], "little")
    pos += 2 + 4 * pairwise_count
    if pos + 2 > len(body):
        return None
    akm_count = int.from_bytes(body[pos:pos + 2], "little")
    pos += 2
    akms: set[str] = set()
    for _ in range(akm_count):
        if pos + 4 > len(body):
            break
        oui = body[pos:pos + 3].hex()
        suite = body[pos + 3]
        akms.add(f"{oui[:2]}-{oui[2:4]}-{oui[4:6]}:{suite}")
        pos += 4
    mfpc = mfpr = False
    if pos + 2 <= len(body):
        caps = int.from_bytes(body[pos:pos + 2], "little")
        mfpr = bool(caps & (1 << 6))
        mfpc = bool(caps & (1 << 7))
    return frozenset(akms), mfpc, mfpr


def parse_beacon(pkt) -> BeaconInfo | None:
    if not pkt.haslayer(Dot11Beacon) or not pkt.haslayer(Dot11):
        return None
    dot11 = pkt[Dot11]
    ssid = ""
    akms: frozenset[str] = frozenset()
    mfpc = mfpr = False
    for eid, info in iter_elts(pkt):
        if eid == 0:
            ssid = info.decode("utf-8", errors="replace")
        elif eid == 48:
            parsed = parse_rsn(info)
            if parsed:
                akms, mfpc, mfpr = parsed
    rssi = None
    if pkt.haslayer("RadioTap"):
        try:
            rssi = float(pkt["RadioTap"].dBm_AntSignal)
        except Exception:
            rssi = None
    return BeaconInfo(
        ts=float(pkt.time),
        bssid=str(dot11.addr2).lower(),
        ssid=ssid,
        akms=akms,
        mfpc=mfpc,
        mfpr=mfpr,
        rssi=rssi,
    )

