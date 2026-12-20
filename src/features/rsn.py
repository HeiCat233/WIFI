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

import statistics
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
    beacon_int: int | None = None   # Beacon 间隔（TU）
    cap_info: int | None = None     # Capability Information 字段
    frame_len: int | None = None    # 802.11 帧长（字节，按抓到的内容算）


def beacon_signature(b: BeaconInfo) -> tuple:
    """Beacon 的“形态”：SSID、AKM 集合、Beacon 间隔、privacy 位、PMF 位。

    同一个 BSSID 下出现多种形态，说明不止一台设备在用这个地址（或者 AP 被重新配置过）。
    """
    return (b.ssid, tuple(sorted(b.akms)), b.beacon_int,
            None if b.cap_info is None else bool(b.cap_info & 0x0010), b.mfpc, b.mfpr)


def signature_row(sig: tuple, frames: int = 0, rssi: float | None = None,
                  first_ts: float | None = None, last_ts: float | None = None) -> dict:
    """把形态元组写成可以直接放进 JSON 的字段。"""
    return {
        "ssid": sig[0],
        "ssid_hidden": sig[0] == "",
        "akms": list(sig[1]) or ["(none)"],
        "beacon_int": sig[2],
        "privacy": sig[3],
        "pmf_capable": sig[4],
        "pmf_required": sig[5],
        "frames": frames,
        "median_rssi": rssi,
        "first_ts": first_ts,
        "last_ts": last_ts,
    }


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
    # scapy 的 cap 字段按大端解释，int() 得到的是字节交换后的值；这里直接按原始字节（小端）读
    head = bytes(pkt[Dot11Beacon])[:12]
    return BeaconInfo(
        ts=float(pkt.time),
        bssid=str(dot11.addr2).lower(),
        ssid=ssid,
        akms=akms,
        mfpc=mfpc,
        mfpr=mfpr,
        rssi=rssi,
        beacon_int=int.from_bytes(head[8:10], "little"),
        cap_info=int.from_bytes(head[10:12], "little"),
        frame_len=len(pkt[Dot11]),
    )


def bssid_populations(beacons) -> dict[str, list[dict]]:
    """按形态拆分每个 BSSID 的 Beacon，返回 {bssid: [形态统计, ...]}（按帧数降序）。

    用来在真实抓包里发现“同一 BSSID、不同 Beacon 形态”的情况（伪造 AP 克隆了目标 AP 的地址）。
    每种形态的字段见 signature_row。
    """
    groups: dict[tuple[str, tuple], list[BeaconInfo]] = {}
    for b in beacons:
        groups.setdefault((b.bssid, beacon_signature(b)), []).append(b)
    out: dict[str, list[dict]] = {}
    for (bssid, sig), rows in groups.items():
        rssi = [b.rssi for b in rows if b.rssi is not None]
        out.setdefault(bssid, []).append(signature_row(
            sig, len(rows), statistics.median(rssi) if rssi else None, rows[0].ts, rows[-1].ts))
    for rows in out.values():
        rows.sort(key=lambda r: -r["frames"])
    return out


def mixed_bssids(populations: dict[str, list[dict]], min_frames: int = 5,
                 min_share: float = 0.01) -> list[str]:
    """同一 BSSID 下至少两种形态都占了一定帧数，返回这些 BSSID。"""
    out = []
    for bssid, rows in populations.items():
        total = sum(r["frames"] for r in rows)
        n = sum(1 for r in rows if r["frames"] >= min_frames and r["frames"] >= min_share * total)
        if n >= 2:
            out.append(bssid)
    return sorted(out)

