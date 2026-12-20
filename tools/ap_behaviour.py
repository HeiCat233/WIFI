"""同一 BSSID 下不止一台设备时，看它们各自发了什么（纯字节扫描，不经过 scapy）。

针对真实抓包里“疑似攻击 AP 克隆了目标 AP 的 BSSID”这种情形：地址一样，只能靠帧的内容和信号强度区分。
对发帧最多的若干 BSSID 统计：
  - 它发出的帧：按帧型和信号一侧（强 / 中 / 弱）计数，给出首末时刻；
  - Beacon 与 Probe Response 的形态（SSID、AKM、Beacon 间隔、PMF 位），按信号一侧分开；
  - 它发出的 Authentication 帧：算法、序号、状态码，按信号一侧分开；
  - 客户端发给它的 Association Request 里带的 AKM；
  - EAPOL 帧的方向和信号一侧。

信号一侧按阈值划分（默认 -34 dBm 及以上为强、-38 dBm 及以下为弱），取自 ForcedWPA2 抓包里
两群 Beacon 的 RSSI 中位数（-43 与 -26 dBm）的中间值。信号强度只能作辅助：
同一种设备对不同帧型的信号可以差很多，归属主要看帧的内容。

用法：
    python tools/ap_behaviour.py                                   # data/raw/*.pcap 全部
    python tools/ap_behaviour.py --pcap data/raw/X.pcap --strong-db -34 --weak-db -38
输出：results/ap_behaviour.json
"""
from __future__ import annotations

import argparse
import json
import statistics
import struct
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from src.features.rsn import parse_rsn  # noqa: E402

TYPE = {0: "mgmt", 1: "ctrl", 2: "data", 3: "ext"}
SUBTYPE = {
    0: {0: "AssocReq", 1: "AssocResp", 2: "ReassocReq", 3: "ReassocResp", 4: "ProbeReq",
        5: "ProbeResp", 8: "Beacon", 9: "ATIM", 10: "Disassoc", 11: "Auth", 12: "Deauth",
        13: "Action", 14: "ActionNoAck"},
    1: {8: "BlockAckReq", 9: "BlockAck", 10: "PS-Poll", 11: "RTS", 12: "CTS", 13: "ACK"},
    2: {0: "Data", 4: "Null", 8: "QoSNull", 12: "QoSData"},
}
CTRL_HAS_TA = {8, 9, 10, 11, 14, 15}       # 这些控制帧的第 2 个地址才是发送方
AUTH_ALG = {0: "Open", 1: "Shared", 2: "FT", 3: "SAE"}
AKM_NAME = {"00-0f-ac:0": "802.1X", "00-0f-ac:1": "PSK", "00-0f-ac:2": "PSK", "00-0f-ac:4": "FT-PSK",
            "00-0f-ac:6": "PSK-SHA256", "00-0f-ac:8": "SAE"}
IE_RSN = 48
SNAP_EAPOL = b"\xaa\xaa\x03\x00\x00\x00\x88\x8e"
# radiotap 字段：位号 -> (长度, 对齐)，对齐以 radiotap 头的起点为基准
RADIOTAP = {0: (8, 8), 1: (1, 1), 2: (1, 1), 3: (4, 2), 4: (2, 2), 5: (1, 1), 6: (1, 1), 7: (2, 2),
            8: (2, 2), 9: (2, 2), 10: (1, 1), 11: (1, 1), 12: (1, 1), 13: (2, 2), 14: (2, 2),
            15: (1, 1), 16: (1, 1), 17: (8, 4), 18: (3, 1), 19: (8, 4), 20: (12, 2), 21: (12, 8)}
MAGIC = {b"\xd4\xc3\xb2\xa1": ("<", False), b"\xa1\xb2\xc3\xd4": (">", False),
         b"\x4d\x3c\xb2\xa1": ("<", True), b"\xa1\xb2\x3c\x4d": (">", True)}
LINKTYPE_RADIO, LINKTYPE_DOT11 = 127, 105


def records(path: Path):
    """逐条产出 (时间戳, 记录字节, 链路类型)。"""
    with path.open("rb") as f:
        hdr = f.read(24)
        if len(hdr) < 24 or hdr[:4] not in MAGIC:
            raise ValueError(f"{path.name}: 不是支持的 pcap 格式")
        endian, nano = MAGIC[hdr[:4]]
        linktype = struct.unpack(endian + "I", hdr[20:24])[0]
        rec = struct.Struct(endian + "IIII")
        while True:
            head = f.read(16)
            if len(head) < 16:
                return
            ts_sec, ts_frac, incl, _ = rec.unpack(head)
            data = f.read(incl)
            if len(data) < incl:
                return
            yield ts_sec + (ts_frac / 1e9 if nano else ts_frac / 1e6), data, linktype


def dbm_signal(data: bytes) -> int | None:
    """第一个 present 字里的 dBm Antenna Signal（与 scapy 的 RadioTap.dBm_AntSignal 逐帧核对过）。"""
    if len(data) < 8:
        return None
    nwords, pos = 0, 4
    while len(data) >= pos + 4:
        word = int.from_bytes(data[pos:pos + 4], "little")
        nwords += 1
        pos += 4
        if not word >> 31 & 1:              # 没有后续的 present 字
            break
    present = int.from_bytes(data[4:8], "little")
    off = 4 + 4 * nwords
    for bit in range(5):                    # 跳过信号字段前面的字段
        if present >> bit & 1:
            size, align = RADIOTAP[bit]
            off = (off + align - 1) // align * align + size
    if not present >> 5 & 1 or off >= len(data):
        return None
    v = data[off]
    return v - 256 if v > 127 else v


def mac(b: bytes) -> str:
    return ":".join(f"{x:02x}" for x in b)


def ies(data: bytes, body: int) -> dict[int, bytes]:
    """信息元素：{id: 内容}。"""
    out: dict[int, bytes] = {}
    p = body
    while p + 2 <= len(data):
        ie_id, ie_len = data[p], data[p + 1]
        if ie_id == 255:
            break
        out.setdefault(ie_id, data[p + 2:p + 2 + ie_len])
        p += 2 + ie_len
    return out


def akm_names(akms) -> list[str]:
    return sorted(AKM_NAME.get(a, a) for a in akms) or ["(none)"]


def shape_of(data: bytes, body: int) -> tuple:
    """Beacon / Probe Response 的形态：(SSID, AKM, Beacon 间隔, privacy, PMF capable, PMF required)。"""
    e = ies(data, body + 12)
    rsn = parse_rsn(e[IE_RSN]) if IE_RSN in e else None
    cap = int.from_bytes(data[body + 10:body + 12], "little")
    return (
        e.get(0, b"").decode("utf-8", "replace"),
        tuple(akm_names(rsn[0])) if rsn and rsn[0] else (),
        int.from_bytes(data[body + 8:body + 10], "little"),
        bool(cap & 0x0010),
        rsn[1] if rsn else False,
        rsn[2] if rsn else False,
    )


class _Tally:
    """按 key 计数，并记下每个 key 的信号强度和首末时刻。"""

    def __init__(self) -> None:
        self.n: Counter = Counter()
        self.rssi: dict = {}
        self.span: dict = {}

    def add(self, key, rssi: int | None, rel: float) -> None:
        self.n[key] += 1
        if rssi is not None:
            self.rssi.setdefault(key, []).append(rssi)
        span = self.span.setdefault(key, [rel, rel])
        span[1] = rel

    def rows(self, keys=None) -> dict:
        keys = self.n if keys is None else keys
        return {k: {"frames": self.n[k],
                    "median_rssi": statistics.median(self.rssi[k]) if self.rssi.get(k) else None,
                    "first_sec": round(self.span[k][0], 1), "last_sec": round(self.span[k][1], 1)}
                for k in keys}


def scan(path: Path, strong_db: int, weak_db: int, top: int) -> dict:
    sent: Counter = Counter()                 # 每个地址发出的帧数
    by_type: dict[str, _Tally] = {}
    shapes: dict[str, _Tally] = {}             # Beacon / Probe Response 的形态
    auth: dict[str, _Tally] = {}               # 作为发送方的 Authentication 帧
    assoc_req: dict[str, Counter] = {}         # 作为接收方的 Association Request
    eapol: dict[str, Counter] = {}
    t_first = t_last = None
    packets = 0

    def tally(store: dict, addr: str) -> _Tally:
        return store.setdefault(addr, _Tally())

    for ts, data, linktype in records(path):
        packets += 1
        if t_first is None:
            t_first = ts
        t_last = ts
        off = int.from_bytes(data[2:4], "little") if linktype == LINKTYPE_RADIO else 0
        if linktype not in (LINKTYPE_RADIO, LINKTYPE_DOT11) or len(data) < off + 24:
            continue
        fc = data[off]
        ftype, sub = (fc >> 2) & 3, (fc >> 4) & 15
        frame = SUBTYPE.get(ftype, {}).get(sub, f"sub{sub}")
        r = dbm_signal(data) if linktype == LINKTYPE_RADIO else None
        band = ("noRSSI" if r is None
                else "strong" if r >= strong_db else "weak" if r <= weak_db else "mid")
        rel = ts - t_first
        hdrlen = 24 + (4 if fc & 0x03 == 0x03 else 0)
        a1 = mac(data[off + 4:off + 10])
        has_ta = ftype != 3 and (ftype != 1 or sub in CTRL_HAS_TA)
        body = off + hdrlen
        is_eapol = (ftype == 2 and len(data) >= body + 10
                    and (data[body:body + 8] == SNAP_EAPOL or data[body + 2:body + 10] == SNAP_EAPOL))
        if has_ta:
            ta = mac(data[off + 10:off + 16])
            sent[ta] += 1
            tally(by_type, ta).add((TYPE[ftype], frame, band), r, rel)
            if ftype == 0 and sub in (5, 8) and len(data) >= body + 12:
                tally(shapes, ta).add((frame, band, shape_of(data, body)), r, rel)
            elif ftype == 0 and sub == 11 and len(data) >= body + 6:
                alg = int.from_bytes(data[body:body + 2], "little")
                seq = int.from_bytes(data[body + 2:body + 4], "little")
                st = int.from_bytes(data[body + 4:body + 6], "little")
                tally(auth, ta).add((band, AUTH_ALG.get(alg, str(alg)), seq, st), r, rel)
            if is_eapol:
                eapol.setdefault(ta, Counter())[("AP->STA", band)] += 1
        if ftype == 0 and sub == 0 and len(data) >= body + 4:
            e = ies(data, body + 4)
            rsn = parse_rsn(e[IE_RSN]) if IE_RSN in e else None
            assoc_req.setdefault(a1, Counter())[
                (e.get(0, b"").decode("utf-8", "replace"),
                 tuple(akm_names(rsn[0])) if rsn and rsn[0] else ())] += 1
        if is_eapol:
            eapol.setdefault(a1, Counter())[("STA->AP", "n/a")] += 1

    out = []
    for m, _n in sent.most_common(top):
        s, a = shapes.get(m), auth.get(m)
        row = {
            "bssid": m,
            "sent_frames": sent[m],
            "sent_by_type": [
                {"type": k[0], "frame": k[1], "band": k[2], **v}
                for k, v in tally(by_type, m).rows().items()],
            "beacon_shapes": [] if s is None else [
                {"frame": k[0], "band": k[1], **_shape_fields(k[2]), **v}
                for k, v in s.rows().items()],
            "auth_sent": [] if a is None else [
                {"band": k[0], "alg": k[1], "seq": k[2], "status": k[3], **v}
                for k, v in a.rows().items()],
            "assoc_req_akm": [{"ssid": k[0], "akms": list(k[1]), "frames": n}
                              for k, n in assoc_req.get(m, Counter()).most_common()],
            "eapol": {f"{k[0]}/{k[1]}": n for k, n in sorted(eapol.get(m, Counter()).items())},
        }
        out.append(row)
    return {
        "file": path.name,
        "packets": packets,
        "duration_sec": round(t_last - t_first, 1) if packets else 0.0,
        "bands_dbm": {"strong_at_or_above": strong_db, "weak_at_or_below": weak_db},
        "addresses_sending": len(sent),
        "bssids_reported": len(out),
        "bssids": out,
    }


def _shape_fields(sig: tuple) -> dict:
    return {"ssid": sig[0], "ssid_hidden": sig[0] == "", "akms": list(sig[1]) or ["(none)"],
            "beacon_int": sig[2], "privacy": sig[3], "pmf_capable": sig[4], "pmf_required": sig[5]}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--pcap", action="append", default=None, help="可重复；不给则用 data/raw/*.pcap")
    ap.add_argument("--strong-db", type=int, default=-34)
    ap.add_argument("--weak-db", type=int, default=-38)
    ap.add_argument("--top", type=int, default=20, help="最多列出多少个发帧最多的地址")
    ap.add_argument("--out", default="results/ap_behaviour.json")
    args = ap.parse_args()

    paths = [Path(p) for p in args.pcap] if args.pcap else sorted((ROOT / "data/raw").glob("*.pcap"))
    if not paths:
        print("no pcap found (use --pcap or put files in data/raw/)")
        return 1

    result = {"strong_db": args.strong_db, "weak_db": args.weak_db, "pcaps": {}}
    for p in paths:
        rec = scan(p, args.strong_db, args.weak_db, args.top)
        result["pcaps"][p.stem] = rec
        print(f"{p.name}: {rec['packets']} packets, {rec['duration_sec']} s, "
              f"{rec['addresses_sending']} addresses sent frames")
        for row in rec["bssids"][:1]:
            for s in row["beacon_shapes"]:
                print(f"  {row['bssid']} {s['frame']}: "
                      f"{'hidden SSID' if s['ssid_hidden'] else s['ssid']} {s['akms']} "
                      f"{s['beacon_int']} TU, {s['band']}, {s['frames']} frames, "
                      f"{s['first_sec']}-{s['last_sec']} s, median {s['median_rssi']} dBm")
            for a in row["auth_sent"]:
                print(f"  {row['bssid']} Auth {a['alg']} seq {a['seq']} status {a['status']}: "
                      f"{a['band']}, {a['frames']} frames, {a['first_sec']}-{a['last_sec']} s")
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"written: {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
