"""SAE Authentication 帧解析。

802.11 Authentication 管理帧：
    FC(2) Dur(2) Addr1(6) Addr2(6) Addr3(6) Seq(2)
    Algorithm(2) TransactionSeq(2) StatusCode(2) Body...

SAE（RFC 7664 / IEEE 802.11-2020）：
    Algorithm = 3
    TransactionSeq = 1 -> Commit
    TransactionSeq = 2 -> Confirm

Commit body：
    Group(2) | Scalar(L) | Element(2L) | [Token]
    group 19 (P-256): L=32
    group 20 (P-384): L=48
    group 21 (P-521): L=66

Confirm body：
    SendConfirm(2) | Confirm(32)
"""
from __future__ import annotations

from dataclasses import dataclass

from scapy.layers.dot11 import Dot11, Dot11Auth


GROUP_LEN = {19: 32, 20: 48, 21: 66}


@dataclass
class SaeFrame:
    ts: float
    bssid: str
    src: str
    kind: str          # "commit" | "confirm"
    group: int | None
    scalar_len: int | None
    element_len: int | None
    send_confirm: int | None
    raw_len: int


def _mac(value) -> str:
    return str(value).lower()


def parse_sae(pkt) -> SaeFrame | None:
    """从一个包中解析 SAE Commit/Confirm；不是 SAE 帧则返回 None。"""
    if not pkt.haslayer(Dot11Auth) or not pkt.haslayer(Dot11):
        return None
    auth = pkt[Dot11Auth]
    if int(auth.algo) != 3:
        return None
    seq = int(auth.seqnum)
    if seq not in (1, 2):
        return None

    dot11 = pkt[Dot11]
    # 方向随事务序号变化：
    #   Commit  STA -> AP，Addr1 = AP(BSSID)，Addr2 = STA；
    #   Confirm AP  -> STA，Addr2 = AP(BSSID)，Addr1 = STA。
    # 若一律取 Addr1 当 BSSID，Confirm 会被归到 STA 名下，窗口计数被拆散。
    if seq == 1:
        bssid, src = _mac(dot11.addr1), _mac(dot11.addr2)
    else:
        bssid, src = _mac(dot11.addr2), _mac(dot11.addr1)

    body = bytes(auth.payload) if auth.payload else b""
    if seq == 1:
        if len(body) < 2:
            return None
        group = int.from_bytes(body[0:2], "little")
        scalar_len = GROUP_LEN.get(group)
        element_len = scalar_len * 2 if scalar_len else None
        return SaeFrame(
            ts=float(pkt.time),
            bssid=bssid,
            src=src,
            kind="commit",
            group=group,
            scalar_len=scalar_len,
            element_len=element_len,
            send_confirm=None,
            raw_len=len(body),
        )

    send_confirm = int.from_bytes(body[0:2], "little") if len(body) >= 2 else None
    return SaeFrame(
        ts=float(pkt.time),
        bssid=bssid,
        src=src,
        kind="confirm",
        group=None,
        scalar_len=None,
        element_len=None,
        send_confirm=send_confirm,
        raw_len=len(body),
    )

