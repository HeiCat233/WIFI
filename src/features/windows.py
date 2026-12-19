"""按时间窗聚合 SAE 帧特征。"""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field

from .sae import SaeFrame


@dataclass
class WindowFeature:
    bssid: str
    start: float
    end: float
    commit_count: int = 0
    confirm_count: int = 0
    macs: set[str] = field(default_factory=set)

    @property
    def distinct_macs(self) -> int:
        return len(self.macs)

    @property
    def confirm_ratio(self) -> float:
        total = self.commit_count + self.confirm_count
        return self.confirm_count / total if total else 0.0


def aggregate(
    frames: list[SaeFrame], window_sec: float = 10.0
) -> list[WindowFeature]:
    """把 SAE 帧按 (bssid, 固定窗口) 聚合。

    窗口起点用全局最小时间戳对齐，保证不同 BSSID 的窗口可比。
    """
    if not frames:
        return []
    t0 = min(f.ts for f in frames)
    buckets: dict[tuple[str, int], WindowFeature] = {}
    for f in frames:
        idx = int((f.ts - t0) // window_sec)
        key = (f.bssid, idx)
        w = buckets.get(key)
        if w is None:
            start = t0 + idx * window_sec
            w = WindowFeature(bssid=f.bssid, start=start, end=start + window_sec)
            buckets[key] = w
        if f.kind == "commit":
            w.commit_count += 1
            w.macs.add(f.src)
        else:
            w.confirm_count += 1
    return sorted(buckets.values(), key=lambda w: (w.bssid, w.start))


def series_by_bssid(
    windows: list[WindowFeature],
) -> dict[str, list[WindowFeature]]:
    out: dict[str, list[WindowFeature]] = defaultdict(list)
    for w in windows:
        out[w.bssid].append(w)
    for v in out.values():
        v.sort(key=lambda w: w.start)
    return dict(out)
