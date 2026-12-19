"""窗口级标签协议。

数据集只有“整文件场景标签”，没有逐帧标签，因此：
- 主评估：窗口级（10 s）；
- 标签来源优先级：人工标注 > 帧速率突变 > pcap 级投影；
- 边界窗口（攻击开始/结束前后各 1 个）排除。
"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass
class WindowLabel:
    start: float
    end: float
    label: int          # 1=攻击, 0=正常
    source: str         # "manual" | "rate_shift" | "pcap"


def window_labels(
    t0: float,
    t1: float,
    window_sec: float,
    attack_start: float | None = None,
    attack_end: float | None = None,
    exclude_boundary: int = 1,
    source: str = "manual",
) -> list[WindowLabel]:
    """把 [t0, t1] 切成固定窗口并打标签。

    attack_start/end 为 None 时，整段按 pcap 级标签处理（由调用方决定）。
    """
    out: list[WindowLabel] = []
    n = int((t1 - t0) // window_sec)
    for i in range(n):
        s = t0 + i * window_sec
        e = s + window_sec
        if attack_start is None or attack_end is None:
            label = 0
        else:
            # 边界窗口排除
            in_attack = not (e <= attack_start or s >= attack_end)
            near_boundary = (
                abs(s - attack_start) < window_sec * exclude_boundary
                or abs(e - attack_end) < window_sec * exclude_boundary
            )
            if near_boundary:
                continue
            label = 1 if in_attack else 0
        out.append(WindowLabel(s, e, label, source))
    return out


def detect_rate_shift(
    timestamps: list[float],
    window_sec: float = 1.0,
    min_gap_windows: int = 5,
) -> float | None:
    """用帧速率突变粗略定位攻击开始时间。

    做法：1 s 桶计数 -> 对每个候选点，比较前后各 min_gap_windows 个桶的均值，
    取比值最大的点。仅作为弱标注，报告里需声明并人工核对。
    """
    if len(timestamps) < 10:
        return None
    t0 = min(timestamps)
    n = int((max(timestamps) - t0) // window_sec) + 1
    counts = [0] * n
    for t in timestamps:
        counts[int((t - t0) // window_sec)] += 1

    best_idx, best_ratio = None, 0.0
    for i in range(min_gap_windows, n - min_gap_windows):
        before = sum(counts[i - min_gap_windows:i]) / min_gap_windows
        after = sum(counts[i:i + min_gap_windows]) / min_gap_windows
        ratio = after / max(before, 1e-6)
        if ratio > best_ratio:
            best_idx, best_ratio = i, ratio
    if best_idx is None:
        return None
    return t0 + best_idx * window_sec
