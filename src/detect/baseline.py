"""固定阈值基线（对照组）。"""
from __future__ import annotations


class FixedThresholdDetector:
    """同窗口内 Commit 数 > M 且不同源 MAC 数 > N 即报警。"""

    def __init__(self, commit_threshold: int = 50, mac_threshold: int = 10) -> None:
        self.commit_threshold = commit_threshold
        self.mac_threshold = mac_threshold

    def predict(self, commit_count: int, distinct_macs: int) -> bool:
        return commit_count > self.commit_threshold and distinct_macs > self.mac_threshold


def select_thresholds(
    normal: list[tuple[int, int]],
    attack: list[tuple[int, int]],
    commit_grid: tuple[int, ...],
    mac_grid: tuple[int, ...],
    target_fpr: float = 0.01,
) -> tuple[int, int, dict]:
    """在验证集上网格搜索，约束 FPR 后最大化 TPR（与改进版同等调参强度）。"""
    best = (commit_grid[0], mac_grid[0])
    best_metrics = {"tpr": -1.0, "fpr": 1.0}
    for m in commit_grid:
        for n in mac_grid:
            fp = sum(1 for c, k in normal if c > m and k > n)
            tp = sum(1 for c, k in attack if c > m and k > n)
            fpr = fp / len(normal) if normal else 0.0
            tpr = tp / len(attack) if attack else 0.0
            if fpr <= target_fpr and tpr > best_metrics["tpr"]:
                best, best_metrics = (m, n), {"tpr": tpr, "fpr": fpr}
    return best[0], best[1], best_metrics
