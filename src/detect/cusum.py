"""EWMA + CUSUM 自适应变点检测。

公式：
    x_t      = (观测值 - 训练均值) / 训练标准差
    lambda_t = alpha * x_t + (1 - alpha) * lambda_{t-1}
    S_t      = max(0, S_{t-1} + (x_t - lambda_t) - k)
    报警      : S_t > h

参考：Page 1954（CUSUM）；Roberts 1959（EWMA）。
"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass
class CusumState:
    mean: float
    std: float
    ewma: float = 0.0
    stat: float = 0.0
    initialized: bool = True
    neg_run: int = 0


class CusumDetector:
    """EWMA 基线 + CUSUM 累积。

    两个可关闭的部件用于消融：
    - use_ewma=False：残差直接取标准化观测（无 EWMA 基线）；
    - freeze_on_alert=False：报警期间 EWMA 继续更新（默认冻结）。

    冻结的理由：持续攻击会把 EWMA 拉到攻击水平，残差随之归零，
    统计量开始按 k 衰减，长攻击的后段会重新掉到阈值以下。
    """

    def __init__(self, mean: float, std: float, k: float = 0.5, h: float = 5.0,
                 alpha: float = 0.05, ewma_init: float = 0.0,
                 use_ewma: bool = True, freeze_on_alert: bool = True,
                 reset_patience: int = 6) -> None:
        self.state = CusumState(mean=mean, std=max(std, 1e-9))
        self.k = k
        self.h = h
        self.alpha = alpha
        self.use_ewma = use_ewma
        self.freeze_on_alert = freeze_on_alert
        # 恢复期复位：报警态下若残差连续为负达到 patience 个窗口，
        # 说明攻击已结束，把累积量清零。否则长攻击后统计量要按 k
        # 慢慢衰减（h=86 时约 170 个窗口），恢复期会持续误报。
        self.reset_patience = reset_patience
        # EWMA 从训练期的稳态（标准化后为 0）起步，而不是从第一个观测值起步；
        # 否则攻击开始后的第一个大值会把 EWMA 直接拉到攻击水平，残差恒为 0。
        self.state.ewma = ewma_init
        self.state.initialized = True

    def reset(self) -> None:
        self.state.ewma = 0.0
        self.state.stat = 0.0
        self.state.initialized = True
        self.state.neg_run = 0

    def reset_stat(self) -> None:
        """预热后清零累积量，保留 EWMA 基线。"""
        self.state.stat = 0.0

    def warmup(self, values: list[float]) -> None:
        """用训练期正常序列预热 EWMA，然后清零 CUSUM 累积量。"""
        frozen = self.freeze_on_alert
        self.freeze_on_alert = False
        for v in values:
            self.update(v)
        self.freeze_on_alert = frozen
        self.reset_stat()

    def update(self, value: float) -> tuple[float, bool]:
        s = self.state
        x = (value - s.mean) / s.std
        alerted = s.stat > self.h
        if self.use_ewma:
            if not s.initialized:
                s.ewma = x
                s.initialized = True
            elif not (self.freeze_on_alert and alerted):
                s.ewma = self.alpha * x + (1 - self.alpha) * s.ewma
        else:
            s.ewma = 0.0
        resid = x - s.ewma
        s.neg_run = s.neg_run + 1 if resid < 0 else 0
        s.stat = max(0.0, s.stat + resid - self.k)
        if alerted and self.reset_patience > 0 and s.neg_run >= self.reset_patience:
            s.stat = 0.0
            s.neg_run = 0
        return s.stat, s.stat > self.h


def fit_normal_params(values: list[float]) -> tuple[float, float]:
    """用训练期正常流量估计均值/标准差（总体标准差）。"""
    if not values:
        return 0.0, 1.0
    n = len(values)
    mean = sum(values) / n
    var = sum((v - mean) ** 2 for v in values) / n
    # 计数型特征的标准差下限取 1，避免正常段全 0 时标准化爆炸。
    return mean, max(var ** 0.5, 1.0)


def select_h(
    normal_scores: list[float],
    attack_scores: list[float],
    h_grid: tuple[float, ...],
    target_fpr: float = 0.01,
) -> tuple[float, dict]:
    """在验证集上按“FPR 约束下最大化 TPR”选 h。

    这里直接对已算好的分数做阈值扫描，等价于对 CUSUM 统计量选阈值。
    """
    best_h = h_grid[0]
    best = {"tpr": -1.0, "fpr": 1.0}
    for h in h_grid:
        fp = sum(1 for s in normal_scores if s > h)
        tp = sum(1 for s in attack_scores if s > h)
        fpr = fp / len(normal_scores) if normal_scores else 0.0
        tpr = tp / len(attack_scores) if attack_scores else 0.0
        if fpr <= target_fpr and tpr > best["tpr"]:
            best_h, best = h, {"tpr": tpr, "fpr": fpr}
    return best_h, best


