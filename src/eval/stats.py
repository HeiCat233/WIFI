"""公认统计方法：Bootstrap 置信区间 + McNemar 检验。"""
from __future__ import annotations

from typing import Callable, Sequence

import numpy as np
from scipy.stats import binomtest


def bootstrap_ci(
    values: Sequence[float],
    n: int = 1000,
    alpha: float = 0.05,
    seed: int = 20261209,
) -> tuple[float, float]:
    """百分位 Bootstrap 95% CI（Efron 1979）。"""
    arr = np.asarray(values, dtype=float)
    if arr.size == 0:
        return (float("nan"), float("nan"))
    rng = np.random.default_rng(seed)
    idx = rng.integers(0, arr.size, size=(n, arr.size))
    means = arr[idx].mean(axis=1)
    lo, hi = np.quantile(means, [alpha / 2, 1 - alpha / 2])
    return float(lo), float(hi)


def bootstrap_metric_ci(
    y_true: Sequence[int],
    y_score: Sequence[float],
    metric_fn: Callable[[Sequence[int], Sequence[float]], float],
    n: int = 1000,
    alpha: float = 0.05,
    seed: int = 20261209,
) -> tuple[float, float]:
    """对指标做 Bootstrap CI：重采样样本，重算指标。"""
    yt = np.asarray(y_true)
    ys = np.asarray(y_score)
    rng = np.random.default_rng(seed)
    vals: list[float] = []
    for _ in range(n):
        idx = rng.integers(0, yt.size, size=yt.size)
        try:
            vals.append(float(metric_fn(yt[idx], ys[idx])))
        except ValueError:
            continue
    if not vals:
        return (float("nan"), float("nan"))
    lo, hi = np.quantile(vals, [alpha / 2, 1 - alpha / 2])
    return float(lo), float(hi)


def mcnemar(
    y_true: Sequence[int],
    pred_a: Sequence[int],
    pred_b: Sequence[int],
) -> dict:
    """McNemar 检验（Dietterich 1998 推荐的精确二项版本）。

    返回 b/c（A 对 B 错、B 对 A 错）与精确二项检验 p 值。
    """
    yt = np.asarray(y_true, dtype=int)
    a = np.asarray(pred_a, dtype=int)
    b = np.asarray(pred_b, dtype=int)
    ok_a = a == yt
    ok_b = b == yt
    n01 = int((ok_a & ~ok_b).sum())  # A 对、B 错
    n10 = int((~ok_a & ok_b).sum())  # B 对、A 错
    n = n01 + n10
    p = 1.0 if n == 0 else float(binomtest(n01, n, 0.5).pvalue)
    return {"a_right_b_wrong": n01, "b_right_a_wrong": n10, "p_value": p}

