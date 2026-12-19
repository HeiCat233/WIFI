"""公认指标实现。

每个函数只做一件事，公式写进 docstring，报告可直接引用。
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Sequence

import numpy as np
from sklearn.metrics import average_precision_score, roc_auc_score


@dataclass
class Confusion:
    tp: int
    fp: int
    tn: int
    fn: int

    @property
    def total(self) -> int:
        return self.tp + self.fp + self.tn + self.fn


def confusion(y_true: Sequence[int], y_pred: Sequence[int]) -> Confusion:
    yt = np.asarray(y_true, dtype=int)
    yp = np.asarray(y_pred, dtype=int)
    tp = int(((yt == 1) & (yp == 1)).sum())
    fp = int(((yt == 0) & (yp == 1)).sum())
    tn = int(((yt == 0) & (yp == 0)).sum())
    fn = int(((yt == 1) & (yp == 0)).sum())
    return Confusion(tp, fp, tn, fn)


def tpr(c: Confusion) -> float:
    """TPR = Recall = TP / (TP + FN)。"""
    denom = c.tp + c.fn
    return c.tp / denom if denom else 0.0


def fpr(c: Confusion) -> float:
    """FPR = FP / (FP + TN)。"""
    denom = c.fp + c.tn
    return c.fp / denom if denom else 0.0


def precision(c: Confusion) -> float:
    """Precision = TP / (TP + FP)。"""
    denom = c.tp + c.fp
    return c.tp / denom if denom else 0.0


def f1(c: Confusion) -> float:
    """F1 = 2PR / (P + R)。"""
    p, r = precision(c), tpr(c)
    return 2 * p * r / (p + r) if (p + r) else 0.0


def mcc(c: Confusion) -> float:
    """Matthews 相关系数（Matthews 1975；Chicco & Jurman 2020）。"""
    num = c.tp * c.tn - c.fp * c.fn
    den = np.sqrt(
        float(c.tp + c.fp)
        * float(c.tp + c.fn)
        * float(c.tn + c.fp)
        * float(c.tn + c.fn)
    )
    return float(num / den) if den else 0.0


def pr_auc(y_true: Sequence[int], y_score: Sequence[float]) -> float:
    """PR 曲线下面积（平均精度，Saito & Rehmsmeier 2015）。"""
    return float(average_precision_score(np.asarray(y_true), np.asarray(y_score)))


def roc_auc(y_true: Sequence[int], y_score: Sequence[float]) -> float:
    return float(roc_auc_score(np.asarray(y_true), np.asarray(y_score)))


def tpr_at_fpr(
    y_true: Sequence[int], y_score: Sequence[float], target_fpr: float = 0.01
) -> float:
    """固定误报率下的检出率。

    做法：按分数降序扫描，取第一个 FPR <= target_fpr 的点的 TPR。
    这是 IDS 评估的常用口径，报告里需写清扫描方式。
    """
    yt = np.asarray(y_true, dtype=int)
    ys = np.asarray(y_score, dtype=float)
    order = np.argsort(-ys)
    yt = yt[order]
    n_pos = int((yt == 1).sum())
    n_neg = int((yt == 0).sum())
    if n_pos == 0 or n_neg == 0:
        return float("nan")
    tp = np.cumsum(yt == 1)
    fp = np.cumsum(yt == 0)
    fpr_curve = fp / n_neg
    tpr_curve = tp / n_pos
    valid = fpr_curve <= target_fpr
    if not valid.any():
        return 0.0
    return float(tpr_curve[valid].max())


def detection_delay(
    alert_times: Sequence[float], attack_start: float
) -> float | None:
    """检测延迟 = 首次报警时间 - 攻击开始时间（秒）。

    无报警返回 None。这是本项目的评估口径，报告需写明。
    """
    later = [t for t in alert_times if t >= attack_start]
    return float(min(later) - attack_start) if later else None


def far_per_hour(n_false_alarms: int, normal_seconds: float) -> float:
    """FAR/hour = 误报次数 / 正常流量小时数。"""
    if normal_seconds <= 0:
        return float("nan")
    return float(n_false_alarms) / (normal_seconds / 3600.0)


def summarize(
    y_true: Sequence[int],
    y_pred: Sequence[int],
    y_score: Sequence[float] | None = None,
    target_fpr: float = 0.01,
) -> dict:
    c = confusion(y_true, y_pred)
    out = {
        "tp": c.tp, "fp": c.fp, "tn": c.tn, "fn": c.fn,
        "tpr": tpr(c), "fpr": fpr(c), "precision": precision(c),
        "f1": f1(c), "mcc": mcc(c),
    }
    if y_score is not None:
        out["pr_auc"] = pr_auc(y_true, y_score)
        out["roc_auc"] = roc_auc(y_true, y_score)
        out["tpr_at_fpr"] = tpr_at_fpr(y_true, y_score, target_fpr)
    return out

