"""把窗口预测与窗口标签对齐，输出指标与置信区间。"""
from __future__ import annotations

from typing import Sequence

from . import metrics, stats
from .labels import WindowLabel


def evaluate(
    labels: Sequence[WindowLabel],
    preds: Sequence[dict],
    target_fpr: float = 0.01,
    bootstrap_n: int = 1000,
) -> dict:
    """preds 每项需含 start / score / alert。

    对齐方式：按 start 精确匹配（同一 t0、同一窗口长度时成立）。
    """
    by_start = {round(float(p["start"]), 3): p for p in preds}
    y_true: list[int] = []
    y_score: list[float] = []
    y_pred: list[int] = []
    matched = 0
    for lab in labels:
        key = round(lab.start, 3)
        p = by_start.get(key)
        if p is None:
            continue
        matched += 1
        y_true.append(lab.label)
        y_score.append(float(p.get("score", p.get("stat", 0.0))))
        y_pred.append(int(bool(p["alert"])))

    if not y_true:
        return {"matched_windows": 0, "error": "no overlapping windows"}

    summary = metrics.summarize(y_true, y_pred, y_score, target_fpr)
    summary["matched_windows"] = matched
    summary["positives"] = sum(y_true)
    summary["negatives"] = len(y_true) - sum(y_true)

    # 指标置信区间
    def _f1(yt, ys):
        c = metrics.confusion(yt, [1 if s > 0.5 else 0 for s in ys])
        return metrics.f1(c)

    def _ap(yt, ys):
        return metrics.pr_auc(yt, ys)

    summary["f1_ci"] = stats.bootstrap_metric_ci(
        y_true, y_score, _f1, n=bootstrap_n
    )
    summary["pr_auc_ci"] = stats.bootstrap_metric_ci(
        y_true, y_score, _ap, n=bootstrap_n
    )
    return summary


def compare(
    y_true: Sequence[int],
    pred_a: Sequence[int],
    pred_b: Sequence[int],
) -> dict:
    """两检测器配对比较（McNemar）。"""
    return stats.mcnemar(y_true, pred_a, pred_b)

