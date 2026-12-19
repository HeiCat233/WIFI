"""生成报告用的 framework / workflow 示意图（不依赖 Graphviz）。"""
from __future__ import annotations

from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, Polygon


plt.rcParams["font.sans-serif"] = ["Microsoft YaHei", "SimHei", "DejaVu Sans"]
plt.rcParams["axes.unicode_minus"] = False
plt.rcParams["figure.dpi"] = 220


def _box(ax, x, y, w, h, text, sub=None, color="#ebf4ff", edge="#2b6cb0"):
    ax.add_patch(FancyBboxPatch(
        (x - w / 2, y - h / 2), w, h,
        boxstyle="round,pad=0.02,rounding_size=0.08",
        linewidth=1.1, edgecolor=edge, facecolor=color,
    ))
    ax.text(x, y + (0.07 if sub else 0), text, ha="center", va="center", fontsize=9)
    if sub:
        ax.text(x, y - 0.16, sub, ha="center", va="center", fontsize=7, color="#4a5568")


def _arrow(ax, x1, y1, x2, y2):
    ax.annotate("", xy=(x2, y2), xytext=(x1, y1),
                arrowprops=dict(arrowstyle="-|>", color="#4a5568", lw=1.1))


def framework(out: Path) -> None:
    # 画布宽度按插入尺寸（约 15 cm）设计，避免缩放后字号过小
    fig, ax = plt.subplots(figsize=(5.9, 1.5))
    ax.set_xlim(0, 5.9)
    ax.set_ylim(0, 1.5)
    ax.axis("off")
    xs = [0.61, 1.78, 2.95, 4.12, 5.29]
    labels = ["数据接入", "帧解析", "窗口聚合", "检测", "评估与展示"]
    subs = ["pcap / csv", "SAE / RSN", "10 s 时间窗", "CUSUM / 状态机", "指标 / 图表"]
    colors = ["#ebf4ff", "#ebf4ff", "#ebf4ff", "#fff5e6", "#e6fffa"]
    edges = ["#2b6cb0", "#2b6cb0", "#2b6cb0", "#c05621", "#2f855a"]
    for x, lab, sub, c, e in zip(xs, labels, subs, colors, edges):
        _box(ax, x, 0.82, 0.95, 0.52, lab, sub, color=c, edge=e)
    for i in range(len(xs) - 1):
        _arrow(ax, xs[i] + 0.48, 0.82, xs[i + 1] - 0.48, 0.82)
    refs = ["第 5.1 节", "第 3.1 节", "第 3.1 节", "第 4 章", "第 5 章"]
    for x, r in zip(xs, refs):
        ax.text(x, 0.28, r, ha="center", fontsize=7.5, color="#718096")
    ax.text(2.95, 1.34, "检测框架（framework）：功能部件拼接，不表示执行顺序判断",
            ha="center", fontsize=8.5, color="#4a5568")
    fig.tight_layout()
    fig.savefig(out / "fig_framework.png", bbox_inches="tight")
    plt.close(fig)


def workflow(out: Path) -> None:
    # 两列布局：宽度与插入尺寸接近，字号不被缩小
    fig, ax = plt.subplots(figsize=(6.4, 3.75))
    ax.set_xlim(0, 6.4)
    ax.set_ylim(-0.06, 3.75)
    ax.axis("off")

    lx, rx = 1.55, 4.85
    ys = [3.02, 2.49, 1.96, 1.43, 0.87, 0.20]
    left = [
        ("开始", None),
        ("加载 pcap / csv", None),
        ("解析 SAE / Beacon", None),
        ("按 10 s 聚合窗口", None),
        ("有攻击起止标注？", "diamond"),
        ("帧速率突变定位 + 人工核对", None),
    ]
    right = [
        ("划分训练 / 验证 / 测试", None),
        ("训练段估计 μ / σ", None),
        ("验证段选 h（FPR ≤ 1%）", None),
        ("测试段只跑一次", None),
        ("指标与统计检验", "sub"),
        ("输出 results/ 与图表", None),
    ]
    for (text, kind), y in zip(left, ys):
        if kind == "diamond":
            ax.add_patch(Polygon(
                [[lx, y + 0.30], [lx + 1.50, y], [lx, y - 0.30], [lx - 1.45, y]],
                closed=True, facecolor="#fff5e6", edgecolor="#c05621", lw=1.1,
            ))
            ax.text(lx, y, text, ha="center", va="center", fontsize=10)
        else:
            _box(ax, lx, y, 2.5, 0.44, text, color="#ebf4ff")
    for (text, kind), y in zip(right, ys):
        if kind == "sub":
            _box(ax, rx, y, 2.5, 0.44, text + "\nBootstrap CI / McNemar", color="#ebf4ff")
        else:
            _box(ax, rx, y, 2.5, 0.44, text, color="#ebf4ff")

    # 左列主干：开始 → … → 判断
    for y1, y2 in zip(ys[:3], ys[1:4]):
        _arrow(ax, lx, y1 - 0.22, lx, y2 + 0.22)
    _arrow(ax, lx, ys[3] - 0.22, lx, ys[4] + 0.30)      # 聚合 → 判断
    # 否分支：判断 → 帧速率突变
    _arrow(ax, lx, ys[4] - 0.30, lx, ys[5] + 0.22)
    ax.text(lx + 0.09, ys[4] - 0.36, "否", fontsize=8.5, color="#c05621")
    # 帧速率突变 → 划分（右侧竖线 x=3.32）
    _arrow(ax, lx + 1.25, ys[5], 3.32, ys[5])
    _arrow(ax, 3.32, ys[5], 3.32, ys[0])
    _arrow(ax, 3.32, ys[0], rx - 1.25, ys[0])
    # 是分支：判断 → 顶部 → 划分（x=3.10）
    _arrow(ax, lx + 1.50, ys[4], 3.06, ys[4])
    _arrow(ax, 3.06, ys[4], 3.06, 3.52)
    _arrow(ax, 3.06, 3.52, rx, 3.52)
    _arrow(ax, rx, 3.52, rx, ys[0] + 0.22)
    ax.text(3.13, ys[4] + 0.12, "是", fontsize=9, color="#2f855a")
    # 右列主干
    for y1, y2 in zip(ys[:5], ys[1:6]):
        _arrow(ax, rx, y1 - 0.22, rx, y2 + 0.22)
    ax.text(3.2, 3.64, "实验流程（workflow）：含判断分支，有起点与终点",
            ha="center", fontsize=9.5, color="#4a5568")
    fig.tight_layout()
    fig.savefig(out / "fig_workflow.png", bbox_inches="tight")
    plt.close(fig)


def main() -> int:
    out = Path("results/figs")
    out.mkdir(parents=True, exist_ok=True)
    framework(out)
    workflow(out)
    print(f"diagrams written: {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
