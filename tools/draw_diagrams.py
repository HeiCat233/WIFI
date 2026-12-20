"""生成报告用的 framework / workflow 示意图（不依赖 Graphviz）。

课程要求：图插入版心后字号不小于五号（10.5 pt）。图的宽度按 15 cm（5.9 in）设计，按 100% 插入。
"""
from __future__ import annotations

from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, Polygon


plt.rcParams["font.sans-serif"] = ["Microsoft YaHei", "SimHei", "DejaVu Sans"]
plt.rcParams["axes.unicode_minus"] = False
plt.rcParams["figure.dpi"] = 220
plt.rcParams["font.size"] = 10.5
FIG_W = 5.9


def _box(ax, x, y, w, h, text, sub=None, color="#ebf4ff", edge="#2b6cb0",
         lab_dy=0.07, sub_dy=-0.16):
    ax.add_patch(FancyBboxPatch(
        (x - w / 2, y - h / 2), w, h,
        boxstyle="round,pad=0.02,rounding_size=0.08",
        linewidth=1.1, edgecolor=edge, facecolor=color,
    ))
    ax.text(x, y + (lab_dy if sub else 0), text, ha="center", va="center")
    if sub:
        ax.text(x, y + sub_dy, sub, ha="center", va="center", color="#4a5568",
                linespacing=1.25)


def _arrow(ax, x1, y1, x2, y2):
    ax.annotate("", xy=(x2, y2), xytext=(x1, y1),
                arrowprops=dict(arrowstyle="-|>", color="#4a5568", lw=1.1))


def _line(ax, xs, ys):
    # 折线的中间段不带箭头，箭头只留给最后一段的 _arrow
    ax.plot(xs, ys, color="#4a5568", lw=1.1, solid_capstyle="round")


def framework(out: Path) -> None:
    # 竖排：每个部件的说明都能按五号字放下，避免缩放后字号过小
    fig, ax = plt.subplots(figsize=(FIG_W, 4.8))
    ax.set_xlim(0, FIG_W)
    ax.set_ylim(0, 4.8)
    ax.axis("off")
    rows = [
        ("数据接入", "pcap 抓包", "#ebf4ff", "#2b6cb0", "第 5.1 节"),
        ("Beacon 解析", "SSID / AKM / PMF / RSSI", "#ebf4ff", "#2b6cb0", "第 3 章"),
        ("视图维护", "按 SSID 记录每个 BSSID 的形态与时间", "#ebf4ff", "#2b6cb0", "第 4 章"),
        ("状态机判决", "时间相邻 · 信号强弱 · 帧数", "#fff5e6", "#c05621", "第 4 章"),
        ("评估与展示", "检出率 · 误报率 · 检测延迟", "#e6fffa", "#2f855a", "第 5 章"),
    ]
    ys = [4.05 - i * 0.78 for i in range(len(rows))]
    x, w = 2.0, 3.0
    for (lab, sub, color, edge, ref), y in zip(rows, ys):
        _box(ax, x, y, w, 0.62, lab, sub, color=color, edge=edge, lab_dy=0.13, sub_dy=-0.16)
        ax.text(x + w / 2 + 0.12, y, ref, ha="left", va="center", color="#718096")
        if y != ys[-1]:
            _arrow(ax, x, y - 0.31, x, y - 0.47)
    ax.text(2.95, 4.62, "检测框架（framework）：功能部件拼接，不表示执行顺序判断",
            ha="center", va="center", color="#4a5568")
    fig.tight_layout()
    fig.savefig(out / "fig_framework.png", bbox_inches="tight")
    plt.close(fig)


def workflow(out: Path) -> None:
    fig, ax = plt.subplots(figsize=(FIG_W, 4.3))
    ax.set_xlim(0, FIG_W)
    ax.set_ylim(-0.06, 4.3)
    ax.axis("off")

    lx, rx = 1.45, 4.35
    ys = [3.62, 3.02, 2.42, 1.82, 1.18, 0.42]
    left = [
        ("开始", None),
        ("加载 pcap", None),
        ("解析 Beacon：\nSSID / AKM / PMF / RSSI", None),
        ("更新 SSID 下的 BSSID 视图", "sub"),
        ("过渡 AP 在线且出现\nWPA2-only AP？", "diamond"),
        ("继续解析下一帧", None),
    ]
    right = [
        ("检查时间相邻、RSSI、帧数", None),
        ("满足则输出降级报警", None),
        ("形态检查、单帧规则作对照", None),
        ("计算检出率 / 误报 / 延迟", "sub"),
        ("输出 results/ 与图表", None),
        ("结束", None),
    ]
    for (text, kind), y in zip(left, ys):
        if kind == "diamond":
            ax.add_patch(Polygon(
                [[lx, y + 0.34], [lx + 1.30, y], [lx, y - 0.34], [lx - 1.25, y]],
                closed=True, facecolor="#fff5e6", edgecolor="#c05621", lw=1.1,
            ))
            ax.text(lx, y, text, ha="center", va="center", linespacing=1.15)
        elif kind == "sub":
            _box(ax, lx, y, 2.55, 0.5, text + "\nRSSI 取最近 N 帧均值", color="#ebf4ff")
        else:
            _box(ax, lx, y, 2.55, 0.5, text, color="#ebf4ff")
    for (text, kind), y in zip(right, ys):
        if kind == "sub":
            _box(ax, rx, y, 2.55, 0.5, text + "\nWilson 区间", color="#ebf4ff")
        else:
            _box(ax, rx, y, 2.55, 0.5, text, color="#ebf4ff")

    # 左列主干：开始 → … → 判断
    for y1, y2 in zip(ys[:3], ys[1:4]):
        _arrow(ax, lx, y1 - 0.25, lx, y2 + 0.25)
    _arrow(ax, lx, ys[3] - 0.25, lx, ys[4] + 0.34)      # 视图 → 判断
    # 否分支：判断 → 继续解析下一帧，再回到“更新视图”
    _arrow(ax, lx, ys[4] - 0.34, lx, ys[5] + 0.25)
    ax.text(lx + 0.09, ys[4] - 0.40, "否", color="#c05621")
    _line(ax, [lx + 1.25, 3.00, 3.00], [ys[5], ys[5], ys[3]])
    _arrow(ax, 3.00, ys[3], lx + 1.28, ys[3])
    # 是分支：判断 → 顶部 → 右列第一格
    _line(ax, [lx + 1.30, 2.85, 2.85], [ys[4], ys[4], 3.98])
    _arrow(ax, 2.85, 3.98, rx, 3.98)
    _arrow(ax, rx, 3.98, rx, ys[0] + 0.25)
    ax.text(2.55, ys[4] + 0.12, "是", color="#2f855a")
    # 右列主干
    for y1, y2 in zip(ys[:5], ys[1:6]):
        _arrow(ax, rx, y1 - 0.25, rx, y2 + 0.25)
    ax.text(2.95, 4.2, "实验流程（workflow）：含判断分支，有起点与终点",
            ha="center", color="#4a5568")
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