"""生成报告图表。

用法：
    python tools/plot.py --detect results/detect_sae.json --out results/fig_cusum.png
"""
from __future__ import annotations

import argparse
import json
from collections import defaultdict
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

plt.rcParams["font.sans-serif"] = ["SimHei", "Microsoft YaHei", "DejaVu Sans"]
plt.rcParams["axes.unicode_minus"] = False


def plot_cusum(detect: dict, out: Path, h: float = 5.0) -> None:
    rows = detect["rows"]
    if not rows:
        raise SystemExit("no rows")
    t0 = min(r["start"] for r in rows)
    groups: dict[str, list[dict]] = defaultdict(list)
    for r in rows:
        groups[r.get("bssid", "all")].append(r)

    fig, axes = plt.subplots(2, 1, figsize=(10, 6), sharex=True)
    for name, series in groups.items():
        xs = [r["start"] - t0 for r in series]
        commits = [r["commit"] for r in series]
        stats = [r["stat"] for r in series]
        axes[0].plot(xs, commits, label=name, linewidth=1.2)
        axes[1].plot(xs, stats, label=name, linewidth=1.2)
        alerts = [(r["start"] - t0, r["stat"]) for r in series if r["alert"]]
        if alerts:
            axes[1].scatter([a[0] for a in alerts], [a[1] for a in alerts],
                            color="red", s=18, zorder=5)

    axes[0].set_ylabel("SAE Commit 数 / 窗口")
    axes[0].legend(fontsize=8)
    axes[0].grid(alpha=0.3)
    axes[1].axhline(h, color="gray", linestyle="--", linewidth=1, label=f"h={h}")
    axes[1].set_ylabel("CUSUM 统计量")
    axes[1].set_xlabel("时间（秒）")
    axes[1].legend(fontsize=8)
    axes[1].grid(alpha=0.3)
    fig.tight_layout()
    out.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out, dpi=200)
    print(f"written: {out}")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--detect", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--h", type=float, default=5.0)
    args = ap.parse_args()
    data = json.loads(Path(args.detect).read_text(encoding="utf-8"))
    plot_cusum(data, Path(args.out), args.h)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
