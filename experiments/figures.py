"""生成报告图表（全部来自 results/ 下的实测结果）。

用法：python -m experiments.figures
输出：results/figs/*.png
"""
from __future__ import annotations

import argparse
import csv
import json
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
from sklearn.metrics import precision_recall_curve

from src.config import CONFIG

from . import common as C
from .e1_main import TEST_RATES


plt.rcParams["font.sans-serif"] = ["Microsoft YaHei", "SimHei", "DejaVu Sans"]
plt.rcParams["axes.unicode_minus"] = False
plt.rcParams["figure.dpi"] = 200


def _load(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def fig_tpr_by_rate(e1: dict, out: Path) -> None:
    rates = [f"{r:g}" for r in TEST_RATES]
    cus = [e1["low_load"]["by_rate"]["cusum"][r]["tpr"] for r in rates]
    base = [e1["low_load"]["by_rate"]["baseline"][r]["tpr"] for r in rates]
    x = np.arange(len(rates))
    w = 0.36
    fig, ax = plt.subplots(figsize=(6.4, 3.4))
    ax.bar(x - w / 2, cus, w, label="EWMA+CUSUM", color="#2b6cb0")
    ax.bar(x + w / 2, base, w, label="固定阈值", color="#c05621")
    ax.set_xticks(x, [f"{r}/s" for r in rates])
    ax.set_xlabel("注入速率 r（次/秒）")
    ax.set_ylabel("TPR（窗口级）")
    ax.set_ylim(0, 1.05)
    ax.grid(axis="y", alpha=0.3)
    ax.legend(frameon=False)
    for i, v in enumerate(cus):
        ax.text(i - w / 2, v + 0.02, f"{v:.2f}", ha="center", fontsize=7)
    for i, v in enumerate(base):
        ax.text(i + w / 2, v + 0.02, f"{v:.2f}", ha="center", fontsize=7)
    fig.tight_layout()
    fig.savefig(out / "fig_e1_tpr_by_rate.png")
    plt.close(fig)


def fig_cusum_curve(e1: dict, pcap: str, cache: str, out: Path) -> None:
    rows = C.windows_from_pcap(pcap, cache=cache)
    _, _, test = C.split_three(rows)
    scen, _, a0, a1 = C.attack_scenarios(test, (5.0,), 1)[0]
    preds = C.run_cusum(
        scen, e1["background"]["mu"], e1["background"]["sd"], e1["selection"]["h_low"]
    )
    ts = [p["start"] - a0 for p in preds]
    stat = [p["stat"] for p in preds]
    fig, ax = plt.subplots(figsize=(6.4, 3.2))
    ax.plot(ts, stat, color="#2b6cb0", lw=1.2, label="CUSUM 统计量")
    ax.axhline(e1["selection"]["h_low"], color="#c53030", ls="--", lw=1,
               label=f"h = {e1['selection']['h_low']:g}")
    ax.axvspan(0, a1 - a0, color="#f6ad55", alpha=0.25, label="注入区间")
    ax.set_xlabel("相对攻击开始时间（秒）")
    ax.set_ylabel("S(t)")
    ax.grid(alpha=0.3)
    ax.legend(frameon=False, fontsize=8)
    fig.tight_layout()
    fig.savefig(out / "fig_e1_cusum_curve.png")
    plt.close(fig)


def fig_pr_curves(windows_csv: Path, out: Path) -> None:
    data: dict[tuple[str, str], tuple[list[int], list[float]]] = {}
    with windows_csv.open(encoding="utf-8") as f:
        for row in csv.DictReader(f):
            if row["ap"] != "low" or int(row["label"]) not in (0, 1):
                continue
            key = (row["ap"], row["detector"])
            data.setdefault(key, ([], []))
            data[key][0].append(int(row["label"]))
            data[key][1].append(float(row["stat"]))
    fig, ax = plt.subplots(figsize=(5.2, 4.0))
    for det, color, label in (
        ("cusum", "#2b6cb0", "EWMA+CUSUM"),
        ("baseline", "#c05621", "固定阈值"),
    ):
        y, s = data[("low", det)]
        prec, rec, _ = precision_recall_curve(y, s)
        ax.plot(rec, prec, color=color, label=label)
    ax.set_xlabel("Recall")
    ax.set_ylabel("Precision")
    ax.set_xlim(0, 1.02)
    ax.set_ylim(0, 1.02)
    ax.grid(alpha=0.3)
    ax.legend(frameon=False)
    fig.tight_layout()
    fig.savefig(out / "fig_e1_pr.png")
    plt.close(fig)


def fig_ablation(e4: dict, out: Path) -> None:
    names = list(e4["variants"])
    labels = {
        "full": "完整", "no_reset": "不复位", "no_freeze": "不冻结 EWMA",
        "no_ewma": "去 EWMA", "ewma_only": "仅 EWMA", "z_only": "仅 z 阈值",
    }
    tpr = [e4["variants"][n]["tpr"] for n in names]
    rec = [e4["variants"][n]["fpr_recovery"] for n in names]
    x = np.arange(len(names))
    fig, axes = plt.subplots(1, 2, figsize=(8.4, 3.2))
    ax = axes[0]
    ax.bar(x, tpr, 0.6, color="#2b6cb0")
    ax.set_xticks(x, [labels.get(n, n) for n in names], rotation=25, ha="right", fontsize=8)
    ax.set_ylabel("TPR（窗口级）")
    ax.set_ylim(0, 1.05)
    ax.set_title("检测能力")
    ax.grid(axis="y", alpha=0.3)
    for i, v in enumerate(tpr):
        ax.text(i, v + 0.02, f"{v:.2f}", ha="center", fontsize=7)

    ax = axes[1]
    ax.bar(x, rec, 0.6, color="#c05621")
    ax.set_xticks(x, [labels.get(n, n) for n in names], rotation=25, ha="right", fontsize=8)
    ax.set_ylabel("恢复期误报率")
    ax.set_ylim(0, 1.0)
    ax.set_title("攻击结束后的残余报警")
    ax.grid(axis="y", alpha=0.3)
    for i, v in enumerate(rec):
        ax.text(i, v + 0.02, f"{v:.2f}", ha="center", fontsize=7)
    fig.tight_layout()
    fig.savefig(out / "fig_e4_ablation.png")
    plt.close(fig)


def fig_e7(e7: dict, out: Path) -> None:
    kinds = ["attack_strong", "attack_mid", "benign_far", "benign_gap", "benign_spike"]
    labels = ["强降级", "弱 7dB 降级", "弱 33dB 邻区", "过渡已离线", "单帧噪声"]
    dets = [("single_frame", "单帧规则", "#c05621"),
            ("sm_min1", "状态机(min1)", "#a0aec0"),
            ("sm_min2", "状态机(min2)", "#2b6cb0")]
    x = np.arange(len(kinds))
    w = 0.26
    fig, ax = plt.subplots(figsize=(7.2, 3.4))
    for i, (key, label, color) in enumerate(dets):
        vals = [e7["detectors"][key][k]["rate"] for k in kinds]
        ax.bar(x + (i - 1) * w, vals, w, label=label, color=color)
    ax.set_xticks(x, labels)
    ax.set_ylabel("报警率")
    ax.set_ylim(0, 1.1)
    ax.axvline(1.5, color="gray", lw=0.8, ls=":")
    ax.text(0.5, 1.02, "应报警", ha="center", fontsize=8)
    ax.text(3.0, 1.02, "不应报警", ha="center", fontsize=8)
    ax.grid(axis="y", alpha=0.3)
    ax.legend(frameon=False, fontsize=8, ncol=3, loc="lower left")
    fig.tight_layout()
    fig.savefig(out / "fig_e7_detection.png")
    plt.close(fig)


def fig_e3_heatmap(e3: dict, out: Path) -> None:
    grid = e3["grid"]
    ks = sorted({g["k"] for g in grid})
    alphas = sorted({g["alpha"] for g in grid})
    tpr = np.zeros((len(ks), len(alphas)))
    p90 = np.zeros((len(ks), len(alphas)))
    for g in grid:
        i = ks.index(g["k"])
        j = alphas.index(g["alpha"])
        tpr[i, j] = g["tpr"]
        p90[i, j] = g["delay_p90"] if np.isfinite(g["delay_p90"]) else 0.0
    fig, axes = plt.subplots(1, 2, figsize=(8.0, 3.0))
    for ax, mat, title, cmap, fmt in (
        (axes[0], tpr, "TPR（窗口级）", "Blues", "{:.2f}"),
        (axes[1], p90, "延迟 p90（秒）", "Oranges", "{:.0f}"),
    ):
        im = ax.imshow(mat, cmap=cmap, aspect="auto", vmin=0,
                       vmax=1.0 if mat is tpr else None)
        ax.set_xticks(range(len(alphas)), [f"{a:g}" for a in alphas])
        ax.set_yticks(range(len(ks)), [f"{k:g}" for k in ks])
        ax.set_xlabel("alpha")
        ax.set_ylabel("k")
        ax.set_title(title)
        for i in range(len(ks)):
            for j in range(len(alphas)):
                ax.text(j, i, fmt.format(mat[i, j]), ha="center", va="center",
                        fontsize=8, color="black")
        fig.colorbar(im, ax=ax, fraction=0.046, pad=0.04)
    fig.tight_layout()
    fig.savefig(out / "fig_e3_sensitivity.png")
    plt.close(fig)


def fig_e8(e8: dict, timeline_csv: Path, out: Path) -> None:
    rows = list(csv.DictReader(timeline_csv.open(encoding="utf-8")))
    t = [float(r["start"]) for r in rows]
    c = [int(r["commit"]) for r in rows]
    s = [float(r["cusum_stat"]) for r in rows]
    a = [int(r["cusum_alert"]) for r in rows]
    h = e8["selection"]["h"]
    attacks = e8["protocol"]["attacks"]

    fig, axes = plt.subplots(2, 1, figsize=(7.4, 5.0), sharex=True,
                             gridspec_kw={"height_ratios": [1, 1.3]})
    ax = axes[0]
    ax.plot(t, c, color="#2b6cb0", lw=0.8)
    ax.set_ylabel("Commit / 10 s")
    ax.grid(alpha=0.3)
    for a0, a1 in attacks:
        ax.axvspan(a0, a1, color="#f6ad55", alpha=0.22)

    ax = axes[1]
    ax.plot(t, s, color="#2f855a", lw=1.0, label="CUSUM 统计量")
    ax.axhline(h, color="#c53030", ls="--", lw=1, label=f"h = {h:g}")
    hit_t = [ti for ti, ai in zip(t, a) if ai]
    hit_s = [si for si, ai in zip(s, a) if ai]
    ax.scatter(hit_t, hit_s, s=8, color="#c53030", label="报警窗口", zorder=3)
    for a0, a1 in attacks:
        ax.axvspan(a0, a1, color="#f6ad55", alpha=0.22)
    ax.set_xlabel("相对时间（秒）")
    ax.set_ylabel("S(t)")
    ax.grid(alpha=0.3)
    ax.legend(frameon=False, fontsize=8, loc="upper left")
    fig.tight_layout()
    fig.savefig(out / "fig_e8_real_sae.png")
    plt.close(fig)


def fig_delays(e1: dict, out: Path) -> None:
    fig, ax = plt.subplots(figsize=(5.2, 3.0))
    data, labels = [], []
    for rate in TEST_RATES:
        key = f"{rate:g}"
        vals = [v for v in e1["low_load"]["delays_by_rate"]["cusum"][key] if np.isfinite(v)]
        if vals:
            data.append(vals)
            labels.append(f"{key}/s")
    if not data:
        plt.close(fig)
        return
    ax.boxplot(data, labels=labels)
    ax.set_ylabel("检测延迟（秒）")
    ax.set_xlabel("注入速率")
    ax.grid(axis="y", alpha=0.3)
    fig.tight_layout()
    fig.savefig(out / "fig_e1_delay.png")
    plt.close(fig)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--e1", default="results/E1/metrics.json")
    ap.add_argument("--e4", default="results/E4/metrics.json")
    ap.add_argument("--e3", default="results/E3/metrics.json")
    ap.add_argument("--e8", default="results/E8/metrics.json")
    ap.add_argument("--e7", default="results/E7/metrics.json")
    ap.add_argument("--pcap", default="data/raw/ForcedWPA2.pcap")
    ap.add_argument("--cache", default="data/derived/forcedwpa2_windows.json")
    ap.add_argument("--out", default="results/figs")
    args = ap.parse_args()

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    e1 = _load(Path(args.e1))
    fig_tpr_by_rate(e1, out)
    fig_cusum_curve(e1, args.pcap, args.cache, out)
    fig_pr_curves(Path(args.e1).parent / "windows.csv", out)
    fig_delays(e1, out)
    if Path(args.e4).exists():
        fig_ablation(_load(Path(args.e4)), out)
    if Path(args.e3).exists():
        fig_e3_heatmap(_load(Path(args.e3)), out)
    if Path(args.e8).exists():
        fig_e8(_load(Path(args.e8)), Path(args.e8).parent / "timeline.csv", out)
    if Path(args.e7).exists():
        fig_e7(_load(Path(args.e7)), out)
    print(f"figures written: {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
