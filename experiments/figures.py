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
# 课程要求：图插入版心后字号不小于五号（10.5 pt）。图的宽度按 15 cm（5.9 in）设计，直接按 100% 插入。
plt.rcParams["font.size"] = 10.5
FIG_W = 5.9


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


E7_LABELS = {
    "attack_strong": "强降级", "attack_mid": "弱 5–9 dB", "attack_clone": "克隆 BSSID",
    "attack_weak": "信号弱 12–30 dB", "attack_transition_advert": "伪造过渡模式",
    "benign_reconfig": "AP 被重新配置",
    "benign_far": "远处邻区 AP", "benign_gap": "过渡 AP 已离线",
    "benign_spike": "单帧噪声", "benign_shape_spike": "形态异常单帧",
    "benign_other_ssid": "另一 SSID", "benign_only": "只有过渡 AP",
}
E7_DETECTORS = [("single_frame", "单帧规则", "#c05621"),
                ("sm_min1", "状态机(min1)", "#a0aec0"),
                ("sm_min2", "状态机(min2)", "#2b6cb0"),
                ("shape_min5", "形态检查", "#2f855a")]
# 形态检查单独一张图用的场景名
SHAPE_LABELS = {"attack_clone": "克隆 BSSID 的伪造 AP", "benign_shape_spike": "形态异常的零星帧",
                "benign_reconfig": "AP 被重新配置"}


def _e7_kinds(e7: dict) -> list[str]:
    groups = e7.get("protocol", {}).get("groups")
    if groups:
        return [k for kinds in groups.values() for k in kinds]
    return list(e7["detectors"]["sm_min2"])


def fig_e7(e7: dict, out: Path) -> None:
    kinds = _e7_kinds(e7)
    groups = e7.get("protocol", {}).get("groups", {})
    n_attack, n_limit = len(groups.get("attack", [])), len(groups.get("limitation", []))
    x = np.arange(len(kinds))
    w = 0.2
    fig, ax = plt.subplots(figsize=(FIG_W, 4.6))
    for i, (key, label, color) in enumerate(E7_DETECTORS):
        vals = [e7["detectors"][key][k]["rate"] for k in kinds]
        ax.bar(x + (i - 1.5) * w, vals, w, label=label, color=color)
    ax.set_xticks(x, [E7_LABELS.get(k, k) for k in kinds], rotation=32, ha="right")
    ax.set_ylabel("报警率")
    ax.set_ylim(0, 1.5)
    if n_limit:
        ax.axvline(n_attack - 0.5, color="gray", lw=0.8, ls=":")
        ax.axvline(n_attack + n_limit - 0.5, color="gray", lw=0.8, ls=":")
        ax.text(n_attack / 2 - 0.5, 1.06, "应报警", ha="center")
        ax.text(n_attack + n_limit / 2 - 0.5, 1.06, "已知局限", ha="center")
        ax.text(n_attack + n_limit + (len(kinds) - n_attack - n_limit) / 2 - 0.5, 1.06,
                "不应报警", ha="center")
    ax.grid(axis="y", alpha=0.3)
    ax.legend(frameon=False, ncol=2, loc="upper left", bbox_to_anchor=(0.0, 1.0),
              borderaxespad=0.1)
    fig.tight_layout()
    fig.savefig(out / "fig_e7_detection.png")
    plt.close(fig)


def fig_e7_shape(e7: dict, out: Path) -> None:
    """形态检查单独看：三个与形态有关的场景（上）与 min_frames 的取舍（下）。"""
    kinds = list(e7["protocol"].get("shape_kinds") or ("attack_clone", "benign_shape_spike",
                                                       "benign_reconfig"))
    x = np.arange(len(kinds))
    w = 0.2
    fig, axes = plt.subplots(2, 1, figsize=(FIG_W, 7.2))
    ax = axes[0]
    for i, (key, label, color) in enumerate(E7_DETECTORS):
        vals = [e7["detectors"][key][k]["rate"] for k in kinds]
        ax.bar(x + (i - 1.5) * w, vals, w, label=label, color=color)
    ax.set_xticks(x, [SHAPE_LABELS.get(k, k) for k in kinds])
    ax.set_ylabel("报警率")
    ax.set_ylim(0, 1.26)
    ax.grid(axis="y", alpha=0.3)
    ax.legend(frameon=False, ncol=2, loc="upper left")

    ax = axes[1]
    section = e7["shape_min_frames_sensitivity"]
    xs = list(section)
    for kind, label, color, marker in (("attack_clone", "克隆 BSSID 的伪造 AP", "#2b6cb0", "o"),
                                       ("benign_shape_spike", "形态异常的零星帧", "#c05621", "s")):
        ax.plot(range(len(xs)), [section[v][kind]["rate"] for v in xs],
                marker=marker, ms=5, lw=1.3, color=color, label=label)
    ax.set_xticks(range(len(xs)), xs)
    ax.set_xlabel("每种形态至少观测到的帧数")
    ax.set_ylabel("报警率 / 误报率")
    ax.set_ylim(-0.05, 1.12)
    ax.grid(alpha=0.3)
    ax.legend(frameon=False, loc="center right")
    fig.tight_layout()
    fig.savefig(out / "fig_e7_shape.png")
    plt.close(fig)


def fig_e7_sensitivity(e7: dict, out: Path) -> None:
    # 三个面板竖排，保证插入 15 cm 后字号仍不小于五号
    panels = [
        (e7["delta_t_sensitivity"], "Δt（秒）",
         (("attack_strong", "强降级：报警率", "#2b6cb0", "o"),
          ("benign_gap", "过渡 AP 离线后才出现：误报率", "#c05621", "s")), "center left"),
        (e7["rssi_margin_sensitivity"], "RSSI 门限（dB）",
         (("attack_mid", "弱 5–9 dB：报警率", "#2b6cb0", "o"),
          ("benign_far", "远处邻区 AP：误报率", "#c05621", "s")), "lower right"),
        (e7["rssi_window_sensitivity"], "RSSI 平均窗口（帧）",
         (("attack_mid", "弱 5–9 dB：报警率", "#2b6cb0", "o"),
          ("benign_far", "远处邻区 AP：误报率", "#c05621", "s")), "center right"),
    ]
    fig, axes = plt.subplots(len(panels), 1, figsize=(FIG_W, 8.4))
    for ax, (section, xlabel, series, legend_loc) in zip(axes, panels):
        xs = list(section)
        for kind, label, color, marker in series:
            ax.plot(range(len(xs)), [section[v][kind]["rate"] for v in xs],
                    marker=marker, ms=5, lw=1.3, color=color, label=label)
        ax.set_xticks(range(len(xs)), xs)
        ax.set_xlabel(xlabel)
        ax.set_ylim(-0.05, 1.12)
        ax.grid(alpha=0.3)
        ax.legend(frameon=True, facecolor="white", edgecolor="none", framealpha=0.9,
                  loc=legend_loc)
    axes[0].set_ylabel("报警率 / 误报率")
    fig.tight_layout()
    fig.savefig(out / "fig_e7_sensitivity.png")
    plt.close(fig)


def fig_e7_boundary(e7: dict, out: Path) -> None:
    """报警率随真实信号差的变化：只用最后一帧 vs 取最近几帧均值。"""
    section = e7["rssi_boundary"]
    fig, ax = plt.subplots(figsize=(FIG_W, 3.8))
    for (w, ys), color in zip(section["rates"].items(), ("#a0aec0", "#2b6cb0")):
        ax.plot(section["drssi_db"], ys, marker="o", ms=4.5, lw=1.3, color=color,
                label=f"RSSI 平均窗口 = {w} 帧")
    ax.axvline(-e7["protocol"]["rssi_margin_db"], color="#c53030", ls="--", lw=1,
               label=f"RSSI 门限 {e7['protocol']['rssi_margin_db']:g} dB")
    ax.set_xlabel("WPA2-only AP 相对过渡 AP 的信号差（dB）")
    ax.set_ylabel("报警率")
    ax.set_ylim(-0.05, 1.12)
    ax.grid(alpha=0.3)
    ax.legend(frameon=False, loc="lower right")
    fig.tight_layout()
    fig.savefig(out / "fig_e7_rssi_boundary.png")
    plt.close(fig)


def fig_e7_latency(e7: dict, out: Path) -> None:
    section = e7["beacon_interval_sensitivity"]
    xs = list(section)
    x = np.arange(len(xs))
    w = 0.36
    fig, ax = plt.subplots(figsize=(FIG_W, 3.8))
    for i, (key, label, color) in enumerate(E7_DETECTORS[1:3]):
        p50 = [section[v][key]["latency_p50_sec"] or 0.0 for v in xs]
        p90 = [section[v][key]["latency_p90_sec"] or 0.0 for v in xs]
        ax.bar(x + (i - 0.5) * w, p50, w, label=label, color=color)
        ax.errorbar(x + (i - 0.5) * w, p50, yerr=[[0.0] * len(xs), [b - a for a, b in zip(p50, p90)]],
                    fmt="none", ecolor="#4a5568", capsize=3, lw=1)
    ax.set_xticks(x, [f"{float(v):.3g}" for v in xs])
    ax.set_xlabel("伪造 AP 的 Beacon 间隔（秒）")
    ax.set_ylabel("首次报警延迟 p50（秒）")
    ax.grid(axis="y", alpha=0.3)
    ax.legend(frameon=False)
    fig.tight_layout()
    fig.savefig(out / "fig_e7_latency.png")
    plt.close(fig)


def fig_e7b(e7b: dict, out: Path) -> None:
    """真实 Beacon 背景：注入检出率（上）与真实流量上的报警（下），每个 pcap 一组。"""
    pcaps = {n: r for n, r in e7b["pcaps"].items() if r.get("injection")}
    if not pcaps:
        return
    names = list(pcaps)
    x = np.arange(len(names))
    w = 0.2
    fig, axes = plt.subplots(2, 1, figsize=(FIG_W, 7.4))

    ax = axes[0]
    bars = (("single_frame", "strong", "单帧：强降级", "#c05621"),
            ("sm_min2", "strong", "状态机：强降级", "#2b6cb0"),
            ("sm_min2", "clone", "状态机：克隆", "#a0aec0"),
            ("shape_min5", "clone", "形态检查：克隆", "#2f855a"))
    for i, (det, scen, label, color) in enumerate(bars):
        rows = [pcaps[n]["injection"][scen][det] for n in names]
        vals = [r["rate"] for r in rows]
        p50 = next((r["latency_p50_sec"] for r in rows if r["latency_p50_sec"] is not None), None)
        ax.bar(x + (i - 1.5) * w, vals, w, color=color,
               label=label + (f"（{p50:.2f} s）" if p50 is not None else ""))
        for xi, v in zip(x + (i - 1.5) * w, vals):
            ax.text(xi, v + 0.02, f"{v:.2f}", ha="center", va="bottom")
    ax.set_xticks(x, names)
    ax.set_ylim(0, 1.36)
    ax.set_ylabel("注入检出率（图例括号内为延迟 p50）")
    ax.grid(axis="y", alpha=0.3)
    ax.legend(frameon=False, ncol=2, loc="upper left")

    ax = axes[1]
    for i, (key, label, color) in enumerate(E7_DETECTORS):
        vals = [pcaps[n]["real_only"][key]["alarms_per_hour"] or 0.0 for n in names]
        ax.bar(x + (i - 1.5) * w, vals, w, label=label, color=color)
        for xi, v in zip(x + (i - 1.5) * w, vals):
            ax.text(xi, v, f"{v:.1f}", ha="center", va="bottom")
    ax.set_xticks(x, names)
    top = max([pcaps[n]["real_only"][k]["alarms_per_hour"] or 0.0
               for n in names for k, _, _ in E7_DETECTORS] + [1.0])
    ax.set_ylim(0, top * 1.3)
    ax.set_ylabel("真实流量上的报警（次/小时）")
    ax.grid(axis="y", alpha=0.3)
    ax.legend(frameon=False, ncol=2)

    fig.tight_layout()
    fig.savefig(out / "fig_e7b_real.png")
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
    ap.add_argument("--e7", default="results/E7/metrics.json")
    ap.add_argument("--e7b", default="results/E7B/metrics.json")
    ap.add_argument("--include-sae", action="store_true",
                    help="同时画 SAE 方向的图（不在最终提交范围，需要 E1/E3/E4/E8 结果）")
    ap.add_argument("--e1", default="results/E1/metrics.json")
    ap.add_argument("--e4", default="results/E4/metrics.json")
    ap.add_argument("--e3", default="results/E3/metrics.json")
    ap.add_argument("--e8", default="results/E8/metrics.json")
    ap.add_argument("--pcap", default="data/raw/ForcedWPA2.pcap")
    ap.add_argument("--cache", default="data/derived/forcedwpa2_windows.json")
    ap.add_argument("--out", default="results/figs")
    args = ap.parse_args()

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)

    # 降级方向（最终提交范围）
    if Path(args.e7).exists():
        e7 = _load(Path(args.e7))
        fig_e7(e7, out)
        fig_e7_shape(e7, out)
        fig_e7_sensitivity(e7, out)
        fig_e7_latency(e7, out)
        if "rssi_boundary" in e7:
            fig_e7_boundary(e7, out)
    if Path(args.e7b).exists():
        fig_e7b(_load(Path(args.e7b)), out)

    # SAE 方向（保留在仓库里，不在最终提交范围）
    if args.include_sae and Path(args.e1).exists():
        e1 = _load(Path(args.e1))
        fig_tpr_by_rate(e1, out)
        fig_delays(e1, out)
        if Path(args.cache).exists() or Path(args.pcap).exists():
            fig_cusum_curve(e1, args.pcap, args.cache, out)
        windows_csv = Path(args.e1).parent / "windows.csv"
        if windows_csv.exists():
            fig_pr_curves(windows_csv, out)
    if args.include_sae and Path(args.e4).exists():
        fig_ablation(_load(Path(args.e4)), out)
    if args.include_sae and Path(args.e3).exists():
        fig_e3_heatmap(_load(Path(args.e3)), out)
    if args.include_sae and Path(args.e8).exists():
        fig_e8(_load(Path(args.e8)), Path(args.e8).parent / "timeline.csv", out)
    print(f"figures written: {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
