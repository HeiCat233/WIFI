"""E8 真实 SAE_Auth 数据上的变点检测（非半合成）。

数据：SAE_Auth.csv 的 64,103 个 SAE Commit（真实攻击场景）。
时间线（10 s 窗口）：
  - 0–540 s     训练段（低活动背景）
  - 600–1260 s  攻击段 A1（真实 Flood）
  - 1800–2760 s 攻击段 A2（真实 Flood）
  - 其余         正常段（含 1260–1800 s 的空闲恢复期）

CSV 没有源/目的 MAC 列，因此只能做 Commit 计数，不能做 MAC 多样性；
固定阈值基线也退化为单特征 M。

输出：results/E8/metrics.json、timeline.csv
"""
from __future__ import annotations

import argparse
import csv
from pathlib import Path

import numpy as np

from src.config import CONFIG
from src.detect.baseline import FixedThresholdDetector
from src.detect.cusum import CusumDetector, fit_normal_params
from src.io.csv_reader import load_sae_events

from . import common as C


WINDOW = 10.0
TRAIN_END = 540.0
ATTACKS = [(600.0, 1260.0), (1800.0, 2760.0)]


def _windows(commits: list[float], t0: float, t_end: float) -> list[dict]:
    n = int((t_end - t0) // WINDOW) + 1
    counts = [0] * n
    for ts in commits:
        i = int((ts - t0) // WINDOW)
        if 0 <= i < n:
            counts[i] += 1
    out = []
    for i, c in enumerate(counts):
        rel = i * WINDOW
        label = 0
        for a0, a1 in ATTACKS:
            if a0 <= rel < a1:
                label = 1
            elif a0 - WINDOW <= rel < a0 or a1 <= rel < a1 + 2 * WINDOW:
                label = -1
        out.append({"start": rel, "commit": c, "label": label})
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--csv", default="data/raw/SAE_Auth.csv")
    ap.add_argument("--out", default="results/E8")
    args = ap.parse_args()

    events, meta = load_sae_events(args.csv)
    commits = [e.ts for e in events if e.kind == "commit"]
    if not commits:
        print("no SAE commit events")
        return 1
    t0, t_end = min(commits), max(commits)
    rows = _windows(commits, t0, t_end)
    train = [r for r in rows if r["start"] < TRAIN_END]
    mu, sd = fit_normal_params([r["commit"] for r in train])

    # CUSUM：h 用训练段正常窗口自校准（FPR<=1%），与 E1 同协议
    sel = C.run_cusum(
        [C.Win("sae", r["start"], r["commit"], 0, 0) for r in train],
        mu, sd, 0.0, freeze_on_alert=False, reset_patience=0,
    )
    h = C.select_h_site([p["stat"] for p in sel], CONFIG.cusum.h_grid, CONFIG.eval.test_fpr)

    win_rows = [C.Win("sae", r["start"], r["commit"], 0, 0, label=r["label"]) for r in rows]
    cus = C.run_cusum(win_rows, mu, sd, h)

    # 固定阈值：训练段按 FPR<=1% 选 M（CSV 无 MAC，N 不参与）
    m = CONFIG.baseline.commit_grid[0]
    for cand in CONFIG.baseline.commit_grid:
        fp = sum(1 for r in train if r["commit"] > cand)
        if fp / len(train) <= CONFIG.eval.test_fpr:
            m = cand
            break
    det = FixedThresholdDetector(m, -1)
    base = [{
        "start": r["start"], "commit": r["commit"], "label": r["label"],
        "alert": bool(det.predict(r["commit"], 10**9)), "stat": float(r["commit"]),
    } for r in rows]

    def report(preds: list[dict]) -> dict:
        valid = [p for p in preds if p["label"] in (0, 1)]
        att = [p for p in preds if p["label"] == 1]
        norm = [p for p in preds if p["label"] == 0]
        segs = 0
        hit = 0
        delays = []
        for a0, a1 in ATTACKS:
            seg = [p for p in att if a0 <= p["start"] < a1]
            if not seg:
                continue
            segs += 1
            first = next((p for p in seg if p["alert"]), None)
            if first:
                hit += 1
                delays.append(first["start"] + WINDOW - a0)
        return {
            "n_windows": len(valid),
            "positives": len(att),
            "negatives": len(norm),
            "tpr": sum(p["alert"] for p in att) / len(att) if att else 0.0,
            "fpr": sum(p["alert"] for p in norm) / len(norm) if norm else 0.0,
            "normal_alerts": sum(p["alert"] for p in norm),
            "segments": segs,
            "detected": hit,
            "segment_rate": hit / segs if segs else 0.0,
            "delays": delays,
            "delay_p50": float(np.median(delays)) if delays else float("nan"),
        }

    out = {
        "protocol": {
            "source": args.csv,
            "window_sec": WINDOW,
            "train_end_sec": TRAIN_END,
            "attacks": ATTACKS,
            "semi_synthetic": False,
            "note": "真实 SAE Commit 计数；CSV 无 MAC 列，固定阈值退化为单特征",
        },
        "data": {
            "sae_events": meta.get("sae_events"),
            "sae_commit": meta.get("sae_commit"),
            "sae_confirm": meta.get("sae_confirm"),
            "time_span_sec": t_end - t0,
            "windows": len(rows),
            "mu": mu, "sd": sd,
        },
        "selection": {"h": h, "baseline_m": m},
        "cusum": report(cus),
        "baseline": report(base),
    }
    C.save_json(Path(args.out) / "metrics.json", out)

    with (Path(args.out) / "timeline.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["start", "commit", "label", "cusum_stat", "cusum_alert",
                    "baseline_alert"])
        for p, b in zip(cus, base):
            w.writerow([round(p["start"], 1), p["commit"], p["label"],
                        round(p["stat"], 3), int(p["alert"]), int(b["alert"])])

    print(f"mu={mu:.2f} sd={sd:.2f} h={h} M={m}")
    for name in ("cusum", "baseline"):
        r = out[name]
        print(f"{name:8s} TPR={r['tpr']:.3f} FPR={r['fpr']:.3f} "
              f"段级={r['detected']}/{r['segments']} 延迟中位={r['delay_p50']:.0f}s")
    print(f"written: {Path(args.out) / 'metrics.json'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
