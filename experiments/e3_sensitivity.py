"""E3 参数敏感性：CUSUM 的 k 与 EWMA 的 alpha。

固定其余条件（窗口 10 s、攻击 180 s、每速率 20 场景、FPR<=1%），
对 k ∈ {0.25, 0.5, 1.0} × alpha ∈ {0.02, 0.05, 0.1, 0.2} 做网格，
每个组合都在独立正常段上重新选 h，再在同一批测试场景上评估。

输出：results/E3/metrics.json
"""
from __future__ import annotations

import argparse
from pathlib import Path

from src.config import CONFIG

from . import common as C
from .e1_main import DURATION, TEST_RATES


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--pcap", default="data/raw/ForcedWPA2.pcap")
    ap.add_argument("--cache", default="data/derived/forcedwpa2_windows.json")
    ap.add_argument("--out", default="results/E3")
    ap.add_argument("--target-fpr", type=float, default=CONFIG.eval.test_fpr)
    ap.add_argument("--scenarios", type=int, default=20)
    args = ap.parse_args()

    rows = C.windows_from_pcap(args.pcap, cache=args.cache)
    train, val, test = C.split_three(rows)
    mu, sd = C.calibrate(train)
    norm = C.block_bootstrap(test, 600, block=6, seed=1)
    scenarios = C.attack_scenarios(test, TEST_RATES, args.scenarios, duration=DURATION)

    grid = []
    for k in (0.25, 0.5, 1.0):
        for alpha in (0.02, 0.05, 0.1, 0.2):
            sel = C.run_cusum(
                norm, mu, sd, 0.0, warm=train,
                k=k, alpha=alpha, freeze_on_alert=False, reset_patience=0,
            )
            h = C.select_h_site(
                [p["stat"] for p in sel], CONFIG.cusum.h_grid, args.target_fpr
            )
            norm_pred = C.run_cusum(norm, mu, sd, h, warm=train, k=k, alpha=alpha)
            att: list[dict] = []
            for scen, _rate, _a0, _a1 in scenarios:
                preds = C.run_cusum(scen, mu, sd, h, warm=train, k=k, alpha=alpha)
                att.extend(p for p in preds if p["label"] == 1)
            summary = C.summarize(att + norm_pred)
            summary.update({
                "k": k, "alpha": alpha, "h": h,
                "by_rate": C.by_rate(att),
                "delay_p50": C.percentile(C.delays(att), 0.5),
                "delay_p90": C.percentile(C.delays(att), 0.9),
            })
            grid.append(summary)
            print(f"k={k:.2f} alpha={alpha:.2f} h={h:5.1f} "
                  f"TPR={summary['tpr']:.3f} FPR={summary['fpr']:.3f} "
                  f"F1={summary['f1']:.3f} p90={summary['delay_p90']:.0f}s")

    C.save_json(Path(args.out) / "metrics.json", {
        "protocol": {
            "window_sec": C.WINDOW_SEC,
            "test_rates": list(TEST_RATES),
            "scenarios_per_rate": args.scenarios,
            "attack_duration_sec": DURATION,
            "target_fpr": args.target_fpr,
        },
        "grid": grid,
    })
    print(f"written: {Path(args.out) / 'metrics.json'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
