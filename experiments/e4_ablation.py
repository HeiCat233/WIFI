"""E4 消融：EWMA 基线、CUSUM 累积、报警期冻结、恢复期复位各自的贡献。

变体：
  full        EWMA + CUSUM，报警期冻结 EWMA，恢复期连续负残差 6 窗口复位
  no_reset    同 full，但关闭恢复期复位
  no_freeze   报警期继续更新 EWMA
  no_ewma     去掉 EWMA 基线，残差直接用标准化观测
  ewma_only   只用 EWMA 水平阈值，无 CUSUM 累积
  z_only      只用单窗口 z 分数阈值

评估协议（与 E1 对齐，修掉“场景内正常窗口重复计入”的伪重复）：
- 攻击窗口只取 label==1；
- 正常窗口用留出测试段块自助扩容到 600 个窗口，独立评估一次；
- 另统计攻击结束后（label==0 且 start>=a1）的恢复期误报率，
  这是长攻击后 CUSUM 衰减慢的代价，单独报告而不混入 FPR。
每个变体在同一正常段上按 FPR<=1% 选阈值，再在同一批测试场景上评估。
"""
from __future__ import annotations

import argparse
from pathlib import Path

from src.config import CONFIG

from . import common as C
from .e1_main import DURATION, TEST_RATES


VARIANTS = {
    "full": dict(use_ewma=True, freeze=True, reset=6, score="stat"),
    "no_reset": dict(use_ewma=True, freeze=True, reset=0, score="stat"),
    "no_freeze": dict(use_ewma=True, freeze=False, reset=6, score="stat"),
    "no_ewma": dict(use_ewma=False, freeze=False, reset=6, score="stat"),
    "ewma_only": dict(use_ewma=True, freeze=True, reset=6, score="ewma"),
    "z_only": dict(use_ewma=False, freeze=False, reset=6, score="z"),
}


def _run(rows, mu, sd, h, warm, cfg, *, select: bool = False) -> list[dict]:
    """跑一个变体。select=True 时关闭报警反馈，只取与 h 无关的分数。"""
    preds = C.run_cusum(
        rows, mu, sd, h,
        warm=warm,
        use_ewma=cfg["use_ewma"],
        freeze_on_alert=False if select else cfg["freeze"],
        reset_patience=0 if select else cfg["reset"],
    )
    key = cfg["score"]
    for p in preds:
        p["stat"] = p[key]
        p["alert"] = bool(p[key] > h)
    return preds


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--pcap", default="data/raw/ForcedWPA2.pcap")
    ap.add_argument("--cache", default="data/derived/forcedwpa2_windows.json")
    ap.add_argument("--out", default="results/E4")
    ap.add_argument("--target-fpr", type=float, default=CONFIG.eval.test_fpr)
    ap.add_argument("--scenarios", type=int, default=20)
    args = ap.parse_args()

    rows = C.windows_from_pcap(args.pcap, cache=args.cache)
    train, val, test = C.split_three(rows)
    mu, sd = C.calibrate(train)

    # 独立正常段：留出测试段块自助扩容，保证 FPR 分辨率 <= 0.17%
    norm = C.block_bootstrap(test, 600, block=6, seed=1)

    scenarios = C.attack_scenarios(
        test, TEST_RATES, args.scenarios, duration=DURATION
    )

    results = {}
    for name, cfg in VARIANTS.items():
        # 1) 在独立正常段上按 FPR 约束选阈值（选择阶段无报警反馈）
        sel = _run(norm, mu, sd, 0.0, train, cfg, select=True)
        h = C.select_h_site([p["stat"] for p in sel], CONFIG.cusum.h_grid, args.target_fpr)

        # 2) 正常段评估一次
        norm_pred = _run(norm, mu, sd, h, train, cfg)

        # 3) 攻击段只取 label==1；恢复期单独统计
        att_pred: list[dict] = []
        rec_pred: list[dict] = []
        for scen, _rate, _a0, a1 in scenarios:
            preds = _run(scen, mu, sd, h, train, cfg)
            att_pred.extend(p for p in preds if p["label"] == 1)
            rec_pred.extend(p for p in preds if p["label"] == 0 and p["start"] >= a1)

        summary = C.summarize(att_pred + norm_pred)
        rec_alerts = sum(1 for p in rec_pred if p["alert"])
        summary.update({
            "h": h,
            "normal_windows": len(norm_pred),
            "normal_alerts": sum(1 for p in norm_pred if p["alert"]),
            "fpr_normal": summary["fpr"],
            "recovery_windows": len(rec_pred),
            "recovery_alerts": rec_alerts,
            "fpr_recovery": rec_alerts / len(rec_pred) if rec_pred else 0.0,
            "by_rate": C.by_rate(att_pred),
            "delays": C.delays(att_pred),
            "delay_p50": C.percentile(C.delays(att_pred), 0.5),
            "delay_p90": C.percentile(C.delays(att_pred), 0.9),
        })
        results[name] = summary

    base_f1 = results["full"]["f1"]
    base_ap = results["full"]["pr_auc"]
    for v in results.values():
        v["delta_f1"] = v["f1"] - base_f1
        v["delta_pr_auc"] = v["pr_auc"] - base_ap

    out = {
        "protocol": {
            "window_sec": C.WINDOW_SEC,
            "test_rates": list(TEST_RATES),
            "scenarios_per_rate": args.scenarios,
            "attack_duration_sec": DURATION,
            "target_fpr": args.target_fpr,
            "normal_eval": "block_bootstrap(test, 600, block=6)",
            "recovery_rule": "attack end + label==0 windows, reported separately",
        },
        "background": {"bssid": "ALL", "mu": mu, "sd": sd, "windows": len(rows)},
        "variants": results,
    }
    C.save_json(Path(args.out) / "metrics.json", out)
    for name, v in results.items():
        print(f"{name:10s} h={v['h']:5.1f} TPR={v['tpr']:.3f} FPR={v['fpr_normal']:.3f} "
              f"F1={v['f1']:.3f} PR-AUC={v['pr_auc']:.3f} "
              f"recFP={v['fpr_recovery']:.3f} dF1={v['delta_f1']:+.3f}")
    print(f"written: {Path(args.out) / 'metrics.json'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
