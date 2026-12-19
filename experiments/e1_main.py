"""E1 主对比：固定阈值基线 vs EWMA+CUSUM。

协议（与 docs/experiment_protocol.md 一致）：
1. 真实背景：ForcedWPA2.pcap 的 SAE 窗口（整段捕获聚合，单 AP 场景）。
2. 每个 AP 按时间 60/20/20 划分；训练段估 μ/σ 并预热 EWMA。
3. 验证段（块自助扩容）注入 r∈{2,50} 次/秒的 Flood，选 h 与基线阈值，
   约束 FPR≤1%，两者同等强度调参。
4. 测试段注入 r∈{1,5,20,100}，每个速率 20 个独立随机场景；
   真实正常窗口只评估一次，避免伪重复。
5. 另设“合法高密度 AP”压力场景：基线做全局与按站点两种标定，
   检验单阈值在异构负载下的取舍。

输出：results/E1/metrics.json、results/E1/windows.csv
"""
from __future__ import annotations

import argparse
import csv
from pathlib import Path

from src.config import CONFIG

from . import common as C


VAL_RATES = (2.0, 50.0)
TEST_RATES = (1.0, 5.0, 20.0, 100.0)
SCENARIOS = 20
# 攻击持续 180 s：Dragondrain 可长时间持续；60 s 对 1 次/秒的慢速 Flood 太短，
# 会把“检测慢”误判成“检测不到”。
DURATION = 180.0


def _attack_runs(rows, rates, seeds, mu, sd, h, warm, m_thr, n_thr):
    """按速率/种子生成攻击场景，返回两个检测器的窗口预测。"""
    cus_all, base_all = [], []
    for scen, _rate, _a0, _a1 in C.attack_scenarios(rows, rates, seeds, duration=DURATION):
        cus_all.extend(C.run_cusum(scen, mu, sd, h, warm=warm))
        base_all.extend(C.run_baseline(scen, m_thr, n_thr))
    return cus_all, base_all


def _normal_run(rows, mu, sd, h, warm, m_thr, n_thr):
    """在一个 AP 的留出正常窗口上各跑一次，得到 FPR 与正常段报警次数。"""
    return (
        C.run_cusum(rows, mu, sd, h, warm=warm),
        C.run_baseline(rows, m_thr, n_thr),
    )


def _ap_report(name, cus_norm, base_norm, cus_att, base_att, extra=None):
    def _block(norm, att):
        # 只用 label==1 的攻击窗口做 TP/FN；场景里的正常窗口
        # 与真实正常窗口重复，不能拿来当 FP 分母。
        att = [p for p in att if p["label"] == 1]
        alerts = sum(1 for p in norm if p["alert"])
        hours = len(norm) * C.WINDOW_SEC / 3600.0
        return {
            **C.summarize(att + norm),
            "segment": C.segment_detection(att),
            "normal_windows": len(norm),
            "normal_alerts": alerts,
            "fpr_normal": alerts / len(norm) if norm else 0.0,
            "fpr_wilson95": C.wilson_ci(alerts, len(norm)),
            "far_per_hour": alerts / hours if hours else float("nan"),
        }

    rep = {
        "ap": name,
        "cusum": _block(cus_norm, cus_att),
        "baseline": _block(base_norm, base_att),
        "by_rate": {
            "cusum": C.by_rate([p for p in cus_att if p["label"] == 1]),
            "baseline": C.by_rate([p for p in base_att if p["label"] == 1]),
        },
        "delays": {
            "cusum": C.delays([p for p in cus_att if p["label"] == 1]),
            "baseline": C.delays([p for p in base_att if p["label"] == 1]),
        },
        "delays_by_rate": {
            "cusum": C.delays_by_rate([p for p in cus_att if p["label"] == 1]),
            "baseline": C.delays_by_rate([p for p in base_att if p["label"] == 1]),
        },
    }
    if extra is not None:
        norm_extra, att_extra = extra
        att_extra = [p for p in att_extra if p["label"] == 1]
        rep["baseline_site"] = _block(norm_extra, att_extra)
        rep["by_rate"]["baseline_site"] = C.by_rate(att_extra)
        rep["delays"]["baseline_site"] = C.delays(att_extra)
        rep["delays_by_rate"]["baseline_site"] = C.delays_by_rate(att_extra)
    return rep


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--pcap", default="data/raw/ForcedWPA2.pcap")
    ap.add_argument("--cache", default="data/derived/forcedwpa2_windows.json")
    ap.add_argument("--out", default="results/E1")
    ap.add_argument("--target-fpr", type=float, default=CONFIG.eval.test_fpr)
    ap.add_argument("--scenarios", type=int, default=SCENARIOS)
    args = ap.parse_args()

    out_dir = Path(args.out)
    rows = C.windows_from_pcap(args.pcap, cache=args.cache)
    if not rows:
        print("empty capture")
        return 1
    train, val, test = C.split_three(rows)
    mu, sd = C.calibrate(train)

    # 高密度 AP（半合成）先建好，它的正常段也参与 h 的约束
    dense = C.dense_normal_series(900, mean=25.0, dispersion=2.0, seed=7)
    d_train, d_val, d_test = C.split_three(dense)
    dmu, dsd = C.calibrate(d_train)

    # 验证集：块自助扩容，保证 FPR 分辨率 < 1%
    val_x = C.block_bootstrap(val, 600, block=6, seed=1)
    val_scen = []
    for rate in VAL_RATES:
        scen, _, _ = C.inject_flood(
            val_x, rate=rate, mac_count=64, start_frac=0.5,
            duration=DURATION, seed=2 + int(rate),
        )
        val_scen.extend(scen)

    # h 选择：统计量与 h 无关（选择阶段关闭冻结）。
    # 每个 AP 用自己验证段的正常窗口自校准 h（无标签），
    # 这样 FPR 预算按 AP 分别满足；固定阈值做不到这一点。
    val_stats = C.run_cusum(val_scen, mu, sd, h=0.0, freeze_on_alert=False)
    dval_stats = C.run_cusum(d_val, dmu, dsd, h=0.0, freeze_on_alert=False)
    h, h_info = C.select_h_by_scores(
        [p["stat"] for p in val_stats if p["label"] == 0],
        [p["stat"] for p in val_stats if p["label"] == 1],
        CONFIG.cusum.h_grid,
        args.target_fpr,
    )
    h_dense = C.select_h_site(
        [p["stat"] for p in dval_stats], CONFIG.cusum.h_grid, args.target_fpr
    )

    # 基线阈值：同一验证集、同一约束
    base_val = C.run_baseline(val_scen, 10**9, 10**9)
    m_thr, n_thr, base_info = C.select_baseline(
        [(p["commit"], p["macs"]) for p in base_val if p["label"] == 0],
        [(p["commit"], p["macs"]) for p in base_val if p["label"] == 1],
        CONFIG.baseline.commit_grid,
        CONFIG.baseline.mac_grid,
        args.target_fpr,
    )

    # 测试：低负载真实 AP
    cus_norm, base_norm = _normal_run(test, mu, sd, h, train, m_thr, n_thr)
    cus_att, base_att = _attack_runs(
        test, TEST_RATES, args.scenarios, mu, sd, h, train, m_thr, n_thr
    )
    low = _ap_report("low-load real AP", cus_norm, base_norm, cus_att, base_att)
    low.update({"bssid": "ALL", "mu": mu, "sd": sd})

    # 压力场景：合法高密度 AP（半合成）
    dm, dn = C.select_site_threshold(
        [(w.commit, w.macs) for w in d_train],
        CONFIG.baseline.commit_grid,
        CONFIG.baseline.mac_grid,
        args.target_fpr,
    )
    dcus_norm, dbase_norm = _normal_run(d_test, dmu, dsd, h_dense, d_train, m_thr, n_thr)
    _, dsite_norm = _normal_run(d_test, dmu, dsd, h_dense, d_train, dm, dn)
    dcus_att, dbase_att = _attack_runs(
        d_test, TEST_RATES, args.scenarios, dmu, dsd, h_dense, d_train, m_thr, n_thr
    )
    dsite_att = _attack_runs(
        d_test, TEST_RATES, args.scenarios, dmu, dsd, h_dense, d_train, dm, dn
    )[1]
    high = _ap_report(
        "dense legitimate AP (semi-synthetic)",
        dcus_norm, dbase_norm, dcus_att, dbase_att,
        extra=(dsite_norm, dsite_att),
    )
    high.update({"mu": dmu, "sd": dsd, "h": h_dense, "site_thresholds": [dm, dn]})

    pooled_cus = [p for p in cus_att if p["label"] == 1] + cus_norm
    pooled_base = [p for p in base_att if p["label"] == 1] + base_norm
    mc = C.mcnemar_between(pooled_cus, pooled_base)

    result = {
        "protocol": {
            "window_sec": C.WINDOW_SEC,
            "val_rates": list(VAL_RATES),
            "test_rates": list(TEST_RATES),
            "scenarios_per_rate": args.scenarios,
            "attack_duration_sec": DURATION,
            "target_fpr": args.target_fpr,
            "background_source": args.pcap,
            "semi_synthetic": True,
        },
        "background": {
            "bssid": "ALL",
            "windows_total": len(rows),
            "train_windows": len(train),
            "val_windows": len(val),
            "test_windows": len(test),
            "mu": mu,
            "sd": sd,
            "max_commit": max(w.commit for w in rows),
        },
        "selection": {
            "h_low": h, "h_low_val": h_info, "h_dense": h_dense,
            "baseline_global": [m_thr, n_thr], "baseline_global_val": base_info,
        },
        "low_load": low,
        "dense_load": high,
        "mcnemar": mc,
        "notes": [
            "攻击窗口由真实背景 + 官方 Dragondrain 参数注入，source=synth",
            "真实正常窗口只评估一次；攻击窗口每个速率 20 个独立场景",
            "FPR 分辨率受留出正常窗口数限制，报告同时给出原始计数与 Wilson CI",
        ],
    }
    C.save_json(out_dir / "metrics.json", result)

    out_dir.mkdir(parents=True, exist_ok=True)
    with (out_dir / "windows.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["ap", "detector", "bssid", "start", "commit", "macs",
                    "label", "rate", "stat", "alert"])
        for name, cus, base in (
            ("low", cus_att + cus_norm, base_att + base_norm),
            ("dense", dcus_att + dcus_norm, dbase_att + dbase_norm),
        ):
            for p in cus:
                w.writerow([name, "cusum", p["bssid"], p["start"], p["commit"],
                            p["macs"], p["label"], p["rate"], round(p["stat"], 4), int(p["alert"])])
            for p in base:
                w.writerow([name, "baseline", p["bssid"], p["start"], p["commit"],
                            p["macs"], p["label"], p["rate"], round(p["stat"], 4), int(p["alert"])])

    print(f"h_low={h}  h_dense={h_dense}  baseline=({m_thr},{n_thr})  dense_site=({dm},{dn})")
    print(f"low  CUSUM TPR={low['cusum']['tpr']:.3f} FPR={low['cusum']['fpr_normal']:.3f} | "
          f"base TPR={low['baseline']['tpr']:.3f} FPR={low['baseline']['fpr_normal']:.3f}")
    print(f"dense CUSUM FPR={high['cusum']['fpr_normal']:.3f} | "
          f"base-global FPR={high['baseline']['fpr_normal']:.3f} | "
          f"base-site FPR={high['baseline_site']['fpr_normal']:.3f}")
    print(f"mcnemar p={mc['p_value']:.4g}")
    print(f"written: {out_dir / 'metrics.json'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
