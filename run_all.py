"""一键复现入口。

顺序：
1. 自检
2. 降级方向实验（最终提交范围）：E7 随机化仿真、E7B 真实 Beacon 背景与 tools/ap_behaviour.py
   （后两项需要 data/raw/*.pcap）
3. 图表与示意图

SAE 方向的实验（E1/E3/E4/E8，不在最终提交范围）加 --include-sae 才跑。
--pcap / --csv 是 SAE 方向的解析与窗口检测入口。

用法：
    python run_all.py --experiments
    python run_all.py --experiments --include-sae
    python run_all.py --pcap data/raw/SAE_Auth.pcap
    python run_all.py --csv data/raw/SAE_Auth.csv
"""
from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def run(cmd: list[str]) -> int:
    print(">>", " ".join(cmd))
    return subprocess.call(cmd, cwd=ROOT)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--pcap", default=None)
    ap.add_argument("--csv", default=None)
    ap.add_argument("--window", type=float, default=10.0)
    ap.add_argument("--experiments", action="store_true",
                    help="跑 E7、E7B（有 pcap 时）与图表")
    ap.add_argument("--include-sae", action="store_true",
                    help="同时跑 SAE 方向的 E1/E3/E4/E8 与图表（不在最终提交范围）")
    args = ap.parse_args()

    py = sys.executable
    rc = run([py, "-m", "unittest", "discover", "-s", "tests", "-v"])
    if rc != 0:
        print("self-test failed")
        return rc

    if args.csv:
        run([py, "-m", "src.cli", "scan-csv", "--csv", args.csv,
             "--out", "results/scan_csv.json"])

    if args.pcap:
        run([py, "-m", "src.cli", "scan", "--pcap", args.pcap,
             "--out", "results/scan.json"])
        run([py, "-m", "src.cli", "detect", "--pcap", args.pcap,
             "--window", str(args.window), "--out", "results/detect.json"])

    if args.experiments:
        run([py, "-m", "experiments.e7_downgrade", "--out", "results/E7"])
        if any((ROOT / "data/raw").glob("*.pcap")):
            run([py, "-m", "experiments.e7b_real_background", "--out", "results/E7B"])
            run([py, "tools/ap_behaviour.py", "--out", "results/ap_behaviour.json"])
        else:
            print("skip E7B / ap_behaviour: no data/raw/*.pcap")
        fig_cmd = [py, "-m", "experiments.figures"]
        if args.include_sae:
            for mod, out in (
                ("experiments.e1_main", "results/E1"),
                ("experiments.e3_sensitivity", "results/E3"),
                ("experiments.e4_ablation", "results/E4"),
            ):
                run([py, "-m", mod, "--out", out])
            if (ROOT / "data/raw/SAE_Auth.csv").exists():
                run([py, "-m", "experiments.e8_real_sae", "--out", "results/E8"])
            else:
                print("skip E8: data/raw/SAE_Auth.csv not found")
            fig_cmd.append("--include-sae")
        run(fig_cmd)
        run([py, "tools/draw_diagrams.py"])

    print("done")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
