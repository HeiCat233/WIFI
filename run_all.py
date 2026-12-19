"""一键复现入口。

顺序：
1. 自检
2. 解析 pcap / CSV
3. 窗口检测
4. 评估（需要标签文件）

用法：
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
                    help="跑 E1/E3/E4/E7 与图表（需要 data/raw/ForcedWPA2.pcap）")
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
        for mod, out in (
            ("experiments.e1_main", "results/E1"),
            ("experiments.e3_sensitivity", "results/E3"),
            ("experiments.e4_ablation", "results/E4"),
            ("experiments.e7_downgrade", "results/E7"),
        ):
            run([py, "-m", mod, "--out", out])
        if (ROOT / "data/raw/SAE_Auth.csv").exists():
            run([py, "-m", "experiments.e8_real_sae", "--out", "results/E8"])
        else:
            print("skip E8: data/raw/SAE_Auth.csv not found")
        run([py, "-m", "experiments.figures"])
        run([py, "tools/draw_diagrams.py"])

    print("done")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
