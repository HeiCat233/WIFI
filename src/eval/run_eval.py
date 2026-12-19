"""端到端评估：detect 输出 + 标签 -> 指标。

用法：
    python -m src.eval.run_eval \
        --detect results/detect.json \
        --labels results/labels.json \
        --out results/eval.json

labels.json 格式：
    {"t0": 1773617700.0, "attack_start": 1773618000.0, "attack_end": 1773618600.0}
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from .evaluate import evaluate
from .labels import window_labels


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--detect", required=True)
    ap.add_argument("--labels", required=True)
    ap.add_argument("--window", type=float, default=10.0)
    ap.add_argument("--target-fpr", type=float, default=0.01)
    ap.add_argument("--bootstrap", type=int, default=1000)
    ap.add_argument("--out", default=None)
    args = ap.parse_args()

    det = json.loads(Path(args.detect).read_text(encoding="utf-8"))
    lab = json.loads(Path(args.labels).read_text(encoding="utf-8"))
    rows = det["rows"]
    if not rows:
        print("no rows")
        return 1

    t0 = lab.get("t0", min(r["start"] for r in rows))
    t1 = lab.get("t1", max(r["start"] for r in rows) + args.window)
    labels = window_labels(
        t0=t0, t1=t1, window_sec=args.window,
        attack_start=lab.get("attack_start"),
        attack_end=lab.get("attack_end"),
        source=lab.get("source", "manual"),
    )
    result = evaluate(labels, rows, args.target_fpr, args.bootstrap)
    text = json.dumps(result, ensure_ascii=False, indent=2)
    if args.out:
        p = Path(args.out)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
        print(f"written: {p}")
    else:
        print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

