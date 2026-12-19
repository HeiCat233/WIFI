"""统计自研代码行数（供报告附录与工作量说明）。"""
from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TARGETS = ["src", "tools", "tests", "run_all.py"]


def count(path: Path) -> int:
    try:
        return sum(1 for _ in path.open(encoding="utf-8", errors="ignore"))
    except OSError:
        return 0


def main() -> None:
    total = 0
    for target in TARGETS:
        p = ROOT / target
        files = [p] if p.is_file() else sorted(p.rglob("*.py"))
        for f in files:
            n = count(f)
            total += n
            print(f"{n:5d}  {f.relative_to(ROOT)}")
    print(f"{total:5d}  TOTAL")


if __name__ == "__main__":
    main()
