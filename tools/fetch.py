"""多线程分段下载器（Mendeley / S3）。

用法：
    python tools/fetch.py --url <mendeley file_downloaded URL> --out data/raw/x.pcap
    python tools/fetch.py --url <s3 直链> --out ... --threads 8

背景：Mendeley 单连接被限速到 ~15 KB/s，但 S3 支持 Range，
分段并发可以显著提升吞吐。脚本只用于下载公开数据集。
"""
from __future__ import annotations

import argparse
import os
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from urllib.request import Request, urlopen


HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
    ),
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9",
    "Referer": "https://data.mendeley.com/datasets/cxx5t5nw7z/3",
}


def resolve(url: str) -> str:
    """跟随 302，拿到最终直链。"""
    req = Request(url, headers=HEADERS)
    with urlopen(req, timeout=60) as resp:
        return resp.geturl()


def content_length(url: str) -> int:
    req = Request(url, headers={**HEADERS, "Range": "bytes=0-0"})
    with urlopen(req, timeout=60) as resp:
        cr = resp.headers.get("Content-Range")
        if cr and "/" in cr:
            return int(cr.rsplit("/", 1)[1])
        return int(resp.headers.get("Content-Length", "0"))


def download_range(url: str, start: int, end: int, path: Path, progress: dict, lock: threading.Lock) -> None:
    req = Request(url, headers={**HEADERS, "Range": f"bytes={start}-{end}"})
    with urlopen(req, timeout=120) as resp, open(path, "wb") as fh:
        while True:
            block = resp.read(65536)
            if not block:
                break
            fh.write(block)
            with lock:
                progress["done"] += len(block)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--threads", type=int, default=8)
    ap.add_argument("--chunk", type=int, default=2 * 1024 * 1024)
    args = ap.parse_args()

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    if out.exists() and out.stat().st_size > 0:
        print(f"skip existing: {out} ({out.stat().st_size} bytes)")
        return 0

    print("resolving ...")
    direct = resolve(args.url)
    total = content_length(direct)
    print(f"direct: {direct[:90]}...")
    print(f"size: {total} bytes")

    parts: list[Path] = []
    jobs = []
    for i, start in enumerate(range(0, total, args.chunk)):
        end = min(start + args.chunk - 1, total - 1)
        part = out.with_suffix(out.suffix + f".part{i:04d}")
        parts.append(part)
        jobs.append((i, start, end, part))

    progress = {"done": 0}
    lock = threading.Lock()
    t0 = time.time()

    # 断点续传：跳过已经完整落盘的 part，只补未完成的。
    pending = []
    for i, start, end, part in jobs:
        need = end - start + 1
        if part.exists() and part.stat().st_size == need:
            progress["done"] += need
            continue
        pending.append((i, start, end, part))
    if progress["done"]:
        print(f"resume: {progress['done'] / 1e6:.1f} MB already present, "
              f"{len(pending)} parts to fetch")

    def report() -> None:
        while progress["done"] < total:
            time.sleep(5)
            with lock:
                done = progress["done"]
            speed = done / max(time.time() - t0, 1e-6) / 1024
            pct = done / total * 100 if total else 0
            print(f"  {pct:5.1f}%  {done/1e6:7.1f} MB  {speed:8.1f} KB/s", flush=True)

    th = threading.Thread(target=report, daemon=True)
    th.start()

    with ThreadPoolExecutor(max_workers=args.threads) as pool:
        futures = [
            pool.submit(download_range, direct, s, e, p, progress, lock)
            for _, s, e, p in pending
        ]
        for fut in as_completed(futures):
            fut.result()

    print("merging ...")
    with open(out, "wb") as fh:
        for p in parts:
            with open(p, "rb") as src:
                while True:
                    block = src.read(1024 * 1024)
                    if not block:
                        break
                    fh.write(block)
    for p in parts:
        p.unlink(missing_ok=True)

    elapsed = time.time() - t0
    print(f"done: {out}  {out.stat().st_size} bytes  {elapsed:.1f}s")
    return 0


if __name__ == "__main__":
    sys.exit(main())
