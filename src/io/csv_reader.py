"""官方 CSV 读取。

限制：官方 153 字段里没有源/目的 MAC（wlan.sa / wlan.ta），
因此 CSV 版只能做“Commit/Confirm 计数”，不能做 MAC 多样性。
MAC 多样性只在 pcap 版可用，报告中需明确区分。
"""
from __future__ import annotations

from dataclasses import dataclass

import pandas as pd


USECOLS = {
    "frame.time_epoch",
    "wlan.fc.type_subtype",
    "wlan.fixed.auth.alg",
    "wlan.fixed.auth_seq",
    "wlan.rsn.akms.list",
    "wlan.rsn.capabilities.mfpc",
    "wlan.rsn.capabilities.mfpr",
    "Label",
}


def _to_int(value) -> float:
    """官方 CSV 的 auth_seq 是十六进制字符串（如 '0x0001'），需单独解析。"""
    if value is None or (isinstance(value, float) and pd.isna(value)):
        return float("nan")
    if isinstance(value, str):
        s = value.strip()
        if not s:
            return float("nan")
        try:
            return int(s, 16) if s.lower().startswith("0x") else int(float(s))
        except ValueError:
            return float("nan")
    try:
        return int(value)
    except (TypeError, ValueError):
        return float("nan")


@dataclass
class SaeEvent:
    ts: float
    kind: str  # commit | confirm


def load_sae_events(path: str) -> tuple[list[SaeEvent], dict]:
    df = pd.read_csv(path, usecols=lambda c: c in USECOLS, low_memory=False)
    meta = {
        "rows": int(len(df)),
        "columns": list(df.columns),
        "label_values": df["Label"].value_counts(dropna=False).to_dict()
        if "Label" in df else {},
    }
    if "wlan.fixed.auth.alg" not in df:
        return [], meta

    alg = pd.to_numeric(df["wlan.fixed.auth.alg"], errors="coerce")
    seq = df.get("wlan.fixed.auth_seq", pd.Series([None] * len(df))).map(_to_int)
    ts = pd.to_numeric(df["frame.time_epoch"], errors="coerce")
    mask = (alg == 3) & seq.isin([1, 2]) & ts.notna()
    sub = df.loc[mask, ["frame.time_epoch", "wlan.fixed.auth_seq"]].copy()
    sub["ts"] = pd.to_numeric(sub["frame.time_epoch"], errors="coerce")
    sub["seq"] = sub["wlan.fixed.auth_seq"].map(_to_int)
    events = [
        SaeEvent(ts=float(r.ts), kind="commit" if int(r.seq) == 1 else "confirm")
        for r in sub.itertuples()
    ]
    events.sort(key=lambda e: e.ts)
    meta["sae_events"] = len(events)
    meta["sae_commit"] = sum(1 for e in events if e.kind == "commit")
    meta["sae_confirm"] = sum(1 for e in events if e.kind == "confirm")
    return events, meta


def aggregate_events(events: list[SaeEvent], window_sec: float = 10.0) -> list[dict]:
    if not events:
        return []
    t0 = events[0].ts
    buckets: dict[int, dict] = {}
    for e in events:
        idx = int((e.ts - t0) // window_sec)
        b = buckets.setdefault(idx, {
            "start": t0 + idx * window_sec,
            "commit": 0,
            "confirm": 0,
        })
        b["commit" if e.kind == "commit" else "confirm"] += 1
    return [buckets[k] for k in sorted(buckets)]
