"""实验公共件：真实背景窗口、半合成场景、校准、评分与汇总。

约定（与 docs/experiment_protocol.md 一致）：
- 窗口 10 s，按 BSSID 分组；
- 真实背景来自 ForcedWPA2.pcap 的 SAE 帧；
- 半合成场景 = 真实背景窗口 + 按 Dragondrain 参数注入的 Commit
  （r 次/秒，n 个伪造 MAC）；注入窗口的 ground truth 由注入器控制；
- 所有合成场景在结果里标 source="synth"，报告必须声明。
"""
from __future__ import annotations

import json
import math
import random
from dataclasses import dataclass, replace
from pathlib import Path

import numpy as np

from src.detect.baseline import FixedThresholdDetector
from src.detect.cusum import CusumDetector, fit_normal_params
from src.eval import metrics, stats
from src.io.pcap_fast import iter_sae_fast


WINDOW_SEC = 10.0


@dataclass
class Win:
    bssid: str
    start: float
    commit: int
    confirm: int
    macs: int
    label: int = 0        # 1=攻击窗口，0=正常窗口，-1=边界窗口（评估时排除）
    rate: float = 0.0     # 注入速率，0 表示正常
    source: str = "real"  # real | synth
    scenario: int = -1    # 场景编号，用于按攻击段统计检出与延迟


def load_detect_json(path: str | Path) -> dict[str, list[Win]]:
    """从 `src.cli detect` 的输出恢复每个 BSSID 的窗口序列。"""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    out: dict[str, list[Win]] = {}
    for row in data["rows"]:
        out.setdefault(row["bssid"], []).append(
            Win(
                bssid=row["bssid"],
                start=float(row["start"]),
                commit=int(row["commit"]),
                confirm=int(row["confirm"]),
                macs=int(row["macs"]),
            )
        )
    for rows in out.values():
        rows.sort(key=lambda w: w.start)
    return out


def windows_from_pcap(
    pcap: str | Path,
    window_sec: float = WINDOW_SEC,
    cache: str | Path | None = None,
) -> list[Win]:
    """把整段捕获的 SAE 帧按窗口聚合成一条序列（单 AP 场景）。

    单 AP 测试床里，按 BSSID 分组会把同一 AP 的上下行拆散；
    这里按“整段捕获”聚合，得到该 AP 的真实窗口计数。
    """
    if cache and Path(cache).exists():
        data = json.loads(Path(cache).read_text(encoding="utf-8"))
        return [Win(**w) for w in data]
    frames = list(iter_sae_fast(pcap))
    out: list[Win] = []
    if frames:
        t0 = min(f.ts for f in frames)
        n = int((max(f.ts for f in frames) - t0) // window_sec) + 1
        buckets = [Win("ALL", t0 + i * window_sec, 0, 0, 0) for i in range(n)]
        macs = [set() for _ in range(n)]
        for f in frames:
            i = int((f.ts - t0) // window_sec)
            if f.kind == "commit":
                buckets[i].commit += 1
                macs[i].add(f.src)
            else:
                buckets[i].confirm += 1
        for i, b in enumerate(buckets):
            b.macs = len(macs[i])
        out = buckets
    if cache:
        Path(cache).parent.mkdir(parents=True, exist_ok=True)
        Path(cache).write_text(
            json.dumps([w.__dict__ for w in out], ensure_ascii=False, indent=1),
            encoding="utf-8",
        )
    return out


def densify(rows: list[Win], window_sec: float = WINDOW_SEC) -> list[Win]:
    """补齐时间轴上没有 SAE 帧的窗口（计 0），保证序列连续。"""
    if not rows:
        return []
    base = min(w.start for w in rows)
    by_idx = {int(round((w.start - base) / window_sec)): w for w in rows}
    n = max(by_idx) + 1
    out: list[Win] = []
    for i in range(n):
        w = by_idx.get(i)
        out.append(w if w is not None else Win(rows[0].bssid, base + i * window_sec, 0, 0, 0))
    return out


def split_three(
    rows: list[Win], fractions: tuple[float, float, float] = (0.6, 0.2, 0.2)
) -> tuple[list[Win], list[Win], list[Win]]:
    n = len(rows)
    a = int(n * fractions[0])
    b = int(n * (fractions[0] + fractions[1]))
    return rows[:a], rows[a:b], rows[b:]


def block_bootstrap(
    rows: list[Win],
    target: int,
    block: int = 6,
    seed: int = 20261209,
    window_sec: float = WINDOW_SEC,
) -> list[Win]:
    """块自助重采样正常窗口（Künsch 1989），用于把 FPR 分辨率降到 1% 以下。

    只改变时间轴位置，不改变计数分布；报告中必须注明是重采样扩容。
    """
    if not rows:
        return []
    rng = random.Random(seed)
    block = max(1, min(block, len(rows)))
    out: list[Win] = []
    while len(out) < target:
        s = rng.randrange(0, len(rows) - block + 1)
        out.extend(replace(w) for w in rows[s:s + block])
    out = out[:target]
    base = rows[0].start
    for i, w in enumerate(out):
        w.start = base + i * window_sec
    return out


def _poisson(rng: random.Random, lam: float) -> int:
    """Knuth 算法；lam 较大时用正态近似。"""
    if lam <= 0:
        return 0
    if lam > 30:
        return max(0, int(round(rng.gauss(lam, math.sqrt(lam)))))
    limit = math.exp(-lam)
    k, p = 0, 1.0
    while True:
        p *= rng.random()
        if p <= limit:
            return k
        k += 1


def inject_flood(
    rows: list[Win],
    rate: float,
    mac_count: int,
    start_frac: float = 0.5,
    duration: float = 60.0,
    seed: int = 20261209,
    window_sec: float = WINDOW_SEC,
) -> tuple[list[Win], float, float]:
    """在真实背景上注入 SAE Flood，返回 (窗口序列, 攻击起, 攻击止)。

    - 每个窗口的新增 Commit ~ Poisson(rate * 窗口内重叠秒数)；
    - 新增伪造 MAC 数不超过 mac_count，且不超过该窗口新增 Commit 数；
    - 与攻击区间部分重叠的窗口标 -1，评估时排除。
    """
    rng = random.Random(seed)
    out = [replace(w, label=0, rate=0.0) for w in rows]
    t0 = out[0].start
    t1 = out[-1].start + window_sec
    a0 = t0 + start_frac * (t1 - t0)
    a1 = a0 + duration
    for w in out:
        overlap = max(0.0, min(w.start + window_sec, a1) - max(w.start, a0))
        if overlap <= 0:
            continue
        added = _poisson(rng, rate * overlap)
        w.commit += added
        w.macs = min(400, w.macs + min(mac_count, added))
        w.source = "synth"
        if overlap >= window_sec - 1e-6:
            w.label = 1
            w.rate = rate
        else:
            w.label = -1
    # 攻击结束后的 2 个窗口留作保护带：统计量还在衰减，
    # 把它们算成误报会低估检测器（与边界窗口同一处理）。
    for w in out:
        if a1 <= w.start < a1 + 2 * window_sec:
            w.label = -1
    return out, a0, a1


def dense_normal_series(
    n_windows: int,
    mean: float = 25.0,
    dispersion: float = 2.0,
    bssid: str = "dense",
    seed: int = 20261209,
    window_sec: float = WINDOW_SEC,
) -> list[Win]:
    """模拟“合法高密度 AP”（如教室 50 个客户端）的正常握手窗口。

    计数用 Gamma-Poisson（负二项）刻画突发性：均值 mean，方差
    dispersion * mean；仅作为高负载压力场景，报告中声明为半合成。
    """
    rng = random.Random(seed)
    shape = mean / max(dispersion - 1.0, 1e-6)
    scale = max(dispersion - 1.0, 1e-6)
    out: list[Win] = []
    for i in range(n_windows):
        lam = rng.gammavariate(shape, scale)
        c = _poisson(rng, lam)
        out.append(
            Win(
                bssid=bssid,
                start=i * window_sec,
                commit=c,
                confirm=int(c * rng.uniform(0.85, 1.0)),
                macs=min(60, max(1, c)),
                source="synth_dense",
            )
        )
    return out


def attack_scenarios(
    rows: list[Win],
    rates: tuple[float, ...],
    seeds: int,
    duration: float = 60.0,
    mac_count: int = 64,
    block: int = 6,
    window_sec: float = WINDOW_SEC,
) -> list[tuple[list[Win], float, float, float]]:
    """为每个速率/种子生成一个独立场景，返回 (窗口, 速率, 起, 止)。"""
    out: list[tuple[list[Win], float, float, float]] = []
    idx = 0
    for rate in rates:
        for s in range(seeds):
            scen = block_bootstrap(rows, max(300, len(rows)), block=block, seed=10_000 + s)
            scen, a0, a1 = inject_flood(
                scen, rate=rate, mac_count=mac_count, start_frac=0.5,
                duration=duration, seed=20_000 + s, window_sec=window_sec,
            )
            for w in scen:
                w.scenario = idx
            idx += 1
            out.append((scen, rate, a0, a1))
    return out


def calibrate(train_rows: list[Win]) -> tuple[float, float]:
    """用训练期正常窗口估计 μ/σ（无标签、仅计数）。"""
    return fit_normal_params([w.commit for w in train_rows])


def run_cusum(
    rows: list[Win],
    mu: float,
    sd: float,
    h: float,
    warm: list[Win] | None = None,
    k: float = 0.5,
    alpha: float = 0.05,
    use_ewma: bool = True,
    freeze_on_alert: bool = True,
    reset_patience: int = 6,
) -> list[dict]:
    det = CusumDetector(
        mu, sd, k=k, h=h, alpha=alpha,
        use_ewma=use_ewma, freeze_on_alert=freeze_on_alert,
        reset_patience=reset_patience,
    )
    if warm:
        det.warmup([w.commit for w in warm])
    out: list[dict] = []
    for w in rows:
        stat, alert = det.update(w.commit)
        z = (w.commit - mu) / max(sd, 1e-9)
        out.append({
            "bssid": w.bssid,
            "start": w.start,
            "commit": w.commit,
            "macs": w.macs,
            "label": w.label,
            "rate": w.rate,
            "scenario": w.scenario,
            "stat": stat,
            "ewma": det.state.ewma,
            "z": z,
            "alert": bool(alert),
        })
    return out


def run_baseline(rows: list[Win], m_thr: int, n_thr: int) -> list[dict]:
    det = FixedThresholdDetector(m_thr, n_thr)
    return [{
        "bssid": w.bssid,
        "start": w.start,
        "commit": w.commit,
        "macs": w.macs,
        "label": w.label,
        "rate": w.rate,
        "scenario": w.scenario,
        "stat": float(w.commit),
        "alert": bool(det.predict(w.commit, w.macs)),
    } for w in rows]


def select_h_by_scores(
    normal_scores: list[float],
    attack_scores: list[float],
    grid: tuple[float, ...],
    target_fpr: float = 0.01,
) -> tuple[float, dict]:
    """验证集：FPR 约束下最大化 TPR 的阈值。"""
    best_h, best = grid[0], {"tpr": -1.0, "fpr": 1.0}
    for h in grid:
        fp = sum(1 for s in normal_scores if s > h)
        tp = sum(1 for s in attack_scores if s > h)
        fpr = fp / len(normal_scores) if normal_scores else 0.0
        tpr = tp / len(attack_scores) if attack_scores else 0.0
        if fpr <= target_fpr and tpr > best["tpr"]:
            best_h, best = h, {"tpr": tpr, "fpr": fpr}
    return best_h, best


def select_h_multi(
    groups: list[tuple[list[float], list[float]]],
    grid: tuple[float, ...],
    target_fpr: float = 0.01,
) -> tuple[float, dict]:
    """多 AP 联合选 h：每个 AP 的 FPR 都必须 ≤ 目标，取满足约束的最小 h。

    h 是全局算法参数，不能只在低负载 AP 上调；否则高负载 AP 会超预算。
    """
    for h in grid:
        ok = True
        detail = {}
        for i, (norm, att) in enumerate(groups):
            fp = sum(1 for s in norm if s > h)
            fpr = fp / len(norm) if norm else 0.0
            detail[f"ap{i}"] = {"fpr": fpr}
            if fpr > target_fpr:
                ok = False
        if ok:
            tprs = []
            for norm, att in groups:
                if att:
                    tprs.append(sum(1 for s in att if s > h) / len(att))
            return h, {"tpr": sum(tprs) / len(tprs) if tprs else 0.0, "fpr_by_ap": detail}
    return grid[-1], {"tpr": 0.0, "fpr_by_ap": {}}


def select_h_site(
    normal_scores: list[float],
    grid: tuple[float, ...],
    target_fpr: float = 0.01,
) -> float:
    """按站点自校准：取满足 FPR≤目标 的最小 h（无标签，只用正常段）。"""
    for h in grid:
        fp = sum(1 for s in normal_scores if s > h)
        fpr = fp / len(normal_scores) if normal_scores else 0.0
        if fpr <= target_fpr:
            return h
    return grid[-1]


def select_baseline(
    normal: list[tuple[int, int]],
    attack: list[tuple[int, int]],
    commit_grid: tuple[int, ...],
    mac_grid: tuple[int, ...],
    target_fpr: float = 0.01,
) -> tuple[int, int, dict]:
    best = (commit_grid[0], mac_grid[0])
    best_metrics = {"tpr": -1.0, "fpr": 1.0}
    for m in commit_grid:
        for n in mac_grid:
            fp = sum(1 for c, k in normal if c > m and k > n)
            tp = sum(1 for c, k in attack if c > m and k > n)
            fpr = fp / len(normal) if normal else 0.0
            tpr = tp / len(attack) if attack else 0.0
            if fpr <= target_fpr and tpr > best_metrics["tpr"]:
                best, best_metrics = (m, n), {"tpr": tpr, "fpr": fpr}
    return best[0], best[1], best_metrics


def select_site_threshold(
    normal: list[tuple[int, int]],
    commit_grid: tuple[int, ...],
    mac_grid: tuple[int, ...],
    target_fpr: float = 0.01,
) -> tuple[int, int]:
    """按站点标定：在 FPR 约束下取最灵敏（最小）的固定阈值。

    这是“同一规则、按站点重新调参”的公平对照，用来区分
    “方法本身不行”与“参数没调好”。
    """
    feasible: list[tuple[int, int]] = []
    for m in commit_grid:
        for n in mac_grid:
            fp = sum(1 for c, k in normal if c > m and k > n)
            fpr = fp / len(normal) if normal else 0.0
            if fpr <= target_fpr:
                feasible.append((m, n))
    if not feasible:
        return (max(commit_grid), max(mac_grid))
    return min(feasible, key=lambda t: (t[0] + t[1], t[0]))


def _valid(preds: list[dict]) -> list[dict]:
    return [p for p in preds if p["label"] in (0, 1)]


def summarize(preds: list[dict], target_fpr: float = 0.01, bootstrap_n: int = 1000) -> dict:
    rows = _valid(preds)
    y_true = [p["label"] for p in rows]
    y_pred = [1 if p["alert"] else 0 for p in rows]
    y_score = [float(p["stat"]) for p in rows]
    out = metrics.summarize(y_true, y_pred, y_score, target_fpr)
    out["n_windows"] = len(rows)
    out["positives"] = sum(y_true)
    out["negatives"] = len(y_true) - sum(y_true)
    out["f1_ci"] = list(stats.bootstrap_metric_ci(
        y_true, y_score,
        lambda yt, ys: metrics.f1(metrics.confusion(yt, [1 if s > 0.5 else 0 for s in ys])),
        n=bootstrap_n,
    ))
    out["pr_auc_ci"] = list(stats.bootstrap_metric_ci(
        y_true, y_score, metrics.pr_auc, n=bootstrap_n,
    ))
    return out


def by_rate(preds: list[dict]) -> dict[str, dict]:
    rows = _valid(preds)
    normal = [p for p in rows if p["label"] == 0]
    out: dict[str, dict] = {}
    for rate in sorted({p["rate"] for p in rows if p["label"] == 1}):
        att = [p for p in rows if p["label"] == 1 and p["rate"] == rate]
        out[f"{rate:g}"] = {
            "attack_windows": len(att),
            "tpr": sum(1 for p in att if p["alert"]) / len(att) if att else 0.0,
            "fpr": sum(1 for p in normal if p["alert"]) / len(normal) if normal else 0.0,
            "segment": segment_detection(att),
        }
    return out


def _attack_groups(preds: list[dict]) -> dict[int, list[dict]]:
    groups: dict[int, list[dict]] = {}
    for p in _valid(preds):
        if p["label"] == 1:
            groups.setdefault(p.get("scenario", -1), []).append(p)
    return groups


def delays(preds: list[dict], window_sec: float = WINDOW_SEC) -> list[float]:
    """每个攻击段：首个报警窗口的结束时刻 - 攻击段首个窗口开始时刻。"""
    out: list[float] = []
    for rows in _attack_groups(preds).values():
        rows.sort(key=lambda p: p["start"])
        seg_start = rows[0]["start"]
        alert = next((r for r in rows if r["alert"]), None)
        out.append((alert["start"] + window_sec - seg_start) if alert else float("nan"))
    return out


def segment_detection(preds: list[dict]) -> dict:
    """攻击段级检出率：一段攻击里至少有一个窗口报警即算检出。"""
    groups = _attack_groups(preds)
    total = len(groups)
    hit = sum(1 for rows in groups.values() if any(p["alert"] for p in rows))
    return {
        "segments": total,
        "detected": hit,
        "rate": hit / total if total else 0.0,
        "wilson95": wilson_ci(hit, total),
    }


def mcnemar_between(a: list[dict], b: list[dict]) -> dict:
    """两个检测器在同一批窗口上的配对检验。"""
    key = lambda p: (p["bssid"], round(p["start"], 3))
    bb = {key(p): p for p in b}
    yt, pa, pb = [], [], []
    for p in a:
        q = bb.get(key(p))
        if q is None or p["label"] not in (0, 1):
            continue
        yt.append(p["label"])
        pa.append(1 if p["alert"] else 0)
        pb.append(1 if q["alert"] else 0)
    return stats.mcnemar(yt, pa, pb)


def delays_by_rate(preds: list[dict]) -> dict[str, list[float]]:
    out: dict[str, list[float]] = {}
    for rate in sorted({p["rate"] for p in preds if p["label"] == 1}):
        subset = [p for p in preds if p["label"] == 0 or p["rate"] == rate]
        out[f"{rate:g}"] = delays(subset)
    return out


def wilson_ci(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    if n == 0:
        return (float("nan"), float("nan"))
    p = k / n
    denom = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / denom
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denom
    return (max(0.0, centre - half), min(1.0, centre + half))


def save_json(path: str | Path, obj) -> Path:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(obj, ensure_ascii=False, indent=2), encoding="utf-8")
    return p


def percentile(values: list[float], q: float) -> float:
    arr = np.asarray([v for v in values if not math.isnan(v)], dtype=float)
    return float(np.quantile(arr, q)) if arr.size else float("nan")

