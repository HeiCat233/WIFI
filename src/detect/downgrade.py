"""过渡模式降级检测：Beacon 序列状态机 + 同一 BSSID 下 Beacon 形态不一致的检查。

基线（单帧规则）只看“这一帧是不是 WPA2-only”，
改进版看“同一 SSID 下，过渡 BSSID 与 WPA2-only BSSID 是否在时间上相邻”。

状态：
    0  看到过渡 BSSID（AKM 同时含 SAE 和 PSK）
    1  Δt 内出现同 SSID 的 WPA2-only BSSID
    2  时间相邻 + RSSI 不弱于过渡 BSSID + PMF 更弱 -> 报警

状态机假设伪造 AP 用的是另一个 BSSID。两个真实抓包（ForcedWPA2_WPA3Only、WPA3_Trans_Downgrade）里
疑似攻击 AP 都克隆了目标 AP 的 BSSID，只是 Beacon 形态不同，状态机看不出来；
BssidShapeCheck 针对这种情况：同一 BSSID 下有两种及以上形态、且每种都凑够 min_frames 帧，就报警。
"""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field

from ..features.rsn import AKM_PSK, AKM_SAE, BeaconInfo, beacon_signature, signature_row


@dataclass
class BssidView:
    bssid: str
    ssid: str
    akms: frozenset[str]
    mfpc: bool
    mfpr: bool
    last_ts: float
    rssi: float | None

    @property
    def is_transition(self) -> bool:
        return AKM_SAE in self.akms and AKM_PSK in self.akms

    @property
    def is_wpa2_only(self) -> bool:
        return self.akms == frozenset({AKM_PSK})


@dataclass
class DowngradeAlert:
    ts: float
    ssid: str
    transition_bssid: str
    wpa2_bssid: str
    dt: float
    rssi_delta: float | None
    pmf_delta: int
    score: float


@dataclass
class DowngradeStateMachine:
    delta_t_sec: float = 120.0
    rssi_margin_db: float = 10.0
    # 同一 BSSID 至少观测到几帧才参与配对。默认 1（保持原行为）；
    # 取 2 可滤掉单帧伪造/噪声，代价是告警晚一个 beacon 周期。
    min_frames: int = 1
    # RSSI 取最近 rssi_window 帧的均值再比较，而不是只用最后一帧。
    # 逐帧比较时每来一帧都是一次越过门限的机会，几 dB 的抖动累积起来就会误报，
    # 门限参数也随之失去区分度；取 1 等价于只用最后一帧（原行为），E7 里有对照。
    rssi_window: int = 5
    views: dict[str, dict[str, BssidView]] = field(default_factory=dict)
    last_alert: dict[tuple[str, str, str], float] = field(default_factory=dict)
    obs: dict[tuple[str, str], int] = field(default_factory=dict)
    rssi_hist: dict[tuple[str, str], deque[float]] = field(default_factory=dict)

    def _view(self, b: BeaconInfo) -> BssidView:
        rssi = None
        if b.rssi is not None:
            hist = self.rssi_hist.setdefault((b.ssid, b.bssid),
                                             deque(maxlen=max(self.rssi_window, 1)))
            hist.append(b.rssi)
            rssi = sum(hist) / len(hist)
        return BssidView(
            bssid=b.bssid, ssid=b.ssid, akms=b.akms,
            mfpc=b.mfpc, mfpr=b.mfpr, last_ts=b.ts, rssi=rssi,
        )

    def update(self, b: BeaconInfo) -> DowngradeAlert | None:
        if not b.ssid:
            return None
        per_ssid = self.views.setdefault(b.ssid, {})
        per_ssid[b.bssid] = self._view(b)
        obs_key = (b.ssid, b.bssid)
        self.obs[obs_key] = self.obs.get(obs_key, 0) + 1

        # 清理过期视图
        cutoff = b.ts - self.delta_t_sec
        for k in [k for k, v in per_ssid.items() if v.last_ts < cutoff]:
            del per_ssid[k]
            self.obs.pop((b.ssid, k), None)
            self.rssi_hist.pop((b.ssid, k), None)

        candidates = list(per_ssid.values())
        transitions = [
            v for v in candidates
            if v.is_transition and self.obs.get((b.ssid, v.bssid), 0) >= self.min_frames
        ]
        wpa2_only = [
            v for v in candidates
            if v.is_wpa2_only and self.obs.get((b.ssid, v.bssid), 0) >= self.min_frames
        ]
        if not transitions or not wpa2_only:
            return None

        best: DowngradeAlert | None = None
        for a in transitions:
            for bv in wpa2_only:
                dt = abs(a.last_ts - bv.last_ts)
                if dt > self.delta_t_sec:
                    continue
                if a.rssi is not None and bv.rssi is not None:
                    rssi_delta = bv.rssi - a.rssi
                    if rssi_delta < -self.rssi_margin_db:
                        continue
                else:
                    rssi_delta = None

                pmf_delta = int(a.mfpr) - int(bv.mfpr)
                # 评分只用于排序，不用于判决
                score = (
                    (1.0 - dt / self.delta_t_sec)
                    + (0.0 if rssi_delta is None else max(0.0, min(1.0, rssi_delta / 20.0)))
                    + max(0, pmf_delta)
                )
                key = (b.ssid, a.bssid, bv.bssid)
                if b.ts - self.last_alert.get(key, -1e18) < self.delta_t_sec:
                    continue
                cand = DowngradeAlert(
                    ts=b.ts, ssid=b.ssid,
                    transition_bssid=a.bssid, wpa2_bssid=bv.bssid,
                    dt=dt, rssi_delta=rssi_delta,
                    pmf_delta=pmf_delta, score=score,
                )
                if best is None or cand.score > best.score:
                    best = cand

        if best is not None:
            self.last_alert[(best.ssid, best.transition_bssid, best.wpa2_bssid)] = b.ts
        return best


def single_frame_rule(b: BeaconInfo, known_wpa3_ssids: set[str]) -> bool:
    """基线：只要看到已知 WPA3 SSID 下的 WPA2-only Beacon 就报警。"""
    return b.ssid in known_wpa3_ssids and b.akms == frozenset({AKM_PSK})


@dataclass
class ShapeAlert:
    ts: float
    bssid: str
    shape: tuple                # 到这一帧凑够 min_frames 的形态
    other: tuple                # 同一 BSSID 下另一种已凑够 min_frames 的形态（取帧数最多的那种）
    frames: int                 # 报警时本形态观测到的帧数
    other_frames: int
    other_first_ts: float
    rssi_delta: float | None    # 本形态的 RSSI 均值减去另一形态的

    def row(self) -> dict:
        """可以直接放进 JSON 的版本。"""
        return {
            "ts": round(self.ts, 3), "bssid": self.bssid, "frames": self.frames,
            "other_frames": self.other_frames, "other_first_ts": round(self.other_first_ts, 3),
            "rssi_delta": None if self.rssi_delta is None else round(self.rssi_delta, 1),
            "shape": signature_row(self.shape), "other": signature_row(self.other),
        }


@dataclass
class _ShapeStat:
    frames: int = 0
    first_ts: float = 0.0
    last_ts: float = 0.0
    rssi_sum: float = 0.0
    rssi_n: int = 0

    @property
    def mean_rssi(self) -> float | None:
        return self.rssi_sum / self.rssi_n if self.rssi_n else None


@dataclass
class BssidShapeCheck:
    """同一 BSSID 下 Beacon 形态不一致的检查。

    形态 = SSID、AKM 集合、Beacon 间隔、privacy 位、PMF 位（features.rsn.beacon_signature）。
    一个 BSSID 下只要有两种形态各自观测到至少 min_frames 帧，就报警，每种组合只报一次。
    AP 被重新配置（SSID、AKM、间隔变了）同样会触发，单凭形态分不清，这是本检查的已知局限。
    min_frames 要求两种形态都够数，是为了不被个别解析异常的帧触发。
    """
    min_frames: int = 5
    max_shapes: int = 16       # 每个 BSSID 最多记住多少种形态，防止内存被随机形态撑大
    shapes: dict[str, dict[tuple, _ShapeStat]] = field(default_factory=dict)
    alerted: set[tuple[str, tuple, tuple]] = field(default_factory=set)

    def update(self, b: BeaconInfo) -> ShapeAlert | None:
        if not b.bssid:
            return None
        sig = beacon_signature(b)
        per = self.shapes.setdefault(b.bssid, {})
        st = per.get(sig)
        if st is None:
            if len(per) >= self.max_shapes:
                victim = min(per, key=lambda k: (per[k].frames, -per[k].last_ts))
                del per[victim]
            st = per[sig] = _ShapeStat(first_ts=b.ts)
        st.frames += 1
        st.last_ts = b.ts
        if b.rssi is not None:
            st.rssi_sum += b.rssi
            st.rssi_n += 1
        if st.frames < self.min_frames:
            return None

        best: _ShapeStat | None = None
        best_sig: tuple | None = None
        for other_sig, o in per.items():
            if other_sig == sig or o.frames < self.min_frames:
                continue
            if (b.bssid, sig, other_sig) in self.alerted:
                continue
            if best is None or o.frames > best.frames:
                best, best_sig = o, other_sig
        if best is None or best_sig is None:
            return None
        self.alerted.add((b.bssid, sig, best_sig))
        self.alerted.add((b.bssid, best_sig, sig))
        rssi_delta = (st.mean_rssi - best.mean_rssi
                      if st.rssi_n and best.rssi_n else None)
        return ShapeAlert(
            ts=b.ts, bssid=b.bssid, shape=sig, other=best_sig, frames=st.frames,
            other_frames=best.frames, other_first_ts=best.first_ts, rssi_delta=rssi_delta,
        )

