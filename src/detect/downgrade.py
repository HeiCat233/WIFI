"""过渡模式降级检测：Beacon 序列状态机。

基线（单帧规则）只看“这一帧是不是 WPA2-only”，
改进版看“同一 SSID 下，过渡 BSSID 与 WPA2-only BSSID 是否在时间上相邻”。

状态：
    0  看到过渡 BSSID（AKM 同时含 SAE 和 PSK）
    1  Δt 内出现同 SSID 的 WPA2-only BSSID
    2  时间相邻 + RSSI 不弱于过渡 BSSID + PMF 更弱 -> 报警
"""
from __future__ import annotations

from dataclasses import dataclass, field

from ..features.rsn import AKM_PSK, AKM_SAE, BeaconInfo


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
    views: dict[str, dict[str, BssidView]] = field(default_factory=dict)
    last_alert: dict[tuple[str, str, str], float] = field(default_factory=dict)
    obs: dict[tuple[str, str], int] = field(default_factory=dict)

    def _view(self, b: BeaconInfo) -> BssidView:
        return BssidView(
            bssid=b.bssid, ssid=b.ssid, akms=b.akms,
            mfpc=b.mfpc, mfpr=b.mfpr, last_ts=b.ts, rssi=b.rssi,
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

