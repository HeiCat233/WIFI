"""全局实验配置。

原则：
- 指标是公认的，阈值由验证集选；
- 窗口、k、alpha 等属于“实验变量”，必须做敏感性分析；
- 所有可调参数集中在这里，报告附录可直接引用。
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent
DATA_RAW = ROOT / "data" / "raw"
DATA_META = ROOT / "data" / "meta"
DATA_DERIVED = ROOT / "data" / "derived"
RESULTS = ROOT / "results"


@dataclass
class WindowConfig:
    """时间窗聚合参数（实验变量，非评测口径）。"""

    window_sec: float = 10.0
    # 敏感性分析用
    sensitivity_windows: tuple[float, ...] = (5.0, 10.0, 30.0, 60.0)


@dataclass
class CusumConfig:
    """CUSUM / EWMA 参数。

    k=0.5 是 Page(1954) 与 SPC 教材的标准取法（检测 0.5σ 偏移）。
    h 不在测试集上调，由验证集在 FPR 约束下网格搜索。
    """

    k: float = 0.5
    # α 是 EWMA 的记忆系数：1/α ≈ 20 个窗口（200 s）的基线记忆。
    # 取 0.05 而不是教材常见的 0.2：0.2 的等效记忆只有 50 s，
    # 会在慢速 Flood 的前几个窗口就把基线拉到攻击水平，残差归零。
    alpha: float = 0.05
    # h 下界取 3.0：k=0.5 时单边 CUSUM 的 ARL0 约 117 个窗口
    # （≈19.5 分钟 @10 s），折合 ~3 次/小时，正好落在 FPR≤1% 的预算内；
    # 更小的 h 会超出预算，不进入候选集。
    h_grid: tuple[float, ...] = tuple(round(x * 0.5, 2) for x in range(6, 41))  # 3.0..20.0
    # 阈值选择约束
    target_fpr: float = 0.01


@dataclass
class BaselineConfig:
    """固定阈值基线（对照组）。

    数值取文献常用量级，并在验证集上做同等强度的网格搜索，
    保证“基线也做了公平调参”。
    """

    commit_grid: tuple[int, ...] = (20, 50, 100, 200, 500)
    mac_grid: tuple[int, ...] = (5, 10, 20, 50)


@dataclass
class DowngradeConfig:
    """过渡模式降级状态机参数（算法参数，需消融）与 E7 仿真场景参数。"""

    delta_t_sec: float = 120.0
    rssi_margin_db: float = 10.0
    # RSSI 用最近几帧的均值参与比较；1 等价于只用最后一帧（原行为）。
    rssi_window: int = 5
    rssi_window_sensitivity: tuple[int, ...] = (1, 2, 5, 10)
    delta_t_sensitivity: tuple[float, ...] = (30.0, 60.0, 90.0, 120.0, 180.0, 300.0)
    rssi_margin_sensitivity: tuple[float, ...] = (0.0, 3.0, 5.0, 8.0, 10.0, 12.0, 15.0, 20.0)
    # 伪造 AP 的 Beacon 间隔：合法 AP 为 100 TU。
    # 主结果用官方攻击配置 beacon_int=9999 TU（data/meta/Readme.txt），即约 10.24 s 一帧；
    # 但 ForcedWPA2 抓包里疑似攻击 AP 的实测值是 16 TU（16.4 ms），敏感性分析两者都覆盖。
    legit_beacon_int_sec: float = 100 * 1.024e-3
    rogue_beacon_int_sec: float = 9999 * 1.024e-3
    rogue_beacon_int_sensitivity: tuple[float, ...] = (
        16 * 1.024e-3, 100 * 1.024e-3, 1000 * 1.024e-3, 9999 * 1.024e-3)
    # 同一 BSSID 下 Beacon 形态不一致的检查（BssidShapeCheck）：每种形态至少观测到几帧才参与比较。
    # 事先设定，与 mixed_bssids 统计量的阈值一致；1 等价于见到就报。
    shape_min_frames: int = 5
    shape_min_frames_sensitivity: tuple[int, ...] = (1, 2, 5, 10, 50)
    # 克隆 BSSID 的伪造 AP：按两个真实抓包里疑似攻击 AP 的实测形态设定。
    # Beacon 间隔 16 TU；信号比合法 AP 分别强 17 dB（ForcedWPA2）和 29 dB（WPA3_Trans_Downgrade）。
    clone_beacon_int_sec: float = 16 * 1.024e-3
    clone_drssi_db: tuple[float, float] = (12.0, 30.0)


@dataclass
class EvalConfig:
    """评估协议参数（公认方法）。"""

    test_fpr: float = 0.01          # TPR@FPR=1%
    bootstrap_n: int = 1000
    bootstrap_alpha: float = 0.05
    mcnemar_alpha: float = 0.05
    random_seed: int = 20261209


@dataclass
class Config:
    window: WindowConfig = field(default_factory=WindowConfig)
    cusum: CusumConfig = field(default_factory=CusumConfig)
    baseline: BaselineConfig = field(default_factory=BaselineConfig)
    downgrade: DowngradeConfig = field(default_factory=DowngradeConfig)
    eval: EvalConfig = field(default_factory=EvalConfig)


CONFIG = Config()

