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
    """过渡模式降级状态机参数（算法参数，需消融）。"""

    delta_t_sec: float = 120.0
    rssi_margin_db: float = 10.0
    delta_t_sensitivity: tuple[float, ...] = (30.0, 60.0, 120.0, 300.0)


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

