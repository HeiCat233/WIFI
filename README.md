# wpa3-guard

《无线网络安全》课程大作业 · 组合 B

> 题目：WPA3 部署层攻击的序列检测改进——从固定阈值到自适应变点与 Beacon 状态机

## 1. 项目定位

不复刻攻击工具，而是针对两个已有检测方案的**具体缺陷**做代码级改进：

| 子方向       | 原有方案（基线）                         | 问题                       | 改进                 |
| --------- | -------------------------------- | ------------------------ | ------------------ |
| SAE Flood | 固定阈值：60 s 内 Commit > M 且 MAC > N | 慢速 flood 漏检；正常突发误报；阈值靠经验 | EWMA 基线 + CUSUM 变点 |
| 过渡模式降级    | 单帧 RSN IE 规则                     | 正常 WPA2 AP 也报；无法识别时间序列   | Beacon 序列状态机       |

A3 的 SAE 握手里，客户端要发 **Commit 帧**。AP 收到 Commit 后，要做 **Hash-to-Curve** 运算——把口令和随机数映射到椭圆曲线上的点。这是一个**计算密集型**操作。

正常情况：一个客户端连网，发一次 Commit，AP 算一次，很快完成。攻击者用工具（Dragondrain）**大量伪造 Commit 帧**，每个帧用不同的伪造 MAC 地址，高速发给 AP。（拒绝服务）

解决方式：**动态学习每个 AP 的正常 Commit 速率**，对偏离基线的累积偏移做变点检测。





## 2. 目录结构

```
wpa3-guard/
├── data/
│   ├── meta/        # 官方 Readme、字段表、转换脚本
│   ├── raw/         # 原始 pcap/csv（不入 git）
│   └── derived/     # 窗口特征、标签、切分索引
├── docs/
│   ├── dataset.md            # 数据集核验与实测规模
│   ├── experiment_protocol.md # 评估协议、指标、阈值选择
│   ├── report_outline.md     # 报告提纲
│   └── code_ownership.md     # 代码归属与工作量
├── src/
│   ├── config.py
│   ├── io/{pcap_reader,pcap_fast,csv_reader}.py
│   ├── features/{sae,rsn,windows}.py
│   ├── detect/{cusum,baseline,downgrade}.py
│   ├── eval/{metrics,stats,labels}.py
│   └── cli.py
├── experiments/
│   ├── common.py        # 窗口、注入、校准、指标
│   ├── e1_main.py       # 主对比
│   ├── e3_sensitivity.py# k / alpha 敏感性
│   ├── e4_ablation.py   # 部件消融
│   ├── e7_downgrade.py  # 降级检测
│   ├── e8_real_sae.py   # 真实 SAE_Auth 验证
│   └── figures.py       # 报告图表
├── report/
│   └── build_report.py  # 生成 .docx
├── tests/test_smoke.py
├── tools/{fetch,synthesize,draw_diagrams,count_lines}.py
└── results/
```

## 3. 快速开始

```bash
# 自检（不依赖数据集）
python -m unittest discover -s tests -v

# 解析 pcap，统计 SAE / Beacon
python -m src.cli scan --pcap data/raw/SAE_Auth.pcap --out results/scan.json

# 窗口聚合 + CUSUM
python -m src.cli detect --pcap data/raw/SAE_Auth.pcap --window 10 --out results/detect.json

# 快速统计官方 CSV
python -m src.cli scan-csv --csv data/raw/SAE_Auth.csv --out results/scan_csv.json

# 跑全部实验与图表
python run_all.py --experiments

# 只跑真实数据验证（需要 data/raw/SAE_Auth.csv）
python -m experiments.e8_real_sae --out results/E8

# 生成报告 .docx
python report/build_report.py
```

## 4. 数据来源

- 数据集：WPA3 Attacks Dataset，Mendeley Data，DOI `10.17632/cxx5t5nw7z`，CC BY 4.0。
- 下载入口见 `docs/dataset.md`；按课程要求，数据集链接只作脚注，不进参考文献。

## 5. 代码归属

| 模块                                            | 归属                                                      | 说明                        |
| --------------------------------------------- | ------------------------------------------------------- | ------------------------- |
| `src/features/sae.py`                         | 自研                                                      | SAE Commit/Confirm 解析     |
| `src/features/rsn.py`                         | 自研（参考 `mini-aircrack/measure_deployment.py` 的 RSN 解析思路） | AKM/PMF 提取                |
| `src/features/windows.py`                     | 自研                                                      | 时间窗聚合                     |
| `src/detect/cusum.py`                         | 自研                                                      | EWMA + CUSUM              |
| `src/detect/baseline.py`                      | 自研                                                      | 固定阈值基线                    |
| `src/detect/downgrade.py`                     | 自研                                                      | Beacon 状态机                |
| `src/eval/*`                                  | 自研                                                      | 指标、Bootstrap、McNemar、标签协议 |
| `tools/fetch.py`                              | 自研                                                      | 多线程分段下载                   |
| scapy / numpy / scipy / scikit-learn / pandas | 第三方库                                                    | 只做基础解析与统计调用               |

## 6. 评测口径

- 主评估：窗口级（默认 10 s），报告明确声明，不冒充逐帧。
- 主指标：PR-AUC、TPR@FPR=1%、检测延迟、FAR/hour。
- 阈值：验证集网格搜索，FPR≤1% 约束，测试集只跑一次。
- 不确定性：Bootstrap 1000 次 95% CI；McNemar 检验比较基线。

详细口径见 `docs/dataset.md` 与报告第 5 章。

## 7. 主要结果（results/）

| 实验 | 文件 | 结论 |
|---|---|---|
| E1 主对比 | `results/E1/metrics.json` | 慢速 Flood：CUSUM TPR 0.66 vs 固定阈值 0.04；段级 1.00 vs 0.50 |
| E3 敏感性 | `results/E3/metrics.json` | k=0.5、α=0.05 是 TPR 与延迟的折中 |
| E4 消融 | `results/E4/metrics.json` | 恢复期复位把残余报警 0.712 → 0.041，TPR 不变 |
| E7 降级 | `results/E7/metrics.json` | 单帧规则良性全误报；状态机 min2 全部正确 |
| E8 真实数据 | `results/E8/metrics.json` | 两段真实 Flood 均 10 s 内检出；CUSUM TPR 1.000/FPR 0.018，固定阈值 0.937/0 |

图表在 `results/figs/`，报告在 `report/无线网络安全期末报告_组合B.docx`。
