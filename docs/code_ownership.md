# 代码归属与工作量说明

> 用途：课程现场检查时逐项说明“哪些是自主编写、哪些是复用/第三方”。
> 统计命令：`python tools/count_lines.py`，或 `cloc src tools tests`。

## 1. 自主编写

| 文件 | 功能 | 行数 |
|---|---|---:|
| `src/config.py` | 参数集中管理（窗口、k、α、h 网格、FPR 预算） | 67 |
| `src/features/sae.py` | SAE Commit/Confirm 帧解析、方向判定、group 长度 | 82 |
| `src/features/rsn.py` | RSN IE 解析、AKM/PMF 提取 | 89 |
| `src/features/windows.py` | 固定时间窗聚合、BSSID 分组 | 53 |
| `src/detect/cusum.py` | EWMA 基线 + CUSUM、冻结、恢复期复位、阈值选择 | 107 |
| `src/detect/baseline.py` | 固定阈值基线、公平调参 | 28 |
| `src/detect/downgrade.py` | Beacon 序列状态机、单帧规则对照、min_frames | 110 |
| `src/eval/metrics.py` | TPR/FPR/F1/MCC/PR-AUC/TPR@FPR | 109 |
| `src/eval/stats.py` | Bootstrap CI、McNemar | 61 |
| `src/eval/labels.py` | 窗口标签协议、速率突变定位 | 71 |
| `src/eval/evaluate.py` | 预测与标签对齐、汇总 | 54 |
| `src/eval/run_eval.py` | 端到端评估入口 | 50 |
| `src/io/pcap_reader.py` | scapy 逐包读取 | 17 |
| `src/io/pcap_fast.py` | 纯字节 pcap 解析（SAE 快速路径） | 88 |
| `src/io/csv_reader.py` | 官方 CSV 流式读取、十六进制 auth_seq 解析 | 78 |
| `src/cli.py` | 命令行入口（scan/detect/eval/scan-csv） | 189 |
| `experiments/common.py` | 窗口、注入、校准、指标、段级检出、延迟 | 469 |
| `experiments/e1_main.py` | E1 主对比（固定阈值 vs CUSUM） | 221 |
| `experiments/e3_sensitivity.py` | E3 参数敏感性（k、α 网格） | 65 |
| `experiments/e4_ablation.py` | E4 部件消融（含恢复期复位对照） | 116 |
| `experiments/e7_downgrade.py` | E7 降级检测（单帧 vs 状态机） | 148 |
| `experiments/e8_real_sae.py` | E8 真实 SAE_Auth 变点检测 | 143 |
| `experiments/figures.py` | 报告图表（全部读实测结果） | 257 |
| `tools/fetch.py` | 多线程分段下载（支持断点续传） | 118 |
| `tools/synthesize.py` | 半合成 SAE Flood 注入 | 86 |
| `tools/count_lines.py` | 行数统计 | 22 |
| `tools/plot.py` | 早期单图脚本 | 56 |
| `tools/draw_diagrams.py` | framework / workflow 示意图 | 117 |
| `tests/test_smoke.py` | 核心自检 | 98 |
| `run_all.py` | 一键复现 | 58 |
| **合计** | | **3227** |

> 行数为 `Get-Content <file> | Measure-Object -Line` 的物理行数（含空行）。
> 其中 `experiments/` 7 个文件 1419 行、`pcap_fast.py` 88 行是本次大作业
> 新增的代码改进与实验部分，也是现场检查的重点。

## 2. 复用（本人此前项目）

| 来源 | 复用内容 | 说明 |
|---|---|---|
| `mini-aircrack/measure_deployment.py` | RSN IE 解析思路、AKM 分类 | 重写为 `src/features/rsn.py`，接口与实现独立 |
| `mini-aircrack/parse_handshake.py` | scapy 帧遍历骨架 | 重写为 `src/io/pcap_reader.py` + `src/features/sae.py` |

## 3. 第三方库（只做基础调用）

| 库 | 用途 |
|---|---|
| scapy | pcap 读取、802.11 层解析 |
| numpy / scipy | 数组运算、二项检验 |
| scikit-learn | PR-AUC、ROC-AUC 的标准实现 |
| pandas | CSV 快速统计 |
| matplotlib | 图表 |
| python-docx | 报告 docx 生成（仅报告脚本使用） |

## 4. 数据与工具（非本人产出）

| 资源 | 出处 | 使用方式 |
|---|---|---|
| WPA3 Attacks Dataset | Mendeley Data, DOI 10.17632/cxx5t5nw7z, CC BY 4.0 | 公开数据集，脚注链接 |
| Dragondrain | Readme.txt 记录的官方攻击参数 | 仅用于半合成注入的速率/MAC 数设定 |

## 5. 现场答辩口径

1. **“哪些是你写的？”**
   → 上表第 1 节全部；第 2 节是本人此前项目，已重写；第 3 节是库调用。
2. **“改了什么？”**
   → 固定阈值 → EWMA+CUSUM；单帧规则 → Beacon 状态机；
   报警期冻结 + 恢复期复位；SAE Confirm 方向修正；纯字节解析；
   新增窗口级评估协议。
3. **“怎么证明改进有效？”**
   → `results/E1`、`results/E4`、`results/E7` 下的主结果表、
   Bootstrap CI、McNemar p 值；`run_all.py` 可复现。
