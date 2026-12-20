# wpa3-guard

《无线网络安全》课程大作业

> 题目：WPA3 过渡模式降级检测改进——从单帧规则到 Beacon 序列状态机

## 1. 项目定位

不复刻攻击工具，而是针对单帧 RSN IE 规则的**具体缺陷**做代码级改进：

| 子方向 | 原有方案（基线） | 问题 | 改进 |
|---|---|---|---|
| 过渡模式降级（诱导客户端改用 WPA2） | 单帧 RSN IE 规则：已知 WPA3 SSID 下出现 WPA2-only Beacon 就报警 | 正常的 WPA2 设备（邻区 AP、单帧噪声）全部误报；用不上时间序列信息；伪造 AP 克隆 BSSID 时完全看不出 | Beacon 序列状态机：时间相邻、RSSI、PMF 三个证据联合判决；再加一个“同一 BSSID 下 Beacon 形态不一致”的检查 |

WPA3 的过渡模式让 SAE 和 PSK 并存。攻击者架一只同 SSID 的 WPA2-only 伪造 AP，客户端连上去就只能走 WPA2 的四次握手，
口令重新暴露给离线字典攻击。另一种做法是直接克隆目标 AP 的 BSSID，只改 Beacon 的内容（隐藏 SSID、去掉 RSN、改小间隔）。

检测思路：同一 SSID 下，“同时广播 SAE 和 PSK 的过渡 AP” 与 “WPA2-only AP” 在时间上相邻、信号不弱于门限、PMF 变弱，
才报警。伪造 AP 至少要出现 `min_frames` 帧才参与配对，RSSI 取最近几帧的均值而不是只用最后一帧。
对于克隆 BSSID 的情况，看同一个 BSSID 下的 Beacon 形态（SSID、AKM、间隔、privacy、PMF）是否一致。
两个真实抓包里都出现了这种克隆 BSSID 的疑似攻击 AP，现有状态机对它 0 报警，形态检查能在 0.1 秒内标出来。

**最终提交只含这个方向。** SAE Flood 方向（EWMA + CUSUM）的代码保留在仓库里，见第 8 节。

## 2. 目录结构

```
wpa3-guard/
├── data/
│   ├── meta/        # 官方 Readme、字段表、转换脚本
│   ├── raw/         # 原始 pcap（不入 git）
│   └── derived/     # tshark 导出的参考 CSV 等（不入 git）
├── docs/
│   ├── dataset.md             # 数据集核验与实测（第 8 节是 2026-12-19 复核）
│   ├── experiment_protocol.md # 场景、指标、参数、E7 与 E7B 结果、局限
│   ├── figures.md             # 图表清单
│   ├── report_outline.md      # 报告提纲
│   ├── code_ownership.md      # 代码归属与工作量
│   ├── 答辩讲稿.md            # 21 页 PPT 的逐页讲稿
│   ├── 答辩知识清单.md        # 零基础答辩学习地图与问题库目录
│   └── 期末汇报_WPA3过渡模式降级.pptx  # 答辩 PPT（云大模板，21 页）
├── src/
│   ├── config.py
│   ├── io/{pcap_reader,pcap_fast,beacon_reader,csv_reader}.py
│   ├── features/{rsn,sae,windows}.py
│   ├── detect/{downgrade,cusum,baseline}.py
│   ├── eval/{metrics,stats,labels}.py
│   └── cli.py
├── experiments/
│   ├── common.py               # wilson_ci / percentile / save_json，其余是 SAE 方向的窗口与注入
│   ├── e7_downgrade.py         # E7：随机化仿真，12 个场景
│   ├── e7b_real_background.py  # E7B：真实 Beacon 背景 + 注入伪造 AP
│   ├── figures.py              # 报告图表
│   └── e1/e3/e4/e8_*.py        # SAE 方向，不在最终提交范围
├── tests/
│   ├── test_downgrade.py       # 状态机、单帧规则、解析、快速读取
│   └── test_smoke.py           # 通用指标 + SAE / CUSUM
├── tools/
│   ├── fetch.py                # 多线程分段下载
│   ├── tshark_reference.sh     # 在虚拟机里用 tshark 导出参考答案
│   ├── check_rsn_parser.py     # 与 tshark 逐帧核对
│   ├── ap_behaviour.py         # 同一 BSSID 下每个发送方发了什么（真实抓包分析）
│   ├── draw_diagrams.py        # framework / workflow 示意图
│   └── count_lines.py
└── results/                    # E7、E7B、解析核对、真实抓包分析、图表
```

## 3. 快速开始

```bash
python -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements.txt

# 自检（不依赖数据集）
.venv\Scripts\python.exe -m unittest discover -s tests -v

# 在真实抓包上跑降级检测（47.5 MB 约 32 秒）
.venv\Scripts\python.exe -m src.cli downgrade --pcap data/raw/ForcedWPA2_WPA3Only.pcap --out results/downgrade_forcedwpa2.json

# E7 随机化仿真（约 6 分钟）；E7B 需要 data/raw/ 下有 pcap（约 5 分钟）
.venv\Scripts\python.exe -m experiments.e7_downgrade
.venv\Scripts\python.exe -m experiments.e7b_real_background
.venv\Scripts\python.exe tools/ap_behaviour.py

# 一键：自检 → E7 → E7B → 抓包分析 → 图表 → 示意图
.venv\Scripts\python.exe run_all.py --experiments
```

解析核对分两步：先在装有 tshark 的机器上运行 `tools/tshark_reference.sh` 导出参考 CSV，
再用 `tools/check_rsn_parser.py` 按帧号比较，用法见该脚本的说明。

## 4. 数据来源

- 数据集：WPA3 Attacks Dataset，Mendeley Data，DOI `10.17632/cxx5t5nw7z`，v3，CC BY 4.0。
- 按课程要求，数据集链接只作脚注，不进参考文献。
- 下载：`python tools/fetch.py --url <file_downloaded 地址> --out data/raw/<文件名>`。接口与文件清单见 `docs/dataset.md` 8.1。
- 速度：47.5 MB 用了约 48 分钟（服务器对单条连接限速明显）；50 MB 用“每段一条新连接”的方式只要 9 分钟。

## 5. 代码归属

| 模块 | 归属 | 说明 |
|---|---|---|
| `src/features/rsn.py` | 自研 | Beacon / RSN 解析，按形态拆分同一 BSSID 的 Beacon |
| `src/detect/downgrade.py` | 自研 | Beacon 序列状态机、`min_frames`、RSSI 滑动平均、单帧规则、BSSID 形态检查 |
| `src/io/beacon_reader.py` | 自研 | 快速 Beacon 读取：先按字节筛选，只对 Beacon 帧做 scapy 解析 |
| `experiments/e7_downgrade.py`、`e7b_real_background.py` | 自研 | 实验与评估 |
| `experiments/figures.py`、`tools/check_rsn_parser.py`、`tools/ap_behaviour.py`、`tools/tshark_reference.sh` | 自研 | 图表、解析核对、真实抓包分析 |
| `rsn.py` 的 RSN 解析思路 | 参考本人此前的 `mini-aircrack` 项目 | 接口与实现独立 |
| scapy / numpy / scipy / scikit-learn / pandas / matplotlib | 第三方库 | 只做基础解析与统计调用 |

逐文件的行数见 `docs/code_ownership.md`。

## 6. 评测口径

- 主指标：报警率加 Wilson 95% 区间、首次报警延迟的分位数、每小时误报数。不用准确率。
- 算法参数事先设定（Δt = 120 s、RSSI 门限 10 dB、RSSI 平均窗口 5 帧、`min_frames` = 2），只做敏感性分析，不在测试集上调优。
- 场景参数逐次随机抽取；攻击 AP 与邻区 AP 的信号差范围是假设值，报告里要声明。
- 真实数据用在三处：与 tshark 逐帧核对解析器、真实 Beacon 背景上的误报、注入伪造 AP 后的检出率。

详细口径见 `docs/experiment_protocol.md`。

## 7. 主要结果（results/）

| 实验 | 文件 | 结论 |
|---|---|---|
| E7 主表 | `results/E7/metrics.json` | 12 个场景 × 4 个检测器。该报警的攻击场景里，配对类检测器 100%；克隆 BSSID 的攻击只有形态检查能报（100%，0.07 s） |
| E7 误报 | 同上 | 良性场景单帧规则全部误报；状态机（`min_frames=2`）把远处邻区 AP 压到 13%、单帧噪声压到 0%；形态检查对良性场景都是 0，但合法 AP 重新配置时必然报警（列为局限） |
| E7 有效判决边界 | 同上 | 只用最后一帧 RSSI 时，信号弱到 −16 dB 仍有 77% 报警；取 5 帧均值后边界回到 −12..−10 dB |
| E7B 真实背景 | `results/E7B/metrics.json` | 两个真实抓包：注入伪造 AP 后 100% 检出；状态机对克隆 BSSID 的注入 0 检出、形态检查 100%（0.07 s）；真实流量上状态机 0 次报警 |
| 真实抓包里的发现 | `results/downgrade_forcedwpa2.json`、`downgrade_wpa3_trans.json`、`ap_behaviour.json` | 两个抓包里都有克隆 BSSID 的疑似攻击 AP（隐藏 SSID、没有 RSN、16 TU、信号强 17–29 dB）。单帧规则和状态机 0 报警，形态检查各报警 1 次 |
| 解析核对 | `results/rsn_check.json` | 23,647 个 Beacon 与 tshark 逐帧一致 |

图表在 `results/figs/`。两种在仿真里量化的规避方式（信号弱于门限、同时广播 SAE + PSK）、形态检查的局限
（合法 AP 重新配置也会报警）以及克隆 BSSID 的实测，都写在 `docs/experiment_protocol.md` 第 8 节。

## 8. 不在最终提交范围内的内容

SAE Flood 方向的代码保留在仓库里备查，加 `--include-sae` 才会运行：

`src/detect/cusum.py`、`baseline.py`，`src/features/sae.py`、`windows.py`，`src/eval/*`，`src/io/csv_reader.py`，
`experiments/common.py` 里除 `wilson_ci`、`percentile`、`save_json` 以外的部分，`experiments/e1/e3/e4/e8_*.py`，
`tests/test_smoke.py` 里的 `TestMetrics`、`TestCusum`、`TestSae`，`results/E1`、`E3`、`E4`、`E8` 及对应图，
`results/` 根目录下 12-09 的旧结果（`scan_forcedwpa2.json`、`detect_forcedwpa2*.json`、`scan_sae.csv.json`、
`eval_demo.json`、`labels_demo.json`、`fig_cusum_demo.png`），
`tools/plot.py`、`synthesize.py`。

`src/io/pcap_fast.py` 原本只服务 SAE 方向，现在 `beacon_reader.py` 复用了它的 pcap 文件头解析。
