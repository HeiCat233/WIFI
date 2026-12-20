# 代码归属与工作量说明

> 用途：课程现场检查时逐项说明“哪些是自主编写、哪些是复用/第三方”。
> 统计命令：`python tools/count_lines.py`（统计 `src`、`tools`、`tests`、`run_all.py`，不含 `experiments/`），
> 或 `cloc src tools tests experiments run_all.py`。
> 行数为物理行（含空行与注释）。最终提交只含过渡模式降级方向，第 5 节列出的是保留备查、不在提交范围内的代码。

## 1. 自主编写（最终提交范围）

| 文件 | 功能 | 行数 |
|---|---|---:|
| `src/config.py` | 参数集中管理（`DowngradeConfig`：Δt、RSSI 门限、RSSI 平均窗口、形态检查的帧数、Beacon 间隔及各自的敏感性网格） | 112 |
| `src/features/rsn.py` | Beacon / RSN IE 解析、AKM / PMF 提取、按形态拆分同一 BSSID 的 Beacon | 172 |
| `src/detect/downgrade.py` | Beacon 序列状态机（BSSID 视图、时间相邻 / RSSI / PMF 判决、`min_frames`、RSSI 滑动平均）、单帧规则、同一 BSSID 下的形态检查 | 237 |
| `src/io/beacon_reader.py` | 快速 Beacon 读取：先用帧控制字节筛选，只对 Beacon 帧做 scapy 解析；不支持的封装退回逐包读取 | 72 |
| `src/io/pcap_reader.py` | scapy 逐包读取（`beacon_reader` 的回退路径） | 24 |
| `src/cli.py` 的 `downgrade` 子命令 | 在 pcap 上运行状态机、单帧规则与形态检查，输出统计、报警、同一 BSSID 下的多种 Beacon 形态 | 约 110（文件共 331 行，其余是第 5 节的子命令） |
| `experiments/e7_downgrade.py` | E7：12 个场景的随机化仿真、六组敏感性、有效判决边界 | 354 |
| `experiments/e7b_real_background.py` | E7B：真实 Beacon 背景上的误报统计，注入另一只 AP 与克隆 AP | 347 |
| `experiments/figures.py` 中降级方向的函数 | 各场景报警率、形态检查、敏感性、有效判决边界、延迟、E7B 六张图 | 约 260（文件共 494 行） |
| `experiments/common.py` 中本方向用到的部分 | `wilson_ci`、`percentile`、`save_json` | 约 20（文件共 540 行） |
| `tools/ap_behaviour.py` | 真实抓包里每个 BSSID 发了什么：帧型、Beacon 形态、认证帧、关联请求、EAPOL | 289 |
| `tools/check_rsn_parser.py` | 与 tshark 的解析结果按帧号逐帧核对 | 149 |
| `tools/tshark_reference.sh` | 在虚拟机里用 tshark 导出参考答案（shell） | 18 |
| `tools/draw_diagrams.py` | framework / workflow 示意图 | 146 |
| `tools/fetch.py` | 多线程分段下载（支持断点续传） | 143 |
| `tools/count_lines.py` | 行数统计 | 30 |
| `tests/test_downgrade.py` | 状态机、单帧规则、形态检查、RSN 解析、快速读取的 27 个单元测试 | 325 |
| `run_all.py` | 一键复现 | 88 |
| **合计** | | **约 2,900 行** |

其中 `beacon_reader.py`、`e7b_real_background.py`、`check_rsn_parser.py`、`tshark_reference.sh`、`ap_behaviour.py`、
状态机的 RSSI 滑动平均和形态检查都是 2026-12-19 ~ 12-20 补上的；`e7_downgrade.py` 从写死场景的版本重写为随机化版本，
12-20 又加了三个与形态有关的场景。

## 2. 复用（本人此前项目）

| 来源 | 复用内容 | 说明 |
|---|---|---|
| `mini-aircrack/measure_deployment.py` | RSN IE 解析思路、AKM 分类 | 重写为 `src/features/rsn.py`，接口与实现独立 |
| `mini-aircrack/parse_handshake.py` | scapy 帧遍历骨架 | 重写为 `src/io/pcap_reader.py` |

## 3. 第三方库（只做基础调用）

| 库 | 用途 |
|---|---|
| scapy | Beacon 帧的信息元素解析（`beacon_reader` 先做字节级筛选，只把 Beacon 帧交给它） |
| numpy | 分位数计算（`experiments/common.py: percentile`） |
| matplotlib | 图表与示意图 |
| scipy / scikit-learn / pandas | 只被第 5 节的 SAE 方向代码和 `experiments/figures.py` 顶部的导入用到，本方向的计算不依赖它们 |

## 4. 数据与工具（非本人产出）

| 资源 | 出处 | 使用方式 |
|---|---|---|
| WPA3 Attacks Dataset | Mendeley Data, DOI 10.17632/cxx5t5nw7z, v3, CC BY 4.0 | 公开数据集，脚注链接；本方向用 `ForcedWPA2_WPA3Only.pcap` 和 `WPA3_Trans_Downgrade.pcap` |
| hostapd 降级攻击配置 | `data/meta/Readme.txt` 记录的官方参数 | 用来设定仿真里伪造 AP 的 Beacon 间隔；实测发现抓包里的值（16 TU）与 Readme（9999 TU）不一致，两者都做了敏感性分析 |
| tshark 3.2.3 | Wireshark Foundation | 在虚拟机里导出参考答案，核对自研解析器 |
| SEED Ubuntu 20.04 虚拟机 | SEED Labs | 只作为运行 tshark 的环境 |

## 5. 不在最终提交范围（SAE Flood 方向，保留备查）

| 文件 | 功能 | 行数 |
|---|---|---:|
| `src/features/sae.py` | SAE Commit / Confirm 帧解析 | 100 |
| `src/features/windows.py` | 时间窗聚合 | 64 |
| `src/detect/cusum.py` | EWMA + CUSUM | 128 |
| `src/detect/baseline.py` | 固定阈值基线 | 34 |
| `src/eval/{metrics,stats,labels,evaluate,run_eval}.py` | 指标、Bootstrap、McNemar、窗口标签协议 | 423 |
| `src/io/pcap_fast.py` | SAE 帧的纯字节解析（文件头解析被 `beacon_reader.py` 复用） | 98 |
| `src/io/csv_reader.py` | 官方 CSV 读取 | 92 |
| `src/cli.py` 的 `scan` / `detect` / `scan-csv` / `detect-csv` | SAE 方向的子命令 | 约 221 |
| `experiments/common.py` 其余部分 | 窗口、注入、CUSUM 校准与选阈值 | 约 520 |
| `experiments/e1_main.py`、`e3_sensitivity.py`、`e4_ablation.py`、`e8_real_sae.py` | SAE 方向的实验 | 631 |
| `experiments/figures.py` 其余函数 | SAE 方向的图 | 约 234 |
| `tests/test_smoke.py` 的 `TestMetrics`、`TestCusum`、`TestSae` | 7 个测试 | 118 |
| `tools/plot.py`、`tools/synthesize.py` | CUSUM 曲线图、半合成 SAE Flood 注入 | 170 |
| `results/E1`、`E3`、`E4`、`E8` 及对应图 | SAE 方向的结果 | — |
| `results/` 根目录下的 `scan_forcedwpa2.json`、`detect_forcedwpa2*.json`、`scan_sae.csv.json`、`eval_demo.json`、`labels_demo.json`、`fig_cusum_demo.png` | SAE 方向 12-09 的旧结果；其中 `scan_forcedwpa2.json` 只扫了前 5 万个包，数字已被 `docs/dataset.md` 第 8 节取代 | — |

## 6. 现场答辩口径

1. **“哪些是你写的？”**
   → 第 1 节全部；第 2 节是本人此前项目，已重写；第 3 节是库调用。
2. **“改了什么？”**
   → 单帧规则 → Beacon 序列状态机（时间相邻 + RSSI + PMF）；
   `min_frames` 过滤单帧噪声；RSSI 由只用最后一帧改为取最近 5 帧均值；
   针对克隆 BSSID 的伪造 AP，新增“同一 BSSID 下形态不一致”的检查；
   新增随机化评估、真实 Beacon 背景注入、tshark 解析核对和抓包内的 AP 行为分析。
3. **“怎么证明改进有效？”**
   → `results/E7`（12 场景主表、六组敏感性、有效判决边界）、`results/E7B`（两个真实抓包）、
   `results/rsn_check.json`（解析核对）、`results/ap_behaviour.json`（抓包内每个 BSSID 的行为）；
   `run_all.py` 可复现。
4. **“真实数据里能检出吗？”**
   → 两个真实抓包里各有一只克隆 BSSID 的疑似攻击 AP（隐藏 SSID、没有 RSN、16 TU、信号强 17–29 dB）：
   单帧规则和状态机 0 报警，形态检查在它第 5 帧时报警（ForcedWPA2 +2.843 s，首帧 +2.749 s；
   WPA3_Trans_Downgrade +0.489 s）。
   往真实背景注入的伪造 AP 也全部检出；真实流量上状态机 0 次报警。
   但“它是攻击 AP”是按 Readme 配置和帧特征推断的，数据集没有标注攻击起止时间，报告里要如实说明。
5. **“形态检查会不会误报？”**
   → 会：合法 AP 被重新配置（AKM、间隔、SSID 变化）时 100% 报警，这是设计上的局限；
   零星异常帧（1–4 帧）在 `shape_min_frames=5` 时不会触发。