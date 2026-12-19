# P0 数据集核验记录

> 核验时间：2026-12-09
> 数据集：WPA3 Attacks Dataset（Mendeley Data, DOI 10.17632/cxx5t5nw7z）
> 版本：v3（publish_date 2026-10-12）
> 许可：CC BY 4.0
> 作者：Asmaa Halbouni, Lee-Yeng Ong, Meng-Chew Leow（Multimedia University）

## 1. 官方元数据（DataCite / Mendeley API 实拉）

- 采集环境：1 个 WPA3-Personal AP + 4 个 STA，信道 11（2.4 GHz，20 MHz）
- 监听：Wireshark + Alfa AWUS036AXM
- 攻击：Alfa AWUS036NHA
- 采集时长：每类 15 分钟（正常 + 恶意混合）
- 文件：31 个，含 12 类攻击的 pcap/csv + Docs
- CSV：153 个 Wireshark 字段 + 1 个 Label 列 = 154 列
- 转换脚本：`PCAP_TO_CSV.py`，调用 `tshark -T fields -E occurrence=f`

## 2. 关键文件清单（已从官方 API 取得）

| 文件 | 大小 | 用途 |
|---|---:|---|
| `Readme.txt` | 7.4 KB | 官方说明（已下载） |
| `FeatureListColumns.txt` | 2.6 KB | 153 个字段名（已下载） |
| `PCAP_TO_CSV.py` | 2.4 KB | 官方转换脚本（已下载） |
| `SAE_Auth.pcap` | 1.04 GB | 方向 3 主数据（下载中） |
| `SAE_Auth.csv` | 183 MB | 方向 3 快速特征分析（下载中） |
| `ForcedWPA2_WPA3Only.pcap` | 47.5 MB | 方向 4 候选数据（下载中） |
| `WPA3_Trans_Downgrade.csv` | 137 MB | 降级会话（仅 CSV） |
| `Deauth.pcap` / `Disasso.pcap` / `BeaconFlood.pcap` | 59 / 137 / 172 MB | 负样本/对照 |
| `RogueAP.pcap` / `evilTwin.pcap` | 171 / 371 MB | 负样本/对照 |

## 3. 已确认的四个硬事实（影响方案）

### F1. Label 是“整文件场景标签”，不是逐帧标签

`PCAP_TO_CSV.py` 写入时 Label 列为空，Readme 明确写：

> "the Label column was added after conversion according to the capture's scenario."

即：一个 CSV 对应一个场景，整文件一个标签。**不能直接做逐帧监督学习**，否则同一 pcap 内的正常帧会被错误标成攻击帧。

**决策**：评估粒度定为“时间窗级（window-level）”，并在报告里明确声明；补充半合成逐帧敏感性分析。

### F2. 没有独立的 normal pcap

文件列表里没有 `Normal.pcap` / `normal.csv`。官方描述是“每个 capture 15 分钟正常+恶意混合”，但**没有给攻击起止时间戳**。

**决策**：
- 主评估：用“攻击帧速率突变”做弱标注，再人工核对前后各 60 秒；
- 若突变点不可靠，退化为“pcap 级二分类”（攻击 pcap vs 其他攻击 pcap 作负样本）；
- 最终兜底：半合成注入（正常段 + 已知速率注入），ground truth 由注入脚本控制。

### F3. `WPA3_Trans_Downgrade` 会话“只有正常流量”

Readme 的 Notes 原文：

> "The transition-mode downgrade session contains only normal traffic (the attack did not succeed against the tested clients); see Section 4.3."

**这意味着方向 4 不能用这个会话做正样本。**

同时，Readme 的 File mapping 与文件列表存在不一致：
- mapping 写 `WPA3 Transition-Mode Downgrade Attack -> ForcedWPA2_WPA3Only.pcap`
- mapping 写 `Make STA use WPA2 instead of WPA3 -> WPA3_Trans_Downgrade.pcap`
- 但文件列表里**没有 `WPA3_Trans_Downgrade.pcap`**，只有 `.csv`

**决策**：
- 方向 4 的主数据改用 `ForcedWPA2_WPA3Only.pcap`（47 MB，已下载）；
- 下载后先核验：是否出现同 SSID 的 WPA2-only Beacon、是否与过渡 BSSID 时间相邻；
- 若 `ForcedWPA2` 也没有可用降级序列，方向 4 降级为“半合成注入 + 真实 Beacon 背景”，并在报告中如实声明。

### F4. SAE Flood 的攻击参数是公开的

Readme 给出 Dragondrain 命令行：

```
./dragondrain -d wlan1 -a <BSSID> -c <Channel#> -b <BitRate> \
              -n <#of MAC addresses to spoof> -r <forge handshakes per second>
```

**用途**：半合成注入时，攻击速率 `r` 和伪造 MAC 数 `n` 可以按官方参数设定，不是我们凭空编的。

## 4. 对组合 B 的影响（结论）

| 子方向 | 原计划 | 核验后 | 处理 |
|---|---|---|---|
| B-1 SAE Flood | SAE_Auth.pcap 真实评估 | 可行，但需自切攻击时段 | 保留，主评估 + 半合成补充 |
| B-2 过渡模式降级 | WPA3_Trans_Downgrade 正样本 | 该会话无攻击流量 | 改用 ForcedWPA2；不行则半合成 |

**评估口径必须在报告中写死**：
- 窗口级（10 s）为主；
- 逐帧仅用于半合成敏感性分析；
- 不用“准确率”作主指标，主报 PR-AUC、TPR@FPR=1%、检测延迟。

## 5. 数据落盘约定

```
wpa3-guard/
├── data/
│   ├── meta/        # Readme、字段表、官方转换脚本
│   ├── raw/         # 原始 pcap / csv（不入 git）
│   └── derived/     # 窗口特征、标签、切分索引
├── docs/            # 本文件、标签协议、实验记录
├── src/             # 自研代码
└── results/         # 每个实验的 json/csv/图
```

`data/raw/` 与 `data/derived/` 加入 `.gitignore`，只保留 `meta/` 与校验和。

## 6. 已核验（本地实测）

### 6.1 `ForcedWPA2_WPA3Only.pcap`（47.5 MB）

| 项 | 实测值 |
|---|---:|
| SAE 帧总数（fast 解析） | 462 |
| 其中 Commit | 约 300 |
| 其中 Confirm | 约 160 |
| 不同 BSSID | 6 |
| 时间跨度 | 541.8 s |
| 10 s 窗口数 | 55 |
| `wpa2_only=0` 的 Beacon | 全部 |

**结论**：这个文件是“强制 WPA2”场景的抓包，但**没有捕获到 WPA2-only Beacon**
（`wpa2_only=0`），因此不能直接作为降级正样本。E7 的降级检测采用
“真实 Beacon 背景 + 半合成降级序列”，并在报告中声明。

### 6.2 `WPA3_Trans_Downgrade`（仅 CSV）

| 项 | 实测值 |
|---|---:|
| SAE 帧数 | 71 |
| 时间跨度 | 36.2 s |
| `wpa2_only=0` 的 Beacon | 全部 |

与 Readme 的 Notes 一致：该会话只包含正常流量，攻击未成功。

### 6.3 解析器对拍

| 解析器 | `ForcedWPA2` SAE 帧数 | 耗时 |
|---|---:|---:|
| scapy | 58 | 十几分钟（47 MB） |
| 纯字节 `pcap_fast` | 71 | 1.77 s |

差异来自 scapy 对“packet truncated”的丢弃：fast-only 11 帧、scapy-only 0 帧，
fast 是超集。报告采用 fast 解析，并在附录保留对拍记录。

## 7. 仍未核验

- [ ] `SAE_Auth.csv` 的列数、行数、Label 取值（下载完成后做）
- [ ] `SAE_Auth.pcap` 的帧数、时间跨度、SAE Authentication 帧占比
- [ ] 每个 pcap 的“正常→攻击”突变点是否可用帧速率自动定位
- [ ] 官方 153 字段中，哪些在 CSV 里实际非空（决定可用特征）
