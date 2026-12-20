# P0 数据集核验记录

> 核验时间：2026-12-09；2026-12-19 复核并补充（见第 8 节）
> 数据集：WPA3 Attacks Dataset（Mendeley Data, DOI 10.17632/cxx5t5nw7z）
> 版本：v3（publish_date 2026-10-12）
> 许可：CC BY 4.0
> 作者：Asmaa Halbouni, Lee-Yeng Ong, Meng-Chew Leow（Multimedia University）
>
> **范围说明（2026-12-19）**：最终提交只含过渡模式降级方向。标注 [SAE] 的段落是 SAE Flood 方向的
> 核验记录，保留备查，不在提交范围。带“更正”的地方是 12-19 复核时发现原记录不准确。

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
| `SAE_Auth.pcap` | 1.04 GB | [SAE] 方向 3 主数据（未下载） |
| `SAE_Auth.csv` | 183 MB | [SAE] 方向 3 快速特征分析（未下载） |
| `ForcedWPA2_WPA3Only.pcap` | 47.5 MB | 方向 4 候选数据（**12-19 已下载**，实测见第 8 节） |
| `WPA3_Trans_Downgrade.pcap` / `.csv` | 50.0 MB / 137 MB | 按 Readme 的映射是“让 STA 改用 WPA2”的会话，未下载，内容未核实（**更正 2026-12-19**：v3 里有 pcap，不是“仅 CSV”） |
| `Deauth.pcap` / `Disasso.pcap` / `BeaconFlood.pcap` | 59 / 137 / 172 MB | 负样本/对照 |
| `RogueAP.pcap` / `evilTwin.pcap` | 171 / 371 MB | 负样本/对照 |

## 3. 已确认的四个硬事实（影响方案）

### F1. Label 是“整文件场景标签”，不是逐帧标签 [SAE]

`PCAP_TO_CSV.py` 写入时 Label 列为空，Readme 明确写：

> "the Label column was added after conversion according to the capture's scenario."

即：一个 CSV 对应一个场景，整文件一个标签。**不能直接做逐帧监督学习**，否则同一 pcap 内的正常帧会被错误标成攻击帧。

**决策**：评估粒度定为“时间窗级（window-level）”，并在报告里明确声明；补充半合成逐帧敏感性分析。

### F2. 没有独立的 normal pcap [SAE]

文件列表里没有 `Normal.pcap` / `normal.csv`。官方描述是“每个 capture 15 分钟正常+恶意混合”，但**没有给攻击起止时间戳**。

**决策**：
- 主评估：用“攻击帧速率突变”做弱标注，再人工核对前后各 60 秒；
- 若突变点不可靠，退化为“pcap 级二分类”（攻击 pcap vs 其他攻击 pcap 作负样本）；
- 最终兜底：半合成注入（正常段 + 已知速率注入），ground truth 由注入脚本控制。

### F3. `WPA3_Trans_Downgrade` 会话“只有正常流量”

Readme 的 Notes 原文：

> "The transition-mode downgrade session contains only normal traffic (the attack did not succeed against the tested clients); see Section 4.3."

（**存疑 2026-12-19**：Readme 没写这条 Notes 指哪个文件。按它的 File mapping，`ForcedWPA2_WPA3Only.pcap` 才是
“WPA3 Transition-Mode Downgrade Attack”，`WPA3_Trans_Downgrade.pcap` 是“Make STA use WPA2 instead of WPA3”。
8.3 的补测显示 `ForcedWPA2` 这个抓包里攻击 AP 出现过、但没有客户端连上，与这条 Notes 相符。）

**这意味着方向 4 不能用这个会话做正样本。**

同时，Readme 的 File mapping 与文件列表存在不一致：
- mapping 写 `WPA3 Transition-Mode Downgrade Attack -> ForcedWPA2_WPA3Only.pcap`
- mapping 写 `Make STA use WPA2 instead of WPA3 -> WPA3_Trans_Downgrade.pcap`
- 但文件列表里**没有 `WPA3_Trans_Downgrade.pcap`**，只有 `.csv`
  （**更正 2026-12-19**：v3 的文件列表里有 `WPA3_Trans_Downgrade.pcap`，50.0 MB，见 8.1）

**决策**：
- 方向 4 的主数据改用 `ForcedWPA2_WPA3Only.pcap`（47 MB，已下载）；
- 下载后先核验：是否出现同 SSID 的 WPA2-only Beacon、是否与过渡 BSSID 时间相邻；
- 若 `ForcedWPA2` 也没有可用降级序列，方向 4 降级为“半合成注入 + 真实 Beacon 背景”，并在报告中如实声明。

### F4. SAE Flood 的攻击参数是公开的 [SAE]

Readme 给出 Dragondrain 命令行：

```
./dragondrain -d wlan1 -a <BSSID> -c <Channel#> -b <BitRate> \
              -n <#of MAC addresses to spoof> -r <forge handshakes per second>
```

**用途**：半合成注入时，攻击速率 `r` 和伪造 MAC 数 `n` 可以按官方参数设定，不是我们凭空编的。

## 4. 对组合 B 的影响（结论）

> 这是 12-09 两个方向时的结论，保留备查。最终提交只含 B-2（过渡模式降级），B-1 不在提交范围。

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
（**更正 2026-12-19**：当时的 E7 实际没有读任何真实数据，是纯合成；上表的数字也只来自前 5 万个包。
现在的做法是 E7 随机化仿真 + E7B 真实 Beacon 背景注入，全文件实测见 8.2。）

### 6.2 `WPA3_Trans_Downgrade`（仅 CSV）

| 项 | 实测值 |
|---|---:|
| SAE 帧数 | 71 |
| 时间跨度 | 36.2 s |
| `wpa2_only=0` 的 Beacon | 全部 |

与 Readme 的 Notes 一致：该会话只包含正常流量，攻击未成功。（Notes 指哪个文件存疑，见 F3 的存疑说明。）

### 6.3 解析器对拍 [SAE]

> 这一节比的是 SAE 帧的两种解析方式，属于 SAE 方向。降级方向的解析核对是与 tshark 对拍，见 8.4。

| 解析器 | `ForcedWPA2` SAE 帧数 | 耗时 |
|---|---:|---:|
| scapy | 58 | 十几分钟（47 MB） |
| 纯字节 `pcap_fast` | 71 | 1.77 s |

差异来自 scapy 对“packet truncated”的丢弃：fast-only 11 帧、scapy-only 0 帧，
fast 是超集。报告采用 fast 解析，并在附录保留对拍记录。

## 7. 仍未核验 [SAE]

- [ ] `SAE_Auth.csv` 的列数、行数、Label 取值（下载完成后做）
- [ ] `SAE_Auth.pcap` 的帧数、时间跨度、SAE Authentication 帧占比
- [ ] 每个 pcap 的“正常→攻击”突变点是否可用帧速率自动定位
- [ ] 官方 153 字段中，哪些在 CSV 里实际非空（决定可用特征）

## 8. 2026-12-19 复核（只看降级方向）

### 8.1 文件清单（官方 API 实拉，v3）

共 31 个文件、3.30 GB，按攻击类别分文件夹。与降级方向相关的：

| 文件 | 大小 | 状态与用途 |
|---|---:|---|
| `ForcedWPA2_WPA3Only.pcap` | 47.5 MB | **已下载**；E7B 与解析核对用它 |
| `WPA3_Trans_Downgrade.pcap` | 50.0 MB | **已下载（12-20）**；合法的过渡模式 AP，实测见 8.6 |
| `RogueAP.pcap` / `evilTwin.pcap` / `BeaconFlood.pcap` | 170.6 / 371.2 / 171.6 MB | 未下载；可作更多真实 Beacon 背景 |
| `ForcedWPA2_WPA3Only.csv` / `WPA3_Trans_Downgrade.csv` | 130.6 / 137.7 MB | 未下载；官方 CSV 没有 SSID / BSSID 列，需要时用虚拟机的 tshark 自己导出 |

- 文件列表接口：`https://data.mendeley.com/public-api/datasets/cxx5t5nw7z/files?folder_id=<id>&version=3`，文件夹列表 `/folders/3`；单文件下载地址形如 `/public-files/datasets/cxx5t5nw7z/files/<file_id>/file_downloaded`。
- 下载工具：`tools/fetch.py`；最后一个分片和 12-20 这次的 `WPA3_Trans_Downgrade.pcap` 用的是“每段一条新连接、每次只取 256 KB”的方式
  （脚本在仓库外，服务器对单条连接逐步限速，新连接开头快）。
- **实测速度**：`ForcedWPA2_WPA3Only` 47.5 MB 用了约 48 分钟（8 线程，开头 50–80 KB/s，之后单条连接被限速到几 KB/s）；
  `WPA3_Trans_Downgrade` 50.0 MB 用短连接方式 9 分钟（约 93 KB/s）。按后者的速度，170 MB 的文件约半小时，370 MB 约 1 小时。
- 校验：`ForcedWPA2_WPA3Only.pcap` 共 47,513,751 字节，SHA-256 `3b60784f15d0bbeec545d5701fe50d94d6491745eb0ffe0ecef6f1414cb2bc2f`；
  `WPA3_Trans_Downgrade.pcap` 共 50,026,602 字节，与官方大小一致，SHA-256
  `e38ced45b5f22494e6d69dbefd450d9ff323d947e2ea740dff8d7df0e128e02d`。

### 8.2 `ForcedWPA2_WPA3Only.pcap` 全文件实测

命令：`python -m src.cli downgrade --pcap data/raw/ForcedWPA2_WPA3Only.pcap`（约 32 秒），结果在 `results/downgrade_forcedwpa2.json`。

| 项 | 实测值 |
|---|---:|
| 包数 / 时长 | 551,295 / 909.5 s（第 6.1 节只扫了前 5 万个包） |
| 封装 | radiotap（linktype 127），Beacon 全部带 RSSI |
| Beacon 数 | 23,647 |
| BSSID / SSID | 1 个：`02:00:00:00:02:b3` / `Karim` |
| 过渡模式 BSSID / WPA2-only BSSID | 0 / 0 |
| 状态机报警 / 单帧规则报警 | 0 / 0 |

### 8.3 同一个 BSSID 下有两群不同的 Beacon

按“形态”（SSID 是否隐藏、AKM、Beacon 间隔、privacy 位）拆分，这个 BSSID 的 Beacon 分成界限分明的两群：

| | 帧 A | 帧 B |
|---|---|---|
| 数量 | 4,244 | 19,403 |
| SSID 信息元素 | `Karim` | 长度为 0（隐藏 SSID） |
| RSN 信息元素 | 有，AKM 只有 SAE | 没有 |
| Beacon 间隔 | 100 TU（102.4 ms） | 16 TU（16.4 ms） |
| Capability 字段 | 0x1431 | 0x0411 |
| TSF 时间戳 | 约 87 天 | 第一帧约 0.02 秒 |
| 802.11 帧长 | 400 字节（4 帧为 401） | 108 字节（帧是完整的：最后一个信息元素后面只有 FCS） |
| RSSI 中位数 | −43 dBm | −26 dBm |
| 出现时段 | 全程 0–909.5 s | 只有 +2.7 s 到 +452.8 s（约 43 帧/秒） |

**推断**：帧 B 是攻击 AP。依据：它用的是和合法 AP 相同的 BSSID 与信道；隐藏 SSID 对应 Readme 攻击配置里的
`ignore_broadcast_ssid=1`；TSF 从 0 起说明设备刚启动；信号强 17 dB，说明离抓包点更近；只在抓包的前一半出现。
这是根据特征做的推断，数据集没有给出攻击起止时间，不能百分之百确认。

复现：`results/downgrade_forcedwpa2.json` 里的 `mixed_bssids`、`top_bssids[0].populations` 和 `shape_alerts`；
按帧型和信号一侧的完整统计在 `results/ap_behaviour.json`（`tools/ap_behaviour.py`）。

**补测（2026-12-19）：这个 BSSID 发出的其它帧。** 按信号强度分两侧（−34 dBm 及以上为强，−38 dBm 及以下为弱，落在中间的只有几十帧）：

| | 弱的一侧（合法 AP） | 强的一侧（帧 B 的来源） |
|---|---|---|
| Beacon | 4,242 帧，全程；SSID `Karim`，SAE，PMF 必需 | 19,391 帧，+2.9…+453.0 s；SSID 为空，没有 RSN |
| Probe Response | 4,617 帧，全程；内容同它的 Beacon | 1,880 帧，+2.9…+452.8 s；内容同它的 Beacon |
| SAE 认证帧（AP 发出） | Commit 315 帧、Confirm 40 帧，状态码都是 0 | Commit 56 帧、Confirm 5 帧，状态码都是 13，帧体为空 |
| 关联响应 / 数据帧 / EAPOL | 18 / 约 2,400 / 28 | 0 / 0 / 0 |

读法：
- 强的一侧回应过客户端的探测（1,880 个 Probe Response），所以它不只是被动地发 Beacon。
- 客户端向这个 BSSID 发起过 SAE 认证，弱的一侧全部接受（状态码 0），强的一侧全部回绝（状态码 13，帧体为空）。
- 强的一侧从未发出关联响应、数据帧或握手帧，也就是**没有客户端连上它**。这与 Readme 的 Notes（攻击没有对被测客户端成功）相符，
  也进一步支持“帧 B 来自攻击 AP”的推断。它仍然只是推断：数据集没有给攻击起止时间。
- 信号强度只能作辅助：+459.9 s 之后 BlockAck 帧也在 −25 dBm 一侧，那时帧 B 已经停了，这些帧应来自合法 AP。归属主要看帧的内容。
- 另有约 1,559 帧没有信号强度字段，未归类。
- 统计脚本目前是仓库外的临时脚本，还没有整理进 `tools/`，上面的数字暂时不能在仓库里复现。

### 8.4 解析核对（tshark 3.2.3，在虚拟机里导出）

命令：`tools/tshark_reference.sh` → `tools/check_rsn_parser.py`，结果在 `results/rsn_check.json`（两个抓包）。

| 项 | `ForcedWPA2_WPA3Only` | `WPA3_Trans_Downgrade` |
|---|---:|---:|
| Beacon 数（本项目 / tshark） | 23,647 / 23,647 | 16,725 / 16,725 |
| 只在一边出现的帧 | 0 | 0 |
| AKM 集合一致 | 23,647 / 23,647 | 16,725 / 16,725 |
| MFPC、MFPR、BSSID 一致 | 全部 | 全部 |
| 解析不出 AKM 的帧 | 19,403（tshark 里同样没有 RSN，就是 8.3 的帧 B） | 9,622（同样没有 RSN，就是 8.6 的疑似攻击 AP） |

结论：解析器没有问题；第 6.1 节里“大部分 Beacon 解析不出 AKM”是抓包内容使然。

### 8.5 对降级检测的影响

1. 这个抓包里的合法 AP 是 **WPA3-only**（只有 SAE），不是过渡模式，状态机要找的“过渡 BSSID”并不存在。
2. 帧 B 这种形态（克隆 BSSID、隐藏 SSID、没有 RSN）**两种检测器都不报警**：单帧规则和状态机都要求出现
   AKM 恰为 PSK 的 WPA2-only BSSID，而且状态机按 BSSID 维护视图，同一个 BSSID 只能有一种形态。
   这是一个有真实数据支撑的局限，见 `docs/experiment_protocol.md` 第 8 节。
3. Readme 写的攻击配置 `beacon_int=9999`（约 10.24 s）与实测的 16 TU 不一致。E7 的主表仍用 Readme 的值
   （对延迟最不利），敏感性分析把 16.4 ms 也覆盖了。
4. Readme 写的 `wpa_key_mgmt=SAE` 与帧 B 没有 RSN 信息元素也不一致；帧 B 的 Beacon 在最后一个厂商信息元素处结束，
   无法从抓包判断它实际宣告的 AKM。
5. 疑似攻击 AP 在这个抓包里出现了 450 秒、发了两万多个帧，现有两种检测器对它都不报警。
   “同一 BSSID 下 Beacon 形态不一致”的检查可以在它出现后一个 Beacon 间隔内把它标出来（实测 5 帧均值下 +2.843 s，
   它的首帧在 +2.749 s），命令行 `python -m src.cli downgrade` 的 `shape_alerts` 字段就是它。

### 8.6 `WPA3_Trans_Downgrade.pcap` 全文件实测（12-20）

命令：`python -m src.cli downgrade --pcap data/raw/WPA3_Trans_Downgrade.pcap`（约 45 秒），结果在 `results/downgrade_wpa3_trans.json`。

| 项 | 实测值 |
|---|---:|
| 包数 / 时长 | 558,623 / 895.0 s |
| Beacon 数 | 16,725 |
| BSSID / SSID | 1 个：`02:00:00:00:01:00` / `Karim` |
| 过渡模式 Beacon（PSK + SAE） | 7,103 帧，100 TU，−67 dBm，全程 |
| 疑似攻击 AP 的 Beacon | 9,622 帧，隐藏 SSID、没有 RSN、16 TU，−39…−34 dBm，只在 0–172.6 s |
| WPA2-only BSSID | 0（与 Readme 的 Notes 一致） |
| 状态机（min_frames=2）/ 单帧规则报警 | 0 / 0 |
| 形态检查报警 | 1 次，+0.489 s（`shape_min_frames=5`）；+0.080 s（=1） |

和 ForcedWPA2 的区别：这次合法的 AP 是真正的过渡模式（同时宣告 PSK 和 SAE），所以 E7B 里可以用抓包自己的过渡 AP，
不用注入；攻击 AP 的形态和 ForcedWPA2 里一模一样（克隆 BSSID、隐藏 SSID、没有 RSN、16 TU），
这次出现在抓包一开头，持续 173 秒。

**客户端的关联行为**（`tools/ap_behaviour.py`）：客户端发给这个 BSSID 的关联请求里，7 个只声明 PSK、4 个只声明 SAE；
该 BSSID 发出的认证帧中，Open System 方式有 18 次认证成功（状态码 0）。也就是说有客户端在过渡模式下用 PSK 关联——
这在过渡模式里是正常的，但也正是降级攻击想要诱导的结果。Readme 说“攻击没有成功”，指的是攻击没有让客户端
放弃 SAE，而不能理解成客户端完全没用过 PSK。
