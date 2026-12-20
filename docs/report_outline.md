# 课程报告提纲（只含过渡模式降级方向）

> 按老师要求：整体方案配 framework 图，核心章节对应图中部件；实验步骤配 workflow 图；
> 正文不贴源码，只放伪代码；自研代码放附录；参考文献 ≥15 篇，中英文都有。
> SAE Flood 方向（CUSUM 等）不在最终提交范围，代码保留在仓库里，不写进报告。

## 第 1 章 绪论

1.1 背景：WPA3 过渡模式让 SAE 与 PSK 并存，是部署最广的形态。攻击者架设同 SSID 的
WPA2-only 伪造 AP，诱导客户端改用 WPA2，从而回到可被离线字典攻击的 PSK。

1.2 问题定义：现有单帧检测方案的四个具体缺陷——
   - P1 单帧 RSN IE 规则：只要看到已知 WPA3 SSID 下的 WPA2-only Beacon 就报警，
     正常的 WPA2 设备（邻区 AP、访客网络、单帧噪声）全部误报；
   - P2 单帧规则用不上时间序列信息：过渡 AP 是否在线、两只是否时间相邻、信号强弱、PMF 是否变弱；
   - P3 现有工作普遍只报准确率，不报误报率与检测延迟；
   - P4 逐帧比较 RSSI 时，信号抖动会让实际判决边界偏离设定门限（本文实验发现，见 5.4）。

1.3 本文贡献（五条，对应代码）：
   - C1 Beacon 序列状态机：按 SSID 维护 BSSID 视图，联合时间相邻、RSSI、PMF 三个证据判决；
   - C2 `min_frames` 与 RSSI 滑动平均两个稳健性部件，用随机化实验量化它们的作用；
   - C3 同一 BSSID 下 Beacon 形态不一致的检查：针对克隆 BSSID 的伪造 AP，两个真实抓包里都出现过；
   - C4 随机化评估协议：报警率 + Wilson 区间、延迟分位数、每小时误报数、参数敏感性、有效判决边界；
   - C5 真实 Beacon 背景下的注入评估（E7B）、tshark 解析核对与抓包内的 AP 行为分析。

1.4 章节安排（只在这里写一次引言）。

## 第 2 章 相关技术与研究现状

2.1 WPA3-SAE、过渡模式与部署层攻击（Dragonblood、过渡模式降级）。
2.2 无线入侵检测与公开数据集（AWID 系列、WPA3 Attacks Dataset）。
2.3 入侵检测评估方法（基率谬误、误报率与检测延迟）。
2.4 本文定位：不复刻攻击工具，做“检测方法改进 + 评估协议”。

**图 2-1 framework 图**（`results/figs/fig_framework.png`）：
数据接入 → Beacon 解析 → 视图维护 → 状态机判决 → 评估与展示。
后续第 3–5 章分别对应图中的“原有方案”“改进”“评估”部件。

## 第 3 章 原有方案与问题分析

3.1 单帧 RSN IE 规则（基线）：定义、伪代码。
3.2 问题量化（E7，见 `results/E7/metrics.json`）：单帧规则在“远处邻区 AP”“单帧噪声”上的
误报率是 100%，在“过渡 AP 离线后才出现”上是 85.5%；它对信号很弱的伪造 AP 也照样报警；
对克隆 BSSID 的伪造 AP 完全无反应（两个真实抓包里都有实例）。
3.3 小结：问题不是“阈值没调好”，而是“只看单帧快照”，而且假设了伪造 AP 一定用另一个 BSSID。

## 第 4 章 改进方案

4.1 总体框架（与图 2-1 对应，标注新增部件）。
4.2 Beacon 序列状态机：
   - 视图：同一 SSID 下每个 BSSID 的 AKM、PMF、最后出现时刻、RSSI、观测帧数；
   - 三个证据：时间相邻（Δt）、RSSI 不弱于过渡 AP 超过门限、PMF 是否变弱；
   - `min_frames`：BSSID 至少观测到几帧才参与配对；
   - RSSI 取最近 N 帧的均值，而不是只用最后一帧；
   - 与单帧规则的差异。
4.3 同一 BSSID 下的形态检查：
   - 形态 = SSID、AKM 集合、Beacon 间隔、privacy 位、PMF 位；
   - 两种形态各自凑够 `shape_min_frames` 帧才报警，每种组合只报一次；
   - 与状态机互补：状态机管“另一个 BSSID”，形态检查管“同一个 BSSID”。
4.4 复杂度与可部署性：状态机每帧 O(该 SSID 下的 BSSID 数)，形态检查每帧 O(该 BSSID 下的形态数)；
内存 O(BSSID 数 × 形态数)。

**伪代码**：视图更新、状态机判决、形态检查各一段，不放源码。

## 第 5 章 实验设计与结果

5.1 数据集与解析核对：WPA3 Attacks Dataset 的角色；本项目的 Beacon 解析与 tshark 逐帧对拍的结果；
两个真实抓包里各自有一只克隆 BSSID 的疑似攻击 AP（`docs/dataset.md` 8.3、8.6）。
5.2 实验设置：12 个场景及随机化参数、4 个检测器、指标定义与统计方法。
详细口径见 `docs/experiment_protocol.md`。

**图 5-1 workflow 图**（`results/figs/fig_workflow.png`）。

5.3 主结果（表 2）：12 场景 × 4 检测器的报警率与 Wilson 区间、首次报警延迟。
**图 5-2**（`fig_e7_detection.png`）。
5.4 形态检查：克隆 BSSID、形态异常单帧、AP 被重新配置三组结果，以及 `shape_min_frames` 的取舍。
**图 5-3**（`fig_e7_shape.png`）。
5.5 敏感性：Δt、RSSI 门限、RSSI 平均窗口、伪造 AP 的 Beacon 间隔。
**图 5-4**（`fig_e7_sensitivity.png`）、**图 5-5**（`fig_e7_rssi_boundary.png`）、**图 5-6**（`fig_e7_latency.png`）。
5.6 真实 Beacon 背景（E7B）：真实流量上的误报、注入另一只 AP 与克隆 AP 后的检出率与延迟；
两个抓包的对比（一个的过渡 AP 是注入的，一个用的是真实的过渡 AP）。
**图 5-7**（`fig_e7b_real.png`）。
5.7 讨论：改进在哪些场景有效；哪些场景仍不足（重新配置、完全模仿的伪造 AP）。

## 第 6 章 总结与展望

6.1 结论：五条贡献各对应一组数据。
6.2 局限：见下面“报告必须写明的局限”。
6.3 展望：结合客户端的关联 / 认证行为（关联请求里的 AKM、SAE 认证被拒）；多信道观测；与 AP 侧配置比对。

## 报告必须写明的局限

1. 数据集里没有成功的降级攻击：E7 的攻击序列是仿真的，E7B 的攻击 AP 是注入的；
   真实数据只用来做背景和误报评估。
2. 仿真里攻击 AP 与邻区 AP 的信号差范围是假设值，不是实测值；结论随这些假设变化（5.5 的敏感性图就是在说明这一点）。
3. 两种已知的规避方式，以及对应数值（取自 `results/E7/metrics.json`）：
   - 伪造 AP 信号弱于 RSSI 门限（`attack_weak`）：状态机报警率约 5%；
   - 伪造 AP 同时广播 SAE + PSK（`attack_transition_advert`）：所有检测器都检不出。
4. `benign_gap` 的取舍：过渡 AP 离线后不久出现的 WPA2-only AP 会被判成降级，Δt 越大这种误报越多（Δt=120 s 时约 33%）。
5. **形态检查分不清攻击和合法 AP 的重新配置**：AP 改成 WPA3-only 时会 100% 报警。
   要区分需要结合客户端行为（关联、认证、EAPOL）或 AP 侧配置。
6. **形态检查依赖 Beacon 里能看到的字段**：如果伪造 AP 把 SSID、AKM、间隔、PMF 全都模仿成和合法 AP 一致，也看不出。
7. 两个真实抓包里都有一只克隆 BSSID 的疑似攻击 AP（隐藏 SSID、没有 RSN、16 TU、信号强 17–29 dB）。
   单帧规则和状态机都不报警，形态检查各报警 1 次；但“它是攻击 AP”是按 Readme 配置和帧特征推断的，
   数据集没有标注攻击起止时间（见 `docs/dataset.md` 8.3、8.6）。
8. 数据集为实验室环境（1 AP + 4 STA），泛化未验证；`WPA3_Trans_Downgrade` 的合法 AP 是真正的过渡模式，
   `ForcedWPA2_WPA3Only` 的合法 AP 是 WPA3-only，两段抓包的结论分别看待。
9. `Δt`、RSSI 门限、RSSI 平均窗口、`shape_min_frames` 是事先设定的算法参数，只做了敏感性分析，没有在测试集上调优。

## 附录 A 自研代码说明

按 `docs/code_ownership.md` 逐段说明：每段代码实现什么功能、多少行、与第三方库的边界。

## 附录 B 复现命令

```bash
python -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements.txt
.venv\Scripts\python.exe -m unittest discover -s tests -v
.venv\Scripts\python.exe -m src.cli downgrade --pcap data/raw/ForcedWPA2_WPA3Only.pcap --out results/downgrade.json
.venv\Scripts\python.exe run_all.py --experiments
```

## 参考文献（≥15，中英文都有）

以你正文实际引用为准，下面是可以用的候选。

英文（可核验）：

1. Vanhoef, Ronen. Dragonblood: Analyzing the Dragonfly Handshake of WPA3 and EAP-pwd. IEEE S&P 2020.
2. Chatzoglou et al. AWID3: WiFi Dataset Arena. IEEE Access 2021.
3. Axelsson. The Base-Rate Fallacy and the Difficulty of Intrusion Detection. ACM TISSEC 2000.
4. Sommer, Paxson. Outside the Closed World: On Using Information for Its Evaluation. IEEE S&P 2010.
5. Wilson. Probable Inference, the Law of Succession, and Statistical Inference. JASA 1927.（Wilson 区间）
6. Matthews. Comparison of the Predicted and Observed Secondary Structure of T4 Phage Lysozyme. BBA 1975.
7. Chicco, Jurman. The Advantages of the Matthews Correlation Coefficient over F1 Score and Accuracy. BMC Genomics 2020.
8. Hanley, McNeil. The Meaning and Use of the Area under a ROC Curve. Radiology 1982.
9. IEEE Std 802.11-2020.
10. IEEE Std 802.11w-2009.（PMF）
11. RFC 7664 (Dragonfly Key Exchange).
12. Wireshark Foundation. Wireshark User's Guide.（tshark 字段）

中文（从知网补 3–5 篇，检索式）：

- `主题 = 无线入侵检测 AND 特征选择`，近 5 年核心期刊；
- `主题 = WPA3 OR SAE`；
- `主题 = 802.11 AND 入侵检测`。

**注意**：数据集、GitHub、网页只作脚注，不进参考文献。
