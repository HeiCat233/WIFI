# 课程报告提纲

> 按老师要求：整体方案配 framework 图，核心章节对应图中部件；实验步骤配 workflow 图；
> 正文不贴源码，只放伪代码；自研代码放附录；参考文献 ≥15 篇，中英文都有。

## 第 1 章 绪论

1.1 背景：WPA3 的 SAE 抗离线字典，但部署层仍有攻击面（Dragonblood）。
1.2 问题定义：现有检测方案的两个具体缺陷——
   - P1 固定阈值对慢速 SAE Flood 漏检；
   - P2 固定阈值对正常高密度场景误报；
   - P3 单帧 RSN IE 规则无法识别时间序列上的过渡模式降级；
   - P4 现有工作普遍只报 accuracy，不报 FPR 与检测延迟；
   - P5 长攻击结束后 CUSUM 统计量衰减慢，恢复期持续误报（E4 实测 71%）。
1.3 本文贡献（三条，对应代码改进）：
   - C1 EWMA + CUSUM 自适应检测；
   - C2 Beacon 序列状态机；
   - C3 报警期冻结 + 恢复期复位，解决持续攻击的基线漂移与恢复期误报；
   - C4 窗口级评估协议（PR-AUC / TPR@FPR=1% / 检测延迟 / Bootstrap CI / McNemar）。
1.4 章节安排（只在这里写一次引言）。

## 第 2 章 相关技术与研究现状

2.1 WPA3-SAE 与部署层攻击（Dragonblood、过渡模式、SAE Flood）。
2.2 无线入侵检测与公开数据集（AWID 系列、WPA3 Attacks Dataset）。
2.3 入侵检测评估方法（基率谬误、PR 曲线、代价敏感）。
2.4 变点检测（CUSUM、EWMA）。
2.5 本文定位：不复刻攻击工具，做“检测方法改进 + 评估协议”。

**图 2-1 framework 图**：数据接入 → 帧解析 → 窗口聚合 → 检测（CUSUM / 状态机）→ 评估 → 展示。
后续第 3–5 章分别对应图中的“基线”“改进”“评估”部件。

## 第 3 章 原有方案与问题分析

3.1 固定阈值规则（基线 B-1）：定义、参数、伪代码。
3.2 单帧 RSN IE 规则（基线 B-2）：定义、伪代码。
3.3 问题量化：
   - 用数据集正常段统计，给出固定阈值在慢速 flood 下的漏检率；
   - 给出正常高密度段的误报率；
   - 给出单帧规则在“同 SSID 多 AP”场景下的误报。
3.4 小结：两条基线的问题不是“参数没调好”，而是“只看瞬时快照”。

## 第 4 章 改进方案

4.1 总体框架（与图 2-1 对应，标注新增部件）。
4.2 EWMA 基线 + CUSUM：
   - 标准化、EWMA、CUSUM 公式；
   - 阈值选择协议（验证集 + FPR 约束）；
   - 报警期冻结 EWMA：防止持续攻击把基线拉到攻击水平；
   - 恢复期复位：连续 6 个负残差后清零统计量；
   - 多特征融合（commit 数、MAC 多样性、Confirm 比）。
4.3 Beacon 序列状态机：
   - 状态定义、转移条件；
   - 时间窗、RSSI、PMF 三个证据；
   - 与单帧规则的差异。
4.4 复杂度与可部署性：O(窗口数)，内存 O(BSSID 数)。

**伪代码**：CUSUM 更新、状态机转移各一段，不放源码。

## 第 5 章 实验设计与结果

5.1 数据集与标签协议（引用 `docs/dataset.md` 的结论）。
5.2 实验设置：
   - 数据划分（按 pcap，60/20/20）；
   - 窗口 10 s；
   - 指标定义与公式；
   - 统计检验。

**图 5-1 workflow 图**：加载 → 解析 → 聚合 → 标签对齐 → 训练估参 → 验证选 h → 测试 → 指标 → 检验。

5.3 主结果（表 2）：固定阈值 vs CUSUM，TPR/FPR/F1/PR-AUC/TPR@FPR=1%/延迟/FAR。
5.4 消融（表 3）：完整 / 不复位 / 不冻结 / 去 EWMA / 仅 EWMA / 仅 z。
5.5 敏感性（图）：k、α 网格（E3）；窗口 5/10/30/60 s（E2，若时间允许）。
5.6 降级检测（表 4）：单帧规则 vs 状态机；半合成补充。
5.7 讨论：改进在哪些场景有效、哪些场景仍不足。

## 第 6 章 总结与展望

6.1 结论：三条贡献对应三组数据。
6.2 局限：窗口级评估、实验室数据、半合成补充。
6.3 展望：跨数据集泛化、在线部署、与 ML 方法结合。

## 附录 A 自研代码说明

按 `docs/code_ownership.md` 逐段说明：
- 每段代码实现什么功能；
- 多少行；
- 与第三方库的边界。

## 附录 B 复现命令

```bash
python -m unittest discover -s tests -v
python run_all.py --pcap data/raw/SAE_Auth.pcap
```

## 参考文献（≥15，中英文都有）

英文（可核验）：

1. Vanhoef, Ronen. Dragonblood. IEEE S&P 2020.
2. Chatzoglou et al. AWID3. IEEE Access 2021.
3. Axelsson. The Base-Rate Fallacy and the Difficulty of Intrusion Detection. ACM TISSEC 2000.
4. Sommer, Paxson. Outside the Closed World. IEEE S&P 2010.
5. Saito, Rehmsmeier. The Precision-Recall Plot Is More Informative than the ROC Plot. PLoS ONE 2015.
6. He, Garcia. Learning from Imbalanced Data. IEEE TKDE 2009.
7. Dietterich. Approximate Statistical Tests for Comparing Supervised Classification Learning Algorithms. Neural Computation 1998.
8. Page. Continuous Inspection Schemes. Biometrika 1954.
9. Roberts. Control Chart Tests Based on Geometric Moving Averages. Technometrics 1959.
10. Matthews. Comparison of the Predicted and Observed Secondary Structure of T4 Phage Lysozyme. BBA 1975.
11. Chicco, Jurman. The Advantages of the Matthews Correlation Coefficient over F1 Score and Accuracy. BMC Genomics 2020.
12. Hanley, McNeil. The Meaning and Use of the Area under a ROC Curve. Radiology 1982.
13. IEEE Std 802.11-2020.
14. IEEE Std 802.11w-2009.
15. RFC 7664 (Dragonfly).

中文（从知网补 3–5 篇，检索式）：

- `主题 = 无线入侵检测 AND 特征选择`，近 5 年核心期刊；
- `主题 = 变点检测 AND 网络流量`；
- `主题 = 802.11 AND 入侵检测`。

**注意**：数据集、GitHub、网页只作脚注，不进参考文献。
