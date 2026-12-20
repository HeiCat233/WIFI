# 图表清单与绘制规范

> 老师要求：截图不截整屏；图内文字不大于正文字号；framework / workflow / architecture 不得混用。
> 最终提交只含过渡模式降级方向；SAE 方向的旧图（`fig_e1_*`、`fig_e3_*`、`fig_e4_*`、`fig_e8_*`）不在提交范围，
> 需要 `python -m experiments.figures --include-sae` 才会重画。
>
> **字号与尺寸**：下列图都按“插入宽度 15 cm、100% 缩放”设计，图内字号统一 10.5 pt（五号），
> 满足“不小于五号、不大于小四”的要求。`experiments/figures.py` 和 `tools/draw_diagrams.py` 里已固定 `font.size = 10.5`、
> 画布宽度 5.9 in；如需改字号，整张图一起改，不要单独缩小某一处。

## 1. 图 2-1 framework（整体方案）

**类型**：framework，不是 workflow。
**生成**：`python tools/draw_diagrams.py` → `results/figs/fig_framework.png`

```
检测框架（framework）：功能部件拼接，不表示执行顺序判断
   ┌──────────────┐  第 5.1 节
   │  数据接入     │  pcap 抓包
   └──────┬───────┘
   ┌──────▼───────┐  第 3 章
   │ Beacon 解析  │  SSID / AKM / PMF / RSSI
   └──────┬───────┘
   ┌──────▼───────┐  第 4 章
   │  视图维护     │  按 SSID 记录每个 BSSID 的形态与时间
   └──────┬───────┘
   ┌──────▼───────┐  第 4 章
   │  状态机判决   │  时间相邻 · 信号强弱 · 帧数
   └──────┬───────┘
   ┌──────▼───────┐  第 5 章
   │  评估与展示   │  检出率 · 误报率 · 检测延迟
   └──────────────┘
```

要求：
- 竖排是因为横排放不下五号字的说明；每个方框右侧标注对应章节；
- 不要画 if/else 分支，那是 workflow 的事。

## 2. 图 5-1 workflow（实验步骤）

**类型**：workflow，必须有起点、终点、判断分支。
**生成**：同上 → `results/figs/fig_workflow.png`

```
开始 → 加载 pcap → 解析 Beacon：SSID / AKM / PMF / RSSI
  → 更新 SSID 下的 BSSID 视图（RSSI 取最近 N 帧均值）
  → 过渡 AP 在线且出现 WPA2-only AP？
      ├─ 否 → 继续解析下一帧 →（回到“更新视图”）
      └─ 是 → 检查时间相邻、RSSI、帧数
                → 满足则输出降级报警
                → 形态检查、单帧规则作对照
                → 计算检出率 / 误报 / 延迟（Wilson 区间）
                → 输出 results/ 与图表
                → 结束
```

## 3. 图 5-2 各场景报警率（E7 主结果）

**文件**：`results/figs/fig_e7_detection.png`（`experiments/figures.py: fig_e7`，读 `results/E7/metrics.json`）
**内容**：12 个场景 × 4 个检测器（单帧规则、状态机 min1、状态机 min2、形态检查）的报警率柱状图，
分“应报警 / 已知局限 / 不应报警”三段。攻击场景看报警率，良性场景看误报率，已知局限场景如实给出检不出的比例。

## 4. 图 5-3 形态检查（克隆 BSSID）

**文件**：`results/figs/fig_e7_shape.png`（`fig_e7_shape`）
**内容**：上图是三个与 Beacon 形态有关的场景（克隆 BSSID 的伪造 AP、形态异常的零星帧、AP 被重新配置）×
4 个检测器的报警率；下图是 `shape_min_frames` 的取舍：克隆 AP 的报警率一直是 1.00，
形态异常零星帧的误报率在 1 帧时 1.00、2 帧时 0.77、5 帧起 0.00。用来说明“等够几帧”这个参数的作用。

## 5. 图 5-4 参数敏感性

**文件**：`results/figs/fig_e7_sensitivity.png`（`fig_e7_sensitivity`）
**内容**：三个面板竖排，均为状态机 min_frames=2 在随机化场景上的结果：
- Δt：强降级报警率 / “过渡 AP 离线后才出现”的误报率；
- RSSI 门限：“弱 5–9 dB”报警率 / “远处邻区 AP”误报率；
- RSSI 平均窗口：“弱 5–9 dB”报警率 / “远处邻区 AP”误报率。

## 6. 图 5-5 有效判决边界

**文件**：`results/figs/fig_e7_rssi_boundary.png`（`fig_e7_boundary`）
**内容**：报警率随 WPA2-only AP 真实信号差的变化，两条线分别是“只用最后一帧 RSSI”和“取最近 5 帧均值”，
虚线为设定的 RSSI 门限。用来说明逐帧比较会让实际判决边界偏离设定门限。

## 7. 图 5-6 检测延迟与伪造 AP 的 Beacon 间隔

**文件**：`results/figs/fig_e7_latency.png`（`fig_e7_latency`）
**内容**：伪造 AP 的 Beacon 间隔取 16.4 ms（抓包实测）/ 102.4 ms / 1.024 s / 10.24 s（官方攻击配置）时，
状态机 min_frames=1 与 2 的首次报警延迟中位数，须线为 p90。min_frames=1 在四种间隔下都是 0。

## 8. 图 5-7 真实 Beacon 背景下的结果（E7B）

**文件**：`results/figs/fig_e7b_real.png`（`fig_e7b`，读 `results/E7B/metrics.json`）
**内容**：上图是两个真实抓包上注入伪造 Beacon 的检出率（图例括号内为延迟 p50），
四组柱分别是单帧规则 / 强降级、状态机 / 强降级、状态机 / 克隆 BSSID、形态检查 / 克隆 BSSID；
下图是四种检测器直接跑在真实流量上的报警（次/小时）。

## 9. 排版红线

- 截图只截图表区域，不截任务栏/浏览器整屏；
- 图内字号 ≤ 正文字号（正文小四 12 pt），不小于五号（10.5 pt）；上列图均按 10.5 pt、15 cm 宽设计；
- 图片宽度不超过版心；
- 图题在图下方，表题在表上方。