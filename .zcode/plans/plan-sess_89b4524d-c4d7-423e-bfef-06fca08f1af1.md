# 方案一补齐计划：只提交过渡模式降级方向

## Context

你决定最终只提交过渡模式降级方向，环境用方案一：虚拟机只负责 tshark 对照，其余都在本机做。

仓库现状是：降级方向只有一个纯合成的 E7 实验（场景写死、只随机了 ±2 s），状态机没有单元测试、没有命令行入口，从没在真实抓包上跑过，文档还是两个方向的口径。

本计划按“环境 → 代码 → 真实数据 → 文档”的顺序把之前列的六项补齐。

你已确认的决定：
- 全部补齐（六项都做）
- SAE 方向代码保留在仓库，只做标注
- 数据集先下 1 个文件，测出速度后再定其余
- 不提交 git，改动留在工作区

## 阶段 0：环境

**0.1 本机 Python**
- 在项目根目录建 `.venv`（已在 `.gitignore` 里），用 `.venv\Scripts\python.exe -m pip install -r requirements.txt` 装依赖。虚拟环境是隔离的，numpy 和 matplotlib 也要重装，合计约 150 MB。
- 之后所有命令都用这个解释器。

**0.2 虚拟机装 tshark**
- 无界面启动 `seed`，用 SEED 默认账号通过 `VBoxManage guestcontrol` 执行 `apt-get install -y tshark`（只多一个包，约 134 KB）。
- 装完用 `tshark -G fields` 确认 3.2.3 版里 RSN 相关字段的确切名字，供 B2 的导出脚本使用。
- 远程执行通道偶尔丢输出，命令拆成小段并核对结尾标记。用完干净关机。

**0.3 数据集（先下 1 个）**
- 从 Mendeley 解析 `ForcedWPA2_WPA3Only.pcap` 的下载链接：先试文件列表接口，不行再用浏览器打开数据集页面取链接。
- 用现有的 `tools/fetch.py` 多线程分段下载到 `data/raw/`，记录实测速度和 SHA-256。
- **检查点**：把实测速度告诉你，由你决定是否再下 RogueAP、evilTwin、BeaconFlood 三个文件。计划后续步骤只依赖这 1 个文件，多下的文件作为 E7B 的额外输入。

## 阶段 A：代码（不依赖数据）

**A1. 快速 Beacon 读取** — 新增 `src/io/beacon_reader.py`
- 复用 `src/io/pcap_fast.py` 的 `_read_header`（pcap 头、字节序、链路类型）和它的逐记录读取方式。
- 先用帧控制字节判断是不是 Beacon 帧，只对 Beacon 帧交给 scapy 解析，再调用现有的 `parse_beacon`（`src/features/rsn.py`）。
- 现有的 `cmd_scan` 对每个包都做完整解析，47 MB 要十几分钟；这样改之后预计是秒级。
- pcapng 等不支持的格式自动退回现有的 `iter_packets` 慢路径。

**A2. 状态机单元测试** — 新增 `tests/test_downgrade.py`
- 覆盖：相邻配对报警、RSSI 过弱不报警、过渡 AP 离线超过 Δt 不报警、`min_frames=2` 过滤单帧、RSSI 缺失时跳过该条件、PMF 差值、同一对在 Δt 内不重复报警、不同 SSID 不配对、空 SSID 忽略、过期视图清理、`single_frame_rule` 三种情况。
- 补两个 RSN 解析测试：WPA2-only AKM、过短的 RSN 体返回 None。

**A3. 命令行入口** — 修改 `src/cli.py`
- 新增子命令 `downgrade --pcap ... --delta-t 120 --rssi-margin 10 --min-frames 2 --out ...`，沿用现有 argparse 风格和 `_dump`。
- 输出 JSON：Beacon 数量与时长、SSID/BSSID 统计、AKM 分布、过渡与 WPA2-only 的 BSSID 列表、状态机报警明细、单帧规则报警数、每小时误报数。

**A4. E7 重写** — 修改 `experiments/e7_downgrade.py`
- 场景参数随机化（RSSI 逐帧抖动、Beacon 间隔抖动、伪造 AP 出现时刻、起始时刻等），每次试验用独立种子。
- 伪造 AP 的 Beacon 间隔默认 10.239 s，取自 `data/meta/Readme.txt` 里官方攻击配置 `beacon_int=9999`；同时把它作为敏感性变量。
- 场景从 5 个扩到 9 个：

| 类别 | 场景 | 设定 |
|---|---|---|
| 攻击 | attack_strong / attack_mid | 同 SSID 的 WPA2-only AP，信号分别弱 0–5 dB / 5–9 dB |
| 已知局限 | attack_weak | 信号弱 12–30 dB，绕过 RSSI 条件 |
| 已知局限 | attack_transition_advert | 伪造 AP 同时广播 SAE+PSK，不满足配对条件 |
| 良性 | benign_far / benign_gap / benign_spike | 远处邻区 AP / 过渡 AP 离线后 30–300 s 才出现 / 单帧噪声 |
| 良性 | benign_other_ssid / benign_only | 另一 SSID 的 WPA2-only AP / 只有过渡 AP |

- 指标：报警率加 Wilson 区间、延迟的均值和 p50/p90/最大值、良性场景每小时误报数。继续用 `experiments/common.py` 里现成的 `wilson_ci`、`percentile`、`save_json`。
- 敏感性分析改成在随机场景上计算：Δt（6 档）、RSSI 门限（7 档）、伪造 AP Beacon 间隔（3 档）。
- `attack_weak` 和 `attack_transition_advert` 就是要量化的两种规避方式，结果如实报告（预期接近检不出）。

**A5. 绘图** — 修改 `experiments/figures.py`
- `fig_e7` 改成 9 个场景，分“应报警 / 已知局限 / 不应报警”三段。
- 新增 `fig_e7_sensitivity.png`（Δt、RSSI 门限两条曲线）和 `fig_e7_latency.png`（Beacon 间隔对延迟的影响）。
- SAE 方向的图保持原样，按结果文件是否存在来决定画不画。

**A6. 一键脚本** — 修改 `run_all.py`
- `--experiments` 默认只跑：自检 → E7 → E7B（有 pcap 时）→ 图表 → 示意图。
- 新增 `--include-sae` 才跑 E1/E3/E4/E8。

## 阶段 B：真实数据

**B1. tshark 参考导出**（虚拟机里做）— 新增 `tools/tshark_reference.sh`
- pcap 拷到共享文件夹 `ShareFolder\wpa3-guard\`，在虚拟机里用 tshark 导出所有 Beacon 帧的 RSN 字段，CSV 经共享文件夹拷回 `data/derived/tshark/`。
- 用完清理共享文件夹里的临时副本。

**B2. 解析核对** — 新增 `tools/check_rsn_parser.py`
- 按帧号对齐我们的输出和 tshark 的输出，比较 AKM 集合、MFPC、MFPR。
- 重点查清之前“21677 个 Beacon 里 19403 个解析不出 AKM”的原因：tshark 也没有 → 帧本身没有或被截断；tshark 有而我们没有 → 解析器漏了。
- 如果是解析器问题，把 `src/features/rsn.py` 的 `iter_elts` 改成按长度逐个遍历信息元素，不依赖 scapy 的层链，并用出错的帧补一个回归测试。

**B3. 真实背景实验** — 新增 `experiments/e7b_real_background.py`，输出到 `results/E7B/`
- 第一部分：状态机和单帧规则直接跑在真实 Beacon 时间线上，统计报警数和每小时误报数。
- 第二部分：往真实时间线里注入伪造的 WPA2-only Beacon（官方参数），每个 pcap 做 100 次随机注入，报告检出率、延迟、注入前的误报。
- 真实抓包里没有过渡模式 BSSID 时，过渡 AP 也用注入的，并在结果里标明来源。
- 新增对应图 `fig_e7b_real.png`。

## 阶段 C：文档（第 5、6 项）

| 文件 | 改动 |
|---|---|
| `README.md` | 标题和定位改成单方向，新增命令和结果表，SAE 方向单独一节标注“不在最终提交范围” |
| `docs/experiment_protocol.md` | 按降级方向重写：场景定义、指标公式、参数选取、实验矩阵、局限性清单 |
| `docs/dataset.md` | 更新实测数据，更正“真实 Beacon 背景”的说法，补下载信息 |
| `docs/figures.md` | 图表清单改成降级方向的 framework、workflow 和各结果图 |
| `docs/report_outline.md` | 单方向提纲，新增讨论章节，写明两种规避方式和对应数据 |
| `docs/code_ownership.md` | 更新行数，SAE 行标注不在提交范围 |
| `tools/draw_diagrams.py` | framework 和 workflow 图的文字改成降级方向 |

## 验证

1. `.venv\Scripts\python.exe -m unittest discover -s tests -v`：原有测试加新增测试全部通过。
2. `python -m experiments.e7_downgrade --trials 200` 后跑 `python -m experiments.figures`：结果合理、图能生成。重点看强降级检出率、延迟量级（官方间隔下 min2 应在 10 s 左右）、两个已知局限场景的数值。
3. 快速读取与慢路径对拍：在真实 pcap 的前若干包上比较 `iter_beacons` 和原 `scan` 的 Beacon 数与 AKM 分布是否一致。
4. `python -m src.cli downgrade --pcap data/raw/ForcedWPA2_WPA3Only.pcap --out results/downgrade_forcedwpa2.json` 能在秒级跑完。
5. `python tools/check_rsn_parser.py ...` 给出一致率和不一致明细。
6. `python -m experiments.e7b_real_background` 生成 `results/E7B/metrics.json` 和图。
7. `python run_all.py --experiments` 从头到尾跑通。

## 可能出问题的地方

- **下载**：Mendeley 的文件列表接口刚才返回过 502，链接解析可能要换方式；下载速度没测过。
- **字段名**：tshark 3.2.3 与数据集用的 4.4.8 字段名可能不同，装完确认后调整导出脚本。
- **真实抓包内容**：如果缺少 RSSI 或没有过渡模式 BSSID，E7B 按上面的设计自动适配，并在结果里说明。
- **结果不保证**：E7 的具体数值以实测为准，已知局限场景检不出是预期的。

## 执行顺序

0.1 → 0.2 → A1–A6（跑测试和 E7）→ 0.3（下载后向你报告速度，等你决定其余文件）→ B1–B3 → C。

每个阶段结束我汇报一次结果和实测数字。全程不提交、不推送；虚拟机除了多一个 tshark 包，不做其他改动。