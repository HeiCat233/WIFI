#!/usr/bin/env bash
# 在虚拟机里运行：用 tshark 导出所有 Beacon 帧的 RSN 相关字段，作为解析核对的参考答案。
#
# 用法：bash tshark_reference.sh <输入.pcap> <输出.csv>
# 字段名以 tshark 3.2.3 为准（tshark -G fields 可查），与官方 CSV 用的名字一致。
set -euo pipefail
IN="$1"
OUT="$2"
tshark -r "$IN" -Y 'wlan.fc.type_subtype == 8' -T fields \
  -E header=y -E separator=, -E quote=d -E occurrence=a \
  -e frame.number -e frame.time_epoch -e frame.len -e frame.cap_len \
  -e wlan.bssid -e wlan.ssid -e wlan.rsn.akms.oui -e wlan.rsn.akms.type \
  -e wlan.rsn.akms.count -e wlan.rsn.capabilities.mfpc -e wlan.rsn.capabilities.mfpr \
  -e radiotap.dbm_antsignal > "$OUT"
echo "written: $OUT ($(wc -l < "$OUT") lines)"
