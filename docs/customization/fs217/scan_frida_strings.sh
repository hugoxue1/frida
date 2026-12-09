#!/bin/bash
# scan_frida_strings.sh — frida 定制产物指纹终验扫描 (1209)
# 用法: bash scan_frida_strings.sh <二进制> [更多二进制...]
# 判读: frida 残留应≈0(Friday 为 glib 星期词, 设计保留);
#       wire 族 re.frida./frida:rpc/frida_agent_main 必须全 0;
#       fs217 族应有计数(改名落地确认)。
for BIN in "$@"; do
  [ -f "$BIN" ] || { echo "SKIP(not found): $BIN"; continue; }
  echo "=== $BIN ==="
  ls -la "$BIN" | awk '{print $5" bytes"}'
  md5sum "$BIN"
  S=$(strings -a "$BIN")
  echo "--- frida 残留 (应≈0) ---"
  for kw in frida Frida FRIDA re.frida. /re/frida/ frida:rpc frida_agent_main gum-js-loop QuickJS quickjs; do
    printf "%-18s %s\n" "$kw" "$(printf '%s\n' "$S" | grep -c -F "$kw")"
  done
  echo "--- fs217 落地 (应有正计数) ---"
  for kw in fs217 Fs217 FS217 re.fs217. /re/fs217/ fs217:rpc fs217_agent_main; do
    printf "%-18s %s\n" "$kw" "$(printf '%s\n' "$S" | grep -c -F "$kw")"
  done
  echo "--- 非 Friday 残留样本 (应空) ---"
  printf '%s\n' "$S" | grep -i "frida" | grep -v "Friday" | head -10
done
