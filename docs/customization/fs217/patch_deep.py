#!/usr/bin/env python3
"""
fs217c 深度去特征补丁（2026-12-07 二期；fs217b 之后的第三档）

基线:   fs217b.so (md5 0421b85526ba0225a28cf0c293f63ce8, memfd 模板已改 fs217_agent x9)
产物:   fs217c.so (全部等长 patch, 字节数零变化) + fs217c_md5.txt

区域映射 (1207 python 实测, 见 抓包工具箱/README §六):
  server  = [0, 4812080)            仅改 frida_agent_main (server dlsym 注入入口,
                                    与 agent .dynstr 导出按名字配对, 三区必须一致)
  agent64 = [4812080, 30347872)     全规则 (明文未压缩, 含内嵌 JS 源码)
  agent32 = [30347872, 35525408)    全规则 (同上)
  other   = [35525408, EOF)         不动 (高熵压缩区 + helper 区; helper 独立进程,
                                    目标不可见; 留待三期评估)

协议安全 (不动):
  re.frida.Error.*  -- server<->PC frida 客户端协议错误名, 改了 frida-python 解析会坏
  server 区其余 frida 系串 -- 同属 host 协议/日志面
  frida_agent_main   -- 【v2 修正】注入入口导出符号名三区保持原名! .gnu.hash 桶/链按
                        原名预计算哈希, 只改 .dynstr 串会导致 dlsym 必然失败
                        (1207 v1 实测: enumerate 即报 undefined symbol; fs217b 当年
                        只改 .rodata 模板串所以没踩)。治本=重算 .gnu.hash, 留三期。

规则 (全部等长; gum 裸串严禁碰 -- agent 内 JS 包含 argument x249+, 会误伤):
  gum-js-loop  -> ckb-js-loop   11=11  GumJS 事件循环线程名 (/proc/<pid>/task/*/comm 可见)
  gmain        -> cmain          5=5   GLib 主循环线程名
  gdbus        -> cdbus          5=5   GLib D-Bus 线程名
  QuickJS      -> QckCkbS        7=7   JS 引擎标识 (patch_so.py 同款规则)
  gumjs        -> ckbjs          5=5
  gum_         -> ckb_           4=4   (patch_so.py 同款)
  GUM_         -> CKB_           4=4   (patch_so.py 同款)
  Gum          -> Ckb            3=3   (patch_so.py 同款; 带词首保护)
  frida:rpc    -> fs217:rpc      9=9   JS<->C 消息标签 (体内生产者+消费者同体, 自洽)
  /_frida.js   -> /_fs217.js    10=10  runtime 入口脚本路径 (体内自洽)
  frida        -> fs217          5=5   保护三种: (?<!re[./]) 协议错误名(re.frida.*)与
                                        D-Bus 对象路径(/re/frida/*, v5 教训: 只护点号
                                        形式时客户端按原名找 /re/frida/AgentSessionProvider
                                        报 object does not exist); (?!_agent_main) 注入
                                        入口导出名(v2 教训)
  Frida        -> Fs217          5=5   JS 全局对象/类名前缀 (体内自洽;
                                        外置线现有钩子脚本均不引用 Frida 全局, 已核对)
"""
import os
import re
import hashlib
import sys

SRC = "fs217b.so"
DST = "fs217c.so"

data = bytearray(open(SRC, "rb").read())
orig_len = len(data)

SERVER_END = 4812080
A64_END = 30347872
A32_END = 35525408

NUL = bytes([0])  # 规则 13/14 用: 原始字符串 rb"\x00" 不转义(\x00 会变 4 字符文本, 已踩),
                  # 必须运行时构造真 NUL 字节
RULE13_PAT = NUL + b"frida" + NUL
RULE13_REP = NUL + b"fs217" + NUL
RULE14_PAT = NUL + b"frida-" + NUL
RULE14_REP = NUL + b"fs217-" + NUL
# rule 16 (1207 Agent B 定位): 会话/回退套接字名前缀 "/frida-<guid>", 带前导斜杠的
# 独立词条 (server 654822 + helper-32 46966658 两处, helper-process.vala:324 /
# helper-backend.vala:1254); 地址作为数据传 bind/connect 双端 -> 天然自洽;
# unix:abstract= (GIO scheme 关键字) 禁止 patch
RULE16_PAT = b"/frida-" + NUL
RULE16_REP = b"/fs217-" + NUL
HELPER_START = 46896208   # region9: 内嵌 frida-helper-32 ELF (1207 ELF 区域映射实测)
HELPER_END = 48776656

AGENT_RULES_ALL = [
    (rb"gum-js-loop", rb"ckb-js-loop"),          # 1 线程名
    (rb"(?<![A-Za-z])gmain(?![A-Za-z])", rb"cmain"),   # 2 线程名
    (rb"(?<![A-Za-z])gdbus(?![A-Za-z])", rb"cdbus"),   # 3 线程名
    (rb"QuickJS", rb"QckCkbS"),                  # 4 引擎标识
    (rb"gumjs", rb"ckbjs"),                      # 5
    (rb"(?<![A-Za-z])gum_", rb"ckb_"),           # 6
    (rb"GUM_", rb"CKB_"),                        # 7
    (rb"(?<![A-Za-z])Gum", rb"Ckb"),             # 8
    (rb"frida:rpc", rb"fs217:rpc"),              # 9 【禁用-破坏者】PC 客户端同名硬编码
    (rb"/_frida\.js", rb"/_fs217.js"),           # 10 脚本路径 ✅
    (rb"(?<!re[./])frida(?!_agent_main)", rb"fs217"),  # 11 【禁用-破坏者】未知协议串
    (rb"Frida", rb"Fs217"),                      # 12 【禁用-破坏者】同上
    (RULE13_PAT, RULE13_REP),                    # 13 独立 frida C 字符串词条(线程池名源,
                                                 #    深检发现的 pool-frida 运行时拼接源;
                                                 #    NUL 锚定只命中独立词条, agent64/32 各 1) ✅
    (RULE14_PAT, RULE14_REP),                    # 14 【仅 server 区】会话套接字前缀, agent 不选
                                                 #    (占位对齐编号: AGENT_RULES 按位置索引)
    (rb"frida-", rb"fs217-"),   # 15 sourcemap/源码路径族+日志域名族(agent 内 frida- 前缀全改;
                                                 #    dash 锚定不碰 frida:rpc/frida_agent_main/re.frida./frida.js)
]

# 最终规则集 = 1-8 + 10 (1207 vangogh 真机二分定谳, 见 抓包工具箱/README §六):
#   9  frida:rpc   -- frida 脚本消息协议标签, PC 端 frida-python 16.7.19 同名硬编码,
#                     单边改名 = RPC 失配枚举超时 (实测)
#   11 frida 泛化   -- agent 内 re.frida./re/frida/ 之外仍存在未知 server<->agent
#                     协议串, 改后枚举超时 (实测); 全谱对拍留三期
#   12 Frida       -- 同上实测超时
# 实验开关: FS217_RULES="1,2,3" 环境变量选子集
AGENT_RULES = [AGENT_RULES_ALL[i - 1] for i in (1, 2, 3, 4, 5, 6, 7, 8, 10, 13, 15)]
_sel = os.environ.get("FS217_RULES")
if _sel:
    idx = {int(x) for x in _sel.split(",")}
    AGENT_RULES = [r for i, r in enumerate(AGENT_RULES_ALL, 1) if i in idx]
    print("规则子集(实验): %s -> %d 条" % (_sel, len(AGENT_RULES)))
else:
    print("规则集: 最终安全集 1-8+10+13+15 (%d 条)" % len(AGENT_RULES))


def apply_region(buf, start, end, rules, label):
    print("== %s [%d, %d) ==" % (label, start, end))
    seg = bytes(buf[start:end])
    total = 0
    for pat, rep in rules:
        # lambda 直返字节: 绕过 re 替换模板的转义处理(\x00 等在模板里是 bad escape)
        seg, n = re.subn(pat, (lambda m, r=rep: r), seg)
        if n:
            print("  %-24s -> %-18s x%d" % (pat.decode(), rep.decode(), n))
        total += n
    buf[start:end] = seg
    print("  小计: %d 处" % total)
    return total


grand = 0
grand += apply_region(data, 0, SERVER_END,
                      [(RULE14_PAT, RULE14_REP), (RULE16_PAT, RULE16_REP)],
                      "server(r14 临时目录名前缀 + r16 会话套接字前缀)")
grand += apply_region(data, SERVER_END, A64_END, AGENT_RULES, "agent64")
grand += apply_region(data, A64_END, A32_END, AGENT_RULES, "agent32")
grand += apply_region(data, HELPER_START, HELPER_END,
                      [(RULE16_PAT, RULE16_REP)], "helper-32(r16)")

if len(data) != orig_len:
    print("FATAL: 等长破坏! %d != %d" % (len(data), orig_len))
    sys.exit(1)

open(DST, "wb").write(bytes(data))
md5 = hashlib.md5(bytes(data)).hexdigest()
open(DST.replace(".so", "_md5.txt"), "w").write(md5)
print("\n替换总计: %d 处; 等长 OK (%d B); 产物 %s md5=%s" % (grand, len(data), DST, md5))

# ---- 残留自检 (agent 两区 + server 区) ----
chk = bytes(data)
print("\n== 残留自检 ==")
for label, a, b in [("server", 0, SERVER_END),
                    ("agent64", SERVER_END, A64_END),
                    ("agent32", A64_END, A32_END)]:
    seg = chk[a:b]
    for kw in [b"frida", b"Frida", b"QuickJS", b"gum-js-loop", b"gum_", b"gumjs", b"Gum"]:
        n = seg.count(kw)
        if n:
            print("  %s 残留 %-12s x%d" % (label, kw.decode(), n))
print("  (re.frida 协议保护名 + server 区协议串按设计保留)")
