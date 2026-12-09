#!/usr/bin/env python3
"""pass2: wire 协议串 4 族 → fs217 (Config S, 1208)

pass1 (source_renamer_167.py) 用保护占位保住了 4 族 wire 串 (当时假设 PC 保持原版).
实际产线 PC 已补丁为 fs217 (pc_client_patch.py, 与 fs217c 二进制线一致),
所以源码重建线必须同映射改掉这 4 族, 三端 (PC pyd / server / agent) 才一致,
且目标进程内存的 GDBus 注册串 (协议锁定族 ~730 处) 才能真正清零 —— 这是
§2.10c 源码重建的核心目的, 保护它们等于白建.

规则 (全部等长):
  re.frida.        -> re.fs217.         9=9   D-Bus 接口名/错误域 (Vala 注解自动一致)
  /re/frida/       -> /re/fs217/       10=10  D-Bus 对象路径
  frida:rpc        -> fs217:rpc         9=9   JS RPC 消息标签
  frida_agent_main -> fs217_agent_main 16=16  agent 导出符号 (server dlsym 与 agent 定义同源改名, 自洽)

跳过: releng/.github/tools/deps/build (构建系统与下载 URL 必须原版).
用法: python3 source_renamer_167_pass2.py [frida源码树根]
"""
import os
import sys

ROOT = sys.argv[1] if len(sys.argv) > 1 else os.path.expanduser("~/frida-16.7.19")

RULES = [
    (b"re.frida.", b"re.fs217."),
    (b"/re/frida/", b"/re/fs217/"),
    (b"frida:rpc", b"fs217:rpc"),
    (b"frida_agent_main", b"fs217_agent_main"),
]

SRC_EXTS = {".vala", ".c", ".h", ".cpp", ".hpp", ".cc", ".js", ".py", ".rs", ".tsx", ".ts", ".vapi"}
SKIP_DIRS = {".git", "releng", ".github", "tools", "deps", "build", "docs", "tests", "examples", "node_modules"}

def main():
    stats = {}
    for dirpath, dirnames, filenames in os.walk(ROOT):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fn in filenames:
            ext = os.path.splitext(fn)[1].lower()
            if ext not in SRC_EXTS:
                continue
            full = os.path.join(dirpath, fn)
            try:
                data = open(full, "rb").read()
            except Exception:
                continue
            total = 0
            for old, new in RULES:
                n = data.count(old)
                if n:
                    data = data.replace(old, new)
                    total += n
            if total:
                open(full, "wb").write(data)
                stats[os.path.relpath(full, ROOT)] = total

    print("pass2 改名文件数: %d, 总替换: %d 处" % (len(stats), sum(stats.values())))
    for fn, n in sorted(stats.items(), key=lambda x: -x[1])[:15]:
        print("  %5d  %s" % (n, fn))

    # 终验: 原版 wire 串应仅剩 releng/build 等跳过区
    residue = 0
    residue_files = []
    for dirpath, dirnames, filenames in os.walk(ROOT):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fn in filenames:
            ext = os.path.splitext(fn)[1].lower()
            if ext not in SRC_EXTS:
                continue
            full = os.path.join(dirpath, fn)
            try:
                d = open(full, "rb").read()
            except Exception:
                continue
            n = sum(d.count(kw) for kw, _ in RULES)
            if n:
                residue += n
                residue_files.append((os.path.relpath(full, ROOT), n))
    print("残留原版 wire 串: %d 处 / %d 文件 (应≈0)" % (residue, len(residue_files)))
    for fn, n in sorted(residue_files, key=lambda x: -x[1])[:15]:
        print("  %5d  %s" % (n, fn))

if __name__ == "__main__":
    main()
