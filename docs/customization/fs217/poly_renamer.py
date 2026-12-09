#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""poly_renamer.py — 多态随机化统一改名器 (1209)

用法: python3 poly_renamer.py <源码树根> <token> <qjstoken>
  token    5字符小写, 替代 frida/Frida/FRIDA (如 qx27v/Qx27v/QX27V)
  qjstoken 5字符, 替代 quickjs/QuickJS (如 wv8km/Wv8Km)

规则 = fs217d 世代 pass1+pass2 合并 (wire 串不再保护, 一并随令牌改):
  Vala namespace / D-Bus wire 串 / 组件名 / 临时目录模板 / 泛化全部 → token
前置: 源码树必须已还原上游 (git checkout), deps/ 不动。
校验: token 合法标识符 + 不在黑名单 + 上游树内零碰撞 (改名前 grep=0)。
"""
import os
import re
import sys

BLOCKLIST = {"frida", "fs217", "gum", "gumjs", "glib", "gobject", "gee", "main",
             "quick", "posix", "ckb", "ckbjs", "std", "sys", "test", "demo",
             "admin", "root", "v8", "node", "npm", "gdb", "dbus"}

def validate(tok, qtok):
    assert re.fullmatch(r"[a-z][a-z0-9]{4}", tok), "token 必须 5 字符 [a-z][a-z0-9]"
    assert re.fullmatch(r"[a-z][a-z0-9]{4}", qtok), "qjstoken 必须 5 字符"
    assert tok != qtok, "token 与 qjstoken 不能相同"
    for t in (tok, qtok):
        assert t not in BLOCKLIST, "token 撞黑名单: " + t
    return True

def main():
    ROOT = sys.argv[1] if len(sys.argv) > 1 else os.path.expanduser("~/frida-16.7.19")
    TOK = sys.argv[2]
    QTOK = sys.argv[3]
    TOKCAP = TOK.capitalize()
    TOKUP = TOK.upper()
    QTOCAP = QTOK.capitalize()
    validate(TOK, QTOK)

    # 碰撞预检: 上游树内 token 应零出现
    hits = 0
    for dirpath, dirnames, filenames in os.walk(ROOT):
        dirnames[:] = [d for d in dirnames if d not in {".git", "deps", "build"}]
        for fn in filenames:
            ext = os.path.splitext(fn)[1].lower()
            if ext not in {".vala", ".c", ".h", ".cpp", ".hpp", ".cc", ".js", ".py", ".rs", ".tsx", ".ts", ".vapi", ".S"}:
                continue
            try:
                d = open(os.path.join(dirpath, fn), "rb").read()
            except Exception:
                continue
            hits += d.count(TOK.encode()) + d.count(QTOK.encode())
    assert hits == 0, "token 在上游树内已存在 %d 处, 换一个" % hits
    print("collision check OK (0 hits for %s/%s)" % (TOK, QTOK))

    SRC_EXTS = {".vala", ".c", ".h", ".cpp", ".hpp", ".cc", ".js", ".py", ".rs", ".tsx", ".ts", ".vapi", ".S"}
    SKIP_DIRS = {".git", "releng", ".github", "tools", "deps", "build", "docs", "tests", "examples", "node_modules"}
    # 有序: 具体→泛化; "Frida Agent" 等品牌串用中性固定值 (ckb 系, 不随令牌)
    RULES = [
        (b"gum-js-loop", b"pool-1-thread-1"),
        (b"gum-modify-thread-worker", b"pool-2-thread-1"),
        (b"gum-%d", b"vfs-%d"),
        (b"QuickJS", QTOCAP.encode()),
        (b"quickjs", QTOK.encode()),
        (b"Frida Agent", b"CKB Agent"),
        (b"https://frida.re", b"https://ckb.local"),
        (b"Frida/v", b"CKB/v"),
        (b"frida/runtime", b"ckb/runtime"),
        (b"/_frida_worker_runtime.js", b"/_ckb_worker_runtime.js"),
        (b"__FRIDA_DATA", b"__CKB_DATA"),
        (b"namespace Frida", ("namespace " + TOKCAP).encode()),
        (b"Frida.", (TOKCAP + ".").encode()),
        (b"frida-core", (TOK + "-core").encode()),
        (b"frida-gum", (TOK + "-gum").encode()),
        (b"frida-server", (TOK + "-server").encode()),
        (b"frida-helper", (TOK + "-helper").encode()),
        (b"frida-inject", (TOK + "-inject").encode()),
        (b"frida-dject", (TOK + "-dject").encode()),
        (b"frida_portal", (TOK + "_portal").encode()),
        (b"frida_cli", (TOK + "_cli").encode()),
        (b"frida_notification", (TOK + "_notification").encode()),
        (b"frida_agent_container", (TOK + "_agent_container").encode()),
        (b"frida_medicine", (TOK + "_medicine").encode()),
        (b"frida_file_monitor", (TOK + "_file_monitor").encode()),
        (b'"frida-"', ('"' + TOK + '-"').encode()),
        (b"/data/local/tmp/frida", ("/data/local/tmp/" + TOK).encode()),
        (b"FRIDA", TOKUP.encode()),
        (b"Frida", TOKCAP.encode()),
        (b"frida", TOK.encode()),
    ]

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

    print("renamed files: %d, total: %d" % (len(stats), sum(stats.values())))
    for fn, n in sorted(stats.items(), key=lambda x: -x[1])[:10]:
        print("  %5d  %s" % (n, fn))

    # 终验: frida 残留(排除构建工具区) 应仅剩 include 行等 fixups 处理对象
    residue = 0
    for dirpath, dirnames, filenames in os.walk(ROOT):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fn in filenames:
            ext = os.path.splitext(fn)[1].lower()
            if ext not in SRC_EXTS:
                continue
            try:
                d = open(os.path.join(dirpath, fn), "rb").read()
            except Exception:
                continue
            residue += d.count(b"frida") + d.count(b"Frida") + d.count(b"FRIDA")
    print("frida residue (pre-fixups, include 行等将由 fixups 处理): %d" % residue)

if __name__ == "__main__":
    main()
