#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""PC frida-python 最小跨线集补丁 (Config S 用, 1209)

只改 4 族 wire 串 (frida:rpc / re.frida. / /re/frida/ / frida_agent_main),
不动泛化 frida (PyInit 禁区教训) 也不动组件名族。
预期: pyd 204 处 (23+126+52+3) + core.py 2 处 (frida:rpc)。
备份: 当前 pyd 先存 .pre_d (fs217b-era 变体), orig 已在 (.orig=完全原版)。
"""
import hashlib, io, shutil, os

SP = r"C:/Users/hugo/AppData/Local/Programs/Python/Python312/Lib/site-packages/frida"
PYD = SP + r"\_frida.pyd"
CORE = SP + r"\core.py"
RULES = [
    (b"frida:rpc", b"fs217:rpc"),
    (b"re.frida.", b"re.fs217."),
    (b"/re/frida/", b"/re/fs217/"),
    (b"frida_agent_main", b"fs217_agent_main"),
]

# 备份当前 pyd (fs217b-era 变体) 供回切
if not os.path.exists(PYD + ".pre_d"):
    shutil.copy2(PYD, PYD + ".pre_d")
    print("backup ->", PYD + ".pre_d")

d = open(PYD, "rb").read()
orig_len = len(d)
print("before: frida=%d fs217=%d md5=%s" % (d.count(b"frida"), d.count(b"fs217"), hashlib.md5(d).hexdigest()))
total = 0
for old, new in RULES:
    n = d.count(old)
    d = d.replace(old, new)
    total += n
    print("  %-18s -> %-18s x%d" % (old.decode(), new.decode(), n))
assert len(d) == orig_len
open(PYD, "wb").write(d)
print("after: frida=%d fs217=%d md5=%s" % (d.count(b"frida"), d.count(b"fs217"), hashlib.md5(d).hexdigest()))
print("pyd total patched:", total)

t = io.open(CORE, encoding="utf-8", newline="").read()
t2 = t.replace("frida:rpc", "fs217:rpc")
print("core.py frida:rpc patched:", t.count("frida:rpc"))
io.open(CORE, "w", encoding="utf-8", newline="").write(t2)

# 加载验证
import subprocess, sys
r = subprocess.run([sys.executable.replace("python.exe", "python.exe"), "-c", "import frida; print('import-ok', frida.__version__)"],
                   capture_output=True, text=True)
print("import check:", r.stdout.strip() or r.stderr.strip()[:200])
