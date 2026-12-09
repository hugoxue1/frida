#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""PC frida-python 令牌化跨线补丁 (多态版, 1209)

用法: python3 pc_wire_patch_token.py <token> [--pyd <路径>] [--core <路径>]
  默认路径 = py312 site-packages/frida。
改 4 族 wire 串 (frida:rpc/re.frida.//re/frida//frida_agent_main) → 本次令牌
  + WS 握手 UA "Frida/" → "<Tokcap>/" (线串隐蔽, server 不校验 UA 安全)。
多态构建时 token 必须与 server 构建令牌一致 (poly_token_current.txt)。
"""
import hashlib
import sys
import os

SP = r"C:/Users/hugo/AppData/Local/Programs/Python/Python312/Lib/site-packages/frida"

def main():
    args = sys.argv[1:]
    if not args:
        print(__doc__)
        sys.exit(1)
    tok = args[0]
    tokcap = tok.capitalize()
    pyd = SP + r"\_frida.pyd"
    core = SP + r"\core.py"
    i = 1
    while i < len(args):
        if args[i] == "--pyd":
            pyd = args[i + 1]
            i += 2
        elif args[i] == "--core":
            core = args[i + 1]
            i += 2
        else:
            i += 1

    # 备份 (每次令牌覆盖前备份为 .poly_prev, 原版 .orig 常备)
    prev = pyd + ".poly_prev"
    if not os.path.exists(prev):
        import shutil
        shutil.copy2(pyd, prev)
        print("backup ->", prev)

    d = open(pyd, "rb").read()
    before = hashlib.md5(d).hexdigest()
    total = 0
    for old, new in [
        (b"frida:rpc", tok.encode() + b":rpc"),
        (b"re.frida.", b"re." + tok.encode() + b"."),
        (b"/re/frida/", b"/re/" + tok.encode() + b"/"),
        (b"frida_agent_main", tok.encode() + b"_agent_main"),
        (b"Frida/", tokcap.encode() + b"/"),  # WS 握手 UA 前缀
    ]:
        n = d.count(old)
        d = d.replace(old, new)
        total += n
        print("  %-18s -> x%d" % (old.decode(), n))
    open(pyd, "wb").write(d)
    print("pyd: %d 处, md5 %s -> %s" % (total, before, hashlib.md5(d).hexdigest()))

    import io
    t = io.open(core, encoding="utf-8", newline="").read()
    t2 = t.replace("frida:rpc", tok + ":rpc")
    print("core.py frida:rpc patched:", t.count("frida:rpc"))
    io.open(core, "w", encoding="utf-8", newline="").write(t2)

    import subprocess
    r = subprocess.run([os.path.dirname(sys.executable) + r"\python.exe",
                        "-c", "import frida; print('import-ok', frida.__version__)"],
                       capture_output=True, text=True)
    print("import check:", r.stdout.strip() or r.stderr.strip()[:200])

if __name__ == "__main__":
    main()
