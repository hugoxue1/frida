#!/usr/bin/env python3
"""等长二进制终擦 (多态令牌版, 1209)

用法: python3 scrub_frida_strings.py [--token TOK] <二进制...>
  默认 token=fs217 (兼容 fs217d 世代); 多态构建传本次令牌。

替换: frida→<tok> / Frida→<Tok>(排除 Friday) / FRIDA→<TOKUP>
安全: 全部等长, md5 前后打印, 尺寸 assert 不变。
"""
import hashlib
import re
import sys

def scrub(path, tok):
    d = open(path, "rb").read()
    orig_md5 = hashlib.md5(d).hexdigest()
    orig_len = len(d)
    n1 = len(re.findall(rb"frida", d))
    d = re.sub(rb"frida", tok.encode(), d)
    n2 = len(re.findall(rb"Frida(?!y)", d))
    d = re.sub(rb"Frida(?!y)", tok.capitalize().encode(), d)
    n3 = d.count(b"FRIDA")
    d = d.replace(b"FRIDA", tok.upper().encode())
    assert len(d) == orig_len, "size changed?!"
    open(path, "wb").write(d)
    print("%s: frida=%d Frida=%d FRIDA=%d -> md5 %s -> %s (%d bytes)" % (
        path, n1, n2, n3, orig_md5, hashlib.md5(d).hexdigest(), len(d)))

if __name__ == "__main__":
    args = sys.argv[1:]
    tok = "fs217"
    if args and args[0] == "--token":
        tok = args[1]
        args = args[2:]
    if not args:
        print(__doc__)
        sys.exit(1)
    for p in args:
        scrub(p, tok)
