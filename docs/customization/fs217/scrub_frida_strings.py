#!/usr/bin/env python3
"""等长二进制终擦: frida→fs217 / Frida→Fs217 / FRIDA→FS217 (1209)

用途: frida 16.7.19 源码重建产物的收尾擦除——编译期路径已由
-ffile-prefix-map 处理, 本脚本兜底 SDK 预编译数据里烙印的 frida CI 路径
(如 /__w/frida/frida/deps/...) 与任何其他残留。

安全设计:
- 全部等长替换, 不破坏 ELF offset
- Frida 仅在后面不是 'y' 时替换 —— "Friday"(星期词, glib 日期数据) 保留
- 替换前后 md5 打印, 尺寸必须不变 (assert)

用法: python3 scrub_frida_strings.py <二进制文件> [更多二进制...]
"""
import hashlib
import re
import sys

def scrub(path):
    d = open(path, "rb").read()
    orig_md5 = hashlib.md5(d).hexdigest()
    orig_len = len(d)
    n1 = len(re.findall(rb"frida", d))
    d = re.sub(rb"frida", b"fs217", d)
    n2 = len(re.findall(rb"Frida(?!y)", d))
    d = re.sub(rb"Frida(?!y)", b"Fs217", d)
    n3 = d.count(b"FRIDA")
    d = d.replace(b"FRIDA", b"FS217")
    assert len(d) == orig_len, "size changed?!"
    open(path, "wb").write(d)
    print("%s: frida=%d Frida=%d FRIDA=%d -> md5 %s -> %s (%d bytes)" % (
        path, n1, n2, n3, orig_md5, hashlib.md5(d).hexdigest(), len(d)))

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(1)
    for p in sys.argv[1:]:
        scrub(p)
