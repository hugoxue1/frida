#!/bin/bash
# fs217d_rebuild_fixups.sh — frida 16.7.19 源码改名后的一致性修复集合 (1209)
# 用法: bash fs217d_rebuild_fixups.sh [源码树根, 默认 ~/frida-16.7.19]
# 前置: pass1(source_renamer_167.py) + pass2(source_renamer_167_pass2.py) 已跑
# 原则: 进目标内存的源码才改名; 构建编排/工具链 python/产物文件名回滚上游
# 详见: fs217d源码重建SOP_2026-12-09.md §5 (16 坑目录)
set -u
ROOT="${1:-$HOME/frida-16.7.19}"
cd "$ROOT" || { echo "tree not found: $ROOT"; exit 1; }
echo "tree: $ROOT"

echo "=== F0: releng/.github/tools 回滚上游 (pass1 误伤区) ==="
git checkout -- releng/ .github/ tools/ 2>/dev/null && echo "root tooling restored"
git -C subprojects/frida-core checkout -- compat/build.py 2>/dev/null && echo "compat/build.py restored"

echo "=== F1(pass3): include 行回修 #include \"fs217- -> frida- ==="
python3 - <<'PYEOF'
import os
ROOT = os.environ.get("ROOT", ".")
EXTS = {".c", ".h", ".cpp", ".hpp", ".cc"}
n_total = 0
for dirpath, dirnames, filenames in os.walk(ROOT):
    dirnames[:] = [d for d in dirnames if d not in {".git", "deps", "build"}]
    for fn in filenames:
        if os.path.splitext(fn)[1] not in EXTS:
            continue
        p = os.path.join(dirpath, fn)
        try:
            d = open(p, "rb").read()
        except Exception:
            continue
        d2 = d.replace(b'#include "fs217-', b'#include "frida-').replace(b'#include <fs217-', b'#include <frida-')
        if d2 != d:
            open(p, "wb").write(d2)
            n_total += 1
print("F1 fixed files: %d" % n_total)
PYEOF

echo "=== F2(pass16 补刀): 带空格 # include 变体 ==="
python3 - <<'PYEOF'
import os, re
ROOT = os.environ.get("ROOT", ".")
pat = re.compile(rb'(#\s*include\s*["<])fs217-')
n_total = 0
for dirpath, dirnames, filenames in os.walk(ROOT):
    dirnames[:] = [d for d in dirnames if d not in {".git", "deps", "build"}]
    for fn in filenames:
        if os.path.splitext(fn)[1] not in {".c", ".h", ".cpp", ".cc", ".hpp"}:
            continue
        p = os.path.join(dirpath, fn)
        try:
            d = open(p, "rb").read()
        except Exception:
            continue
        d2, n = pat.subn(rb'\1frida-', d)
        if n:
            open(p, "wb").write(d2)
            n_total += n
print("F2 fixed lines: %d" % n_total)
PYEOF

echo "=== F3(pass4): config 宏族 + 日志域 ==="
sed -i 's/FRIDA_/FS217_/g' subprojects/frida-core/meson.build subprojects/frida-gum/meson.build subprojects/frida-core/vapi/config.vapi
sed -i 's/G_LOG_DOMAIN="Frida"/G_LOG_DOMAIN="Fs217"/g' subprojects/frida-core/meson.build subprojects/frida-gum/meson.build
echo "F3 done (FRIDA_ residue: $(grep -c 'FRIDA_' subprojects/frida-core/meson.build subprojects/frida-gum/meson.build | paste -sd+ | bc))"

echo "=== F4(pass7): gumjs quickjs include ==="
grep -rl '#include <qckcb.h>' subprojects/frida-gum --include="*.c" --include="*.h" 2>/dev/null | while read -r f; do
  sed -i 's/#include <qckcb.h>/#include <quickjs.h>/g' "$f"; echo "F4: $f"
done

echo "=== F5(pass8/9): vapi 命名空间盲区 ==="
sed -i 's/namespace Frida.LibcShim/namespace Fs217.LibcShim/; s/gir_namespace = "FridaLibcShim"/gir_namespace = "Fs217LibcShim"/' subprojects/frida-core/lib/payload/libc-shim.vapi
sed -i 's/^namespace Frida {/namespace Fs217 {/' subprojects/frida-core/src/linux/frida-sysapi.vapi
echo "F5 done"

echo "=== F6(pass11): generate-runtime.py 文件名字面量 ==="
sed -i 's|entrypoint-qckcb.js|entrypoint-quickjs.js|; s|startswith("fs217-")|startswith("frida-")|' subprojects/frida-gum/bindings/gumjs/generate-runtime.py
echo "F6 done"

echo "=== F7(pass12): runtime JS import 路径 (只动引号内路径) ==="
python3 - <<'PYEOF'
import os, re
ROOT = os.path.join(os.environ.get("ROOT", "."), "subprojects/frida-gum/bindings/gumjs/runtime")
n = 0
for dirpath, dirnames, filenames in os.walk(ROOT):
    for fn in filenames:
        if not fn.endswith(".js"):
            continue
        p = os.path.join(dirpath, fn)
        s = open(p, encoding="utf-8", errors="replace").read()
        orig = s
        s = re.sub(r"(from\s+['\"]|require\(['\"])([^'\"]*?qckcb[^'\"]*?)(['\"])",
                   lambda m: m.group(1) + m.group(2).replace("qckcb", "quickjs") + m.group(3), s)
        for a, b in [("fs217-java-bridge", "frida-java-bridge"), ("fs217-objc-bridge", "frida-objc-bridge"),
                     ("fs217-swift-bridge", "frida-swift-bridge"), ("fs217-compile", "frida-compile")]:
            s = s.replace(a, b)
        if s != orig:
            open(p, "w", encoding="utf-8").write(s)
            n += 1
print("F7 changed: %d" % n)
PYEOF

echo "=== F8(pass12): .S 汇编宏统一 ==="
for f in subprojects/frida-core/lib/payload/*.S; do
  [ -f "$f" ] || continue
  sed -i 's/frida/fs217/g; s/FRIDA/FS217/g' "$f"
done
echo "F8 done"

echo "=== F9(pass12): .resources namespace 值 ==="
python3 - <<'PYEOF'
import os
ROOT = os.environ.get("ROOT", ".") + "/subprojects/frida-core"
n = 0
for dirpath, dirnames, filenames in os.walk(ROOT):
    dirnames[:] = [d for d in dirnames if d not in {".git"}]
    for fn in filenames:
        if fn.endswith((".vala", ".vapi", ".c", ".h")):
            continue
        p = os.path.join(dirpath, fn)
        try:
            s = open(p, encoding="utf-8", errors="replace").read()
        except Exception:
            continue
        if "Frida.Data" in s:
            open(p, "w", encoding="utf-8").write(s.replace("Frida.Data", "Fs217.Data"))
            n += 1
print("F9 fixed: %d" % n)
PYEOF

echo "=== F10(pass13/14): modulate 构造器符号参数 (只动符号, 不动文件名) ==="
for f in subprojects/frida-core/lib/agent/meson.build subprojects/frida-core/lib/gadget/meson.build subprojects/frida-core/lib/payload/meson.build; do
  [ -f "$f" ] || continue
  sed -i -e "s/'frida_init_memory'/'fs217_init_memory'/g" -e "s/'frida_on_load'/'fs217_on_load'/g" \
         -e "s/'frida_deinit_memory'/'fs217_deinit_memory'/g" -e "s/'frida_on_unload'/'fs217_on_unload'/g" "$f"
done
echo "F10 done"

echo "=== F11(pass15): embed-*.py output-basename 回修 (产物文件名) ==="
sed -i 's|"fs217-data-agent"|"frida-data-agent"|' subprojects/frida-core/src/embed-agent.py
sed -i 's|"fs217-data-helper-process"|"frida-data-helper-process"|' subprojects/frida-core/src/embed-helper.py
echo "F11 done"

echo "=== F12(pass5): compiler_backend 默认关闭 (npm 外网依赖绕开) ==="
python3 - <<'PYEOF'
import re
p = "subprojects/frida-core/meson.options"
s = open(p, encoding="utf-8").read()
pat = re.compile(r"(option\('compiler_backend',\s*\n\s*type: 'feature',\s*\n\s*value: ')auto(')")
s2, n = pat.subn(r"\g<1>disabled\g<2>", s)
if n == 1:
    open(p, "w", encoding="utf-8").write(s2)
    print("F12 patched compiler_backend auto->disabled")
elif "disabled" in s.split("compiler_backend")[1][:200]:
    print("F12 already disabled")
else:
    print("F12 PATTERN MISS - 手工检查 compiler_backend 选项块")
PYEOF

echo "=== F13(pass17): 编译期路径重映射 ==="
for f in subprojects/frida-core/meson.build subprojects/frida-gum/meson.build; do
  grep -q "ffile-prefix-map" "$f" || sed -i 's/\x27-DG_LOG_DOMAIN="Fs217"\x27,/\x27-DG_LOG_DOMAIN="Fs217"\x27,\n  \x27-ffile-prefix-map=frida-core=fs217-core\x27,\n  \x27-ffile-prefix-map=frida-gum=fs217-gum\x27,\n  \x27-ffile-prefix-map=frida=fs217\x27,/' "$f"
done
grep -c "ffile-prefix-map" subprojects/frida-core/meson.build subprojects/frida-gum/meson.build
echo "=== fixups ALL DONE — 下一步: configure + build, 见 SOP §3 ==="
