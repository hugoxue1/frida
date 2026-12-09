#!/bin/bash
# poly_fixups.sh — 多态构建一致性修复集合 (1209, fs217d_rebuild_fixups.sh 的令牌化泛化版)
# 用法: bash poly_fixups.sh <源码树根> <token> <qjstoken>
# 前置: poly_renamer.py 已跑
set -u
ROOT="${1:-$HOME/frida-16.7.19}"
TOK="${2:?need token}"
QTOK="${3:?need qjstoken}"
TOKCAP="$(python3 -c "print('$TOK'.capitalize())")"
TOKUP="$(python3 -c "print('$TOK'.upper())")"
QTOCAP="$(python3 -c "print('$QTOK'.capitalize())")"
cd "$ROOT" || { echo "tree not found: $ROOT"; exit 1; }
export ROOT
echo "tree=$ROOT tok=$TOK qjs=$QTOK"

echo "=== F0: 构建工具区回滚上游 ==="
git checkout -- releng/ .github/ tools/ 2>/dev/null && echo "root tooling restored"
git -C subprojects/frida-core checkout -- compat/build.py 2>/dev/null && echo "compat/build.py restored"

echo "=== F1+F2: include 行回修 (含带空格变体) ==="
python3 - <<PYEOF
import os, re
ROOT = os.environ["ROOT"]
TOK = "$TOK".encode()
pat = re.compile(rb'(#\s*include\s*["<])' + re.escape(TOK) + rb'-')
n1 = n2 = 0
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
        d2 = d.replace(b'#include "' + TOK + b'-', b'#include "frida-').replace(b'#include <' + TOK + b'-', b'#include <frida-')
        d2, m = pat.subn(rb'\1frida-', d2)
        if d2 != d:
            open(p, "wb").write(d2)
            n1 += 1
            n2 += m
print("F1/F2 fixed files: %d lines: %d" % (n1, n2))
PYEOF

echo "=== F3: config 宏族 + 日志域 ==="
sed -i "s/FRIDA_/${TOKUP}_/g" subprojects/frida-core/meson.build subprojects/frida-gum/meson.build subprojects/frida-core/vapi/config.vapi
sed -i "s/G_LOG_DOMAIN=\"Frida\"/G_LOG_DOMAIN=\"$TOKCAP\"/g" subprojects/frida-core/meson.build subprojects/frida-gum/meson.build
echo "F3 done"

echo "=== F4: gumjs quickjs include ==="
grep -rl "#include <$QTOK.h>" subprojects/frida-gum --include="*.c" --include="*.h" 2>/dev/null | while read -r f; do
  sed -i "s/#include <$QTOK.h>/#include <quickjs.h>/g" "$f"; echo "F4: $f"
done

echo "=== F5: vapi 命名空间盲区 ==="
sed -i "s/namespace Frida.LibcShim/namespace $TOKCAP.LibcShim/; s/gir_namespace = \"FridaLibcShim\"/gir_namespace = \"${TOKCAP}LibcShim\"/" subprojects/frida-core/lib/payload/libc-shim.vapi
sed -i "s/^namespace Frida {/namespace $TOKCAP {/" subprojects/frida-core/src/linux/frida-sysapi.vapi
echo "F5 done"

echo "=== F5b: vapi/vala 的 cheader_filename 回指真实文件名 (真实头文件名保持 frida-*) ==="
python3 - <<PYEOF
import os, re
ROOT = os.environ["ROOT"]
TOK = "$TOK"
pat = re.compile(r'(cheader_filename\s*=\s*"[^"]*?)' + TOK + r'-')
n = 0
for dirpath, dirnames, filenames in os.walk(ROOT):
    dirnames[:] = [d for d in dirnames if d not in {".git", "deps", "build"}]
    for fn in filenames:
        if os.path.splitext(fn)[1] not in {".vapi", ".vala"}:
            continue
        p = os.path.join(dirpath, fn)
        try:
            s = open(p, encoding="utf-8", errors="replace").read()
        except Exception:
            continue
        s2, k = pat.subn(r'\1frida-', s)
        if k:
            open(p, "w", encoding="utf-8", newline="").write(s2)
            n += k
            print("  F5b: %s (%d)" % (os.path.relpath(p, ROOT), k))
print("F5b reverted: %d" % n)
PYEOF

echo "=== F5c: 链接脚本导出符号 (.version/.symbols) — frida_agent_main → token ==="
for f in subprojects/frida-core/lib/agent/*.version subprojects/frida-core/lib/agent/*.symbols subprojects/frida-core/server/*.version; do
  if [ -f "$f" ] && grep -q "frida" "$f" 2>/dev/null; then
    sed -i "s/frida_agent_main/${TOK}_agent_main/g; s/frida/$TOK/g; s/Frida/$TOKCAP/g" "$f"
    echo "  F5c: $f"
  fi
done

echo "=== F6: generate-runtime.py 文件名字面量 + npm 包名 ==="
sed -i "s|entrypoint-$QTOK.js|entrypoint-quickjs.js|; s|startswith(\"$QTOK-\")|startswith(\"frida-\")|" subprojects/frida-gum/bindings/gumjs/generate-runtime.py
sed -i "s|\"$TOK-compile\"|\"frida-compile\"|g; s|\"$TOK-java-bridge\"|\"frida-java-bridge\"|g; s|\"$TOK-objc-bridge\"|\"frida-objc-bridge\"|g; s|\"$TOK-swift-bridge\"|\"frida-swift-bridge\"|g; s|make_script_filename(\"$TOK-compile\")|make_script_filename(\"frida-compile\")|g" subprojects/frida-gum/bindings/gumjs/generate-runtime.py
grep -c "frida-compile" subprojects/frida-gum/bindings/gumjs/generate-runtime.py
echo "F6 done"

echo "=== F7: runtime JS import 路径 (只动引号内路径) ==="
python3 - <<PYEOF
import os, re
ROOT = os.path.join(os.environ["ROOT"], "subprojects/frida-gum/bindings/gumjs/runtime")
QTOK = "$QTOK"
n = 0
for dirpath, dirnames, filenames in os.walk(ROOT):
    for fn in filenames:
        if not fn.endswith(".js"):
            continue
        p = os.path.join(dirpath, fn)
        s = open(p, encoding="utf-8", errors="replace").read()
        orig = s
        s = re.sub(r"(from\s+['\"]|require\(['\"])([^'\"]*?" + QTOK + r"[^'\"]*?)(['\"])",
                   lambda m: m.group(1) + m.group(2).replace(QTOK, "quickjs") + m.group(3), s)
        for a, b in [("fs217-java-bridge", "frida-java-bridge"), ("fs217-objc-bridge", "frida-objc-bridge"),
                     ("fs217-swift-bridge", "frida-swift-bridge"), ("fs217-compile", "frida-compile"),
                     ("fhq1f-java-bridge", "frida-java-bridge"), ("fhq1f-objc-bridge", "frida-objc-bridge"),
                     ("fhq1f-swift-bridge", "frida-swift-bridge"), ("fhq1f-compile", "frida-compile")]:
            s = s.replace(a, b)
        # 通用: 引号内 <TOK>-<npm 名> → frida-<npm 名>
        for name in ("java-bridge", "objc-bridge", "swift-bridge", "compile"):
            s = s.replace("$TOK-" + name, "frida-" + name)
        if s != orig:
            open(p, "w", encoding="utf-8").write(s)
            n += 1
# 残留校验: runtime 内不应再有 引号内 token-* npm 引用
bad = 0
for dirpath, dirnames, filenames in os.walk(ROOT):
    for fn in filenames:
        if not fn.endswith(".js"):
            continue
        s = open(os.path.join(dirpath, fn), encoding="utf-8", errors="replace").read()
        for m in re.finditer(r"['\"]([^'\"]*)['\"]", s):
            if "$TOK-" in m.group(1):
                bad += 1
print("F7 changed: %d, residual token-imports: %d" % (n, bad))
PYEOF

echo "=== F8: .S 汇编令牌统一 ==="
for f in subprojects/frida-core/lib/payload/*.S; do
  [ -f "$f" ] || continue
  sed -i "s/frida/$TOK/g; s/FRIDA/$TOKUP/g" "$f"
done
echo "F8 done"

echo "=== F9: .resources namespace 值 ==="
python3 - <<PYEOF
import os
ROOT = os.environ["ROOT"] + "/subprojects/frida-core"
TOKCAP = "$TOKCAP"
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
            open(p, "w", encoding="utf-8").write(s.replace("Frida.Data", TOKCAP + ".Data"))
            n += 1
print("F9 fixed: %d" % n)
PYEOF

echo "=== F10: modulate 构造器符号参数 (只动符号, 不动文件名) ==="
for f in subprojects/frida-core/lib/agent/meson.build subprojects/frida-core/lib/gadget/meson.build subprojects/frida-core/lib/payload/meson.build; do
  [ -f "$f" ] || continue
  sed -i -e "s/'frida_init_memory'/'${TOK}_init_memory'/g" -e "s/'frida_on_load'/'${TOK}_on_load'/g" \
         -e "s/'frida_deinit_memory'/'${TOK}_deinit_memory'/g" -e "s/'frida_on_unload'/'${TOK}_on_unload'/g" "$f"
done
echo "F10 done"

echo "=== F11: embed-*.py output-basename 回修 (产物文件名) ==="
sed -i "s|\"$TOK-data-agent\"|\"frida-data-agent\"|" subprojects/frida-core/src/embed-agent.py
sed -i "s|\"$TOK-data-helper-process\"|\"frida-data-helper-process\"|" subprojects/frida-core/src/embed-helper.py
echo "F11 done"

echo "=== F12: compiler_backend 默认关闭 ==="
python3 - <<PYEOF
import re
p = "subprojects/frida-core/meson.options"
s = open(p, encoding="utf-8").read()
pat = re.compile(r"(option\('compiler_backend',\s*\n\s*type: 'feature',\s*\n\s*value: ')auto(')")
s2, n = pat.subn(r"\g<1>disabled\g<2>", s)
if n == 1:
    open(p, "w", encoding="utf-8").write(s2)
    print("F12 patched")
elif "disabled" in s.split("compiler_backend")[1][:200]:
    print("F12 already disabled")
else:
    print("F12 PATTERN MISS - 手工检查")
PYEOF

echo "=== F13: 编译期路径重映射 ==="
for f in subprojects/frida-core/meson.build subprojects/frida-gum/meson.build; do
  grep -q "ffile-prefix-map" "$f" || sed -i "s/'-DG_LOG_DOMAIN=\"$TOKCAP\"',/'-DG_LOG_DOMAIN=\"$TOKCAP\"',\n  '-ffile-prefix-map=frida-core=${TOK}-core',\n  '-ffile-prefix-map=frida-gum=${TOK}-gum',\n  '-ffile-prefix-map=frida=${TOK}',/" "$f"
done
grep -c "ffile-prefix-map" subprojects/frida-core/meson.build subprojects/frida-gum/meson.build
echo "=== poly_fixups ALL DONE — 下一步: configure + build, 见 SOP §3 ==="
