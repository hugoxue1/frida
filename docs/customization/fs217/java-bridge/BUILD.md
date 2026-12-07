# Java 桥构建与部署（frida-java-bridge → vcomp bundle）

## 构建（PC, node ≥18）

```bash
npm init -y && npm i frida-java-bridge esbuild buffer events
# entry.js: import Java from "frida-java-bridge"; globalThis.Java = Java;
npx esbuild entry.js --bundle --format=iife --platform=neutral --target=es2020 \
  --outfile=java_bridge.bundle.js   # ≈495KB（buffer/events 为 node 内建 polyfill）
```

## 部署（按 App 门，vcomp_hooks 字典序机制）

```text
<pkg>/files/vcomp_hooks/000_java_bridge.bundle.js   ← bundle（最先执行）
<pkg>/files/vcomp_hooks/001_java_probe.js           ← 冒烟探针（v2 增量打标版）
chown <appuid>:<appuid> 目录与文件; chmod 755/644    ← 🔴 目录必须给 app uid
```

## 冒烟判据

`java_probe_out.txt` 出现 `5: RELEASE=<值>` = 全链通过（bundle→Java 全局→
available→perform→ART 类读取）。引擎侧前置：`/data/adb/vcomp/engine.bin` 在位。

## 已知坑（1207 全实录）

1. **gumcmodule.c `name += 7` off-by-2**（/frida/→/ckb/ 改名遗留）——cmodule
   `#include <gum/...>` 全部 not found；源码已修（IFridaGum bded7823, +7→+5）；
   部署中的 engine.bin 若为旧 .a 构建，需同步二进制补丁（CBZ+ADD imm 7→5，
   偏移唯一命中法见 fs217外置线patch记录 §2.8）
2. vcomp_hooks 目录属主必须给 app uid（root 建目录 = diag/探针静默写失败）
3. frida_apps.txt 必须 LF 行尾 + 改后必须重启（zygote 开机读一次）
4. 单 server spawn 纪律（多 server zygote agent 冲突 = 全部新生儿死亡）
