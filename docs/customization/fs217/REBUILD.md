# fs217d 源码重建 SOP（frida 16.7.19 → fs217d，1209）

> 二进制等长 patch 线（fs217b/c）的结构性天花板：GLib GDBus 对象注册/内省/代理生成是
> Vala 编译期整体产物，字符串级改名破坏一致性 → UnknownMethod（详见私有 docs 仓
> fs217外置线patch记录 §2.10c 定谳）。唯一出路 = **源码级改名 + 全量重建**，即本文件。
>
> 私有权威文档（坑实录全版）：`工程项目总览/vcomp抓包架构/frida定制/fs217d源码重建SOP_2026-12-09.md`

## 0. 总原则

1. **只改进目标进程内存的源码**（.vala/.c/.h/.js 运行时串、Vala namespace、D-Bus 注解）；
   构建编排/工具链 Python（releng、compat/build.py、embed-*.py 产物名）、npm 包名、
   构建产物文件名、链接脚本产物名——**全部保持上游原名**。
2. **三端一致**：PC frida-python（`pc_client_patch.py` 补丁版，wire=re.fs217）↔ server ↔ agent。
3. 等长替换优先（frida→fs217 / Frida→Fs217 / FRIDA→FS217 / quickjs→qckcb）。
4. 每步改动后立即 grep 复验残留 = 0。
5. "Friday"（星期词）排除在擦除之外。

## 1. 环境

```bash
git clone --branch 16.7.19 --depth 1 https://github.com/frida/frida.git ~/frida-16.7.19
cd ~/frida-16.7.19 && git submodule update --init --recursive
curl -L -o /root/android-ndk-r25b-linux.zip https://dl.google.com/android/repository/android-ndk-r25b-linux.zip
unzip -q /root/android-ndk-r25b-linux.zip -d /root
# node ≥18；releng 自动下载 deps/toolchain-linux-x86_64 + deps/sdk-android-arm64
```

## 2. 改名 + 一致性修复

```bash
# pass1: namespace/泛化改名（renamer 完成后必须回滚工具区）
python3 source_renamer_167.py ~/frida-16.7.19
cd ~/frida-16.7.19 && git checkout -- releng/ .github/ tools/ && git -C subprojects/frida-core checkout -- compat/build.py

# pass2: wire 串 4 族 → fs217（Config S）
python3 source_renamer_167_pass2.py ~/frida-16.7.19

# 一致性修复 F0-F13（include 行/宏族/vapi/npm/.S/.resources/import/构造器/产物名/路径映射）
bash fs217d_rebuild_fixups.sh ~/frida-16.7.19
```

## 3. 配置 + 编译

```bash
export ANDROID_NDK_ROOT=/root/android-ndk-r25b
export npm_config_registry=https://registry.npmmirror.com
cd ~/frida-16.7.19 && rm -rf build
python3 -c "import sys; sys.path.insert(0,'.'); from releng.meson_configure import main; main()" . --host android-arm64
# meson 目标名 = frida-server（输出名才是 frida-server-android-arm64）
python3 -c "import sys; sys.path.insert(0,'.'); from releng.meson_make import main; main()" . ./build frida-server
# 产物: build/subprojects/frida-core/server/frida-server
```

## 4. 终擦 + 终验

```bash
python3 scrub_frida_strings.py build/subprojects/frida-core/server/frida-server \
                                build/subprojects/frida-core/lib/agent/frida-agent.so
bash scan_frida_strings.sh build/subprojects/frida-core/server/frida-server
```

验收口径：frida 残留≈0（仅 Friday）、wire 族全 0、fs217 族有计数。

## 5. 16 坑目录（速查）

| # | 症状关键词 | 根因 → 修法 |
|---|---|---|
| 1 | releng ImportError | 包内相对导入 → `sys.path.insert` 包姿势调用 |
| 2 | `fs217-*.h` 找不到 ×47 | 改内容没改文件名 → include 行回修 frida-* |
| 3 | `FS217_VERSION` vs `FRIDA_VERSION` | meson.build 没进改名 → cdata+config.vapi+G_LOG_DOMAIN 对齐 |
| 4 | target not found | 目标名=frida-server；`make` 只做 host-only → `--host` 交叉配置 |
| 5 | `qckcb.h` 找不到 | SDK 预编译头实名 → `<quickjs.h>` 回修 |
| 6 | npm ETIMEDOUT/包不存在 | 包名是构建期标识 → 回改 frida-* + npmmirror + compiler_backend=disabled |
| 7 | LibcShim/命名空间断 | libc-shim.vapi、frida-sysapi.vapi pass1 盲区 → namespace 对齐 |
| 8 | compat `Unknown options` | build.py 改名 vs .options 未改 → build.py 整体回滚上游 |
| 9 | `fs217-helper: target not found` | build.py 半回滚错位 → 同 8 解决 |
| 10 | `entrypoint-qckcb.js`/模块找不到 | JS import 路径改名但文件实名 → 引号内路径回修（代码标识符保留 fs217） |
| 11 | `.S: expected absolute expression` | 头文件宏体改了、.S 本地宏没改 → *.S 全量改名 |
| 12 | `Fs217.Data` 不存在 | .resources 配置 namespace 值未改 → 8 个配置改名（Status 报错是级联） |
| 13 | modulate 构造器找不到 | meson.build CLI 符号参数未改 → 四个构造器参数改名（文件名参数不动） |
| 14 | `frida-data-*.vapi not found` | embed-*.py --output-basename 改名 → 回修产物文件名 |
| 15 | strings ~300 处源码路径 | valac __FILE__ 实名目录 → `-ffile-prefix-map` 三条 |
| 16 | `/__w/frida/frida/...` SDK 烙印 | CI 路径进预编译数据 → 等长二进制终擦（Friday 排除） |

**共同模式**：A 改内容没改文件名 / B 引用两侧不同步 / C 构建期 vs 运行时判定错 /
D 漏文件类型（.S/.resources/.vapi/meson.options）。

## 6. 产物与验收

- fs217d_src_rebuilt.so（server, md5 `ee21aa8df2635f85c5daf6b8ff638320`）
- fs217d_agent64_src_rebuilt.so（agent64, md5 `8ec5faaa6c6336bdd712a89bfea14bc6`）
- 验收清单（重建后必跑）：产物扫描 → PC 补丁版加载 → 真机部署（chmod 700 + 单 server 纪律）
  → enum/attach/rpc 冒烟 → 目标视角深检 → wire 对照 → T2 业务回归
