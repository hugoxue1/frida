# fs217 外置线去特征定制（frida-server 16.7.19 等长 patch）

> 外置 frida-server 二进制定制线的工程件归档（2026-12-07）。
> **权威文档在私有 docs 仓**（cnb.cool/hugoxue/PuppetsDocs → `工程项目总览/vcomp抓包架构/frida定制/`）：
> fs217外置线patch记录（全记录）/ Frida定制全景总账 / 对抗研究。本目录只放可执行的工程件与速查。

## 产物

- 基线：官方 frida-server-16.7.19-android-arm64（md5 `aacafb778fc2eb8e5be4ab76c6539a21`）
- **fs217c**（当前候选/已过淘宝 sign 流回归）：11 规则等长 patch **2564 处**，字节数零变化，
  md5 `355e30e7b4e4aeedee666d2eb9427cd3`（见 fs217c_md5.txt）
- **fs217e**（1209 多态随机化, **现役产线标准件**）：每构建随机令牌(本版 jrflw/uwkh5), frida 全族=0+静态签名失效, PC WS UA 随令牌；server `b411d439…` + agent64 `a235c06d…`（见 fs217e_md5.txt）；真机验收全绿(T2 淘宝 300s 存活+sign 流 err=0)；全流程见 REBUILD.md, 令牌登记=poly_registry.txt
- **fs217d**（1209 源码重建, **已降备用**——被 fs217e 接管）：server `ee21aa8d…` + agent64 `8ec5faaa…`（见 fs217d_md5.txt；
  全流程见 REBUILD.md）——⏳ 真机验收中，通过后接管 fs217c 产线角色

## 规则速查（agent 区 = 内嵌 agent64/agent32 明文体）

| 规则 | 说明 |
|---|---|
| `gum-js-loop`→`ckb-js-loop`、`gmain`→`cmain`、`gdbus`→`cdbus` | 线程名（/proc/<pid>/task/*/comm 可见） |
| `QuickJS`→`QckCkbS`、`gumjs`→`ckbjs`、`gum_`→`ckb_`、`GUM_`→`CKB_`、`Gum`→`Ckb` | gum/引擎标识族（patch_so.py 同款，词界保护） |
| `/_frida.js`→`/_fs217.js` | runtime 入口脚本路径（体内自洽） |
| NUL+`frida`+NUL→NUL+`fs217`+NUL | 独立词条（线程池名 `pool-%s` 拼接源） |
| `frida-`→`fs217-` | sourcemap/源码路径族+日志域名族 |

## 🔴 禁用规则（真机二分实锤，勿再试——适用 fs217b/c 二进制补丁线；fs217d 源码线已突破, 前提 PC 同步补丁）

- `frida:rpc` 改名 = 枚举超时（PC 端 frida-python 同名硬编码）
- 泛化 `frida`/`Frida` 改名 = 枚举超时（未知 server↔agent 协议串）

## 🔴 硬约束（踩过实录）

1. 注入入口符号 `frida_agent_main` 三区保持原名（`.gnu.hash` 预计算哈希，只改 `.dynstr` 必失败）
2. `re.frida.*`/`re/frida/*` 协议错误名与对象路径保护不改
3. 裸 `gum` 子串严禁碰（agent 内 JS 含 `argument` ×249+ 会误伤）
4. 🔴🔴 **单 server 纪律 v2（1209 复发实证）**：同设备同刻只允许一个 fs217/frida server；
   遗留实例可能在**非默认端口**（如 `-l 127.0.0.1:27555`）——查杀必须进程名面+端口面双向
   （`ps -A | grep -iE fs217|frida` + `netstat -tlnp`），换版本 = 全杀→**重启设备**（zygote
   驻留 agent 只能重启清，否则所有新生 App 秒闪退）→单启→闪退检查→冒烟。多 AI 会话共用
   设备时启动前先协调。诊断技巧：`/proc/<pid>/cmdline` 还原启动命令。
5. server 区独立 `frida-` 词条 = 临时目录名模板（system.vala），可改；
   **会话套接字前缀 = 带斜杠 `/frida-`**（server 654822 + helper-32 46966658 两处独立词条，
   地址作为数据传双端、天然自洽）——rule 16 待做，见 fs217外置线patch记录 §2.7b

## 工具

- `patch_deep.py`：补丁器（`FS217_RULES` 环境变量可选规则子集做二分）
- `regress_attach.py`：attach 路线淘宝回归（am start → attach → c0_login_capture → SG 存活判定）
- `deep_check_217c.py`：目标视角深检（在目标进程内做 Hunter/EnvCheckLib 式自扫描；
  注意 `Memory.scanSync` 模式串必须十六进制格式）

## 🔴 运维纪律

1. **单 server spawn 纪律**：同设备同时刻只允许一个 frida server 承担 spawn；换 server 必须重启设备
   （多 server 的 agent 在 zygote 堆积 = 全部新生儿死亡，2026-12-07 学费）
2. smoke 必含 spawn settings（此前只测 attach 的缺口实证）
3. `adb push` 覆盖旧文件会洗掉执行位，每次部署必 `chmod 700`
