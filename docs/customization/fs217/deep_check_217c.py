#!/usr/bin/env python3
"""fs217c 目标视角特征残留深检 v2 (修正: Memory.scanSync 用十六进制模式串)
在目标进程体内执行: maps 行 / 线程 comm / 全可读内存串扫描。"""
import sys
import time
import frida

PORT = 31339

# 关键词 -> 十六进制模式串
PATTERNS = {
    "frida": "66 72 69 64 61",
    "Frida": "46 72 69 64 61",
    "FRIDA": "46 52 49 44 41",
    "gum-js-loop": "67 75 6d 2d 6a 73 2d 6c 6f 6f 70",
    "QuickJS": "51 75 69 63 6b 4a 53",
    "gmain": "67 6d 61 69 6e",
    "gdbus": "67 64 62 75 73",
    "frida_agent_main": "66 72 69 64 61 5f 61 67 65 6e 74 5f 6d 61 69 6e",
}
KWS_JS = '["frida","Frida","FRIDA","gum","Gum","GUM","QuickJS","quickjs","gmain","gdbus","js-loop","xposed"]'

mgr = frida.get_device_manager()
dev = mgr.add_remote_device("127.0.0.1:%d" % PORT)
procs = dev.enumerate_processes()
tgt = None
for prefer in ("com.android.settings", "com.miui.home"):
    for p in procs:
        if p.name == prefer:
            tgt = p
            break
    if tgt:
        break
assert tgt, "无目标"
print("目标: %s pid=%d" % (tgt.name, tgt.pid))

session = dev.attach(tgt.pid)
script = session.create_script("""
'use strict';
var HEX = %s;
var result = {mapsTotal: 0, mapsLines: [], nThreads: 0, comms: [], memHits: {}, scannedRanges: 0, scannedBytes: 0};

// 1. maps 行读取 + 关键词行过滤
try {
    var fopen = new NativeFunction(Module.getGlobalExportByName('fopen'), 'pointer', ['pointer', 'pointer']);
    var fgets = new NativeFunction(Module.getGlobalExportByName('fgets'), 'pointer', ['pointer', 'int', 'pointer']);
    var fclose = new NativeFunction(Module.getGlobalExportByName('fclose'), 'int', ['pointer']);
    var fp = fopen(Memory.allocUtf8String('/proc/self/maps'), Memory.allocUtf8String('r'));
    if (!fp.isNull()) {
        var lineBuf = Memory.alloc(2048);
        var kws = %s;
        while (!fgets(lineBuf, 2047, fp).isNull()) {
            var line = lineBuf.readUtf8String();
            result.mapsTotal++;
            var lower = line.toLowerCase();
            for (var k = 0; k < kws.length; k++) {
                if (lower.indexOf(kws[k]) >= 0) {
                    result.mapsLines.push(line.trim().substring(0, 160));
                    break;
                }
            }
        }
        fclose(fp);
    }
} catch (e) { result.mapsLines.push('ERR:' + e); }

// 2. 线程 comm 全量
try {
    var fopen2 = new NativeFunction(Module.getGlobalExportByName('fopen'), 'pointer', ['pointer', 'pointer']);
    var fgets2 = new NativeFunction(Module.getGlobalExportByName('fgets'), 'pointer', ['pointer', 'int', 'pointer']);
    var fclose2 = new NativeFunction(Module.getGlobalExportByName('fclose'), 'int', ['pointer']);
    var threads = Process.enumerateThreads();
    result.nThreads = threads.length;
    for (var t = 0; t < threads.length; t++) {
        var fp2 = fopen2(Memory.allocUtf8String('/proc/self/task/' + threads[t].id + '/comm'), Memory.allocUtf8String('r'));
        if (!fp2.isNull()) {
            var b2 = Memory.alloc(64);
            if (!fgets2(b2, 63, fp2).isNull()) {
                result.comms.push(b2.readUtf8String().trim());
            }
            fclose2(fp2);
        }
    }
} catch (e) { result.comms.push('ERR:' + e); }

// 3. 全可读内存十六进制模式扫描 —— 顶层只排任务, 避免阻塞 script.load()
send({type: 'loaded'});
setTimeout(function () {
    var ranges = [];
    try { ranges = ranges.concat(Process.enumerateRanges('r--')); } catch (e) {}
    try { ranges = ranges.concat(Process.enumerateRanges('rw-')); } catch (e) {}
    try { ranges = ranges.concat(Process.enumerateRanges('r-x')); } catch (e) {}
    for (var pi = 0; pi < HEX.length; pi++) {
        var entry = HEX[pi];
        var count = 0;
        var samples = [];
        for (var ri = 0; ri < ranges.length; ri++) {
            var r = ranges[ri];
            if (r.size < 4096 || r.size > 128 * 1024 * 1024) continue;
            try {
                var ms = Memory.scanSync(r.base, r.size, entry.hex);
                result.scannedRanges++;
                result.scannedBytes += r.size;
                count += ms.length;
                for (var mi = 0; mi < ms.length && samples.length < 2; mi++) samples.push(ms[mi].address.toString());
            } catch (eScan) {}
        }
        if (count) result.memHits[entry.kw] = {n: count, sample: samples};
        send({type: 'progress', kw: entry.kw, n: count});
    }
    send({type: 'deepcheck', result: result});
}, 0);
""" % (
    str([{ "kw": k, "hex": v} for k, v in PATTERNS.items()]),
    KWS_JS,
))
got = {}
script.on("message", lambda m, data: got.update(m))
script.load()
print("script loaded, 扫描中(逐关键词回报)…")
deadline = time.time() + 600
while "payload" not in got or got["payload"].get("type") != "deepcheck":
    if time.time() > deadline:
        print("超时: 600s 内未完成")
        sys.exit(1)
    time.sleep(2)

res = got.get("payload", {}).get("result", {})
if not res:
    print("异常: 未收到结果", got)
    sys.exit(1)

print("\n=== 0. 诊断 ===")
print("  maps 总行数: %d; 线程数: %d; 扫描区域: %d; 扫描字节: %.1f MB" % (
    res["mapsTotal"], res["nThreads"], res["scannedRanges"], res["scannedBytes"] / 1048576.0))

print("\n=== 1. /proc/self/maps 行关键词命中 ===")
if not res["mapsLines"]:
    print("  (全部关键词 0 命中)")
for line in res["mapsLines"]:
    print("  " + line)

print("\n=== 2. /proc/self/task/*/comm 线程名 ===")
comms = res["comms"]
bad = sorted(set(c for c in comms if any(k in c.lower() for k in ("frida", "gum", "gmain", "gdbus"))))
print("  线程 %d 个; frida/gum/gmain/gdbus 系残留: %s" % (res["nThreads"], bad if bad else "无"))

print("\n=== 3. 全内存串扫描 (目标自扫描视角, r--/rw-/r-x) ===")
mh = res["memHits"]
if not mh:
    print("  (全部关键词 0 命中)")
for pat in ["frida", "Frida", "FRIDA", "gum-js-loop", "QuickJS", "gmain", "gdbus", "frida:rpc", "frida_agent_main", "Gum", "gum_"]:
    if pat in mh:
        info = mh[pat]
        print("  %-18s x%-5d  例: %s" % (pat, info["n"], info["sample"][0] if info["sample"] else ""))

session.detach()
print("\nDEEPCHECK-DONE")
