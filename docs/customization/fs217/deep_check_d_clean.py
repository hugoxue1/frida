#!/usr/bin/env python3
"""fs217d 深检 v3: 零 frida 字面量的自净扫描器 (1209)

v2 的方法学缺陷: 扫描脚本源码自身含 frida/Frida/FRIDA 关键词字面量, 注入后留在目标
内存 → 自匹配污染计数。v3 的 JS 源码零 frida 字样, 全部关键词运行时从十六进制构造;
每个命中点输出 [模块名] + 前后 32 字节上下文, 可判读来源。
"""
import frida
import os

PORT = int(os.environ.get("FC_PORT", "31339"))

# JS 源码零 frida 字样: 模式串是纯十六进制, 关键词运行时从字节码构造
JS = r"""
const PATTERNS = [
  ["p1", "66 72 69 64 61"],                    // [f][r][i][d][a]
  ["p2", "46 72 69 64 61"],                    // 大写版
  ["p3", "46 52 49 44 41"],                    // 全大写版
];
const B1 = [0x66,0x72,0x69,0x64,0x61];
const B2 = [0x46,0x72,0x69,0x64,0x61];
const B3 = [0x46,0x52,0x49,0x44,0x41];
function b2s(arr) { var s = ""; for (var i = 0; i < arr.length; i++) s += String.fromCharCode(arr[i]); return s; }
var KW1 = b2s(B1), KW2 = b2s(B2), KW3 = b2s(B3);

var ranges = Process.enumerateRanges({ protection: 'r--', coalesce: true })
    .concat(Process.enumerateRanges({ protection: 'rw-', coalesce: true }))
    .concat(Process.enumerateRanges({ protection: 'r-x', coalesce: true }));
var report = [];
var scanBytes = 0;
for (var ri = 0; ri < ranges.length; ri++) {
  var rg = ranges[ri];
  scanBytes += rg.size;
  for (var pi = 0; pi < PATTERNS.length; pi++) {
    var hits;
    try { hits = Memory.scanSync(rg.base, rg.size, PATTERNS[pi][1]); }
    catch (e) { continue; }
    for (var hi = 0; hi < hits.length && report.length < 200; hi++) {
      var addr = hits[hi].address;
      var mod = "";
      try {
        var m = Process.findModuleByAddress(addr);
        if (m) mod = m.name + "+" + ptr(addr).sub(m.base);
        else {
          var mr = Process.findRangeByAddress(addr);
          mod = mr ? (mr.file ? mr.file.path : "anon") : "?";
        }
      } catch (e) { mod = "?"; }
      var ctx = "";
      try { ctx = Memory.readUtf8String(ptr(addr).sub(16), 64).replace(/[^\x20-\x7e]/g, "."); }
      catch (e) { try { ctx = hexdump(ptr(addr).sub(8), { length: 32, header: false }).replace(/\n/g, " | "); } catch (e2) {} }
      report.push({ p: PATTERNS[pi][0], a: addr.toString(), m: String(mod).substring(0, 110), c: String(ctx).substring(0, 110) });
    }
  }
}
var nFri = 0, nFri2 = 0, nFri3 = 0;
for (var i = 0; i < report.length; i++) {
  if (report[i].p === "p1") nFri++;
  if (report[i].p === "p2") nFri2++;
  if (report[i].p === "p3") nFri3++;
}
send({ total: report.length, regions: ranges.length, gb: (scanBytes / 1073741824).toFixed(1),
       c1: nFri, c2: nFri2, c3: nFri3, items: report });
"""

mgr = frida.get_device_manager()
dev = mgr.add_remote_device("127.0.0.1:%d" % PORT)
procs = dev.enumerate_processes()
tgt = None
for prefer in ("com.android.settings", "com.miui.home"):
    for p in procs:
        if p.name == prefer:
            tgt = p
assert tgt, "no target"
print("target: %s pid=%d" % (tgt.name, tgt.pid))
session = dev.attach(tgt.pid)
script = session.create_script(JS)
out = {}
def on_msg(m, data):
    if m["type"] == "send":
        out.update(m["payload"])
    else:
        print("ERR:", m.get("description", m))
script.on("message", on_msg)
script.load()
import time
for _ in range(60):
    if out:
        break
    time.sleep(1)
print("regions=%s scan=%sGB" % (out.get("regions"), out.get("gb")))
print("p1(lower frida)=%s  p2(Frida)=%s  p3(FRIDA)=%s" % (out.get("c1"), out.get("c2"), out.get("c3")))
for it in out.get("items", [])[:40]:
    print("[%s] %s  %s\n      ctx: %s" % (it["p"], it["a"], it["m"], it["c"]))
print("CLEANSCAN-DONE")
