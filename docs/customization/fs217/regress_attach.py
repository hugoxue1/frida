#!/usr/bin/env python3
"""attach 路线淘宝回归（T2 转向版）: am start 起淘宝 → attach → c0_login_capture → SG 存活判定
用法: python regress_attach.py <端口> <输出日志> <窗口秒>"""
import frida
import subprocess
import sys
import time

PORT = sys.argv[1]
OUT = sys.argv[2]
DUR = int(sys.argv[3])
PKG = "com.taobao.taobao"
JS = "E:/ckb_workspace/FridaGjTaobao/scripts/c0_login_capture.js"

dev = frida.get_device_manager().add_remote_device("127.0.0.1:%s" % PORT)

# 1. am start 起淘宝（spawn 已被证实为设备级故障，走 attach 路线）
subprocess.run(["adb", "shell", "monkey", "-p", PKG, "1"], capture_output=True, timeout=60)
time.sleep(10)
procs = dev.enumerate_processes()
main = [p for p in procs if p.name == PKG]
if not main:
    print("FAIL: taobao 进程未起来")
    sys.exit(1)
print("[1] taobao 主进程 pid=%d (am start)" % main[0].pid)

# 2. attach + 装采集脚本
session = dev.attach(main[0].pid)
script = session.create_script(open(JS, encoding="utf-8").read())
out = open(OUT, "w", encoding="utf-8", errors="replace")
counts = {"send": 0, "err": 0}


def on_msg(m, data):
    if m.get("type") == "send":
        counts["send"] += 1
        out.write("[SEND] " + str(m.get("payload")) + "\n")
        out.flush()
    elif m.get("type") == "error":
        counts["err"] += 1
        out.write("[ERR] " + str(m.get("description"))[:200] + "\n")
        out.flush()


script.on("message", on_msg)
script.load()
print("[2] 脚本已装, 窗口 %ds 开始" % DUR)

# 3. 存活监控窗口
t0 = time.time()
died = None
while time.time() - t0 < DUR:
    time.sleep(5)
    alive = subprocess.run(["adb", "shell", "pidof", PKG],
                           capture_output=True, text=True).stdout.strip()
    if not alive:
        died = time.time() - t0
        print("[!] 进程在 %.0fs 死亡（SG 击杀特征）" % died)
        break
if died is None:
    print("[3] 进程全程存活 %.0fs（超过 SG 杀窗 20-45s 的 5 倍）" % DUR)

alive_final = subprocess.run(["adb", "shell", "pidof", PKG],
                             capture_output=True, text=True).stdout.strip()
out.close()
print("[4] 最终存活: %s | 采集: send=%d err=%d | 日志: %s" % (
    alive_final or "DEAD", counts["send"], counts["err"], OUT))
print("RESULT:", "PASS" if (died is None and counts["send"] > 0) else "FAIL")
