// Java 桥增量探针 v2: 逐步打标隔离 SIGSEGV 崩溃调用点
// 判据: java_probe_out.txt 的最后一行 = 最后成功的步; 其后一步即崩溃点
var OUT = '/data/data/com.viber.voip/files/vcomp_hooks/java_probe_out.txt';
function mark(s) {
  try {
    var f = new File(OUT, 'a');
    f.write(s + '\n');
    f.close();
  } catch (e) { try { console.log('MK-ERR ' + e); } catch (e2) {} }
}
try { new File(OUT, 'w').close(); } catch (e) {} // 清空
mark('1: alive Script=' + (typeof Script) + ' Java=' + (typeof Java));
try { mark('2: keys=' + Object.keys(Java).slice(0, 10).join(',')); } catch (e) { mark('2-ERR: ' + e); }
try { mark('3: available=' + Java.available); } catch (e) { mark('3-ERR: ' + e); }
try {
  Java.perform(function () {
    mark('4: perform entered');
    var V = Java.use('android.os.Build$VERSION');
    mark('5: RELEASE=' + V.RELEASE.value + ' SDK=' + V.SDK_INT.value);
  });
  mark('6: perform scheduled');
} catch (e) { mark('4-6-ERR: ' + e); }
