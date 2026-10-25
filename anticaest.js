// ============================================================
// Frida Script - Type-Aware Fake Return (Safe Modification)
// Usage: frida -U -f com.pubg.krmobile -l script.js --no-pause
// ============================================================

setImmediate(function () {

    var TARGET_MODULES = ["libanogs.so", "libanort.so"];
    var hookedSet = new Set();
    var scannedModules = new Set();

    var INT_FAKE = {
        "AnoSDKInit":                   0,
        "AnoSDKInitEx":                 0,
        "AnoSDKSetUserInfo":            0,
        "AnoSDKSetUserInfoWithLicense": 0,
        "AnoSDKOnPause":                0,
        "AnoSDKOnResume":               0,
        "AnoSDKFree":                   0,
        "AnoSDKRegistInfoListener":     0,
        "AnoSDKOnRecvData":             0,
        "AnoSDKOnRecvSignature":        0,
        "AnoSDKIoctl":                  0,
        "AnoSDKIoctlOld":               0,
        "AnoSDKDelReportData":          0,
        "AnoSDKDelReportData3":         0,
        "AnoSDKDelReportData4":         0,
        "AnoSDKForExport":              0,

        "ELF_HOOK_STUB_stub0":  0,
        "ELF_HOOK_STUB_stub1":  0,
        "ELF_HOOK_STUB_stub2":  0,
        "ELF_HOOK_STUB_stub3":  0,
        "ELF_HOOK_STUB_stub4":  0,
        "ELF_HOOK_STUB_stub5":  0,
        "ELF_HOOK_STUB_stub6":  0,
        "ELF_HOOK_STUB_stub7":  0,
        "ELF_HOOK_STUB_stub8":  0,
        "ELF_HOOK_STUB_stub9":  0,
        "ELF_HOOK_STUB_stub10": 0,
        "ELF_HOOK_STUB_stub11": 0,

        "ELF_HOOK_BRIDGE_stub0":  0,
        "ELF_HOOK_BRIDGE_stub1":  0,
        "ELF_HOOK_BRIDGE_stub2":  0,
        "ELF_HOOK_BRIDGE_stub3":  0,
        "ELF_HOOK_BRIDGE_stub4":  0,
        "ELF_HOOK_BRIDGE_stub5":  0,
        "ELF_HOOK_BRIDGE_stub6":  0,
        "ELF_HOOK_BRIDGE_stub7":  0,
        "ELF_HOOK_BRIDGE_stub8":  0,
        "ELF_HOOK_BRIDGE_stub9":  0,
        "ELF_HOOK_BRIDGE_stub10": 0,
        "ELF_HOOK_BRIDGE_stub11": 0,

        "xx0": 0, "xx1": 0, "xx2": 0, "xx3": 0,
        "xx4": 0, "xx5": 0, "xx6": 0, "xx7": 0,
        "xx8": 0, "xx9": 0, "xxa": 0, "xxb": 0,
        "xxc": 0, "xxd": 0, "xxe": 0, "xxf": 0,

        "unwind_xx_info_query": 0,
        "unwind_xx_ioctl":      0,
    };

    var PTR_FAKE = {
        "AnoSDKGetReportData":  4,
        "AnoSDKGetReportData2": 4,
        "AnoSDKGetReportData3": 4,
        "AnoSDKGetReportData4": 4,
    };

    var ptrCache = {};

    function getFakePtr(name) {
        if (!ptrCache[name]) {
            var size = PTR_FAKE[name];
            var p = Memory.alloc(size);
            p.writeByteArray(new Array(size).fill(0));
            ptrCache[name] = p;
        }
        return ptrCache[name];
    }

    function safeReadStr(ptr) {
        try {
            var s = ptr.readCString();
            if (!s || s.length === 0 || s.length > 200) return null;
            var ok = 0;
            for (var i = 0; i < s.length; i++) {
                var c = s.charCodeAt(i);
                if (c >= 32 && c < 127) ok++;
            }
            return (ok / s.length > 0.8) ? s : null;
        } catch (e) { return null; }
    }

    function isTarget(name) {
        return TARGET_MODULES.indexOf(name) !== -1;
    }

    function enumerateAndHook(moduleName) {
        if (!isTarget(moduleName)) return;
        if (scannedModules.has(moduleName)) return;
        scannedModules.add(moduleName);

        var mod;
        try { mod = Process.findModuleByName(moduleName); } catch (e) { return; }
        if (!mod) { scannedModules.delete(moduleName); return; }

        var syms;
        try { syms = mod.enumerateSymbols(); } catch (e) { return; }
        if (!syms || syms.length === 0) return;

        var count = 0;
        console.log("\n╔══════════════════════════════════════════════════╗");
        console.log("║ MODULE: " + moduleName + "  (" + syms.length + " symbols)");
        console.log("╚══════════════════════════════════════════════════╝");

        syms.forEach(function (sym) {
            if (sym.type !== "function") return;
            if (!sym.address || sym.address.isNull()) return;

            var isInt = sym.name in INT_FAKE;
            var isPtr = sym.name in PTR_FAKE;
            if (!isInt && !isPtr) return;

            var key = moduleName + "!" + sym.name + "@" + sym.address;
            if (hookedSet.has(key)) return;
            hookedSet.add(key);
            count++;

            try {
                console.log("  [✓] " + sym.name + "  (" + (isPtr ? "ptr" : "int") + ")  @ " + sym.address);

                Interceptor.attach(sym.address, {
                    onEnter: function (args) {
                        var parts = [];
                        for (var i = 0; i < 6; i++) {
                            var a = args[i];
                            if (!a || a.isNull()) { parts.push("null"); continue; }
                            var n = safeReadStr(a);
                            parts.push(n ? JSON.stringify(n) : a.toString());
                        }
                        console.log("  → " + sym.name + "(" + parts.join(", ") + ")");
                    },
                    onLeave: function (retval) {
                        if (isPtr) {
                            var p = getFakePtr(sym.name);
                            retval.replace(p);
                            console.log("  ← " + sym.name + " = fake_ptr(" + PTR_FAKE[sym.name] + "B)");
                        } else {
                            retval.replace(ptr(INT_FAKE[sym.name]));
                            console.log("  ← " + sym.name + " = " + INT_FAKE[sym.name]);
                        }
                    }
                });
            } catch (e) {}
        });

        console.log("[*] Hooked " + count + " functions in " + moduleName + "\n");
    }

    function scanLoaded() {
        TARGET_MODULES.forEach(function (n) {
            try {
                if (Process.findModuleByName(n)) enumerateAndHook(n);
            } catch (e) {}
        });
    }
    scanLoaded();

    var dlopenSyms = ["dlopen", "android_dlopen_ext", "__loader_dlopen", "fdo_dlopen"];

    function onDlopenCall(pathPtr) {
        if (!pathPtr || pathPtr.isNull()) return;
        try {
            var path = pathPtr.readCString();
            if (!path) return;
            if (!/\.so($|\?)/.test(path)) return;

            var shortName = path.split("/").pop();
            if (!isTarget(shortName)) return;

            setTimeout(function () {
                try {
                    if (Process.findModuleByName(shortName)) enumerateAndHook(shortName);
                } catch (e) {}
            }, 5);
        } catch (e) {}
    }

    dlopenSyms.forEach(function (symName) {
        try {
            var addr = Module.findExportByName(null, symName);
            if (!addr) return;
            Interceptor.attach(addr, {
                onEnter: function (args) { onDlopenCall(args[0]); }
            });
        } catch (e) {}
    });

    var pollCount = 0;
    var poll = setInterval(function () {
        scanLoaded();
        if (++pollCount > 120 || scannedModules.size === TARGET_MODULES.length) {
            clearInterval(poll);
        }
    }, 500);

    console.log("\n[*] Script loaded.\n");
});