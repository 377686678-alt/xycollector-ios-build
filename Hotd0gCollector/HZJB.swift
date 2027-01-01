// HZJB — 越狱环境（Dopamine / libjailbreak）Root 通道
// 用于非 Terminus（27.0–27.2.1）窗口的已越狱设备，例如装了 Dopamine 3.0.13 的 iOS 18.6。
// 依赖：设备已越狱且本进程有 tweak 注入（dyldhook 使 libjailbreak 可加载）。
// 接口来自 opa334/Dopamine 的 jbclient_xpc.h：
//   int jbclient_dopamine_get_root(void);
//   int jbclient_root_set_mac_label(uint64_t slot, uint64_t label, uint64_t *orgLabel);
//   bool jbclient_dopamine_is_jailbroken(char **version);
import Foundation
import Darwin

enum HZJB {
    typealias GetRootFn = @convention(c) () -> Int32
    typealias SetMacLabelFn = @convention(c) (UInt64, UInt64, UnsafeMutablePointer<UInt64>?) -> Int32
    typealias IsJailbrokenFn = @convention(c) (UnsafeMutablePointer<UnsafeMutablePointer<CChar>?>?) -> Bool

    static func jbRootPath() -> String {
        if let e = ProcessInfo.processInfo.environment["JB_ROOT_PATH"], !e.isEmpty { return e }
        return "/var/jb"
    }

    static func isJailbroken() -> Bool {
        let fm = FileManager.default
        for r in [jbRootPath(), "/var/jb"] {
            if fm.fileExists(atPath: r + "/usr/lib/libjailbreak.dylib") { return true }
        }
        return false
    }

    /// 拿 root + 逃沙盒（保留 root 状态，供后续 HZPersist 使用）。
    static func attemptRoot(log: (String) -> Void) -> Bool {
        let libPath = jbRootPath() + "/usr/lib/libjailbreak.dylib"
        guard let h = dlopen(libPath, RTLD_NOW) else {
            let e = dlerror().map { String(cString: $0) } ?? "?"
            log("HZJB: dlopen \(libPath) 失败: \(e)")
            return false
        }
        log("HZJB: libjailbreak loaded (\(libPath))")

        if let s = dlsym(h, "jbclient_dopamine_is_jailbroken") {
            let f = unsafeBitCast(s, to: IsJailbrokenFn.self)
            log("HZJB: jbclient_dopamine_is_jailbroken=\(f(nil))")
        }

        guard let sym = dlsym(h, "jbclient_dopamine_get_root") else {
            log("HZJB: jbclient_dopamine_get_root 符号未找到")
            return false
        }
        let getRoot = unsafeBitCast(sym, to: GetRootFn.self)
        let rc = getRoot()
        log("HZJB: jbclient_dopamine_get_root rc=\(rc) uid=\(getuid()) euid=\(geteuid())")
        guard rc == 0 else { return false }

        // 逃沙盒：与 Dopamine 的 runUnsandboxed 相同，slot=1 label=-1 换 mac label
        if let m = dlsym(h, "jbclient_root_set_mac_label") {
            let f = unsafeBitCast(m, to: SetMacLabelFn.self)
            var backup: UInt64 = 0
            let r2 = f(1, UInt64.max, &backup)
            log("HZJB: set_mac_label(1,-1) rc=\(r2) backup=\(backup)")
        } else {
            log("HZJB: jbclient_root_set_mac_label 符号未找到")
        }
        return true
    }
}
