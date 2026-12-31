// HZRoot — Root 模块（Terminus ANE kernel R/W 集成）
// 引擎：Revealer-team/Terminus (GPL-3.0, Dopamine exception)
// Bug：ANE HWX parser 的 plane id 越界 → 内核读/写；仅 iOS 27.0–27.2.1 的 exact build。
// 本模块做：机型+build 门禁 → krw_init（ANE 内核读写）→ 报告 kernelBase/kernelSlide。
// 未在未支持的 build 上调用内核代码（Terminus 自身也会 fail-closed，不会 panic）。
import Foundation
import UIKit

enum HZRoot {

    /// Terminus README 的精确受支持表：build -> hw.machine 列表。
    static let terminusBuildTable: [String: [String]] = [
        "24A437": ["iPhone13,1", "iPhone14,3", "iPhone16,2", "iPhone17,1"],
        "24A446": [
            "iPad14,5", "iPhone12,8",
            "iPhone13,1", "iPhone13,3", "iPhone13,4",
            "iPhone14,2", "iPhone14,3", "iPhone14,7",
            "iPhone15,2", "iPhone15,4",
            "iPhone16,1", "iPhone16,2",
            "iPhone17,1", "iPhone17,3", "iPhone17,5",
            "iPhone18,1", "iPhone18,2", "iPhone18,4",
            "iPhone19,2", "iPhone19,3"
        ],
        "24A94232": ["iPhone19,4"],
        "24A94425": ["iPhone19,4"],
        "24B119": ["iPhone12,1", "iPhone14,4", "iPhone15,2", "iPhone18,3"],
        "24B156": [
            "iPad16,1", "iPad17,1",
            "iPhone12,1", "iPhone12,3", "iPhone12,5", "iPhone12,8",
            "iPhone14,5", "iPhone15,2", "iPhone15,3", "iPhone16,1",
            "iPhone18,1", "iPhone18,2", "iPhone18,3", "iPhone18,4"
        ],
        "24B91034": ["iPhone19,4"]
    ]

    static func hardware() -> String {
        var u = utsname()
        uname(&u)
        let m = withUnsafePointer(to: &u.machine) { ptr -> String in
            ptr.withMemoryRebound(to: CChar.self, capacity: Int(_SYS_NAMELEN)) { String(cString: $0) }
        }
        return m
    }

    static func osBuild() -> String {
        var buf = [CChar](repeating: 0, count: 64)
        var len = buf.count
        if sysctlbyname("kern.osversion", &buf, &len, nil, 0) == 0 {
            return String(cString: buf)
        }
        return ""
    }

    static func versionInWindow() -> Bool {
        let v = UIDevice.current.systemVersion
        return v.compare("27.0", options: .numeric) != .orderedAscending &&
               v.compare("27.2.1", options: .numeric) != .orderedDescending
    }

    static func isSupported(hw: String, build: String) -> Bool {
        return (terminusBuildTable[build] ?? []).contains(hw)
    }

    /// 尝试用 Terminus 拿到内核读写。返回可上报的报告文本。
    static func attempt(log: (String) -> Void) -> String {
        var out: [String] = []
        func emit(_ s: String) { out.append(s); log(s) }

        let hw = hardware()
        let b = osBuild()
        let v = UIDevice.current.systemVersion
        emit("Root probe: device=\(hw) build=\(b) iOS=\(v) uid=\(getuid())")

        guard versionInWindow() else {
            emit("Root: 跳过 — Terminus 仅覆盖 iOS 27.0–27.2.1，当前 \(v)")
            return out.joined(separator: "\n")
        }
        guard isSupported(hw: hw, build: b) else {
            emit("Root: 跳过 — \(hw) / \(b) 不在 Terminus 精确支持表")
            return out.joined(separator: "\n")
        }

        emit("Root: 命中 Terminus 支持表，调用 krw_init …")
        let rc = krw_init { line in
            emit("Terminus: \(line)")
        }
        guard rc == KRWStatusOK.rawValue else {
            emit("Root: krw_init 失败 rc=\(rc) err=\(krw_last_error())")
            return out.joined(separator: "\n")
        }

        let info = krw_info()
        emit(String(format: "Root: krw_init OK kernelBase=0x%016llx kernelSlide=0x%016llx uid=%d",
                    info.kernelBase, info.kernelSlide, getuid()))

        // 用内核基址读一个 qword，验证 primitive 真实可用
        var probe: UInt64 = 0
        let rd = krw_kreadbuf(info.kernelBase, &probe, 8)
        if rd == KRWStatusOK.rawValue {
            emit(String(format: "Root: krw_kreadbuf(base) -> 0x%016llx", probe))
        } else {
            emit("Root: krw_kreadbuf(base) 失败 rc=\(rd)")
        }

        emit("Root: 内核读写已就绪（uid 仍是 \(getuid())；uid=0 的 cred patch 未在本版执行）")
        return out.joined(separator: "\n")
    }
}
