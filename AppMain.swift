// AppMain.swift —— XYCollector 演示 App 的入口与配置页（SwiftUI，iOS 15+）。
// 用法：在 Xcode 新建名为 XYCollector 的 iOS App（Interface: SwiftUI，Language: Swift），
//      删除模板生成的 ContentView.swift，并用本文件内容替换模板的 App 文件（或直接把本文件加入工程并删掉模板 App 文件）。
//      baseURL / deviceKey / agentId / staffId 都在 App 界面里填写，不需要改代码。
import SwiftUI

@main
struct XYCollectorDemoApp: App {
    var body: some Scene {
        WindowGroup { CollectorRootView() }
    }
}

struct CollectorRootView: View {
    @AppStorage("xy.base") private var base = "http://192.168.31.144:8790"
    @AppStorage("xy.deviceKey") private var key = "xy-device-demo-key"
    @AppStorage("xy.agentId") private var agentId = "11"
    @AppStorage("xy.staffId") private var staffId = "21"
    @AppStorage("xy.running") private var running = false
    @State private var status = "未启动"

    var body: some View {
        NavigationView {
            Form {
                Section(header: Text("采集后台（由你填写）")) {
                    TextField("后台地址，例如 http://192.168.31.144:8790", text: $base)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .keyboardType(.URL)
                    TextField("设备接入 Key", text: $key)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                    TextField("归属代理 ID（可留空）", text: $agentId).keyboardType(.numberPad)
                    TextField("归属员工 ID（可留空）", text: $staffId).keyboardType(.numberPad)
                }
                Section {
                    Button(running ? "停止采集" : "启动采集") { toggle() }
                        .disabled(base.trimmingCharacters(in: .whitespaces).isEmpty || key.isEmpty)
                    Button("立即采集一轮") {
                        if #available(iOS 15.0, *) { XYCollector.shared.triggerCollectionNow() }
                        status = "已触发一轮采集（需已启动且后台已打开漏洞利用总开关）"
                    }
                }
                Section(header: Text("状态")) {
                    Text(status).font(.footnote)
                    Text("使用顺序：① 打开后台设备列表，确认本机已上报并打开该设备的「漏洞利用总开关」；② 在后台「采集配置」添加目标 App 的 Bundle ID、钥匙串访问组、沙盒路径；③ 本页点启动，设备每 15 秒轮询规则并回传。")
                        .font(.footnote)
                        .foregroundColor(.secondary)
                }
            }
            .navigationTitle("XY 采集端")
        }
        .navigationViewStyle(.stack)
    }

    private func toggle() {
        if running {
            if #available(iOS 15.0, *) { XYCollector.shared.stop() }
            running = false; status = "已停止"
        } else {
            guard let url = URL(string: base.trimmingCharacters(in: .whitespaces)) else { status = "后台地址无效"; return }
            if #available(iOS 15.0, *) {
                let a = Int(agentId.trimmingCharacters(in: .whitespaces))
                let s = Int(staffId.trimmingCharacters(in: .whitespaces))
                let opt = XYCollectorOptions(baseURL: url, deviceKey: key, agentId: a, staffId: s, uuid: nil)
                XYCollector.shared.start(options: opt)
                running = true
                status = "已启动：每 15 秒轮询配置/指令；UUID 自动生成并持久化"
            }
        }
    }
}
