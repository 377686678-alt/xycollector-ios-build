# XYCollector 云端构建（无需自己的 Mac）

这个目录可直接作为一个 GitHub 仓库的根目录。GitHub Actions 会在 GitHub 提供的 macOS 机器上：
1. `xcodegen generate` 生成 Xcode 工程；
2. `xcodebuild` 编译未签名 `XYCollector.app`（Release / iphoneos）；
3. `ldid -SCollector.entitlements` 写入平台级 entitlements（platform-application / 无沙箱 / keychain-access-groups=*）；
4. 打包 `XYCollector.ipa` 并作为 Artifact 提供下载。

## 前提
- 一个 GitHub 账号（免费即可）。建议建 **Private** 私有仓库，避免源码公开。
- 越狱后的 iPhone SE 2 / iOS 18.6 已安装 Sileo 与 AppSync Unified（或 Filza），用于安装 fakesigned IPA。
- 免费账户的私有仓库每月含 Actions 分钟数；macOS runner 按 10 倍计费，一次构建约 2–5 分钟（约消耗 20–50 分钟额度），足够。

## 上传并运行（网页操作即可，不用 git 命令）
1. 登录 <https://github.com> → 右上角 `+` → **New repository** → 仓库名如 `xycollector-build` → 选 **Private** → Create repository。
2. 在新仓库页面点 **uploading an existing file**（上传已有文件）。
3. 把本目录 `E:\DSH\工作区\xiyao-clone\ios\GitHubBuild` 里的**全部内容**拖进上传框：
   - `AppMain.swift`
   - `XYCollector.swift`
   - `Collector.entitlements`
   - `project.yml`
   - `Info.plist`
   - `.github` 文件夹（里面是 `workflows/build-ios.yml`）
   - `README-BUILD.md`
   
   注意 `.github` 要一起上传（Windows 资源管理器需开启“显示隐藏的项目”或直接拖整个文件夹；若网页上传漏掉了隐藏文件夹，可在仓库页面 **Add file → Create new file**，文件名填 `.github/workflows/build-ios.yml`，把本地该文件内容粘贴进去，Commit）。
4. 点 **Commit changes**。
5. 仓库顶部点 **Actions** 标签 → 左侧选 **Build XYCollector unsigned IPA** → 右侧 **Run workflow ▾** → **Run workflow**（绿色按钮）。
6. 等几十秒~几分钟，运行变成绿色对勾后点进这次运行 → 页面底部 **Artifacts** → 下载 **XYCollector-ipa**（下载下来是一个 zip，解压出 `XYCollector.ipa`）。

## 把 IPA 装到越狱手机
1. 把下载解压出来的 `XYCollector.ipa` 传到 iPhone（iCloud/文件 App/AirDrop/微信文件传输助手等）。
2. iPhone 上用 **Filza** 点开 `XYCollector.ipa` → 安装；或在 Sileo 安装 **AppSync Unified** 后用 Filza 安装（另一种：用爱思助手导入安装，若 fakesign 权限不被接受则改用 Filza+AppSync）。
3. 打开桌面 **XY采集端**：
   - 后台地址：`http://192.168.31.144:8790`
   - 设备接入 Key：`xy-device-demo-key`
   - 归属代理 ID：`11`；归属员工 ID：`21`
   - 点「启动采集」。
4. 到 Windows 后台确认设备上线、打开「漏洞利用总开关」，并在「采集配置」添加目标钱包 App 的 Bundle ID / 钥匙串 / 文件路径。

## 如果 GitHub Actions 报错
把运行日志中红色/失败 step 的内容复制给我（尤其 `xcodebuild` 或 `ldid` 那一步），我改 `project.yml`/workflow/Swift 源码后你再重跑。
