# ARK-Storage

> **English (brief)** — ARK-Storage is a ~2.9 MB single-file, 100% offline, zero-npm Windows storage analyzer and safe-cleanup desktop tool built in Rust + Win32. It attributes disk usage to cross-drive assets, renders a squarified treemap, and provides reversible same-volume quarantine cleanup, fast single-drive/partial rescan, capacity-trend diff, native NVMe SMART health probes, four-dimension deep uninstall, and WSL/Docker/VHDX guidance.

**ARK-Storage** 是一个完全离线、默认只读的 Windows 存储分析与安全清理桌面工具：交付物是单个约 2.9 MB 的 `ark-storage.exe`，纯 Rust + Win32 实现，内嵌前端资源，零 npm / Node.js / WebView2 运行时依赖。

## 界面预览

以下截图由 v0.2.0 Release 版实机渲染，加载的是完全匿名的合成演示报告（用户 `Demo`）：

![分类仪表盘](assets/preview-dashboard.png)

![树状面积图](assets/preview-treemap.png)

![清理工作台与 VHDX 引导](assets/preview-workbench.png)

## 核心功能

- **跨盘资产归属**：按内置规则、只读注册表识别与用户自定义规则，把分散在多个盘符的路径归属到同一软件或资产（system / game / software / project / ai_model / user_files / recycle_bin / ark / unknown）。
- **Squarified Treemap**：资产分类视图与实时目录视图双层钻取，Canvas 高清绘制，悬停查看路径、实际占盘与占比，并同步明细表。
- **安全清理与同卷原子隔离区**：低风险 / 需复核分级；清理只把目标同卷移动到 `ARK-Storage-Quarantine`，可一键还原并写入审计日志；永久释放空间需额外显式确认。
- **单盘 / 局部快速重扫**：只重扫单个磁盘或某个子目录，把新子树拼接回现有目录树，无需全盘重扫。
- **容量趋势 Diff**：自动 / 手动快照（滚动保留 180 份），对比两份快照定位体积暴涨的资产或目录，并核对清理成果。
- **原生 NVMe SMART 健康探针**：通过 `IOCTL_STORAGE_QUERY_PROPERTY` 读取 NVMe 健康日志（Log Page 0x02），提供三级预警、写入量参考线与每日采样计划任务。
- **四维深度卸载**：已安装软件列表与非阻塞官方卸载向导；围绕磁盘残留、注册表、开机自启、第三方计划任务四个维度只读扫描残留，并只读展示 Windows 服务。
- **WSL / Docker / VHDX 引导**：识别 WSL 发行版、Docker 虚拟磁盘与独立 `.vhdx`，仅给出对应管理工具的只读引导，不直接删除。

## 安全架构要点

- **默认只读**：扫描、分析、报告与残留探测全程只读；任何清理、隔离区还原/清除或卸载残留删除，都必须由用户在界面中显式确认。
- **仅本机回环**：本地 HTTP 服务只监听 `127.0.0.1` 随机端口；每次启动生成 256 位随机会话令牌（64 位十六进制），所有 `/api/*` 请求同时校验 `Host` 与 `X-ARK-Token`。
- **一次性审批令牌 + TOCTOU 复核**：清理计划 10 分钟有效、仅可消费一次；执行前以常量时间校验 `approval_token`，重新执行安全铁闸并复核文件身份（卷序列号 + 文件 ID），身份变化即跳过并如实记录。
- **重解析点全树铁闸**：执行前拒绝任何包含 junction / symlink 等重解析点的路径链或目录树，绝不跟随重解析点递归删除。
- **Fail-Closed 备份**：删除注册表键、开机自启值或计划任务前，必须先导出并校验非空 `.reg` / XML 备份；备份失败即中止该项删除。
- **动态自保护**：保护根在运行时动态解析（当前 exe 目录、含 `engine\Cargo.toml` 的工作区根、`%LOCALAPPDATA%\ARK-Storage`、`C:\Windows`、任意盘 `ARK-Storage-Quarantine`），源码中不写死个人路径。

## 快速开始

### 方式一：下载便携版（Releases）

1. 从 Releases 下载并解压便携 ZIP（`ark-storage.exe` 与启动脚本放在同一目录）。
2. 双击 `ARK-Storage桌面端(无黑框).vbs`：无控制台窗口，自动以 Microsoft Edge 应用模式打开桌面界面。
   - 也可以双击 `启动ARK-Storage桌面端.bat`：保留控制台窗口，便于查看启动与错误信息。
3. 两个启动脚本都会按以下顺序查找可执行文件：
   1. 脚本同目录的 `ark-storage.exe`（便携版 ZIP）；
   2. `engine\target\x86_64-pc-windows-msvc\release\ark-storage.exe`（仓库 Release 构建）；
   3. `engine\target\release\ark-storage.exe`（标准 `cargo build --release` 输出）。

### 方式二：从源码构建

环境要求：Windows 10/11 x64、Rust（MSVC 工具链，目标 `x86_64-pc-windows-msvc`）、Microsoft Edge（仅用于应用模式窗口）。无需 Node.js / npm。

```powershell
cd engine
cargo build --release
```

产物位于 `engine\target\release\ark-storage.exe`，随后双击仓库根目录的 `ARK-Storage桌面端(无黑框).vbs` 即可启动。

也可以直接使用 CLI：

```text
ark-storage.exe --help
ark-storage.exe analyze C:\ D:\ --out report.json
ark-storage.exe ui
```

## 说明与限制

- 需要管理员权限的操作（部分注册表键、计划任务、NVMe 健康日志读取等）只在你明确触发时按需申请 UAC，程序不常驻管理员权限。
- 当前版本 `0.2.0`；许可证见 [LICENSE](LICENSE)；第三方依赖与致谢见 [NOTICE.md](NOTICE.md)。

## 路线图

- NTFS MFT 快速扫描（在只读与安全边界内缩短全盘扫描时间）。
- 按需 UAC 深度卸载（按需提权完成受保护残留清理）。
- 可移动 exFAT / FAT32 介质验证。