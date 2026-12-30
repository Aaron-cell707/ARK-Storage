# NOTICE

ARK-Storage 是独立的纯 Rust 实现：不包含、不链接、不分发任何上游项目的二进制或运行时代码。以下声明用于如实说明设计启发、测试参考与第三方依赖。

## 设计与概念启发

- **NcduWin**（MIT License，https://github.com/xiaodingfeng/ncdu-win-qt）：在磁盘占用可视化、只读遍历与目录聚合的产品形态上提供概念启发。上游 MIT 许可证原文保存在 `engine/LICENSE.upstream`。
  - 透明说明：`engine/src/inherited/` 下的 `mft.rs`、`index_model.rs`、`scan.rs` 为 NcduWin 对应源码的逐字节副本，仅通过 `#[cfg(test)]` 编译用于测试，未接入产品运行路径；其版权与许可声明以上游 MIT 许可证为准。
- **Bulk Crap Uninstaller（BCU）**（Apache License 2.0，https://github.com/Klocman/Bulk-Crap-Uninstaller）：在已安装软件枚举、卸载残留维度划分与安全清理交互上提供概念启发。本项目未复制、未链接、未集成 BCU 的任何代码或组件。

## Rust 直接依赖

下列 crate 通过 `engine/Cargo.toml` 与 `engine/Cargo.lock` 锁定版本，均由 crates.io 发布，采用标准的 MIT OR Apache-2.0 双许可证：

| Crate | 锁定版本 | 许可证 |
| --- | --- | --- |
| `log` | 0.4.35 | MIT OR Apache-2.0 |
| `serde` | 1.0.229 | MIT OR Apache-2.0 |
| `serde_json` | 1.0.154 | MIT OR Apache-2.0 |
| `windows-sys` | 0.59.0 | MIT OR Apache-2.0 |

传递依赖（`itoa`、`memchr`、`proc-macro2`、`quote`、`serde_core`、`serde_derive`、`syn`、`unicode-ident`、`windows-targets`、`windows_x86_64_msvc`、`zmij`）的版本由 `engine/Cargo.lock` 锁定。其中 `memchr` 为 Unlicense OR MIT，`zmij` 为 MIT，`unicode-ident` 为 (MIT OR Apache-2.0) AND Unicode-3.0，其余为 MIT OR Apache-2.0；各依赖的完整许可证文本以其发布包为准。

## 其他

- 本项目源码许可证见根目录 `LICENSE`（MIT License）。
- 本 NOTICE 不构成法律意见；对外分发前请按实际发布内容复核第三方许可证文本与归属声明。