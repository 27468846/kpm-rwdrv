# Changelog

本项目遵循 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/) 与 [语义化版本](https://semver.org/lang/zh-CN/)。

## [Unreleased]

### Planned
- 核对 5.10 / 5.15 `mm_struct` / `task_struct` 偏移后，补齐 V2P 页表走查、VMA 区域枚举、按名遍历。
- 本体链表摘除（含 UAF 防护）、内核扫描与指针链解析。
- Root 用户态客户端与扫描 / 编辑界面。

## [2.0.0] - 2026-12-12

### Added
- **HWBP 硬件断点观察子系统**：注册 / 卸载 / 使能 / 失能 / 查询 / 改参 / 跳过原值 / 新线程自动覆盖；entry→LR 状态机监听返回，抓入参、返回值与指针内存 dump。
- **maps 行隐藏**：hook `show_map_vma`，按地址区间 / 名称抹除匹配 VMA 行。
- **ptrace 调试寄存器伪装**：拦截 `GETREGSET/SETREGSET`，对 ARM HW 断点 / 观察点读写维护内核内假账本，不碰真实调试寄存器。
- **本体隐藏规则表**：进程 / 线程隐藏规则接口预留（链表摘除待偏移核对，当前降级）。
- 通道分派扩展 HWBP 段（0x60–0x67）与隐藏段（0x70–0x75）命令号。

### Changed
- 版本号升级至 2.0.0；probe 特性位标记 RW / Batch / HWBP / Hide。
- 隐藏子系统聚合 `rwdrv_hide_init / cleanup`，统一初始化与卸载。

### Deferred
- V2P 批量、区域枚举、按名取 PID、进程 / 线程本体链表摘除：依赖结构体内部偏移，双 GKI 真机核对前返回 `-EOPNOTSUPP`。

## [1.0.0] - 2026-12-12

### Added
- 跨进程单地址读 / 写（`access_process_vm`）。
- 批量读 / 写：批量条目 + 连续数据区。
- 通信通道：hook `__NR_getresuid`(148)，magic 命令分派。
- Root-only 权限校验（仅 `uid 0`）。
- CI 交叉编译并发布 `.kpm` 与 `SHA256SUMS`。

[Unreleased]: https://github.com/27468846/kpm-rwdrv/compare/v2.0.0...HEAD
[2.0.0]: https://github.com/27468846/kpm-rwdrv/releases/tag/v2.0.0
[1.0.0]: https://github.com/27468846/kpm-rwdrv/releases/tag/v1.0.0
