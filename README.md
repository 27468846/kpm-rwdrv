# kpm-rwdrv

[![License: GPL-2.0-or-later](https://img.shields.io/badge/License-GPL--2.0--or--later-blue.svg)](LICENSE)
[![Release v2.0.0](https://img.shields.io/badge/Release-v2.0.0-blue.svg)](https://github.com/27468846/kpm-rwdrv/releases/tag/v2.0.0)
[![Platform](https://img.shields.io/badge/Platform-AArch64%20ARMv8--a-success.svg)](#)
[![Build](https://github.com/27468846/kpm-rwdrv/actions/workflows/build.yml/badge.svg)](https://github.com/27468846/kpm-rwdrv/actions/workflows/build.yml)

> SPDX-License-Identifier: GPL-2.0-or-later
>
> KernelPatch 内核态跨进程虚拟内存读写 / 调试驱动（KPM）。面向自己持有设备的逆向、排障与安全研究，提供跨进程 VM I/O、硬件断点观察与痕迹隐藏，不附带反作弊绕过或校验伪造能力。

## 能力矩阵

| 能力 | 状态 | 说明 |
|---|---|---|
| 单地址读 / 写 | ✅ 可用 | `access_process_vm` 跨进程虚拟内存读写 |
| 批量读 / 写 | ✅ 可用 | 批量条目 + 连续数据区 |
| HWBP 硬件断点观察 | ✅ 可用 | 注册/卸载/使能/失能/查询/改参/跳过原值/新线程自动覆盖 |
| maps 行隐藏 | ✅ 可用 | hook `show_map_vma`，抹除匹配 VMA 行 |
| ptrace 调试寄存器伪装 | ✅ 可用 | 拦截 `GETREGSET/SETREGSET`，对 HW 断点/观察点返回空账本 |
| 按包名取 PID | 🚧 降级 | 协议预留，当前返回 `-EOPNOTSUPP` |
| V2P（虚拟→物理） | 🚧 降级 | 协议预留，当前返回 `-EOPNOTSUPP` |
| 映射区域枚举 | 🚧 降级 | 协议预留，当前返回 `-EOPNOTSUPP` |
| 进程 / 线程本体隐藏 | 🚧 降级 | 规则接口预留，链表摘除待双 GKI 偏移核对 |

> 降级项不是失败：访问 `task_struct` / `mm_struct` 内部布局需要版本相关偏移，在 5.10 / 5.15 真机核对并回归前，模块返回 `-EOPNOTSUPP`，不硬编码猜测偏移以免崩溃。

## 目录结构

```
kpm-rwdrv/
├── rwdrv.h            # UAPI 结构 / 命令号 / 接口声明
├── rwdrv_sym.c        # 内核符号解析 / g_ops 绑定
├── rwdrv_task.c       # task 定位 / root 判断 / 按名取 PID(降级)
├── rwdrv_mem.c        # 跨进程 VM 读写原语
├── rwdrv_proto.c      # 协议分派: probe / 单读 / 单写 / 批量 / 降级命令
├── hwbp.c             # HWBP 硬件断点观察子系统
├── hide_maps.c        # maps 行隐藏
├── hide_ptrace.c      # ptrace 调试寄存器伪装
├── hide_task.c        # 本体隐藏规则表(降级)
├── hide_core.c        # 隐藏子系统聚合 init / cleanup
├── chan_syscall.c     # getresuid(148) 通信通道
├── kpm_main.c         # KPM 入口 init / ctl0 / exit
├── Makefile
├── .github/workflows/build.yml
├── README.md
├── CHANGELOG.md
└── LICENSE
```

## 架构

```
┌─ Root 客户端（用户态）── 命令行 / JNI / AIDL，后续阶段
├─ 通信通道 ──────────── hook __NR_getresuid(148)，magic 命令分派
└─ KPM 内核层
   ├─ task 定位 · access_process_vm 读写 · 批量 I/O
   ├─ hwbp ─────────── perf breakpoint 注册 · 状态机监听返回 · 寄存器/内存 dump
   ├─ hide_maps ─────── seq_file 行抹除
   ├─ hide_ptrace ───── ptrace 假账本
   └─ hide_task ─────── 本体隐藏规则表（偏移待核）
```

- **读写原语**：`access_process_vm(task, addr, buf, len, gup_flags)`，由内核处理页表、缺页与锁，避免在模块内硬编码 `mm_struct` 偏移。
- **权限**：仅允许 `uid 0` 调用，非 root 请求直接拒绝。
- **内存**：复用 KP 自带分配器 `kp_malloc / kp_free`，不依赖 `kmalloc`/`vmalloc` 符号。
- **符号降级**：可选内核符号（perf breakpoint、`show_map_vma`、`wake_up_new_task`、`task_tgid_nr` 等）经 `kallsyms` 动态解析，缺失时对应子系统返回 `-EOPNOTSUPP`，不阻断模块加载。

## 通信协议

通道：`syscall(148, magic, ubuf, len)`（复用 `getresuid`，nr=148）。

| arg | 含义 |
|---|---|
| arg0 | magic 命令号 |
| arg1 | 用户态缓冲区指针 |
| arg2 | 缓冲区总长度 |

### 命令号

| magic | 命令 | 结构 / 方向 |
|---|---|---|
| `RWDRV_MAGIC` / `RWDRV_CMD_PROBE` | 版本探测 | 回包 `rwdrv_probe` |
| `RWDRV_CMD_READ` / `WRITE` | 单读 / 单写 | `rwdrv_req` + 数据缓冲 |
| `RWDRV_CMD_READ_BATCH` / `WRITE_BATCH` | 批量读写 | `batch_hdr` + `entries` + 数据区 |
| `RWDRV_CMD_GET_PID_BY_NAME` | 按名取 PID | `rwdrv_name_req`，回包 u32（降级） |
| `RWDRV_CMD_V2P_BATCH` | V2P 批量 | 降级 |
| `RWDRV_CMD_ENUM_REGIONS` | 区域枚举 | 降级 |
| `RWDRV_CMD_HWBP_HOOK` | 注册断点 | `rwdrv_hwbp_req` |
| `RWDRV_CMD_HWBP_UNHOOK` | 卸载断点 | `rwdrv_addr_req` |
| `RWDRV_CMD_HWBP_ENABLE` / `DISABLE` | 使能 / 失能 | `rwdrv_addr_req` |
| `RWDRV_CMD_HWBP_QUERY` | 查询命中 | `rwdrv_hwbp_query`（双向） |
| `RWDRV_CMD_HWBP_OVERRIDE` | 改参 / 跳过原值 | `rwdrv_hwbp_override` |
| `RWDRV_CMD_HWBP_AUTO` | 新线程自动覆盖 | `rwdrv_hwbp_auto` |
| `RWDRV_CMD_HWBP_SET_SKIP` | 跳过前 N 次命中 | `rwdrv_addr_req`（pid 槽放 skip_count） |
| `RWDRV_CMD_MAPS_ADD` / `REMOVE` | maps 隐藏增删 | `rwdrv_maps_req` / `rwdrv_addr_req` |
| `RWDRV_CMD_PTRACE_ENABLE` / `DISABLE` | ptrace 伪装开关 | `rwdrv_pid_req` |
| `RWDRV_CMD_HIDE_PID` / `UNHIDE_PID` | 本体隐藏 | `rwdrv_pid_req`（降级） |

结构布局、字段与上限详见 `rwdrv.h`，全部 8 字节对齐。

### 协议上限

| 项 | 上限 |
|---|---|
| 单请求长度 | 64 MiB |
| 批量条目数 | 65,536 |
| 批量数据总长 | 128 MiB |
| HWBP 每线程 | 6 执行断点 / 4 观察点（ARM64 硬件上限） |
| 隐藏规则 PID 数 | 32 |

## 加载

```sh
cp /sdcard/kpm-rwdrv.kpm /data/local/tmp/
chmod 644 /data/local/tmp/kpm-rwdrv.kpm

kpatch kpm load /data/local/tmp/kpm-rwdrv.kpm
kpatch kpm ctl kpm-rwdrv        # 回读能力与符号状态
kpatch kpm unload kpm-rwdrv
```

## 编译

### 本地

```sh
git clone https://github.com/bmax121/KernelPatch --depth 1
export TARGET_COMPILE=aarch64-linux-gnu-
export KP_DIR=../KernelPatch
make
```

产物：`kpm-rwdrv.kpm`（ELF64 ET_REL，AArch64，保持可重定位，不能打成裸二进制）。

### CI

仓库自带 `.github/workflows/build.yml`：推送 main 后自动拉取 KernelPatch 头文件、交叉编译、上传 `.kpm` 与 `SHA256SUMS`，并发布对应 Release。

## 兼容范围

- 架构：ARM64（armv8-a）
- 内核：5.10 / 5.15 GKI（xaga MT6895、骁龙 8Gen2 平台通用）
- 系统：Android 10+，需 KernelPatch 加载环境

## 边界与免责

- 仅 `uid 0` 可调用；读写目标进程不绕过其自身内存保护与服务端校验。
- 隐藏仅作用于可见层（maps 行、ptrace 读回的调试寄存器）；直接读内核链表 / 页表的检测仍可见。
- 本模块是通用调试基础设施，**不提供**反作弊对抗、签名绕过、TEE/Keymint 证明伪造或服务端校验绕过。
- 仅限用于你自己持有设备的逆向分析、排障与安全研究；不得用于未授权访问他人设备或流量。
- 降级项（V2P / 枚举 / 按名取 PID / 本体隐藏）调用返回 `-EOPNOTSUPP`，客户端不要在这些项上依赖行为。

## 路线图

- **Stage 2**：核对 5.10 / 5.15 的 `mm_struct` / `task_struct` 偏移后，补齐 V2P 页表走查、VMA 区域枚举、按名遍历。
- **Stage 3**：本体链表摘除（含 UAF 防护）、内核扫描与指针链解析；root 客户端与扫描/编辑界面。

## 版本记录

见 [CHANGELOG.md](CHANGELOG.md)。
