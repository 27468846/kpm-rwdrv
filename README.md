# kpm-rwdrv

> KernelPatch 内核态跨进程虚拟内存读写调试驱动（KPM）。面向自己持有设备的逆向、排障与安全研究，提供内核态跨进程 VM I/O，不附带反检测或绕过校验能力。

## 能力矩阵

| 能力 | 状态 | 说明 |
|---|---|---|
| 单地址读 / 写 | ✅ 可用 | `access_process_vm` 跨进程虚拟内存读写 |
| 批量读 / 写 | ✅ 可用 | 批量条目 + 连续数据区 |
| V2P（虚拟→物理） | 🚧 第二阶段 | 协议预留，当前返回 `-EOPNOTSUPP` |
| 映射区域枚举 | 🚧 第二阶段 | 协议预留，当前返回 `-EOPNOTSUPP` |
| 内核扫描 / 指针链 | 📋 路线图 | 第三阶段 |

## 架构

```
┌─ Root 客户端（用户态）── 命令行 / JNI / AIDL，后续阶段
├─ 通信通道 ──────────── hook __NR_getresuid(148)，magic 命令分派
└─ KPM 内核层 ────────── task 定位 · access_process_vm 读写 · 批量 I/O
```

- **读写原语**：`access_process_vm(task, addr, buf, len, gup_flags)`，由内核处理页表、缺页与 `mmap_lock`，避免在模块内硬编码 `mm_struct` 偏移。
- **任务定位**：`find_task_by_vpid` 按 pid 解析 `task_struct`。
- **权限**：仅允许 `uid 0` 调用，非 root 请求直接拒绝。
- **内存**：复用 KP 自带分配器 `kp_malloc / kp_free`，不依赖 `kmalloc` 符号。

## 通信协议

通道：`syscall(148, magic, ubuf, len)`（复用 `getresuid`，nr=148）。

| arg | 含义 |
|---|---|
| arg0 | magic 命令号 |
| arg1 | 用户态缓冲区指针 |
| arg2 | 缓冲区总长度 |

### 命令号

| magic | 命令 | 方向 |
|---|---|---|
| `RWDRV_MAGIC` / `RWDRV_CMD_PROBE` | 版本探测 | 回包 `rwdrv_probe` |
| `RWDRV_CMD_READ` | 单读 | 请求后紧跟数据缓冲（出） |
| `RWDRV_CMD_WRITE` | 单写 | 请求后紧跟数据缓冲（入） |
| `RWDRV_CMD_READ_BATCH` | 批量读 | `hdr` + `entries` + 数据区（出） |
| `RWDRV_CMD_WRITE_BATCH` | 批量写 | `hdr` + `entries` + 数据区（入） |
| `RWDRV_CMD_V2P_BATCH` | V2P 批量 | 预留，第二阶段 |
| `RWDRV_CMD_ENUM_REGIONS` | 区域枚举 | 预留，第二阶段 |

### 结构布局（8 字节对齐，详见 `rwdrv.h`）

**单请求 `rwdrv_req`（24B）**

| 偏移 | 字段 | 说明 |
|---|---|---|
| 0x00 | `pid` | 目标进程 pid |
| 0x08 | `addr` | 目标虚拟地址 |
| 0x10 | `size` | 读写字节数 |

**批量头 `rwdrv_batch_hdr`（24B）**：`pid` / `count` / `data_total`；**条目 `rwdrv_batch_entry`（16B）**：`addr` / `size`。

数据区按条目顺序连续排布：`entry[0]` 数据 → `entry[1]` 数据 → …，总长 `data_total`。

### 协议上限

| 项 | 上限 |
|---|---|
| 单请求长度 | 64 MiB |
| 批量条目数 | 65,536 |
| 批量数据总长 | 128 MiB |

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

仓库自带 `.github/workflows/build.yml`：推送 main 后自动拉取 KernelPatch 头文件、交叉编译并上传 `.kpm` 与 `SHA256SUMS` 作为 artifact。

## 兼容范围

- 架构：ARM64（armv8-a）
- 内核：5.10 / 5.15 GKI（xaga MT6895、骁龙 8Gen2 平台通用）
- 系统：Android 10+，需 KernelPatch 加载环境

## 边界与免责

- 仅 `uid 0` 可调用；读写目标进程不绕过其自身的内存保护与服务端校验。
- 本模块是通用调试基础设施，**不提供**反作弊隐藏、签名绕过、TEE/Keymint 证明伪造或服务端校验绕过。
- 仅限用于你自己持有设备的逆向分析、排障与安全研究；不得用于未授权访问他人设备或流量。
- V2P / 区域枚举尚未实现，调用返回 `-EOPNOTSUPP`，不要在客户端依赖这两项。

## 路线图

- **Stage 2**：V2P 页表走查（4K/16K 页、VA 位宽、TBI 去标签）、VMA 映射区域枚举。
- **Stage 3**：内核扫描（多类型 / 范围 / 掩码 / 未知值）、指针链解析；root 客户端与扫描/编辑界面。
