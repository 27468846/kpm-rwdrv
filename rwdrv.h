// rwdrv.h
#ifndef RWDRV_H
#define RWDRV_H

#include <ktypes.h>

struct task_struct;

/* ------------------------------------------------------------------ */
/* 全局 ops：KP 不直接导出的内核符号，启动时经 kallsyms 解析            */
/* ------------------------------------------------------------------ */
struct rwdrv_ops {
    struct task_struct *(*find_task_by_vpid)(int);
    int (*task_pid_nr_ns)(void *task, int type, void *ns);
    long (*access_process_vm)(struct task_struct *task, unsigned long addr,
                              void *buf, int len, unsigned int gup_flags);
    unsigned long (*copy_from_user)(void *, const void __user *, unsigned long);
    unsigned long (*copy_to_user)(void __user *, const void *, unsigned long);
};

extern struct rwdrv_ops g_ops;

/* 特性位 */
#define RWDRV_FEAT_READ         (1u << 0)
#define RWDRV_FEAT_WRITE        (1u << 1)
#define RWDRV_FEAT_BATCH        (1u << 2)
#define RWDRV_FEAT_V2P          (1u << 3)
#define RWDRV_FEAT_ENUM         (1u << 4)

/* gup_flags（与内核 mm.h 对齐，本地常量，避免依赖头文件） */
#define RW_FOLL_WRITE           0x01u
#define RW_FOLL_FORCE           0x10u

/* ------------------------------------------------------------------ */
/* UAPI：用户态 / 内核态边界结构，严格 8 字节对齐                        */
/* ------------------------------------------------------------------ */

/* 版本探测回包（自然 8 字节对齐，长度以 sizeof 为准） */
struct rwdrv_probe {
    u64  magic;            /* RWDRV_MAGIC */
    u32  struct_size;      /* sizeof(struct rwdrv_probe) */
    u32  version_code;    /* (major<<16)|(minor<<8)|patch */
    u16  ver_major;
    u16  ver_minor;
    u16  ver_patch;
    u8   lockless;        /* 1=只读回退模式 */
    u8   features;        /* 预留 */
    u32  page_size;       /* 硬件页粒度 */
    u32  kver;            /* KP 版本 */
    u8   va_bits;         /* 用户 VA 位宽 */
    u8   tbi0;            /* 1=TBI0 生效 */
    u8   _res[2];
    u64  feature_mask;    /* RWDRV_FEAT_* */
    u64  _res2[2];
    u8   version_str[16]; /* NUL 结尾 */
} __attribute__((aligned(8)));

/* 单读/单写请求（24 字节） */
struct rwdrv_req {
    s32  pid;
    u32  _pad;
    u64  addr;
    u64  size;
} __attribute__((aligned(8)));

/* 批量请求头（24 字节） */
struct rwdrv_batch_hdr {
    s32  pid;
    u32  _pad;
    u64  count;
    u64  data_total;
} __attribute__((aligned(8)));

/* 批量条目（16 字节）；size 入参=请求长度，出参=实际传输长度 */
struct rwdrv_batch_entry {
    u64  addr;
    u64  size;
} __attribute__((aligned(8)));

/* V2P 条目（24 字节） */
#define RWDRV_PAGE_PRESENT  0x1u
#define RWDRV_PAGE_RO       0x2u
#define RWDRV_PAGE_DIRTY    0x4u
#define RWDRV_PAGE_BLOCK    0x8u
struct rwdrv_v2p_entry {
    u64  va;
    u64  pa;
    u32  flags;
    u32  page_size;
} __attribute__((aligned(8)));

/* 区域条目（24 字节） */
#define RWDRV_REG_R   0x1u
#define RWDRV_REG_W   0x2u
#define RWDRV_REG_X   0x4u
struct rwdrv_region_entry {
    u64  start;
    u64  end;
    u32  perms;
    u32  _pad;
} __attribute__((aligned(8)));

/* ------------------------------------------------------------------ */
/* magic 命令标识（64-bit，ASCII 嵌在低 5 字节）                        */
/* ------------------------------------------------------------------ */
#define RWDRV_MAGIC          0x005257445256ULL  /* "RWDRV" */
#define RWDRV_CMD_PROBE      0x005257445257ULL
#define RWDRV_CMD_READ       0x005257445258ULL
#define RWDRV_CMD_WRITE      0x005257445259ULL
#define RWDRV_CMD_READ_BATCH 0x00525744525AULL
#define RWDRV_CMD_WRITE_BATCH 0x00525744525BULL
#define RWDRV_CMD_V2P_BATCH  0x00525744525CULL
#define RWDRV_CMD_ENUM_REGIONS 0x00525744525DULL

/* 协议上限 */
#define RWDRV_MAX_SINGLE      (64u * 1024u * 1024u)
#define RWDRV_MAX_BATCH_ENT   65536u
#define RWDRV_MAX_BATCH_TOTAL (128u * 1024u * 1024u)
#define RWDRV_MAX_V2P_ENT     65536u
#define RWDRV_MAX_REGIONS     16384u

/* ------------------------------------------------------------------ */
/* 模块内接口                                                          */
/* ------------------------------------------------------------------ */
int  rwdrv_sym_init(void);
int  rwdrv_task_resolve(int pid, struct task_struct **out_task);
int  rwdrv_caller_is_root(void);

int  rwdrv_mem_read(struct task_struct *task, u64 addr, void *buf, u64 len);
int  rwdrv_mem_write(struct task_struct *task, u64 addr, const void *buf, u64 len);

int  rwdrv_handle_probe(void __user *ubuf, u64 total_len);
int  rwdrv_handle_read(void __user *ubuf, u64 total_len);
int  rwdrv_handle_write(void __user *ubuf, u64 total_len);
int  rwdrv_handle_read_batch(void __user *ubuf, u64 total_len);
int  rwdrv_handle_write_batch(void __user *ubuf, u64 total_len);
int  rwdrv_handle_v2p(void __user *ubuf, u64 total_len);
int  rwdrv_handle_enum(void __user *ubuf, u64 total_len);

int  chan_syscall_install(void);
void chan_syscall_uninstall(void);

#endif
