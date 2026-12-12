// rwdrv.h
#ifndef RWDRV_H
#define RWDRV_H

#include <ktypes.h>

struct task_struct;

struct rwdrv_ops {
    struct task_struct *(*find_task_by_vpid)(int);
    int (*task_pid_nr_ns)(void *task, int type, void *ns);
    long (*access_process_vm)(struct task_struct *task, unsigned long addr,
                              void *buf, int len, unsigned int gup_flags);
    unsigned long (*copy_from_user)(void *, const void __user *, unsigned long);
    unsigned long (*copy_to_user)(void __user *, const void *, unsigned long);
    void *(*get_task_mm)(struct task_struct *task);
    void (*mmput)(void *mm);
};

extern struct rwdrv_ops g_ops;

#define RWDRV_FEAT_READ         (1u << 0)
#define RWDRV_FEAT_WRITE        (1u << 1)
#define RWDRV_FEAT_BATCH        (1u << 2)
#define RWDRV_FEAT_V2P          (1u << 3)
#define RWDRV_FEAT_ENUM         (1u << 4)
#define RWDRV_FEAT_NAMEPID      (1u << 5)
#define RWDRV_FEAT_HWBP         (1u << 6)
#define RWDRV_FEAT_HIDE         (1u << 7)

#define RWDRV_FOLL_WRITE           0x01u
#define RWDRV_FOLL_FORCE           0x10u

struct rwdrv_probe {
    u64  magic;
    u32  struct_size;
    u32  version_code;
    u16  ver_major;
    u16  ver_minor;
    u16  ver_patch;
    u8   lockless;
    u8   features;
    u32  page_size;
    u32  kver;
    u8   va_bits;
    u8   tbi0;
    u8   _res[2];
    u64  feature_mask;
    u64  _res2[2];
    u8   version_str[16];
} __attribute__((aligned(8)));

struct rwdrv_req {
    s32  pid;
    u32  _pad;
    u64  addr;
    u64  size;
} __attribute__((aligned(8)));

struct rwdrv_batch_hdr {
    s32  pid;
    u32  _pad;
    u64  count;
    u64  data_total;
} __attribute__((aligned(8)));

struct rwdrv_batch_entry {
    u64  addr;
    u64  size;
} __attribute__((aligned(8)));

#define RWDRV_PAGE_PRESENT  0x1u
#define RWDRV_PAGE_RO       0x2u
#define RWDRV_PAGE_DIRTY    0x4u
#define RWDRV_PAGE_BLOCK     0x8u
struct rwdrv_v2p_entry {
    u64  va;
    u64  pa;
    u32  flags;
    u32  page_size;
} __attribute__((aligned(8)));

#define RWDRV_REG_R   0x1u
#define RWDRV_REG_W   0x2u
#define RWDRV_REG_X   0x4u
struct rwdrv_region_entry {
    u64  start;
    u64  end;
    u32  perms;
    u32  _pad;
} __attribute__((aligned(8)));

/* HWBP subsystem UAPI */
#define RWDRV_HWBP_FLAG_EXECUTE      (1u << 0)
#define RWDRV_HWBP_FLAG_READ         (1u << 1)
#define RWDRV_HWBP_FLAG_WRITE        (1u << 2)
#define RWDRV_HWBP_FLAG_LISTEN_RET   (1u << 3)
#define RWDRV_HWBP_FLAG_NO_AUTO_ENABLE (1u << 5)
#define RWDRV_HWBP_FLAG_MODIFY_ARGS  (1u << 7)
#define RWDRV_HWBP_FLAG_SKIP_ORIGIN  (1u << 8)

#define RWDRV_HWBP_DUMP_MAX 128

struct rwdrv_hwbp_req {
    u64  target_addr;
    u32  target_pid;
    u32  flags;
    u64  callback_addr;
    u64  trampoline_addr;
    u32  dump_size;
    u32  _pad;
} __attribute__((aligned(8)));

struct rwdrv_hwbp_query {
    u64  target_addr;
    u32  tid;
    u32  hit_count;
    u64  last_pc;
    u64  last_x0;
    u64  last_x1;
    u32  is_disabled;
    u32  is_waiting_return;
    u32  handler_enter_count;
    u32  handler_unmatched_count;
    u64  entry_args[8];
    u64  ret_x0;
    u64  entry_lr;
    u8   mem_dump[8][RWDRV_HWBP_DUMP_MAX];
    u16  mem_len[8];
    u32  node_index;
    u32  node_total;
} __attribute__((aligned(8)));

struct rwdrv_hwbp_override {
    u64  target_addr;
    u32  target_pid;
    u32  flags;
    u64  override_mask;
    u64  override_args[8];
    u64  ret_value;
} __attribute__((aligned(8)));

struct rwdrv_hwbp_auto {
    u64  target_addr;
    u32  tgid;
    u32  flags;
    u64  trampoline_addr;
} __attribute__((aligned(8)));

struct rwdrv_maps_req {
    u64  addr_start;
    u64  addr_end;
    u32  target_pid;
    char name[64];
} __attribute__((aligned(8)));

struct rwdrv_pid_req {
    u32  pid;
    u32  _pad;
} __attribute__((aligned(8)));

struct rwdrv_addr_req {
    u64  addr;
    u32  pid;
    u32  _pad;
} __attribute__((aligned(8)));

struct rwdrv_name_req {
    char name[64];
} __attribute__((aligned(8)));

#define RWDRV_MAGIC             0x005257445256ULL
#define RWDRV_CMD_PROBE         0x005257445257ULL
#define RWDRV_CMD_READ          0x005257445258ULL
#define RWDRV_CMD_WRITE         0x005257445259ULL
#define RWDRV_CMD_READ_BATCH    0x00525744525AULL
#define RWDRV_CMD_WRITE_BATCH   0x00525744525BULL
#define RWDRV_CMD_V2P_BATCH     0x00525744525CULL
#define RWDRV_CMD_ENUM_REGIONS   0x00525744525DULL
#define RWDRV_CMD_GET_PID_BY_NAME 0x00525744525EULL

#define RWDRV_CMD_HWBP_HOOK      0x005257445260ULL
#define RWDRV_CMD_HWBP_UNHOOK    0x005257445261ULL
#define RWDRV_CMD_HWBP_ENABLE    0x005257445262ULL
#define RWDRV_CMD_HWBP_DISABLE   0x005257445263ULL
#define RWDRV_CMD_HWBP_QUERY     0x005257445264ULL
#define RWDRV_CMD_HWBP_OVERRIDE  0x005257445265ULL
#define RWDRV_CMD_HWBP_AUTO      0x005257445266ULL
#define RWDRV_CMD_HWBP_SET_SKIP  0x005257445267ULL

#define RWDRV_CMD_MAPS_ADD       0x005257445270ULL
#define RWDRV_CMD_MAPS_REMOVE    0x005257445271ULL
#define RWDRV_CMD_PTRACE_ENABLE  0x005257445272ULL
#define RWDRV_CMD_PTRACE_DISABLE 0x005257445273ULL
#define RWDRV_CMD_HIDE_PID        0x005257445274ULL
#define RWDRV_CMD_UNHIDE_PID      0x005257445275ULL

#define RWDRV_MAX_SINGLE      (64u * 1024u * 1024u)
#define RWDRV_MAX_BATCH_ENT   65536u
#define RWDRV_MAX_BATCH_TOTAL (128u * 1024u * 1024u)
#define RWDRV_MAX_V2P_ENT     65536u
#define RWDRV_MAX_REGIONS     16384u
#define RWDRV_MAX_HIDE_PIDS   32u

int  rwdrv_sym_init(void);
int  rwdrv_task_resolve(int pid, struct task_struct **out_task);
int  rwdrv_caller_is_root(void);
int  rwdrv_task_by_name(const char *name, int *out_pid);

int  rwdrv_mem_read(struct task_struct *task, u64 addr, void *buf, u64 len);
int  rwdrv_mem_write(struct task_struct *task, u64 addr, const void *buf, u64 len);

int  rwdrv_handle_probe(void __user *ubuf, u64 total_len);
int  rwdrv_handle_read(void __user *ubuf, u64 total_len);
int  rwdrv_handle_write(void __user *ubuf, u64 total_len);
int  rwdrv_handle_read_batch(void __user *ubuf, u64 total_len);
int  rwdrv_handle_write_batch(void __user *ubuf, u64 total_len);
int  rwdrv_handle_v2p(void __user *ubuf, u64 total_len);
int  rwdrv_handle_enum(void __user *ubuf, u64 total_len);
int  rwdrv_handle_get_pid_by_name(void __user *ubuf, u64 total_len);

int  rwdrv_hwbp_init(void);
void rwdrv_hwbp_cleanup(void);
int  rwdrv_handle_hwbp_hook(void __user *ubuf, u64 len);
int  rwdrv_handle_hwbp_unhook(void __user *ubuf, u64 len);
int  rwdrv_handle_hwbp_enable(void __user *ubuf, u64 len);
int  rwdrv_handle_hwbp_disable(void __user *ubuf, u64 len);
int  rwdrv_handle_hwbp_query(void __user *ubuf, u64 len);
int  rwdrv_handle_hwbp_override(void __user *ubuf, u64 len);
int  rwdrv_handle_hwbp_auto(void __user *ubuf, u64 len);
int  rwdrv_handle_hwbp_skip(void __user *ubuf, u64 len);

int  rwdrv_hide_init(void);
void rwdrv_hide_cleanup(void);
int  rwdrv_handle_maps_add(void __user *ubuf, u64 len);
int  rwdrv_handle_maps_remove(void __user *ubuf, u64 len);
int  rwdrv_handle_ptrace_enable(void __user *ubuf, u64 len);
int  rwdrv_handle_ptrace_disable(void __user *ubuf, u64 len);
int  rwdrv_handle_hide_pid(void __user *ubuf, u64 len);
int  rwdrv_handle_unhide_pid(void __user *ubuf, u64 len);

int  chan_syscall_install(void);
void chan_syscall_uninstall(void);

#endif
