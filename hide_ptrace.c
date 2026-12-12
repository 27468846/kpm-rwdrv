// hide_ptrace.c
// Spoof ptrace HW debug register bookkeeping for target processes.
#include "rwdrv.h"
#include <hook.h>
#include <kallsyms.h>
#include <kpmalloc.h>
#include <kputils.h>
#include <linux/list.h>
#include <linux/string.h>
#include <syscall.h>
#include <uapi/asm-generic/unistd.h>
#include <uapi/asm-generic/errno.h>

#define PTRACE_GETREGSET   0x4204
#define PTRACE_SETREGSET   0x4205
#define NT_ARM_HW_BREAK    0x402
#define NT_ARM_HW_WATCH    0x403

#define MAX_HW_BREAKPOINTS 6
#define MAX_HW_WATCHPOINTS 4

struct rwdrv_iovec {
    u64 iov_base;
    u64 iov_len;
};

struct rwdrv_hwdebug_state {
    u32 dbg_info;
    u32 pad;
    struct {
        u64 addr;
        u32 ctrl;
        u32 pad2;
    } regs[16];
};

struct fake_state {
    struct list_head list;
    u32 tid;
    u32 pid;
    int break_count;
    int watch_count;
    struct { u64 addr; u32 ctrl; } brk[MAX_HW_BREAKPOINTS];
    struct { u64 addr; u32 ctrl; } wch[MAX_HW_WATCHPOINTS];
};

static LIST_HEAD(ptrace_spoof_list);
static int ptrace_initialized = 0;
static int ptrace_hooked = 0;

static u32 spoof_pids[RWDRV_MAX_HIDE_PIDS];
static int spoof_pid_count = 0;

static int is_spoofed_pid(u32 pid)
{
    int i;
    for (i = 0; i < spoof_pid_count; i++)
        if (spoof_pids[i] == 0 || spoof_pids[i] == pid) return 1;
    return 0;
}

static u32 target_tgid(u32 tid)
{
    struct task_struct *task;
    if (!g_ops.find_task_by_vpid || !g_ops.task_pid_nr_ns) return tid;
    task = g_ops.find_task_by_vpid((int)tid);
    if (!task) return 0;
    return (u32)g_ops.task_pid_nr_ns(task, 1 /* TGID */, 0);
}

static struct fake_state *get_fake_state(u32 tid, u32 pid)
{
    struct list_head *pos;
    struct fake_state *st;

    list_for_each(pos, &ptrace_spoof_list) {
        st = list_entry(pos, struct fake_state, list);
        if (st->tid == tid) return st;
    }

    st = kp_malloc(sizeof(*st));
    if (!st) return 0;
    memset(st, 0, sizeof(*st));
    st->tid = tid;
    st->pid = pid;
    list_add(&st->list, &ptrace_spoof_list);
    return st;
}

static int regs_from_len(u64 iov_len)
{
    if (iov_len <= 8) return 0;
    return (int)((iov_len - 8) / 16);
}

static long set_fake_regs(struct fake_state *st, int is_break,
                          struct rwdrv_iovec *iov, int max_count)
{
    struct rwdrv_hwdebug_state hw;
    u64 copy_len = iov->iov_len;
    int req = regs_from_len(iov->iov_len);
    int stored = req;
    int active = 0, i;

    if (copy_len > sizeof(hw)) copy_len = sizeof(hw);
    if (req > 16) req = 16;
    if (stored > max_count) stored = max_count;

    memset(&hw, 0, sizeof(hw));
    if (g_ops.copy_from_user(&hw, (void __user *)iov->iov_base, copy_len))
        return -EFAULT;

    if (is_break) memset(st->brk, 0, sizeof(st->brk));
    else          memset(st->wch, 0, sizeof(st->wch));

    for (i = 0; i < stored; i++) {
        if (is_break) { st->brk[i].addr = hw.regs[i].addr; st->brk[i].ctrl = hw.regs[i].ctrl; }
        else          { st->wch[i].addr = hw.regs[i].addr; st->wch[i].ctrl = hw.regs[i].ctrl; }
        if (hw.regs[i].addr || hw.regs[i].ctrl) active++;
    }

    if (is_break) st->break_count = active;
    else          st->watch_count = active;

    return req > max_count ? -ENOSPC : 0;
}

static long get_fake_regs(struct fake_state *st, int is_break,
                          struct rwdrv_iovec *iov, void __user *iov_user, int max_count)
{
    struct rwdrv_hwdebug_state hw;
    u64 copy_len = iov->iov_len;
    int count = is_break ? st->break_count : st->watch_count;
    int i;

    memset(&hw, 0, sizeof(hw));
    hw.dbg_info = max_count;
    for (i = 0; i < count && i < max_count; i++) {
        if (is_break) { hw.regs[i].addr = st->brk[i].addr; hw.regs[i].ctrl = st->brk[i].ctrl; }
        else          { hw.regs[i].addr = st->wch[i].addr; hw.regs[i].ctrl = st->wch[i].ctrl; }
    }
    if (copy_len > sizeof(hw)) copy_len = sizeof(hw);

    if (g_ops.copy_to_user((void __user *)iov->iov_base, &hw, (u64)copy_len)) return -EFAULT;
    iov->iov_len = copy_len;
    if (g_ops.copy_to_user(iov_user, iov, sizeof(*iov))) return -EFAULT;
    return 0;
}

static void ptrace_before(hook_fargs4_t *args, void *udata)
{
    long request = (long)syscall_argn(args, 0);
    long tid     = (long)syscall_argn(args, 1);
    long type    = (long)syscall_argn(args, 2);
    long data    = (long)syscall_argn(args, 3);
    struct fake_state *st;
    struct rwdrv_iovec iov;
    u32 tgid;
    int is_break, is_watch, max_count;

    (void)udata;

    if (request != PTRACE_GETREGSET && request != PTRACE_SETREGSET) return;
    is_break = (type == NT_ARM_HW_BREAK);
    is_watch = (type == NT_ARM_HW_WATCH);
    if (!is_break && !is_watch) return;

    tgid = target_tgid((u32)tid);
    if (!tgid || !is_spoofed_pid(tgid)) return;

    if (!g_ops.copy_from_user) { args->skip_origin = 1; args->ret = -EOPNOTSUPP; return; }
    if (g_ops.copy_from_user(&iov, (void __user *)data, sizeof(iov))) {
        args->skip_origin = 1; args->ret = -EFAULT; return;
    }

    max_count = is_break ? MAX_HW_BREAKPOINTS : MAX_HW_WATCHPOINTS;
    st = get_fake_state((u32)tid, tgid);
    if (!st) { args->skip_origin = 1; args->ret = -ENOMEM; return; }

    args->skip_origin = 1;
    if (request == PTRACE_SETREGSET)
        args->ret = (u64)set_fake_regs(st, is_break, &iov, max_count);
    else
        args->ret = (u64)get_fake_regs(st, is_break, &iov, (void __user *)data, max_count);
}

static void ptrace_after(hook_fargs4_t *args, void *udata)
{
    (void)args; (void)udata;
}

int rwdrv_ptrace_init(void)
{
    INIT_LIST_HEAD(&ptrace_spoof_list);
    ptrace_initialized = 1;
    return 0;
}

static long ptrace_enable(u32 pid)
{
    int i;
    hook_err_t err;

    if (spoof_pid_count >= RWDRV_MAX_HIDE_PIDS) return -ENOSPC;
    for (i = 0; i < spoof_pid_count; i++)
        if (spoof_pids[i] == pid) return 0;

    if (!ptrace_hooked) {
        err = hook_syscalln(__NR_ptrace, 4, ptrace_before, ptrace_after, 0);
        if (err) return -EOPNOTSUPP;
        ptrace_hooked = 1;
    }

    spoof_pids[spoof_pid_count++] = pid;
    return 0;
}

static long ptrace_disable(u32 pid)
{
    int i, j;
    for (i = 0; i < spoof_pid_count; i++) {
        if (spoof_pids[i] == pid) {
            for (j = i; j < spoof_pid_count - 1; j++)
                spoof_pids[j] = spoof_pids[j + 1];
            spoof_pid_count--;

            if (spoof_pid_count == 0 && ptrace_hooked) {
                unhook_syscalln(__NR_ptrace, ptrace_before, ptrace_after);
                ptrace_hooked = 0;
            }
            return 0;
        }
    }
    return -ENOENT;
}

int rwdrv_handle_ptrace_enable(void __user *ubuf, u64 len)
{
    struct rwdrv_pid_req req;
    if (len < sizeof(req)) return -EINVAL;
    if (g_ops.copy_from_user(&req, ubuf, sizeof(req))) return -EFAULT;
    return ptrace_enable(req.pid);
}

int rwdrv_handle_ptrace_disable(void __user *ubuf, u64 len)
{
    struct rwdrv_pid_req req;
    if (len < sizeof(req)) return -EINVAL;
    if (g_ops.copy_from_user(&req, ubuf, sizeof(req))) return -EFAULT;
    return ptrace_disable(req.pid);
}

void rwdrv_ptrace_cleanup(void)
{
    struct list_head *pos, *tmp;
    struct fake_state *st;

    if (!ptrace_initialized) return;

    if (ptrace_hooked) {
        unhook_syscalln(__NR_ptrace, ptrace_before, ptrace_after);
        ptrace_hooked = 0;
    }
    list_for_each_safe(pos, tmp, &ptrace_spoof_list) {
        st = list_entry(pos, struct fake_state, list);
        list_del(&st->list);
        kp_free(st);
    }
    spoof_pid_count = 0;
    ptrace_initialized = 0;
}
