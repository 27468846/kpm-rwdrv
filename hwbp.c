// hwbp.c
// ARM64 hardware breakpoint observer: register/unhook/enable/disable/query/
// override/auto-thread/skip. Breakpoints go through the perf breakpoint API;
// symbols resolve via kallsyms and degrade to -EOPNOTSUPP when missing.
#include "rwdrv.h"
#include <hook.h>
#include <kallsyms.h>
#include <kpmalloc.h>
#include <kputils.h>
#include <linux/list.h>
#include <linux/string.h>
#include <asm/current.h>
#include <uapi/asm-generic/errno.h>

#define PERF_TYPE_BREAKPOINT 5
#define HW_BREAKPOINT_X      4
#define HW_BREAKPOINT_LEN_4  4
#define RW_MAX_ERRNO         4095

struct rwdrv_pt_regs {
    u64 regs[31];
    u64 sp;
    u64 pc;
    u64 pstate;
};

struct rwdrv_perf_attr {
    u32 type;
    u32 size;
    u64 config;
    u64 sample_period;
    u64 sample_type;
    u64 read_format;
    u64 flags;
    u32 wakeup_events;
    u32 bp_type;
    u64 bp_addr;
    u64 bp_len;
    u64 branch_sample_type;
    u64 sample_regs_user;
    u32 sample_stack_user;
    s32 clockid;
    u64 sample_regs_intr;
    u32 aux_watermark;
    u16 sample_max_stack;
    u16 reserved_2;
    u32 aux_sample_size;
    u32 reserved_3;
    u64 sig_data;
};

typedef void *(*fn_register_bp)(void *attr, void *triggered, void *overflow, void *tsk);
typedef void *(*fn_create_kernel)(void *attr, int cpu, void *task, void *cb, void *ctx);
typedef int  (*fn_modify_bp)(void *bp, void *attr);
typedef void (*fn_release_bp)(void *bp);
typedef void (*fn_perf_en)(void *event);

static fn_register_bp      kf_register_bp;
static fn_create_kernel     kf_create_kernel;
static fn_modify_bp         kf_modify_bp;
static fn_release_bp        kf_unregister_bp;
static fn_release_bp        kf_release_kernel;
static fn_perf_en           kf_perf_enable;
static fn_perf_en           kf_perf_disable;

struct hwbp_node {
    struct list_head list;
    u64  target_addr;
    u64  orig_bp_addr;
    u64  bp_addr;
    u32  tid;
    u32  pid;
    u32  flags;
    u64  trampoline_addr;
    void *bp_handle;
    int  is_waiting_return;
    int  is_disabled;
    u32  hit_count;
    u64  last_pc;
    u64  last_x0;
    u64  last_x1;
    u64  entry_args[8];
    u64  ret_x0;
    u64  entry_lr;
    u32  dump_size;
    u8   mem_dump[8][RWDRV_HWBP_DUMP_MAX];
    u16  mem_len[8];
    u32  skip_count;
    u32  skipped;
    u64  override_mask;
    u64  override_args[8];
    u64  ret_value;
};

static LIST_HEAD(hwbp_list);
static int hwbp_initialized = 0;
static u32 enter_count;
static u32 unmatched_count;

#define RW_AUTO_MAX 4
struct auto_rule {
    u64 target_addr;
    u64 trampoline_addr;
    u32 tgid;
    u32 flags;
};
static struct auto_rule auto_rules[RW_AUTO_MAX];
static int auto_rule_count = 0;
static void *wake_up_fn;
static int wake_up_hooked;

static int resolve_symbols(void)
{
    if (kf_register_bp || kf_create_kernel) goto check;

    kf_register_bp   = (fn_register_bp)kallsyms_lookup_name("register_user_hw_breakpoint");
    kf_create_kernel = (fn_create_kernel)kallsyms_lookup_name("perf_event_create_kernel_counter");
    kf_modify_bp     = (fn_modify_bp)kallsyms_lookup_name("modify_user_hw_breakpoint");
    kf_unregister_bp = (fn_release_bp)kallsyms_lookup_name("unregister_hw_breakpoint");
    kf_release_kernel= (fn_release_bp)kallsyms_lookup_name("perf_event_release_kernel");
    kf_perf_enable   = (fn_perf_en)kallsyms_lookup_name("perf_event_enable");
    kf_perf_disable  = (fn_perf_en)kallsyms_lookup_name("perf_event_disable");

check:
    if ((!kf_register_bp && !kf_create_kernel) ||
        (!kf_unregister_bp && !kf_release_kernel))
        return 0;
    return 1;
}

static void fill_execute_attr(struct rwdrv_perf_attr *attr, u64 addr, int disabled)
{
    memset(attr, 0, sizeof(*attr));
    attr->type = PERF_TYPE_BREAKPOINT;
    attr->size = sizeof(*attr);
    attr->sample_period = 1;
    attr->bp_type = HW_BREAKPOINT_X;
    attr->bp_addr = addr;
    attr->bp_len = HW_BREAKPOINT_LEN_4;
    if (disabled) attr->flags = 1;
}

static struct hwbp_node *find_node(u64 addr, u32 tid)
{
    struct list_head *pos;
    list_for_each(pos, &hwbp_list) {
        struct hwbp_node *n = list_entry(pos, struct hwbp_node, list);
        if (n->bp_addr == addr && n->tid == tid) return n;
    }
    return 0;
}

static void hwbp_handler(void *bp, void *sample_data, struct rwdrv_pt_regs *regs)
{
    struct list_head *pos;
    struct hwbp_node *matched = 0, *single = 0;
    int active = 0;

    (void)sample_data;
    enter_count++;

    list_for_each(pos, &hwbp_list) {
        struct hwbp_node *n = list_entry(pos, struct hwbp_node, list);
        if (!n->is_disabled) { single = n; active++; }
        if (!matched && n->bp_handle == bp && !n->is_disabled) { matched = n; break; }
    }
    if ((!matched || matched->is_disabled) && active == 1) matched = single;
    if (!matched || matched->is_disabled) { unmatched_count++; return; }

    matched->hit_count++;
    matched->last_pc = regs->pc;
    matched->last_x0  = regs->regs[0];
    matched->last_x1  = regs->regs[1];

    /* Skip origin: X0 = retval, PC = LR */
    if (matched->flags & RWDRV_HWBP_FLAG_SKIP_ORIGIN) {
        regs->regs[0] = matched->ret_value;
        regs->pc = (u64)(regs->regs[30] & 0x0000FFFFFFFFFFFFUL);
        return;
    }

    /* Modify args: only on entry */
    if ((matched->flags & RWDRV_HWBP_FLAG_MODIFY_ARGS) && !matched->is_waiting_return) {
        int i;
        for (i = 0; i < 8; i++)
            if (matched->override_mask & (1ULL << i))
                regs->regs[i] = matched->override_args[i];
    }

    /* Listening at LR (return point) */
    if (matched->is_waiting_return) {
        matched->ret_x0 = regs->regs[0];
        matched->bp_addr = matched->orig_bp_addr;
        matched->is_waiting_return = 0;
        if (kf_modify_bp && kf_perf_enable && kf_perf_disable && matched->bp_handle) {
            struct rwdrv_perf_attr attr;
            fill_execute_attr(&attr, matched->bp_addr, 0);
            kf_perf_disable(matched->bp_handle);
            kf_modify_bp(matched->bp_handle, &attr);
            kf_perf_enable(matched->bp_handle);
        }
        return;
    }

    /* Entry: skip first N hits */
    if (matched->skip_count > 0 && matched->skipped < matched->skip_count) {
        matched->skipped++;
        return;
    }

    int i;
    for (i = 0; i < 8; i++) matched->entry_args[i] = regs->regs[i];
    matched->entry_lr = regs->regs[30];

    /* Pointer memory dump: temporarily disable PAN */
    if (matched->dump_size) {
        u32 dn = matched->dump_size > RWDRV_HWBP_DUMP_MAX ? RWDRV_HWBP_DUMP_MAX : matched->dump_size;
        asm volatile(".inst 0xd500409f" ::: "memory");
        for (i = 0; i < 8; i++) {
            u64 ptr = regs->regs[i];
            u32 j;
            if (ptr < 0x100000UL || ptr > 0x7FFFFFFFFFFFUL) { matched->mem_len[i] = 0; continue; }
            for (j = 0; j < dn; j++)
                matched->mem_dump[i][j] = *(volatile u8 *)(ptr + j);
            matched->mem_len[i] = (u16)dn;
        }
        asm volatile(".inst 0xd500419f" ::: "memory");
    }

    /* State machine: jump BP to LR; return re-jumps to entry */
    if (kf_modify_bp) {
        u64 lr = (u64)(regs->regs[30] & 0x0000FFFFFFFFFFFFUL);
        struct rwdrv_perf_attr attr;
        if (!lr) return;
        matched->bp_addr = lr;
        matched->is_waiting_return = 1;
        fill_execute_attr(&attr, lr, 0);
        kf_perf_disable(matched->bp_handle);
        kf_modify_bp(matched->bp_handle, &attr);
        kf_perf_enable(matched->bp_handle);
    } else {
        matched->is_disabled = 1;
        if (kf_perf_disable && matched->bp_handle) kf_perf_disable(matched->bp_handle);
    }
}

static void *register_one(void *task, u64 addr, int disabled)
{
    struct rwdrv_perf_attr attr;
    fill_execute_attr(&attr, addr, disabled);
    if (kf_create_kernel)
        return kf_create_kernel(&attr, -1, task, hwbp_handler, 0);
    return kf_register_bp(&attr, hwbp_handler, 0, task);
}

static void release_one(void *handle)
{
    if (!handle) return;
    if (kf_release_kernel) kf_release_kernel(handle);
    else if (kf_unregister_bp) kf_unregister_bp(handle);
}

int rwdrv_handle_hwbp_hook(void __user *ubuf, u64 len)
{
    struct rwdrv_hwbp_req req;
    struct hwbp_node *node;
    void *task;

    if (!hwbp_initialized) return -EINVAL;
    if (len < sizeof(req)) return -EINVAL;
    if (!g_ops.copy_from_user) return -EOPNOTSUPP;
    if (g_ops.copy_from_user(&req, ubuf, sizeof(req))) return -EFAULT;

    if (!req.target_addr || !req.target_pid) return -EINVAL;
    if (!(req.flags & RWDRV_HWBP_FLAG_EXECUTE)) return -EINVAL;
    if (!resolve_symbols()) return -EOPNOTSUPP;
    if (!g_ops.find_task_by_vpid) return -EOPNOTSUPP;

    task = g_ops.find_task_by_vpid((int)req.target_pid);
    if (!task) return -ESRCH;

    node = kp_malloc(sizeof(*node));
    if (!node) return -ENOMEM;
    memset(node, 0, sizeof(*node));
    node->target_addr  = req.target_addr;
    node->orig_bp_addr = req.target_addr;
    node->bp_addr      = req.target_addr;
    node->tid          = req.target_pid;
    node->pid          = req.target_pid;
    node->flags        = req.flags;
    node->trampoline_addr = req.trampoline_addr;
    node->dump_size    = req.dump_size > RWDRV_HWBP_DUMP_MAX ? RWDRV_HWBP_DUMP_MAX : req.dump_size;
    node->is_disabled  = 1;

    node->bp_handle = register_one(task, req.target_addr,
                                   (req.flags & RWDRV_HWBP_FLAG_NO_AUTO_ENABLE) ? 1 : 0);
    if (!node->bp_handle || (u64)node->bp_handle >= (u64)-RW_MAX_ERRNO) {
        kp_free(node);
        return -ENOSPC;
    }

    list_add(&node->list, &hwbp_list);
    node->is_disabled = (req.flags & RWDRV_HWBP_FLAG_NO_AUTO_ENABLE) ? 1 : 0;
    return 0;
}

int rwdrv_handle_hwbp_unhook(void __user *ubuf, u64 len)
{
    struct rwdrv_addr_req req;
    struct list_head *pos, *tmp;
    struct hwbp_node *node;

    if (!hwbp_initialized) return -EINVAL;
    if (len < sizeof(req)) return -EINVAL;
    if (g_ops.copy_from_user(&req, ubuf, sizeof(req))) return -EFAULT;

    list_for_each_safe(pos, tmp, &hwbp_list) {
        node = list_entry(pos, struct hwbp_node, list);
        if (node->target_addr == req.addr &&
            (req.pid == 0 || node->tid == req.pid || node->pid == req.pid)) {
            release_one(node->bp_handle);
            list_del(&node->list);
            kp_free(node);
            return 0;
        }
    }
    return -ENOENT;
}

static int set_enable(u64 addr, u32 tid, int enable)
{
    struct list_head *pos;
    list_for_each(pos, &hwbp_list) {
        struct hwbp_node *n = list_entry(pos, struct hwbp_node, list);
        if (n->target_addr == addr && (tid == 0 || n->tid == tid)) {
            n->is_disabled = enable ? 0 : 1;
            if (n->bp_handle && kf_perf_enable && kf_perf_disable) {
                if (enable) kf_perf_enable(n->bp_handle);
                else       kf_perf_disable(n->bp_handle);
            }
            return 0;
        }
    }
    return -ENOENT;
}

int rwdrv_handle_hwbp_enable(void __user *ubuf, u64 len)
{
    struct rwdrv_addr_req req;
    if (len < sizeof(req)) return -EINVAL;
    if (g_ops.copy_from_user(&req, ubuf, sizeof(req))) return -EFAULT;
    return set_enable(req.addr, req.pid, 1);
}

int rwdrv_handle_hwbp_disable(void __user *ubuf, u64 len)
{
    struct rwdrv_addr_req req;
    if (len < sizeof(req)) return -EINVAL;
    if (g_ops.copy_from_user(&req, ubuf, sizeof(req))) return -EFAULT;
    return set_enable(req.addr, req.pid, 0);
}

int rwdrv_handle_hwbp_query(void __user *ubuf, u64 len)
{
    struct rwdrv_hwbp_query kreq;
    struct list_head *pos;
    struct hwbp_node *chosen = 0;
    u32 total = 0, i;

    if (!hwbp_initialized) return -EINVAL;
    if (len < sizeof(kreq)) return -EINVAL;
    if (!g_ops.copy_from_user) return -EOPNOTSUPP;
    if (g_ops.copy_from_user(&kreq, ubuf, sizeof(kreq))) return -EFAULT;

    list_for_each(pos, &hwbp_list) {
        struct hwbp_node *n = list_entry(pos, struct hwbp_node, list);
        if (n->target_addr == kreq.target_addr &&
            (kreq.tid == 0 || n->tid == kreq.tid)) {
            if (total == kreq.node_index) chosen = n;
            total++;
        }
    }
    kreq.node_total = total;

    if (!chosen) {
        kreq.hit_count = 0; kreq.tid = 0;
        if (g_ops.copy_to_user(ubuf, &kreq, sizeof(kreq))) return -EFAULT;
        return total > 0 ? 0 : -ENOENT;
    }

    kreq.tid = chosen->tid;
    kreq.hit_count = chosen->hit_count;
    kreq.last_pc = chosen->last_pc;
    kreq.last_x0 = chosen->last_x0;
    kreq.last_x1 = chosen->last_x1;
    kreq.is_disabled = chosen->is_disabled;
    kreq.is_waiting_return = chosen->is_waiting_return;
    kreq.handler_enter_count = enter_count;
    kreq.handler_unmatched_count = unmatched_count;
    for (i = 0; i < 8; i++) kreq.entry_args[i] = chosen->entry_args[i];
    kreq.ret_x0 = chosen->ret_x0;
    kreq.entry_lr = chosen->entry_lr;
    for (i = 0; i < 8; i++) {
        kreq.mem_len[i] = chosen->mem_len[i];
        if (chosen->mem_len[i])
            memcpy(kreq.mem_dump[i], chosen->mem_dump[i], chosen->mem_len[i]);
    }

    if (g_ops.copy_to_user(ubuf, &kreq, sizeof(kreq))) return -EFAULT;
    return 0;
}

int rwdrv_handle_hwbp_override(void __user *ubuf, u64 len)
{
    struct rwdrv_hwbp_override kov;
    struct list_head *pos;
    int found = 0;

    if (!hwbp_initialized) return -EINVAL;
    if (len < sizeof(kov)) return -EINVAL;
    if (g_ops.copy_from_user(&kov, ubuf, sizeof(kov))) return -EFAULT;

    list_for_each(pos, &hwbp_list) {
        struct hwbp_node *n = list_entry(pos, struct hwbp_node, list);
        if (n->target_addr == kov.target_addr &&
            (kov.target_pid == 0 || n->tid == kov.target_pid || n->pid == kov.target_pid)) {
            n->override_mask = kov.override_mask;
            int i;
            for (i = 0; i < 8; i++) n->override_args[i] = kov.override_args[i];
            n->ret_value = kov.ret_value;
            if (kov.flags & RWDRV_HWBP_FLAG_MODIFY_ARGS) n->flags |= RWDRV_HWBP_FLAG_MODIFY_ARGS;
            if (kov.flags & RWDRV_HWBP_FLAG_SKIP_ORIGIN) n->flags |= RWDRV_HWBP_FLAG_SKIP_ORIGIN;
            found++;
        }
    }
    return found > 0 ? 0 : -ENOENT;
}

int rwdrv_handle_hwbp_skip(void __user *ubuf, u64 len)
{
    struct rwdrv_addr_req req;
    struct list_head *pos;
    int found = 0;

    if (!hwbp_initialized) return -EINVAL;
    if (len < sizeof(req)) return -EINVAL;
    if (g_ops.copy_from_user(&req, ubuf, sizeof(req))) return -EFAULT;

    list_for_each(pos, &hwbp_list) {
        struct hwbp_node *n = list_entry(pos, struct hwbp_node, list);
        if (n->target_addr == req.addr) {
            n->skip_count = req.pid;  /* pid slot carries skip_count */
            n->skipped = 0;
            n->hit_count = 0;
            found++;
        }
    }
    return found > 0 ? 0 : -ENOENT;
}

static void wake_up_new_task_after(hook_fargs1_t *args, void *udata)
{
    void *new_task = (void *)args->arg0;
    struct auto_rule *r;
    int i;
    pid_t (*tgid_nr)(void *);

    (void)udata;
    if (!new_task || auto_rule_count == 0) return;

    tgid_nr = (pid_t (*)(void *))kallsyms_lookup_name("task_tgid_nr");
    if (!tgid_nr) return;

    u32 new_tgid = (u32)tgid_nr(new_task);
    for (i = 0; i < auto_rule_count; i++) {
        r = &auto_rules[i];
        void *bp;
        struct hwbp_node *node;
        if (r->tgid != new_tgid) continue;

        bp = register_one(new_task, r->target_addr, 0);
        if (!bp || (u64)bp >= (u64)-RW_MAX_ERRNO) continue;

        node = kp_malloc(sizeof(*node));
        if (!node) { release_one(bp); continue; }
        memset(node, 0, sizeof(*node));
        node->target_addr  = r->target_addr;
        node->orig_bp_addr = r->target_addr;
        node->bp_addr      = r->target_addr;
        node->flags        = r->flags;
        node->trampoline_addr = r->trampoline_addr;
        node->bp_handle    = bp;
        list_add(&node->list, &hwbp_list);
    }
}

int rwdrv_handle_hwbp_auto(void __user *ubuf, u64 len)
{
    struct rwdrv_hwbp_auto req;
    hook_err_t err;

    if (!hwbp_initialized) return -EINVAL;
    if (len < sizeof(req)) return -EINVAL;
    if (g_ops.copy_from_user(&req, ubuf, sizeof(req))) return -EFAULT;
    if (!resolve_symbols()) return -EOPNOTSUPP;

    if (auto_rule_count >= RW_AUTO_MAX) return -ENOSPC;

    if (!wake_up_hooked) {
        wake_up_fn = (void *)kallsyms_lookup_name("wake_up_new_task");
        if (!wake_up_fn) return -EOPNOTSUPP;
        err = hook_wrap1(wake_up_fn, 0, wake_up_new_task_after, 0);
        if (err) return -EOPNOTSUPP;
        wake_up_hooked = 1;
    }

    auto_rules[auto_rule_count].target_addr   = req.target_addr;
    auto_rules[auto_rule_count].tgid          = req.tgid;
    auto_rules[auto_rule_count].flags          = req.flags;
    auto_rules[auto_rule_count].trampoline_addr = req.trampoline_addr;
    auto_rule_count++;
    return 0;
}

int rwdrv_hwbp_init(void)
{
    INIT_LIST_HEAD(&hwbp_list);
    hwbp_initialized = 1;
    return 0;
}

void rwdrv_hwbp_cleanup(void)
{
    struct list_head *pos, *tmp;
    struct hwbp_node *node;

    if (!hwbp_initialized) return;

    if (wake_up_hooked && wake_up_fn) {
        hook_unwrap(wake_up_fn, 0, wake_up_new_task_after);
        wake_up_hooked = 0;
        wake_up_fn = 0;
    }
    list_for_each_safe(pos, tmp, &hwbp_list) {
        node = list_entry(pos, struct hwbp_node, list);
        release_one(node->bp_handle);
        list_del(&node->list);
        kp_free(node);
    }
    auto_rule_count = 0;
    hwbp_initialized = 0;
}
