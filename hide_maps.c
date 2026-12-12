// hide_maps.c
// 隐藏目标进程 /proc/<pid>/maps 中匹配的 VMA 行。
// hook show_map_vma，after 回调比对新写入行，命中则回退 seq_file 缓冲位置。
#include "rwdrv.h"
#include <hook.h>
#include <kallsyms.h>
#include <kpmalloc.h>
#include <kputils.h>
#include <linux/list.h>
#include <linux/string.h>
#include <asm/current.h>
#include <uapi/asm-generic/errno.h>

/* seq_file 最小布局（ARM64 5.10/5.15，64 位字长对齐） */
struct rwdrv_seq_file {
    char *buf;
    u64   size;
    u64   from;
    u64   count;
    u64   pad_until;
};

struct maps_node {
    struct list_head list;
    u64  addr_start;
    u64  addr_end;
    u32  pid;
    char name[64];
};

static LIST_HEAD(maps_hide_list);
static int maps_initialized = 0;
static int maps_hooked = 0;
static void *maps_show_fn = 0;

static u32 current_tgid(void)
{
    if (!g_ops.task_pid_nr_ns) return 0;
    return (u32)g_ops.task_pid_nr_ns(current, 1 /* PIDTYPE_TGID */, 0);
}

static int name_contains(const char *line, u64 len, const char *needle)
{
    u64 i, nlen = 0;
    while (needle[nlen]) nlen++;
    if (nlen == 0 || len < nlen) return 0;
    for (i = 0; i <= len - nlen; i++) {
        u64 j = 0;
        while (j < nlen && line[i + j] == needle[j]) j++;
        if (j == nlen) return 1;
    }
    return 0;
}

static u64 line_start_addr(const char *line, u64 len)
{
    u64 i, v = 0;
    for (i = 0; i < len && line[i] != '-'; i++) {
        char c = line[i];
        if (c >= '0' && c <= '9') v = (v << 4) | (c - '0');
        else if (c >= 'a' && c <= 'f') v = (v << 4) | (c - 'a' + 10);
        else if (c >= 'A' && c <= 'F') v = (v << 4) | (c - 'A' + 10);
        else break;
    }
    return v;
}

static int should_hide(const char *line, u64 len, u32 pid)
{
    struct list_head *pos;
    struct maps_node *node;

    list_for_each(pos, &maps_hide_list) {
        node = list_entry(pos, struct maps_node, list);
        if (node->pid != 0 && node->pid != pid) continue;

        if (node->name[0] != '\0' && name_contains(line, len, node->name))
            return 1;

        if (node->addr_start != 0) {
            u64 s = line_start_addr(line, len);
            if (s >= node->addr_start && s < node->addr_end)
                return 1;
        }
    }
    return 0;
}

static void maps_before(hook_fargs4_t *args, void *udata)
{
    struct rwdrv_seq_file *m = (struct rwdrv_seq_file *)args->arg0;
    (void)udata;
    args->local.data0 = m ? m->count : 0;
}

static void maps_after(hook_fargs4_t *args, void *udata)
{
    struct rwdrv_seq_file *m = (struct rwdrv_seq_file *)args->arg0;
    u64 prev, len_added;
    (void)udata;

    if (!m || !m->buf || m->count <= args->local.data0) return;
    prev = args->local.data0;
    if (prev >= m->size) return;

    len_added = m->count - prev;
    if (len_added == 0 || prev + len_added > m->size) return;

    if (should_hide(m->buf + prev, len_added, current_tgid())) {
        m->count = prev;
        m->pad_until = 0;
    }
}

static int install_maps_hook(void)
{
    hook_err_t err;

    if (maps_hooked) return 0;
    if (!kallsyms_lookup_name) return -EOPNOTSUPP;

    maps_show_fn = (void *)kallsyms_lookup_name("show_map_vma");
    if (!maps_show_fn) maps_show_fn = (void *)kallsyms_lookup_name("show_vma");
    if (!maps_show_fn) maps_show_fn = (void *)kallsyms_lookup_name("show_map");
    if (!maps_show_fn) return -EOPNOTSUPP;

    err = hook_wrap4(maps_show_fn, maps_before, maps_after, 0);
    if (err != HOOK_NO_ERR) return -EOPNOTSUPP;

    maps_hooked = 1;
    return 0;
}

int rwdrv_maps_init(void)
{
    INIT_LIST_HEAD(&maps_hide_list);
    maps_initialized = 1;
    return 0;
}

static long maps_add(u64 start, u64 end, u32 pid, const char *name)
{
    struct maps_node *node;

    if (start && end <= start) return -EINVAL;
    if (install_maps_hook() < 0) return -EOPNOTSUPP;

    node = kp_malloc(sizeof(*node));
    if (!node) return -ENOMEM;

    memset(node, 0, sizeof(*node));
    node->addr_start = start;
    node->addr_end   = end;
    node->pid        = pid;
    if (name) {
        int i;
        for (i = 0; i < (int)sizeof(node->name) - 1 && name[i]; i++)
            node->name[i] = name[i];
        node->name[i] = '\0';
    }
    list_add(&node->list, &maps_hide_list);
    return 0;
}

int rwdrv_handle_maps_add(void __user *ubuf, u64 len)
{
    struct rwdrv_maps_req req;

    if (len < sizeof(req)) return -EINVAL;
    if (!g_ops.copy_from_user) return -EOPNOTSUPP;
    if (g_ops.copy_from_user(&req, ubuf, sizeof(req))) return -EFAULT;
    req.name[sizeof(req.name) - 1] = '\0';

    return maps_add(req.addr_start, req.addr_end, req.target_pid, req.name);
}

int rwdrv_handle_maps_remove(void __user *ubuf, u64 len)
{
    struct rwdrv_addr_req req;
    struct list_head *pos, *tmp;
    struct maps_node *node;

    if (len < sizeof(req)) return -EINVAL;
    if (!maps_initialized) return -EINVAL;
    if (g_ops.copy_from_user(&req, ubuf, sizeof(req))) return -EFAULT;

    list_for_each_safe(pos, tmp, &maps_hide_list) {
        node = list_entry(pos, struct maps_node, list);
        if (node->addr_start == req.addr && (req.pid == 0 || node->pid == req.pid)) {
            list_del(&node->list);
            kp_free(node);
            return 0;
        }
    }
    return -ENOENT;
}

void rwdrv_maps_cleanup(void)
{
    struct list_head *pos, *tmp;
    struct maps_node *node;

    if (!maps_initialized) return;

    list_for_each_safe(pos, tmp, &maps_hide_list) {
        node = list_entry(pos, struct maps_node, list);
        list_del(&node->list);
        kp_free(node);
    }

    if (maps_hooked && maps_show_fn) {
        hook_unwrap(maps_show_fn, maps_before, maps_after);
        maps_hooked = 0;
        maps_show_fn = 0;
    }
    maps_initialized = 0;
}
