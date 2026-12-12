// hide_task.c
// 进程 / 线程本体隐藏规则表。
//
// 摘除 task_struct 的 thread_group / tasks 双向链表需要结构体内部偏移，
// 且 5.10 / 5.15 布局不同；在双 GKI 真机核对偏移并回归前，这里只登记
// 规则接口，不做链表摘除，避免错误偏移引发 UAF / 内核崩溃。
#include "rwdrv.h"
#include <kpmalloc.h>
#include <linux/string.h>
#include <uapi/asm-generic/errno.h>

static u32 hide_pids[RWDRV_MAX_HIDE_PIDS];
static int hide_pid_count = 0;
static int hide_task_ready = 0;

int rwdrv_task_hide_init(void)
{
    hide_task_ready = 1;
    return 0;
}

int rwdrv_handle_hide_pid(void __user *ubuf, u64 len)
{
    struct rwdrv_pid_req req;
    int i;

    if (!hide_task_ready) return -EOPNOTSUPP;
    if (len < sizeof(req)) return -EINVAL;
    if (g_ops.copy_from_user(&req, ubuf, sizeof(req))) return -EFAULT;

    /* 链表摘除偏移待真机核对：当前阶段不启用本体隐藏。 */
    (void)hide_pids; (void)hide_pid_count; (void)req; (void)i;
    return -EOPNOTSUPP;
}

int rwdrv_handle_unhide_pid(void __user *ubuf, u64 len)
{
    struct rwdrv_pid_req req;
    int i;

    if (!hide_task_ready) return -EOPNOTSUPP;
    if (len < sizeof(req)) return -EINVAL;
    if (g_ops.copy_from_user(&req, ubuf, sizeof(req))) return -EFAULT;

    for (i = 0; i < hide_pid_count; i++) {
        if (hide_pids[i] == req.pid) {
            for (; i < hide_pid_count - 1; i++)
                hide_pids[i] = hide_pids[i + 1];
            hide_pid_count--;
            return 0;
        }
    }
    return -ENOENT;
}

void rwdrv_task_hide_cleanup(void)
{
    hide_pid_count = 0;
    hide_task_ready = 0;
}
