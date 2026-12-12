// rwdrv_task.c
#include "rwdrv.h"
#include <kputils.h>
#include <log.h>
#include <uapi/asm-generic/errno.h>

int rwdrv_caller_is_root(void)
{
    return current_uid() == 0;
}

int rwdrv_task_resolve(int pid, struct task_struct **out_task)
{
    struct task_struct *task;

    if (pid <= 0 || !g_ops.find_task_by_vpid) return -ESRCH;

    task = g_ops.find_task_by_vpid(pid);
    if (!task) return -ESRCH;

    *out_task = task;
    return 0;
}
