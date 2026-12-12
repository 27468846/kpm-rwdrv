// rwdrv_mem.c
#include "rwdrv.h"
#include <log.h>
#include <uapi/asm-generic/errno.h>

int rwdrv_mem_read(struct task_struct *task, u64 addr, void *buf, u64 len)
{
    long n;

    if (!task || !g_ops.access_process_vm) return -EINVAL;
    if (len == 0) return 0;
    if (len > RWDRV_MAX_SINGLE) return -EOVERFLOW;

    n = g_ops.access_process_vm(task, (unsigned long)addr, buf, (int)len,
                                RWDRV_FOLL_FORCE);
    if (n != (long)len) {
        logki("rwdrv: read short want=%llu got=%ld\n", len, n);
        return -EFAULT;
    }
    return 0;
}

int rwdrv_mem_write(struct task_struct *task, u64 addr, const void *buf, u64 len)
{
    long n;

    if (!task || !g_ops.access_process_vm) return -EINVAL;
    if (len == 0) return 0;
    if (len > RWDRV_MAX_SINGLE) return -EOVERFLOW;

    n = g_ops.access_process_vm(task, (unsigned long)addr, (void *)buf, (int)len,
                                RWDRV_FOLL_FORCE | RWDRV_FOLL_WRITE);
    if (n != (long)len) {
        logki("rwdrv: write short want=%llu got=%ld\n", len, n);
        return -EFAULT;
    }
    return 0;
}
