// chan_syscall.c
// 通信通道：hook __NR_getresuid(148)，以 magic 命令号作为 arg0 分派。
#include "rwdrv.h"
#include <hook.h>
#include <syscall.h>
#include <log.h>
#include <uapi/asm-generic/unistd.h>
#include <uapi/asm-generic/errno.h>

#ifndef __NR_getresuid
#define __NR_getresuid 148
#endif

static int dispatch(u64 magic, void __user *buf, u64 len)
{
    switch (magic) {
    case RWDRV_MAGIC:
    case RWDRV_CMD_PROBE:
        return rwdrv_handle_probe(buf, len);
    case RWDRV_CMD_READ:
        return rwdrv_handle_read(buf, len);
    case RWDRV_CMD_WRITE:
        return rwdrv_handle_write(buf, len);
    case RWDRV_CMD_READ_BATCH:
        return rwdrv_handle_read_batch(buf, len);
    case RWDRV_CMD_WRITE_BATCH:
        return rwdrv_handle_write_batch(buf, len);
    case RWDRV_CMD_V2P_BATCH:
        return rwdrv_handle_v2p(buf, len);
    case RWDRV_CMD_ENUM_REGIONS:
        return rwdrv_handle_enum(buf, len);
    default:
        return -EINVAL;
    }
}

static void chan_before(hook_fargs4_t *args, void *udata)
{
    u64 magic = syscall_argn(args, 0);
    void __user *buf = (void __user *)syscall_argn(args, 1);
    u64 len = syscall_argn(args, 2);
    int rc;

    (void)udata;

    /* 只接管我们自己的 magic，其余原样放行 */
    switch (magic) {
    case RWDRV_MAGIC:
    case RWDRV_CMD_PROBE:
    case RWDRV_CMD_READ:
    case RWDRV_CMD_WRITE:
    case RWDRV_CMD_READ_BATCH:
    case RWDRV_CMD_WRITE_BATCH:
    case RWDRV_CMD_V2P_BATCH:
    case RWDRV_CMD_ENUM_REGIONS:
        break;
    default:
        return;
    }

    if (!rwdrv_caller_is_root()) {
        args->skip_origin = 1;
        args->ret = (u64)(-EPERM);
        return;
    }

    rc = dispatch(magic, buf, len);
    args->skip_origin = 1;
    args->ret = (u64)rc;
}

static void chan_after(hook_fargs4_t *args, void *udata)
{
    (void)args; (void)udata;
}

int chan_syscall_install(void)
{
    hook_err_t err = hook_syscalln(__NR_getresuid, 3,
                                   (void *)chan_before, (void *)chan_after, 0);
    if (err) {
        logke("rwdrv: getresuid hook failed: %d\n", err);
        return -1;
    }
    logki("rwdrv: getresuid channel installed (nr=%d)\n", __NR_getresuid);
    return 0;
}

void chan_syscall_uninstall(void)
{
    unhook_syscalln(__NR_getresuid, (void *)chan_before, (void *)chan_after);
}
