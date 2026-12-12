// chan_syscall.c
// Channel: hook __NR_getresuid(148), dispatch by magic command number.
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
    case RWDRV_CMD_GET_PID_BY_NAME:
        return rwdrv_handle_get_pid_by_name(buf, len);

    case RWDRV_CMD_HWBP_HOOK:
        return rwdrv_handle_hwbp_hook(buf, len);
    case RWDRV_CMD_HWBP_UNHOOK:
        return rwdrv_handle_hwbp_unhook(buf, len);
    case RWDRV_CMD_HWBP_ENABLE:
        return rwdrv_handle_hwbp_enable(buf, len);
    case RWDRV_CMD_HWBP_DISABLE:
        return rwdrv_handle_hwbp_disable(buf, len);
    case RWDRV_CMD_HWBP_QUERY:
        return rwdrv_handle_hwbp_query(buf, len);
    case RWDRV_CMD_HWBP_OVERRIDE:
        return rwdrv_handle_hwbp_override(buf, len);
    case RWDRV_CMD_HWBP_AUTO:
        return rwdrv_handle_hwbp_auto(buf, len);
    case RWDRV_CMD_HWBP_SET_SKIP:
        return rwdrv_handle_hwbp_skip(buf, len);

    case RWDRV_CMD_MAPS_ADD:
        return rwdrv_handle_maps_add(buf, len);
    case RWDRV_CMD_MAPS_REMOVE:
        return rwdrv_handle_maps_remove(buf, len);
    case RWDRV_CMD_PTRACE_ENABLE:
        return rwdrv_handle_ptrace_enable(buf, len);
    case RWDRV_CMD_PTRACE_DISABLE:
        return rwdrv_handle_ptrace_disable(buf, len);
    case RWDRV_CMD_HIDE_PID:
        return rwdrv_handle_hide_pid(buf, len);
    case RWDRV_CMD_UNHIDE_PID:
        return rwdrv_handle_unhide_pid(buf, len);

    default:
        return -EINVAL;
    }
}

static int known_magic(u64 magic)
{
    switch (magic) {
    case RWDRV_MAGIC:
    case RWDRV_CMD_PROBE:
    case RWDRV_CMD_READ:
    case RWDRV_CMD_WRITE:
    case RWDRV_CMD_READ_BATCH:
    case RWDRV_CMD_WRITE_BATCH:
    case RWDRV_CMD_V2P_BATCH:
    case RWDRV_CMD_ENUM_REGIONS:
    case RWDRV_CMD_GET_PID_BY_NAME:
    case RWDRV_CMD_HWBP_HOOK:
    case RWDRV_CMD_HWBP_UNHOOK:
    case RWDRV_CMD_HWBP_ENABLE:
    case RWDRV_CMD_HWBP_DISABLE:
    case RWDRV_CMD_HWBP_QUERY:
    case RWDRV_CMD_HWBP_OVERRIDE:
    case RWDRV_CMD_HWBP_AUTO:
    case RWDRV_CMD_HWBP_SET_SKIP:
    case RWDRV_CMD_MAPS_ADD:
    case RWDRV_CMD_MAPS_REMOVE:
    case RWDRV_CMD_PTRACE_ENABLE:
    case RWDRV_CMD_PTRACE_DISABLE:
    case RWDRV_CMD_HIDE_PID:
    case RWDRV_CMD_UNHIDE_PID:
        return 1;
    default:
        return 0;
    }
}

static void chan_before(hook_fargs4_t *args, void *udata)
{
    u64 magic = syscall_argn(args, 0);
    void __user *buf = (void __user *)syscall_argn(args, 1);
    u64 len = syscall_argn(args, 2);
    int rc;

    (void)udata;

    if (!known_magic(magic)) return;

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
