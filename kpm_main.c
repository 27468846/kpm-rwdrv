// kpm_main.c
#include <kpmodule.h>
#include <kallsyms.h>
#include <compiler.h>
#include <log.h>
#include <linux/kernel.h>
#include <linux/string.h>
#include "rwdrv.h"

KPM_NAME("kpm-rwdrv");
KPM_VERSION("1.0.0");
KPM_LICENSE("GPL");
KPM_AUTHOR("doubao");
KPM_DESCRIPTION("KernelPatch memory read/write driver (cross-process VM I/O)");

static long rwdrv_module_init(const char *args, const char *event, void *__user reserved)
{
    int rc;

    (void)args; (void)event; (void)reserved;
    logki("rwdrv: init event=%s\n", event ? event : "null");

    rc = rwdrv_sym_init();
    if (rc) return rc;

    rc = chan_syscall_install();
    if (rc) return rc;

    logki("rwdrv: ready (read/write/batch; v2p/enum stage 2)\n");
    return 0;
}

static long rwdrv_ctl0(const char *ctl_args, char *__user out_msg, int outlen)
{
    char buf[160];
    int n;

    (void)ctl_args;

    n = snprintf(buf, sizeof(buf),
                 "features=read|write|batch v2p=stage2 enum=stage2 access_vm=%llx root_only=1",
                 (u64)g_ops.access_process_vm);

    if (n > 0 && g_ops.copy_to_user && outlen > 0) {
        int len = n < outlen ? n : outlen;
        g_ops.copy_to_user(out_msg, buf, len);
    }
    return 0;
}

static long rwdrv_module_exit(void *__user reserved)
{
    (void)reserved;
    chan_syscall_uninstall();
    logki("rwdrv: exit\n");
    return 0;
}

KPM_INIT(rwdrv_module_init);
KPM_CTL0(rwdrv_ctl0);
KPM_EXIT(rwdrv_module_exit);
