// kpm_main.c
#include <kpmodule.h>
#include <kallsyms.h>
#include <compiler.h>
#include <log.h>
#include <linux/kernel.h>
#include <linux/string.h>
#include "rwdrv.h"

KPM_NAME("kpm-rwdrv");
KPM_VERSION("2.0.0");
KPM_LICENSE("GPL");
KPM_AUTHOR("doubao");
KPM_DESCRIPTION("KernelPatch memory R/W + HWBP observer + traces hide (KPM)");

static long rwdrv_module_init(const char *args, const char *event, void *__user reserved)
{
    int rc;

    (void)args; (void)event; (void)reserved;
    logki("rwdrv: init event=%s\n", event ? event : "null");

    rc = rwdrv_sym_init();
    if (rc) return rc;

    rwdrv_hwbp_init();
    rwdrv_hide_init();

    rc = chan_syscall_install();
    if (rc) return rc;

    logki("rwdrv: ready (rw/batch + hwbp + maps/ptrace hide)\n");
    return 0;
}

static long rwdrv_ctl0(const char *ctl_args, char *__user out_msg, int outlen)
{
    char buf[192];
    int n;

    (void)ctl_args;

    n = snprintf(buf, sizeof(buf),
                 "v=2.0.0 rw=1 batch=1 hwbp=1 hide=maps|ptrace v2p=opnotsupp enum=opnotsupp taskhide=opnotsupp root_only=1");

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
    rwdrv_hide_cleanup();
    rwdrv_hwbp_cleanup();
    logki("rwdrv: exit\n");
    return 0;
}

KPM_INIT(rwdrv_module_init);
KPM_CTL0(rwdrv_ctl0);
KPM_EXIT(rwdrv_module_exit);
