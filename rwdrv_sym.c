// rwdrv_sym.c
#include "rwdrv.h"
#include <kallsyms.h>
#include <log.h>
#include <linux/string.h>

struct rwdrv_ops g_ops;

static unsigned long ksym(const char *name)
{
    if (!kallsyms_lookup_name) return 0;
    return kallsyms_lookup_name(name);
}

static unsigned long ksym2(const char *a, const char *b)
{
    unsigned long v = ksym(a);
    return v ? v : ksym(b);
}

int rwdrv_sym_init(void)
{
    memset(&g_ops, 0, sizeof(g_ops));

    g_ops.find_task_by_vpid = (void *)ksym("find_task_by_vpid");
    g_ops.task_pid_nr_ns    = (void *)ksym2("__task_pid_nr_ns", "task_pid_nr_ns");
    g_ops.access_process_vm = (void *)ksym2("access_process_vm", "__access_process_vm");
    g_ops.copy_from_user    = (void *)ksym2("_copy_from_user", "__copy_from_user");
    g_ops.copy_to_user      = (void *)ksym2("_copy_to_user", "__copy_to_user");

    /* Optional symbols: missing => related subsystem degrades to -EOPNOTSUPP. */
    g_ops.get_task_mm       = (void *)ksym("get_task_mm");
    g_ops.mmput             = (void *)ksym("mmput");

    logki("rwdrv: find_task=%llx pid_nr=%llx access_vm=%llx c2u=%llx c4u=%llx get_mm=%llx mmput=%llx\n",
          (u64)g_ops.find_task_by_vpid, (u64)g_ops.task_pid_nr_ns,
          (u64)g_ops.access_process_vm, (u64)g_ops.copy_to_user,
          (u64)g_ops.copy_from_user, (u64)g_ops.get_task_mm, (u64)g_ops.mmput);

    if (!g_ops.access_process_vm || !g_ops.copy_from_user || !g_ops.copy_to_user) {
        logke("rwdrv: core symbols missing, abort\n");
        return -1;
    }
    return 0;
}
