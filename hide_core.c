// hide_core.c
// 隐藏子系统聚合：统一 init / cleanup  Maps / Ptrace / Task 三个子模块。
#include "rwdrv.h"
#include <log.h>

extern int  rwdrv_maps_init(void);
extern void rwdrv_maps_cleanup(void);
extern int  rwdrv_ptrace_init(void);
extern void rwdrv_ptrace_cleanup(void);
extern int  rwdrv_task_hide_init(void);
extern void rwdrv_task_hide_cleanup(void);

int rwdrv_hide_init(void)
{
    rwdrv_maps_init();
    rwdrv_ptrace_init();
    rwdrv_task_hide_init();
    logki("rwdrv: hide subsystem ready (maps/ptrace; task hide pending offsets)\n");
    return 0;
}

void rwdrv_hide_cleanup(void)
{
    rwdrv_task_hide_cleanup();
    rwdrv_ptrace_cleanup();
    rwdrv_maps_cleanup();
}
