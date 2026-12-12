// rwdrv_proto.c
#include "rwdrv.h"
#include <kpmalloc.h>
#include <log.h>
#include <linux/string.h>
#include <uapi/asm-generic/errno.h>

/* PROBE */
int rwdrv_handle_probe(void __user *ubuf, u64 total_len)
{
    struct rwdrv_probe p;
    u64 feat = RWDRV_FEAT_READ | RWDRV_FEAT_WRITE | RWDRV_FEAT_BATCH |
               RWDRV_FEAT_HWBP | RWDRV_FEAT_HIDE;

    memset(&p, 0, sizeof(p));
    p.magic        = RWDRV_MAGIC;
    p.struct_size  = sizeof(p);
    p.version_code = (2u << 16) | (0u << 8) | 0u;
    p.ver_major    = 2;
    p.ver_minor    = 0;
    p.ver_patch    = 0;
    p.lockless     = 0;
    p.page_size    = 4096;
    p.va_bits      = 48;
    p.tbi0         = 0;
    p.feature_mask = feat;
    memcpy(p.version_str, "2.0.0", 6);

    if (g_ops.copy_to_user(ubuf, &p, sizeof(p))) return -EFAULT;
    return 0;
}

/* Single read / write */
static int handle_single(int write, void __user *ubuf, u64 total_len)
{
    struct rwdrv_req req;
    struct task_struct *task = NULL;
    void *kbuf = NULL;
    int rc;
    u8 __user *udata;

    if (total_len < sizeof(req)) return -EINVAL;
    if (g_ops.copy_from_user(&req, ubuf, sizeof(req))) return -EFAULT;

    if (req.size == 0 || req.size > RWDRV_MAX_SINGLE) return -EOVERFLOW;

    rc = rwdrv_task_resolve(req.pid, &task);
    if (rc) return rc;

    udata = (u8 __user *)ubuf + sizeof(req);
    kbuf = kp_malloc((size_t)req.size);
    if (!kbuf) return -ENOMEM;

    if (!write) {
        rc = rwdrv_mem_read(task, req.addr, kbuf, req.size);
        if (!rc && g_ops.copy_to_user(udata, kbuf, (size_t)req.size)) rc = -EFAULT;
    } else {
        if (g_ops.copy_from_user(kbuf, udata, (size_t)req.size)) { rc = -EFAULT; goto out; }
        rc = rwdrv_mem_write(task, req.addr, kbuf, req.size);
    }

out:
    kp_free(kbuf);
    return rc;
}

int rwdrv_handle_read(void __user *ubuf, u64 total_len)
{
    return handle_single(0, ubuf, total_len);
}

int rwdrv_handle_write(void __user *ubuf, u64 total_len)
{
    return handle_single(1, ubuf, total_len);
}

/* Batch read/write: hdr | entries[count] | data(data_total) */
static int handle_batch(int write, void __user *ubuf, u64 total_len)
{
    struct rwdrv_batch_hdr hdr;
    struct rwdrv_batch_entry *ents = NULL;
    u8 *kdata = NULL;
    u64 i, off, data_off;
    int rc = -EINVAL;
    struct task_struct *task = NULL;

    if (total_len < sizeof(hdr)) return -EINVAL;
    if (g_ops.copy_from_user(&hdr, ubuf, sizeof(hdr))) return -EFAULT;

    if (hdr.count == 0 || hdr.count > RWDRV_MAX_BATCH_ENT) return -EOVERFLOW;
    if (hdr.data_total > RWDRV_MAX_BATCH_TOTAL) return -EOVERFLOW;

    ents = kp_malloc((size_t)hdr.count * sizeof(*ents));
    if (!ents) return -ENOMEM;
    if (g_ops.copy_from_user(ents, (u8 __user *)ubuf + sizeof(hdr),
                             (size_t)hdr.count * sizeof(*ents))) {
        rc = -EFAULT; goto out;
    }

    rc = rwdrv_task_resolve(hdr.pid, &task);
    if (rc) goto out;

    kdata = kp_malloc(hdr.data_total ? (size_t)hdr.data_total : 1);
    if (!kdata) { rc = -ENOMEM; goto out; }

    data_off = sizeof(hdr) + hdr.count * sizeof(*ents);

    if (!write) {
        off = 0;
        for (i = 0; i < hdr.count; i++) {
            u64 sz = ents[i].size;
            if (sz == 0 || off + sz > hdr.data_total) { rc = -EINVAL; goto out; }
            rc = rwdrv_mem_read(task, ents[i].addr, kdata + off, sz);
            if (rc) goto out;
            off += sz;
            ents[i].size = sz;
        }
        if (g_ops.copy_to_user((u8 __user *)ubuf + data_off, kdata,
                               (size_t)hdr.data_total)) rc = -EFAULT;
    } else {
        if (g_ops.copy_from_user(kdata, (u8 __user *)ubuf + data_off,
                                (size_t)hdr.data_total)) { rc = -EFAULT; goto out; }
        off = 0;
        for (i = 0; i < hdr.count; i++) {
            u64 sz = ents[i].size;
            if (sz == 0 || off + sz > hdr.data_total) { rc = -EINVAL; goto out; }
            rc = rwdrv_mem_write(task, ents[i].addr, kdata + off, sz);
            if (rc) goto out;
            off += sz;
        }
    }

out:
    if (kdata) kp_free(kdata);
    if (ents) kp_free(ents);
    return rc;
}

int rwdrv_handle_read_batch(void __user *ubuf, u64 total_len)
{
    return handle_batch(0, ubuf, total_len);
}

int rwdrv_handle_write_batch(void __user *ubuf, u64 total_len)
{
    return handle_batch(1, ubuf, total_len);
}

/* PID by name: degrades until task_struct offsets are verified. */
int rwdrv_handle_get_pid_by_name(void __user *ubuf, u64 total_len)
{
    struct rwdrv_name_req req;
    int pid = 0, rc;
    u32 out;

    if (total_len < sizeof(req)) return -EINVAL;
    if (g_ops.copy_from_user(&req, ubuf, sizeof(req))) return -EFAULT;
    req.name[sizeof(req.name) - 1] = '\0';

    rc = rwdrv_task_by_name(req.name, &pid);
    if (rc) return rc;

    out = (u32)pid;
    if (g_ops.copy_to_user(ubuf, &out, sizeof(out))) return -EFAULT;
    return 0;
}

/* V2P / region enum: need mm_struct offsets; degrade until verified. */
int rwdrv_handle_v2p(void __user *ubuf, u64 total_len)
{
    (void)ubuf; (void)total_len;
    return -EOPNOTSUPP;
}

int rwdrv_handle_enum(void __user *ubuf, u64 total_len)
{
    (void)ubuf; (void)total_len;
    return -EOPNOTSUPP;
}
