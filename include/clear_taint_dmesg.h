#ifndef CLEAR_TAINT_DMESG_H
#define CLEAR_TAINT_DMESG_H
#include <linux/string.h>
#include <linux/version.h>
int clear_taint_dmesg_init(void);
void clear_taint_dmesg_exit(void);
/* Defined in modules/clear_taint_dmesg.c: whole-file secrets
 * (/proc/kcore, /proc/vmallocinfo, /proc/vmcore), decided on the file's
 * procfs superblock. Also used by modules/hooks_write.c to deny a zero-copy
 * SOURCE descriptor (splice/sendfile/copy_file_range), which never enters a
 * read syscall. */
struct file;
bool is_blocked_proc_file(struct file *file);
/* True when the file is any read-filtered source (whole-file secret or a
 * procfs/cgroup/sockstat file whose read output is rewritten). Used by
 * zero-copy paths (sendfile/splice/copy_file_range) so they cannot bypass
 * the read-side filters. */
bool nch_proc_read_filtered(struct file *file);

/* Zero a heap buffer before freeing it: the write hooks hold full copies of
 * journalctl/dmesg/sha256sum output that a dump should not recover. The
 * caller passes the size it filled: kvmalloc may return vmalloc memory,
 * where ksize() is not defined. */
static inline void nch_wipe_free(const void *buf, size_t len)
{
    if (!buf)
        return;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(3, 18, 0)
    memzero_explicit((void *)buf, len);   /* not elided under LTO */
#else
    memset((void *)buf, 0, len);          /* < 3.18 has no memzero_explicit */
#endif
    kvfree((void *)buf);
}

/* Whole-file proc secrets, by basename: no filtered view is safe.
 * /proc/kcore is process memory, /proc/vmallocinfo maps the module_alloc
 * region, /proc/vmcore is the kdump crash image (kdump kernels only).
 * Every caller (string or struct file) must use this one list. */
static inline bool nch_proc_secret_name(const char *name)
{
    return name && (strcmp(name, "kcore") == 0 ||
                    strcmp(name, "vmallocinfo") == 0 ||
                    strcmp(name, "vmcore") == 0);
}
#endif
