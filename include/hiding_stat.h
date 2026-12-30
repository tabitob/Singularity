#ifndef HIDING_STAT_H
#define HIDING_STAT_H

#include <linux/types.h>

notrace bool unlink_path_is_protected(const char __user *upath);
#include <linux/fs.h>

/* Operator unlock token present (time-bounded, derived path). */
bool nch_unlock_active(void);
bool nch_unlock_cached_state(void);

bool should_hide_path(const char __user *pathname);
bool should_hide_path_at(int dfd, const char __user *pathname);
notrace bool should_hide_path_kern(const char *kpath);
notrace bool should_hide_path_kern_atomic(const char *kpath);
/* Resolved-dentry check for the kprobe VFS backstop: true when the
 * procfs dentry chain names a hidden PID (and is not the caller's own
 * tgid). Catches dirfd/symlink aliases after lookup. */
notrace bool nch_dentry_hidden_proc_pid(const struct dentry *dentry);
notrace void nch_unlink_bypass_enter(void);
notrace void nch_unlink_bypass_leave(void);
bool nch_canon_path(int dfd, const char __user *upath, char *buf, size_t bufsz);
/* INT3-safe path test (pagefault_disable + percpu buffer), shared by the
 * <4.17 kprobe hooks: true = the path must be hidden or denied. */
bool nch_k_path_blocked(const char __user *upath);
/* Same, resolving a relative path against dfd (or AT_FDCWD cwd) with
 * fget/get_fs_pwd + d_path and lexical ./.. normalization. */
bool nch_k_path_blocked_at(int dfd, const char __user *upath);
/* Defined in modules/open.c: whole-file secrets
 * (/proc/kcore, /proc/vmallocinfo, /proc/vmcore). */
bool is_blocked_proc_path(const char __user *pathname);
bool unlink_path_is_protected_at(int dfd, const char __user *upath);
int hiding_stat_init(void);
void hiding_stat_exit(void);

#endif