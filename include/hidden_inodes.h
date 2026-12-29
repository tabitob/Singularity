#ifndef HIDDEN_INODES_H
#define HIDDEN_INODES_H
#include <linux/types.h>
#include <linux/statfs.h>
#include <linux/kernel.h>
#include <linux/fs.h>
/* Per-superblock count of live inodes whose names the hiding layers
 * suppress. statfs/fstatfs subtract it from f_ffree so `df -i` does not
 * show a delta when a hidden file is created or removed.
 *
 * Accounting is exact only for hidden-named entries: the count is bumped
 * when a create of a hidden name succeeds and dropped when its unlink
 * succeeds. Files that were already on disk when the module armed are
 * counted at init by a bounded scan of the persistence directories. */
void nch_hidden_ino_add(struct inode *inode);
/* Raw (dev, ino) registration for sockets classified hidden by the network
 * layer (e.g. a UDP socket on the hidden port).  Unlike nch_hidden_ino_add
 * this does NOT touch the per-superblock statfs counter, and the lookup
 * bypasses dentry-name verification because sockfs dentries are always
 * named "socket:[ino]". */
void nch_hidden_ino_add_sock(struct inode *inode);
bool nch_hidden_ino_hit_sock(const struct inode *inode);
/* v8.12: value-keyed (dev, ino) capture for destructive ops — the values
 * survive the file's death, so unlink can capture before, drop after. */
struct nch_hidden_key {
    dev_t dev;
    u64 ino;
    bool valid;
};

void nch_ino_key_path(int dfd, const char __user *pathname,
                      struct nch_hidden_key *k);
void nch_hidden_key_del(const struct nch_hidden_key *k);
/* True when the inode is a tracked hidden artifact (locks_show filter). */
bool nch_hidden_ino_hit(const struct inode *inode);
/* Same, verified against live dentries: filesystems recycle inode
 * numbers, so a stale tracked slot must not over-hide a reused (dev,
 * ino) pair (loop20 F-1). */
bool nch_hidden_ino_hit_verified(const struct inode *inode);
/* /proc/locks line filter: hook over locks_show (static, kallsyms-
 * resolved). Suppresses lines whose file_lock targets a tracked hidden
 * inode — the orphan-inode oracle from the loop7 pre-audit. */
notrace int nch_locks_filter_init(void);
notrace void nch_locks_filter_exit(void);
/* /proc/<pid>/fdinfo/<fd> inode filter: hook over seq_fdinfo_open
 * (unique static in fs/proc/fd.c). Denies the fdinfo open with ENOENT
 * when the held file is a tracked hidden inode, mirroring the locks_show
 * filter and the armed stat/open ENOENT semantics. */
notrace int nch_fdinfo_filter_init(void);
notrace void nch_fdinfo_filter_exit(void);
/* Resolve a user path and add/drop its inode's superblock counter. No-op
 * when the path does not resolve. */
void nch_ino_add_path(int dfd, const char __user *pathname);
void nch_ino_del_path(int dfd, const char __user *pathname);
/* Sleep-free variant for the <4.17 kprobe tier: add the inode held by the
 * caller's fd (the O_CREAT open's fresh return value). */
void nch_hidden_ino_add_fd(int fd);
/* Same locked fd lookup, but reports whether the held file is a tracked
 * hidden inode. Sleep-free: callable from a kprobe pre_handler (the
 * <4.17 linkat AT_EMPTY_PATH leg). */
bool nch_hidden_ino_fd_hidden(int fd);
/* Resolve BEFORE a destructive op (unlink needs the inode to still exist),
 * then drop the counter after it succeeds. */
struct super_block *nch_sb_of_path(int dfd, const char __user *pathname);
void nch_hidden_ino_del_sb(struct super_block *sb);
int  nch_hidden_ino_init(void);
void nch_hidden_ino_exit(void);
/* True when the inode's superblock has at least one hidden inode. */
bool nch_sb_has_hidden(struct super_block *sb);
/* Subtract the hidden count from f_ffree of a kernel statfs buffer. */
void nch_statfs_adjust(struct kstatfs *buf, struct super_block *sb);
#endif
