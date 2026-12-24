#ifndef BOOT_CAMOUFLAGE_H
#define BOOT_CAMOUFLAGE_H
#include <linux/version.h>

int  boot_camouflage_init(void);
void boot_camouflage_exit(void);
void bc_try_hash_subst(int fd, const char __user *ubuf, size_t count);
void bc_reload_hash(void);
bool bc_stat_hit(u64 ino, u64 dev);
#if LINUX_VERSION_CODE >= KERNEL_VERSION(4,11,0)
bool bc_statx_hit(u64 ino, u32 major, u32 minor);
#endif
/* ia32 `struct stat64` (arch/x86/include/uapi/asm/stat.h): 96 bytes with
 * 32-bit longs; a 64-bit build of that header uses 64-bit longs, so the
 * layout is spelled out with fixed-width fields. */
struct nch_stat64_ia32 {
    u64 st_dev;
    u8  __pad0[4];
    u32 __st_ino;
    u32 st_mode;
    u32 st_nlink;
    u32 st_uid;
    u32 st_gid;
    u64 st_rdev;
    u8  __pad3[4];
    s64 st_size;
    u32 st_blksize;
    u64 st_blocks;
    u32 st_atime;
    u32 st_atime_nsec;
    u32 st_mtime;
    u32 st_mtime_nsec;
    u32 st_ctime;
    u32 st_ctime_nsec;
    u64 st_ino;
} __packed;

void bc_stat_fix(struct stat *st);
void bc_stat_fix64_ia32(void *ks);
#if LINUX_VERSION_CODE >= KERNEL_VERSION(4,11,0)
void bc_statx_fix(struct statx *stx);
#endif
#if defined(CONFIG_X86_64) || defined(CONFIG_ARM64) || defined(CONFIG_RISCV)
void bc_stat_fix_compat(void *kcs);
#endif

#endif
