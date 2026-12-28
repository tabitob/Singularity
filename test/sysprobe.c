/* sysprobe.c — raw-ABI probes for the battery (built on the host, static).
 *
 *   sysprobe oldstat <path>     ia32 syscall 106 (int 0x80) -> rc (expect -2)
 *   sysprobe oldlstat <path>    ia32 syscall 107 (int 0x80) -> rc (expect -2)
 *   sysprobe stat64 <path>      ia32 syscall 195 -> st_size decimal
 *   sysprobe lstat64 <path>     ia32 syscall 196 -> st_size decimal
 *   sysprobe fstat64 <path>     ia32 syscall 197 (fd from a native open)
 *   sysprobe write32 <text>     ia32 syscall 4 on fd 1 -> rc (hash subst probe)
 *   sysprobe n2h32 <path>       ia32 syscall 341 -> handle bytes printed
 *   sysprobe obh32 <mfd>        ia32 syscall 342 -> rc (handle-open oracle)
 *   sysprobe fanotify32 <path>  ia32 syscall 339 -> rc (compat oracle probe)
 *   sysprobe openat2_32 <path>  ia32 syscall 437 (O_RDONLY) -> rc (openat2 parity)
 *   sysprobe ioprio_set32 <pid> ia32 syscall 289 -> rc (ioprio oracle probe)
 *   sysprobe bpf32 <key>        ia32 syscall 357 -> update/lookup hidden-key filter
 *   sysprobe getdents78 <dir>   x64 syscall 78  -> names, one per line
 *   sysprobe getdents64 <dir>   x64 syscall 217 -> names, one per line
 *
 * int 0x80 from a 64-bit process is routed to the ia32 compat handlers, so
 * the 32-bit stat/getdents paths can be exercised without a 32-bit libc.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/prctl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

static long i32(long nr, long a, long b, long c)
{
    long r;
    __asm__ volatile("int $0x80" : "=a"(r)
                     : "a"(nr), "b"(a), "c"(b), "d"(c) : "memory");
    /* int 0x80 returns the 32-bit EAX zero-extended into RAX: a -ENOENT
     * comes back as 4294967294, not -2. Sign-extend the low 32 bits so
     * callers can compare against errno values. */
    return (long)(int)r;
}

/* Six-register variant for syscalls whose ia32 prototype takes 6 args
 * (fanotify_mark under ARCH_SPLIT_ARG64): ebx, ecx, edx, esi, edi, ebp in
 * syscall order. bp is the 6th register arg — without it a stack-passed
 * pointer cannot be exercised at all. */
static long i32_6(long nr, long a, long b, long c, long d, long e, long f)
{
    long r;
    /* rbp is the frame pointer: GCC with an input-only "bp" constraint
     * never materialises the load (verified: no rbp write before int $0x80
     * in the -O2 binary). Write it explicitly and list it clobbered. */
    __asm__ volatile("movq %7, %%rbp\n\t"
                     "int $0x80"
                     : "=a"(r)
                     : "a"(nr), "b"(a), "c"(b), "d"(c),
                       "S"(d), "D"(e), "r"(f)
                     : "rbp", "memory");
    return (long)(int)r;
}

/* Five-register ia32 variant: ebx, ecx, edx, esi, edi in syscall order.
 * Explicit loads for every register — the i32_6 lesson: at -O2 GCC does not
 * materialise input-only constraints it believes are already live (verified:
 * an earlier n2h32 build jumped to int $0x80 with stale rbx/rsi -> EFAULT,
 * and a rewrite that dropped the "a" input ran with garbage eax -> ENOSYS). */
static long i32_5(long nr, long a, long b, long c, long d, long e)
{
    long r;
    __asm__ volatile("movq %2, %%rbx\n\t"
                     "movq %3, %%rcx\n\t"
                     "movq %4, %%rdx\n\t"
                     "movq %5, %%rsi\n\t"
                     "movq %6, %%rdi\n\t"
                     "int $0x80"
                     : "=a"(r)
                     : "a"(nr), "r"(a), "r"(b), "r"(c), "r"(d), "r"(e)
                     : "rbx", "rcx", "rdx", "rsi", "rdi", "memory");
    return (long)(int)r;
}

/* Three-register ia32 variant: ebx, ecx, edx in syscall order. */
static long i32_3(long nr, long a, long b, long c)
{
    long r;
    __asm__ volatile("movq %2, %%rbx\n\t"
                     "movq %3, %%rcx\n\t"
                     "movq %4, %%rdx\n\t"
                     "int $0x80"
                     : "=a"(r)
                     : "a"(nr), "r"(a), "r"(b), "r"(c)
                     : "rbx", "rcx", "rdx", "memory");
    return (long)(int)r;
}

/* ia32 struct stat64 (96 bytes) — only st_size is read here. */
struct i32_stat64 {
    uint64_t st_dev;
    uint8_t  pad0[4];
    uint32_t __st_ino;
    uint32_t st_mode;
    uint32_t st_nlink;
    uint32_t st_uid;
    uint32_t st_gid;
    uint64_t st_rdev;
    uint8_t  pad3[4];
    int64_t  st_size;
} __attribute__((packed));
/* int 0x80 truncates pointers to 32 bits: every buffer handed to the ia32
 * syscalls must live in the low 4 GB (static .bss of a non-PIE binary). */
static char i32_path[512];
static char i32_path2[512];
static unsigned char i32_buf[256] __attribute__((aligned(8)));
/* write32 payload: must sit in .bss so int 0x80 sees the low-4GB pointer. */
static char i32_text[256] __attribute__((aligned(8)));
/* ia32 bpf(): attr/key/value buffers must live below 4 GiB (int 0x80).
 * Minimal map-create layout avoids depending on linux/bpf.h on 3.10/4.4
 * guest headers where the bpf UAPI header may be absent. */
struct nch_bpf_map_create {
    uint32_t map_type;
    uint32_t key_size;
    uint32_t value_size;
    uint32_t max_entries;
    uint32_t map_flags;
    uint32_t inner_map_fd;
    uint32_t numa_node;
    char map_name[16];
};
#ifndef SYS_bpf
#define SYS_bpf 321
#endif
static unsigned char i32_bpf_attr[128] __attribute__((aligned(8)));
static unsigned int i32_bpf_key[2] __attribute__((aligned(8)));
static unsigned char i32_bpf_val[16] __attribute__((aligned(8)));
/* obh32 handle buffer: ia32 struct file_handle = 4-byte handle_bytes +
 * 4-byte handle_type + MAX_HANDLE_SZ payload. Low-4GB (int 0x80). */
static char i32_handle[136] __attribute__((aligned(8)));
/* name_to_handle_at's mount-id out-param: ALSO low-4GB. A stack &mnt
 * truncates to garbage under int 0x80's 32-bit arg narrowing and the
 * kernel's put_user faults -> EFAULT even though path+handle are fine
 * (verified: static mnt -> rc=0 bytes=8 mid=29, stack mnt -> -14). */
static int i32_mnt;
/* One C23-ia32 flow against one name pair: create the plain file, mint its
 * handle via ia32 name_to_handle_at (nr 341), rename the file onto the
 * target name, replay the pre-rename handle through ia32 open_by_handle_at
 * (nr 342), THEN re-mint on the now-existing target name. The re-mint must
 * only run after the file is there, otherwise a missing path's ENOENT is
 * indistinguishable from the hook denial (vacuous PASS). Everything runs in
 * this process so the handle buffer (low-4GB .bss) stays valid. The module
 * must deny the renamed inode by DENTRY NAME (nch_handle_opened) and deny
 * the direct re-mint on the hidden name (hook_name_to_handle_at32); a plain
 * control must still open.
 * tag: "HIDDEN" (target = hidden-pattern name) or "CONTROL" (plain).
 * Output lines (grep targets for the battery):
 *   <tag> MINTFAIL <rc>      mint/mount-fd/rename failed (kernel artefact)
 *   <tag> MINTDENIED <rc>    re-mint on the hidden name denied (want -2)
 *   <tag> MINTLEAK <rc>      re-mint on the hidden name SUCCEEDED (leak)
 *   <tag> DENIED <rc>        open_by_handle_at denied (want -2)
 *   <tag> OPENED <rc>        open_by_handle_at SUCCEEDED (control)
 *   <tag> ABSENT <rc>        ia32 table lacks 341/342 (-ENOSYS): the
 *                            oracle is unreachable for 32-bit callers,
 *                            verified absence (same contract as C6). */
static void obh_flow(const char *plain, const char *hidden, const char *tag)
{
    long rc;
    int mfd, is_hidden;
    char dir[512];
    char *slash;

    is_hidden = (strcmp(tag, "HIDDEN") == 0);

    /* (1) The file must EXIST for the mint: name_to_handle_at on a
     * missing path is ENOENT (indistinguishable from a hook denial). */
    {
        int fd = open(plain, O_RDWR | O_CREAT, 0644);
        if (fd < 0) {
            printf("%s MINTFAIL %d\n", tag, -errno);
            return;
        }
        close(fd);
    }

    /* (2) The ONLY pre-rename mint: handle for the PLAIN dentry (keep the
     * two-call EOVERFLOW dance). */
    snprintf(i32_path, sizeof(i32_path), "%s", plain);
    *(unsigned int *)i32_handle = 128;   /* handle_bytes in */
    rc = i32_5(341, -100, (long)i32_path, (long)i32_handle,
               (long)&i32_mnt, 0);
    if (rc == -75) {   /* EOVERFLOW: retry with the required size */
        unsigned int need = *(unsigned int *)i32_handle;
        if (need <= 128) {
            *(unsigned int *)i32_handle = 128;
            rc = i32_5(341, -100, (long)i32_path, (long)i32_handle,
                       (long)&i32_mnt, 0);
        } else {
            rc = -75;   /* larger than our buffer: give up */
        }
    }
    if (rc != 0) {
        if (rc == -38)
            printf("%s ABSENT %ld\n", tag, rc);
        else
            printf("%s MINTFAIL %ld\n", tag, rc);
        return;
    }

    /* (3) Mount fd for open_by_handle_at (a mount fd, NOT the mount_id). */
    snprintf(dir, sizeof(dir), "%s", plain);
    slash = strrchr(dir, '/');
    if (slash)
        *slash = 0;
    else
        strcpy(dir, ".");
    mfd = open(dir[0] ? dir : "/", O_RDONLY | O_DIRECTORY);
    if (mfd < 0) {
        printf("%s MINTFAIL %d\n", tag, -errno);
        return;
    }

    /* (4) Rename the inode onto the target name; the handle we hold was
     * minted on the plain name (pre-rename). */
    if (rename(plain, hidden) != 0) {
        printf("%s MINTFAIL %d\n", tag, -errno);
        close(mfd);
        return;
    }

    /* (5) Replay the pre-rename handle: nch_handle_opened keys on the
     * dentry NAME, so a hidden-name dentry must be denied even though the
     * handle is inode-based. The control (plain target name) still opens. */
    rc = i32_3(342, mfd, (long)i32_handle, 0);
    if (rc >= 0) {
        close((int)rc);
        printf("%s OPENED %ld\n", tag, rc);
    } else {
        printf("%s %s %ld\n", tag,
               rc == -2 ? "DENIED" : (rc == -38 ? "ABSENT" : "OPENFAIL"),
               rc);
    }
    close(mfd);

    /* (6) Re-mint directly on the now-existing target name: for the
     * hidden name the name_to_handle_at hook must deny it (real -2, not a
     * missing-path ENOENT). The control name is expected to mint, so only
     * the HIDDEN tag reports MINTDENIED/MINTLEAK. */
    if (is_hidden) {
        snprintf(i32_path, sizeof(i32_path), "%s", hidden);
        *(unsigned int *)i32_handle = 128;
        rc = i32_5(341, -100, (long)i32_path, (long)i32_handle,
                   (long)&i32_mnt, 0);
        if (rc == 0)
            printf("%s MINTLEAK %ld\n", tag, rc);
        else if (rc == -2)
            printf("%s MINTDENIED %ld\n", tag, rc);
        else if (rc == -38)
            printf("%s ABSENT %ld\n", tag, rc);
        else
            printf("%s MINTFAIL %ld\n", tag, rc);
    }
    unlink(hidden);   /* best-effort: hidden unlink is denied under arm */
}

static void dump_dirents(int fd, int is64)
{
    char buf[8192];
    long n = syscall(is64 ? SYS_getdents64 : SYS_getdents, fd, buf, sizeof(buf));
    long off = 0;
    if (n < 0) {
        printf("ERR %ld\n", n);
        return;
    }
    while (off < n) {
        const char *name;
        unsigned short reclen;
        if (is64) {
            struct { uint64_t ino; int64_t off; unsigned short reclen;
                     unsigned char type; char name[]; }
                __attribute__((packed)) *d = (void *)(buf + off);
            reclen = d->reclen;
            name = d->name;
        } else {
            struct { unsigned long ino; unsigned long off;
                     unsigned short reclen; char name[]; } *d =
                (void *)(buf + off);
            reclen = d->reclen;
            name = d->name;
        }
        if (reclen == 0)
            break;
        printf("%s\n", name);
        off += reclen;
    }
}


int main(int argc, char **argv)
{
    if (argc < 3) {
        fprintf(stderr,
                "usage: %s oldstat|oldlstat|stat64|lstat64|fstat64|getdents78|getdents64|fanotify32|fsconfig32|move_mount32|write32|n2h32|obh32|ioprio_set32 <arg>\n",
                argv[0]);
        return 2;
    }
    if (strcmp(argv[1], "oldstat") == 0) {
        long rc;
        snprintf(i32_path, sizeof(i32_path), "%s", argv[2]);
        rc = i32(106, (long)i32_path, (long)i32_buf, 0);
        printf("%ld\n", rc);
        return 0;
    }
    if (strcmp(argv[1], "oldlstat") == 0) {
        long rc;
        snprintf(i32_path, sizeof(i32_path), "%s", argv[2]);
        rc = i32(107, (long)i32_path, (long)i32_buf, 0);
        printf("%ld\n", rc);
        return 0;
    }
    if (strcmp(argv[1], "stat64") == 0) {
        struct i32_stat64 *st = (void *)i32_buf;
        long rc;
        snprintf(i32_path, sizeof(i32_path), "%s", argv[2]);
        memset(i32_buf, 0, sizeof(i32_buf));
        rc = i32(195, (long)i32_path, (long)i32_buf, 0);
        if (rc < 0) {
            printf("ERR %ld\n", rc);
            return 0;
        }
        printf("%lld\n", (long long)st->st_size);
        return 0;
    }
    if (strcmp(argv[1], "lstat64") == 0) {
        struct i32_stat64 *st = (void *)i32_buf;
        long rc;
        snprintf(i32_path, sizeof(i32_path), "%s", argv[2]);
        memset(i32_buf, 0, sizeof(i32_buf));
        rc = i32(196, (long)i32_path, (long)i32_buf, 0);
        if (rc < 0) {
            printf("ERR %ld\n", rc);
            return 0;
        }
        printf("%lld\n", (long long)st->st_size);
        return 0;
    }
    if (strcmp(argv[1], "fstat64") == 0) {
        /* ia32 fstat64 (nr 197): fd from a native open, 96-byte struct. */
        int fd = open(argv[2], O_RDONLY);
        struct i32_stat64 *st = (void *)i32_buf;
        long rc;
        if (fd < 0) {
            printf("ERR %d\n", -errno);
            return 0;
        }
        memset(i32_buf, 0, sizeof(i32_buf));
        rc = i32(197, fd, (long)i32_buf, 0);
        close(fd);
        if (rc < 0) {
            printf("ERR %ld\n", rc);
            return 0;
        }
        printf("%lld\n", (long long)st->st_size);
        return 0;
    }
    if (strcmp(argv[1], "fstatat64") == 0) {
        /* ia32 fstatat64 (nr 300): AT_FDCWD + low-4GB path and buffer. */
        struct i32_stat64 *st = (void *)i32_buf;
        long rc;
        snprintf(i32_path, sizeof(i32_path), "%s", argv[2]);
        memset(i32_buf, 0, sizeof(i32_buf));
        rc = i32_5(300, AT_FDCWD, (long)i32_path, (long)i32_buf, 0, 0);
        if (rc < 0) {
            printf("ERR %ld\n", rc);
            return 0;
        }
        printf("%lld\n", (long long)st->st_size);
        return 0;
    }
    if (strcmp(argv[1], "openat2_32") == 0) {
        /* ia32 openat2 (nr 437): (dfd, path, how, usize) = bx,cx,dx,si.
         * O_RDONLY open of a whole-file proc secret must return -ENOENT
         * while a visible control path returns an fd. This exercises the
         * __ia32_sys_openat2 hook and its register mapping without libc. */
        long rc;
        uint64_t *how = (uint64_t *)i32_buf;
        snprintf(i32_path, sizeof(i32_path), "%s", argv[2]);
        memset(i32_buf, 0, 24);
        how[0] = 0;          /* O_RDONLY */
        how[1] = 0;
        how[2] = 0;
        rc = i32_5(437, AT_FDCWD, (long)i32_path, (long)how, 24, 0);
        if (rc >= 0)
            close((int)rc);
        printf("%ld\n", rc);
        return 0;
    }
    if (strcmp(argv[1], "getdents78") == 0 ||
        strcmp(argv[1], "getdents64") == 0) {
        int fd = open(argv[2], O_RDONLY | O_DIRECTORY);
        if (fd < 0) {
            printf("ERR %d\n", -errno);
            return 0;
        }
        dump_dirents(fd, strcmp(argv[1], "getdents64") == 0);
        close(fd);
        return 0;
    }
    if (strcmp(argv[1], "ioprio_set32") == 0 && argc >= 3) {
        long rc = i32_3(289, 1, atoi(argv[2]), 0);
        printf("%ld\n", rc);
        return 0;
    }
    if (strcmp(argv[1], "bpf32") == 0 && argc >= 3) {
        /* Create a native HASH map (key 4, value 8), then exercise the
         * ia32 bpf() entry point (nr 357) for MAP_UPDATE_ELEM/LOOKUP_ELEM.
         * The key is passed as argv[2] so C29 can probe the hidden parent
         * PID from the visible child and a control PID (1). */
        unsigned char attr_buf[128] __attribute__((aligned(8)));
        struct nch_bpf_map_create *attr = (struct nch_bpf_map_create *)attr_buf;
        int fd;
        uint64_t kp, vp;
        long rc;
        memset(attr_buf, 0, sizeof(attr_buf));
        attr->map_type = 1;       /* BPF_MAP_TYPE_HASH */
        attr->key_size = 4;
        attr->value_size = 8;
        attr->max_entries = 4;
        fd = (int)syscall(SYS_bpf, 0 /* MAP_CREATE */, attr_buf, sizeof(attr_buf));
        if (fd < 0) {
            printf("MAPFAIL %d\n", errno);
            return 0;
        }
        i32_bpf_key[0] = (unsigned int)strtoul(argv[2], NULL, 0);
        i32_bpf_key[1] = 0;
        memset(i32_bpf_val, 0x5a, sizeof(i32_bpf_val));
        memset(i32_bpf_attr, 0, sizeof(i32_bpf_attr));
        memcpy(i32_bpf_attr + 0, &fd, 4);
        kp = (uint64_t)(uintptr_t)i32_bpf_key;
        vp = (uint64_t)(uintptr_t)i32_bpf_val;
        memcpy(i32_bpf_attr + 8, &kp, 8);
        memcpy(i32_bpf_attr + 16, &vp, 8);
        rc = i32_3(357, 2 /* UPDATE_ELEM */, (long)i32_bpf_attr, 128);
        printf("UPD %ld\n", rc);
        memset(i32_bpf_val, 0, sizeof(i32_bpf_val));
        vp = (uint64_t)(uintptr_t)i32_bpf_val;
        memcpy(i32_bpf_attr + 16, &vp, 8);
        rc = i32_3(357, 1 /* LOOKUP_ELEM */, (long)i32_bpf_attr, 128);
        printf("LKP %ld\n", rc);
        close(fd);
        return 0;
    }
    if (strcmp(argv[1], "fanotify32") == 0) {
        /* ia32 fanotify_mark (nr 339): exercises __ia32_compat_sys_fanotify_mark
         * with the SPLIT_ARG64 register order — x86_64 selects
         * ARCH_SPLIT_ARG64, so the compat prototype is six 32-bit args
         * (fanotify_fd, flags, mask_lo, mask_hi, dfd, pathname) mapped to
         * bx, cx, dx, si, di, bp by the ia32 entry. The hook reads
         * dfd=di, path=bp; a wrong mapping reads mask_hi/dfd and the probe
         * would pass through unsubstituted (rc 0 or -1 EINVAL instead of
         * -ENOENT for a hidden path). The caller must open a fanotify group
         * itself and pass its fd as argv[3] (mask 1 = FAN_MARK_ADD with
         * nonzero mask, otherwise the kernel rejects with EINVAL before any
         * hook logic). The path must be a low-4GB buffer (i32_path).
         * Prints the raw return value sign-extended (like oldstat). */
        long rc;
        snprintf(i32_path, sizeof(i32_path), "%s", argv[2]);
        rc = i32_6(339, atoi(argv[3]), 1, 1, 0, -100, (long)i32_path);
        printf("%ld\n", rc);
        return 0;
    }
    if (strcmp(argv[1], "n2h32") == 0) {
        /* ia32 name_to_handle_at (nr 341 — the ia32 table number, NOT the
         * x64 303; int 0x80 dispatches the ia32 table where 303/304 are
         * linkat/symlinkat). Prototype (dfd, name, handle, mnt_id, flags)
         * = five args -> bx,cx,dx,si,di in syscall_get_arguments order.
         * The hook reads dfd=bx, name=cx; a wrong mapping faults (EFAULT)
         * or reads the handle buffer as the path (weird errno), never the
         * discriminating -ENOENT for a hidden path. The caller passes a
         * plain (non-hidden) path and gets the raw return value: 0 with
         * handle_bytes filled on success, -75 EOVERFLOW on the first call
         * when handle_bytes was too small (the man-page two-call dance),
         * -2 ENOENT when the module denies a hidden path. */
        long rc;
        snprintf(i32_path, sizeof(i32_path), "%s", argv[2]);
        *(unsigned int *)i32_handle = 128;   /* handle_bytes in */
        rc = i32_5(341, -100, (long)i32_path, (long)i32_handle,
                   (long)&i32_mnt, 0);
        printf("%ld bytes=%u mid=%d\n", rc,
               *(unsigned int *)i32_handle, i32_mnt);
        return 0;
    }
    if (strcmp(argv[1], "obh32") == 0) {
        /* ia32 open_by_handle_at (nr 342): (mountdirfd, handle, flags) =
         * three args -> bx,cx,dx. The handle buffer must already hold a
         * handle minted by a successful n2h32 (caller sequence). Prints
         * the raw sign-extended return: >=0 fd (LEAK — the module must
         * deny handles whose dentry name is hidden), -2 for a hidden-name
         * dentry, -EBADF/-EINVAL for a caller artefact. */
        long rc = i32_3(342, atoi(argv[2]), (long)i32_handle, 0);
        printf("%ld\n", rc);
        return 0;
    }
    if (strcmp(argv[1], "obh32flow") == 0 && argc >= 6) {
        /* One-process C23-ia32 flow (the handle lives in this process's
         * .bss, so mint + rename + open cannot span two sysprobe runs):
         * create plain file -> ia32-mint its handle -> rename the file to
         * the battery's hidden-pattern name -> ia32 open_by_handle_at.
         * nch_handle_opened keys on the DENTRY name, so the renamed inode
         * must be denied even though the handle was minted on a plain
         * name. Then a direct ia32 re-mint on the now-hidden name must
         * also be denied (hook_name_to_handle_at32). Same flow on a plain
         * control name must still open. Output is greppable:
         *   HIDDEN   DENIED|OPENED|ABSENT|MINTFAIL <rc>
         *   HIDDEN   MINTDENIED|MINTLEAK <rc>
         *   CONTROL  OPENED|DENIED|ABSENT|MINTFAIL <rc>
         * ABSENT (-ENOSYS) = the ia32 table entry is missing on this
         * kernel, so the oracle is unreachable for 32-bit callers —
         * verified absence, same contract as C6. */
        obh_flow(argv[2], argv[3], "HIDDEN");
        obh_flow(argv[4], argv[5], "CONTROL");
        return 0;
    }
    if (strcmp(argv[1], "fsconfig32") == 0 && argc >= 4) {
        /* ia32 fsconfig (nr 431): fd, cmd, key, value, aux -> bx,cx,dx,si,di.
         * cmd 3/4 (FSCONFIG_SET_PATH / SET_PATH_EMPTY) carry a pathname in
         * value and a dirfd in aux; the ia32 hook must deny a hidden path
         * with -ENOENT (fd=-1 proves the hook fired before the kernel's
         * fd validation, which would return -EINVAL). */
        long rc;
        memset(i32_buf, 0, sizeof(i32_buf));
        snprintf((char *)i32_buf, sizeof(i32_buf), "source");
        snprintf(i32_path, sizeof(i32_path), "%s", argv[3]);
        rc = i32_5(431, -1, atoi(argv[2]), (long)i32_buf, (long)i32_path, -100);
        printf("%ld\n", rc);
        return 0;
    }
    if (strcmp(argv[1], "move_mount32") == 0 && argc >= 6) {
        /* ia32 move_mount (nr 429): from_dfd, from_path, to_dfd, to_path,
         * flags -> bx,cx,dx,si,di. argv[2] is opened as from_dfd; a hidden
         * path that only resolves through that dirfd must be denied with
         * -ENOENT when flags includes MOVE_MOUNT_F_SYMLINKS (1). */
        long rc;
        int dfd = open(argv[2], O_RDONLY);
        if (dfd < 0) {
            printf("ERR %d\n", -errno);
            return 0;
        }
        snprintf(i32_path, sizeof(i32_path), "%s", argv[3]);
        snprintf(i32_path2, sizeof(i32_path2), "%s", argv[4]);
        rc = i32_5(429, dfd, (long)i32_path, -100, (long)i32_path2, atoi(argv[5]));
        close(dfd);
        printf("%ld\n", rc);
        return 0;
    }
    if (strcmp(argv[1], "execve32") == 0) {
        /* ia32 compat execve (nr 11 on the ia32 table) with the path in
         * bx (syscall_get_arguments order bx,cx,dx,...). The compat hook
         * NCH_DENY_PATH1(ia32_compat_execve, bx) must deny a hidden path
         * with -ENOENT; a wrong register mapping reads cx (argv) as the
         * path pointer and faults (EFAULT) or returns a non-discriminating
         * errno. Prints the raw return value. */
        snprintf(i32_path, sizeof(i32_path), "%s", argv[2]);
        long rc = i32_5(11, (long)i32_path, 0, 0, 0, 0);
        printf("%ld\n", rc);
        return 0;
    }
    if (strcmp(argv[1], "write32") == 0) {
        /* ia32 write (nr 4) on fd 1: exercises __ia32_sys_write with the
         * ia32 register layout (bx=fd, cx=buf, dx=count). The battery uses
         * this to prove the 32-bit write hook substitutes the baseline
         * digest exactly like the x64 path does. The payload must be a
         * low-4GB buffer (i32_text), and the caller must have already
         * redirected fd 1 to the capture file.
         *
         * bc_try_hash_subst gates on current->comm being a hash tool, so
         * the probe renames itself to "sha256sum" via prctl(PR_SET_NAME)
         * first — the same auto-hide rename the battery already exercises
         * (C26's c26ctl), just aimed at the substitution path. Without
         * this the probe would pass through unsubstituted and the cell
         * would test nothing. */
        long rc;
        char name[16] = "sha256sum";
        snprintf(i32_text, sizeof(i32_text), "%s", argv[2]);
        i32(172, 15, (long)name, 0);   /* PR_SET_NAME via int 0x80 */
        rc = i32(4, 1, (long)i32_text, (long)strlen(i32_text));
        printf("%ld\n", rc);
        return 0;
    }
    return 2;
}
