#include <linux/module.h>
#include "ftrace_helper.h"
#include "../include/selfdefense.h"

#ifdef KPROBE_LOOKUP
struct kprobe kp = { .symbol_name = "kallsyms_lookup_name" };
#endif

/* Function pointer used by resolve_sym().
 * On 5.7+: resolved via kprobe trick (kallsyms_lookup_name unexported).
 * On <5.7: aliased to the still-exported kallsyms_lookup_name symbol. */
typedef unsigned long (*kallsyms_lookup_name_t)(const char *name);
kallsyms_lookup_name_t kallsyms_lookup_name_fn = NULL;

notrace unsigned long *resolve_sym(const char *symname)
{
    if (kallsyms_lookup_name_fn == NULL) {
#ifdef KPROBE_LOOKUP
        register_kprobe(&kp);
        kallsyms_lookup_name_fn = (kallsyms_lookup_name_t) kp.addr;
        unregister_kprobe(&kp);
#else
        kallsyms_lookup_name_fn = &kallsyms_lookup_name;
#endif
    }
    return (unsigned long *)kallsyms_lookup_name_fn(symname);
}

/* The ia32 wrapper for a 64-bit syscall is named inconsistently across
 * kernels: __ia32_sys_ia32_pread64 on most 5.x, plain __ia32_sys_pread64 on
 * Ubuntu 5.4. On a failed resolve of the doubled form, retry the undoubled
 * name once. Caller frees the returned buffer. */
static char *fh_name_alias(const char *name)
{
    const char *pre = "__ia32_sys_ia32_";
    size_t lp = strlen(pre);
    char *alt;

    if (strncmp(name, pre, lp) != 0)
        return NULL;
    alt = kmalloc(strlen(name) - 5 + 1, GFP_KERNEL);
    if (!alt)
        return NULL;
    strcpy(alt, "__ia32_sys_");
    strcat(alt, name + lp);
    return alt;
}

notrace int fh_resolve_hook_address(struct ftrace_hook *hook)
{
    hook->address = (unsigned long)resolve_sym(hook->name);

    if (!hook->address) {
        char *alt = fh_name_alias(hook->name);

        if (alt) {
            hook->address = (unsigned long)resolve_sym(alt);
            kfree(alt);
        }
    }
    if (!hook->address) {
        pr_debug("ftrace_helper: unresolved symbol: %s\n", hook->name);
        return -ENOENT;
    }
#if USE_FENTRY_OFFSET
    *((unsigned long *)hook->original) = hook->address + MCOUNT_INSN_SIZE;
#else
    *((unsigned long *)hook->original) = hook->address;
#endif
    return 0;
}

void notrace fh_ftrace_thunk(unsigned long ip, unsigned long parent_ip,
                             struct ftrace_ops *ops, struct pt_regs *regs)
{
    struct ftrace_hook *hook = container_of(ops, struct ftrace_hook, ops);
#if USE_FENTRY_OFFSET
    nch_set_ip(regs, (unsigned long)hook->function);
#else
    if (!nch_self(parent_ip))
        nch_set_ip(regs, (unsigned long)hook->function);
#endif
}

static void *nch_ftrace_location_fn;

/* Duplicate-site guard: a kernel can export two names (e.g.
 * __ia32_sys_ia32_pread64 and __ia32_sys_pread64) that resolve to the SAME
 * address. Two IPMODIFY ops on one function => the second
 * register_ftrace_function returns -EBUSY and aborts the stage. One hook
 * per site is enough; the later duplicate is treated as not-needed. */
#define FH_MAX_ADDR 1024
static unsigned long fh_addr_tab[FH_MAX_ADDR];
static int fh_addr_n;

static bool fh_addr_installed(unsigned long addr)
{
    int i;

    for (i = 0; i < fh_addr_n; i++)
        if (fh_addr_tab[i] == addr)
            return true;
    return false;
}

static void fh_addr_record(unsigned long addr)
{
    if (fh_addr_n < FH_MAX_ADDR)
        fh_addr_tab[fh_addr_n++] = addr;
}

static void fh_addr_forget(unsigned long addr)
{
    int i;

    for (i = 0; i < fh_addr_n; i++) {
        if (fh_addr_tab[i] == addr) {
            fh_addr_tab[i] = fh_addr_tab[--fh_addr_n];
            return;
        }
    }
}

notrace int fh_install_hook(struct ftrace_hook *hook)
{
    int err = fh_resolve_hook_address(hook);
    if (err) return err;

    /* Snapshot original prologue BEFORE ftrace patches the fentry site.
     * selfdefense's copy_from_kernel_nofault hook serves these bytes to
     * integrity scanners (ksentinel/LKRG), so hash checks see originals. */
    sd_protect_addr_named(hook->address, hook->name);

    hook->ops.func  = (ftrace_func_t)fh_ftrace_thunk;
    hook->ops.flags = FTRACE_OPS_FL_SAVE_REGS |
                      FTRACE_OPS_FL_RECURSION |
                      FTRACE_OPS_FL_IPMODIFY;

    err = ftrace_set_filter_ip(&hook->ops, hook->address, 0, 0);
    if (err) {
        /* 4.19-5.x: kallsyms can hand us a site whose record is not a live
         * ftrace ip (e.g. a text symbol the dynamic ftrace backend never
         * patched). ftrace_location() normalises to the record address the
         * backend owns; without it set_filter_ip returns -ENOENT even though
         * the symbol exists. If even that fails, the site genuinely has no
         * ftrace record and hooking it would register an ops that never
         * fires — fail this hook (optional install skips it) rather than
         * load a half-armed module. */
        /* ftrace_location is EXPORT_SYMBOL_GPL on 4.19-5.x and not a
         * versioned export on some 6.x trees, so resolve it at runtime: a
         * hard reference breaks modpost on kernels that don't export it to
         * this module class. */
        {
            unsigned long (*fl)(unsigned long) = NULL;
            unsigned long rec;
            if (!nch_ftrace_location_fn)
                nch_ftrace_location_fn = (void (*)(unsigned long))resolve_sym("ftrace_location");
            fl = (unsigned long (*)(unsigned long))nch_ftrace_location_fn;
            rec = fl ? fl(hook->address) : 0;
            if (rec)
                err = ftrace_set_filter_ip(&hook->ops, rec, 0, 0);
        }
        if (err) {
            pr_debug("ftrace_helper: ftrace_set_filter_ip() failed: %d\n", err);
            hook->address = 0;
            return err;
        }
    }
    if (fh_addr_installed(hook->address)) {
        ftrace_set_filter_ip(&hook->ops, hook->address, 1, 0);
        hook->address = 0;
        return -ENOENT;   /* already hooked by another entry: not needed */
    }
    err = register_ftrace_function(&hook->ops);
    if (err) {
        pr_debug("ftrace_helper: register_ftrace_function() failed: %d\n", err);
        return err;
    }
    /* v7 (6.1 fix): only now is this ops reachable from ftrace_ops_list.
     * v6.1 has no ctnetlink_dump_table, so fh_install_hooks() bailed out
     * mid-array and the rollback left ops linked in ftrace_ops_list while
     * the module image got freed -> every later kernel_text_address() read
     * ops->trampoline from unmapped memory (Oops storm). */
    hook->installed = true;
    fh_addr_record(hook->address);
#if defined(CONFIG_DYNAMIC_FTRACE) && \
    LINUX_VERSION_CODE >= KERNEL_VERSION(5, 10, 0)
    /* Each dynamic trampoline is a separate module_alloc page holding an ops
     * pointer back into our hidden module. Register it so physical-dump
     * filters zero it too (the module's own mem[] pages do not cover it). */
    if (hook->ops.trampoline && hook->ops.trampoline_size)
        sd_register_mod_pages((void *)hook->ops.trampoline,
                              hook->ops.trampoline_size);
#endif
    return 0;
}

static atomic_t fh_stale_ops = ATOMIC_INIT(0);

notrace void fh_remove_hook(struct ftrace_hook *hook)
{
    int err;
#if defined(CONFIG_DYNAMIC_FTRACE) && \
    LINUX_VERSION_CODE >= KERNEL_VERSION(5, 10, 0)
    unsigned long tr = (unsigned long)hook->ops.trampoline;
    unsigned long trsz = hook->ops.trampoline_size;
#endif

    if (!hook->address)
        return;
    if (hook->installed) {
        err = unregister_ftrace_function(&hook->ops);
        if (err) {
            /* CRITICAL: a failed unregister leaves this ops in
             * ftrace_ops_list pointing at module memory that will be
             * freed on unload → later execution faults into NX'd
             * freed text (Oops storm). pr_debug is compiled out in
             * release; this MUST be loud. */
            atomic_inc(&fh_stale_ops);
            pr_err("ftrace_helper: unregister_ftrace_function(%s) failed: %d — STALE OPS, unload unsafe\n",
                   hook->name, err);
        }
        hook->installed = false;
#if defined(CONFIG_DYNAMIC_FTRACE) && \
    LINUX_VERSION_CODE >= KERNEL_VERSION(5, 10, 0)
        if (tr && trsz)
            sd_unregister_mod_pages((void *)tr, trsz);
#endif
    }
    err = ftrace_set_filter_ip(&hook->ops, hook->address, 1, 0);
    if (err)
        pr_err("ftrace_helper: ftrace_set_filter_ip(%s) failed: %d\n",
               hook->name, err);
    fh_addr_forget(hook->address);
}

notrace int fh_install_hooks(struct ftrace_hook *hooks, size_t count)
{
    size_t i;
    int err;
    for (i = 0; i < count; i++) {
        err = fh_install_hook(&hooks[i]);
        if (err) goto error;
    }
    return 0;
error:
    while (i--)
        fh_remove_hook(&hooks[i]);
    return err;
}

/* Install what this kernel actually exports. Symbols differ per release
 * (6.1: no ctnetlink_dump_table; 6.8+: no tcp4_seq_show-style helper set
 * guarantees), and one missing symbol must not abort module load. */
notrace int fh_install_hooks_optional(struct ftrace_hook *hooks, size_t count)
{
    size_t i;
    int err, rc = 0;

    for (i = 0; i < count; i++) {
        err = fh_install_hook(&hooks[i]);
        if (err) {
            /* Unresolved symbol: skip it and keep the rest. A real ftrace
             * registration failure must still surface — a silently loaded
             * module with no hooks is fail-open. */
            hooks[i].address = 0;
            hooks[i].installed = false;
            /* Diagnosis aid: an optional hook that silently skips leaves the
             * feature fail-open with no trace anywhere. One line per skip is
             * cheap and only appears on a kernel that lacks the symbol. */
            pr_err("nch: hook %s skipped (err %d)\n", hooks[i].name, err);
            if (err != -ENOENT)
                rc = err;
        }
    }
    return rc;
}

notrace void fh_remove_hooks(struct ftrace_hook *hooks, size_t count)
{
    size_t i;
    for (i = 0; i < count; i++)
        fh_remove_hook(&hooks[i]);
}
