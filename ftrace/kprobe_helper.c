/*
 * kprobe_helper.c — pre-4.17 backend implementation.
 *
 * Blocking hooks (NCH_KPRE): pre_handler with IP-redirect. Returning
 * 1 skips single-stepping the original; we point regs->ip at a
 * per-hook stub that returns our -ERRNO/RETVAL. The stub must be a
 * real function in module text: kprobe's int3 path has already
 * preempt_disable()d and set current_kprobe; we must undo both
 * (nch_reset_current_kprobe + preempt_enable_no_resched) before the
 * stub returns, or the int3 trap context leaks into normal flow.
 *
 * Buffer-filter hooks (NCH_KRET): kretprobe entry/ret pairs. The
 * ret handler edits regs->ax (return value) and the user buffer.
 *
 * OPTPROBES suppression: every kprobe gets a dummy post_handler —
 * jump-optimized probes ignore regs->ip changes (arch/x86
 * optimized_callback does not consult the pre_handler return path
 * the same way), so we must never let the optimizer upgrade us.
 * CONFIG_OPTPROBES=y is default on RHEL7 (3.10) and Photon (4.4).
 */

#include <linux/module.h>
#include <linux/kprobes.h>
#include <linux/kallsyms.h>
#include "../include/selfdefense.h"

/* <5.7: kallsyms_lookup_name is still exported — direct resolve_sym.
 * (>=5.7 builds use ftrace_helper.c's kprobe-trick version and never
 * compile this TU.) */
#ifndef KPROBE_LOOKUP
static unsigned long (*kallsyms_lookup_name_fn)(const char *name);
unsigned long *resolve_sym(const char *symname)
{
    if (!kallsyms_lookup_name_fn)
        kallsyms_lookup_name_fn = &kallsyms_lookup_name;
    return (unsigned long *)kallsyms_lookup_name_fn(symname);
}
#endif
#include <linux/string.h>
#include <linux/percpu.h>
#include <linux/version.h>
#include "kprobe_helper.h"

/* Reentrancy guard */
DEFINE_PER_CPU(int, nch_kp_active);

/* v8.6 (3.10 crash fix): kprobes on __module_address/kallsyms_lookup fire
 * during our OWN init (sd_protect_addr -> resolve_sym chain). Until
 * nch_init() completes, every pre_handler passes through. */
atomic_t nch_kp_init_done = ATOMIC_INIT(0);

/* current_kprobe base + __per_cpu_offset, resolved at init (unexported). */
static unsigned long nch_ck_base;          /* &current_kprobe */
static unsigned long *nch_percpu_off;      /* __per_cpu_offset */

void nch_kprobe_backend_init(void)
{
    nch_ck_base  = (unsigned long)kallsyms_lookup_name("current_kprobe");
    nch_percpu_off = (unsigned long *)kallsyms_lookup_name("__per_cpu_offset");
    /* NULL-safe: on kernels where resolution fails, IP-redirect hooks
     * degrade to observe-only (pre_handler returns 0) — see
     * nch_can_redirect(). */
}

static bool nch_can_redirect(void)
{
    return nch_ck_base && nch_percpu_off;
}

void nch_reset_current_kprobe(void)
{
    if (nch_can_redirect()) {
        struct kprobe **p = (struct kprobe **)(
            nch_ck_base + nch_percpu_off[smp_processor_id()]);
        WRITE_ONCE(*p, NULL);
    }
}

/* ------------------------------------------------------------------ */
/* Skip-path mechanics (settled): on pre_handler return 1 there is NO
 * single-step — kprobe_int3_handler returns 1 and the int3 IRET
 * restores RIP/RSP/RFLAGS from the trap frame, resuming AT our stub
 * with the task stack ALREADY restored. At function entry the stack
 * top is the CALLER's return address (pushed by the call that
 * invoked the hooked syscall), so retq returns to the syscall caller
 * with %rax = our value. Gadgets are prologue-free by construction
 * (a C stub would also work — its push/pop are RSP-balanced — but
 * the asm form makes the no-frame property explicit). */
extern asmlinkage void nch_skip_enoent(void);
extern asmlinkage void nch_skip_ebadf(void);
extern asmlinkage void nch_skip_esrch(void);
extern asmlinkage void nch_skip_zero(void);
extern asmlinkage void nch_skip_rax(void);
extern asmlinkage void nch_skip_eaddrinuse(void);

/* mov to the 64-bit register, not %eax: a syscall returns a long, and the
 * glibc syscall wrappers test the FULL rax sign ("testq %rax"). Writing
 * %eax zero-extends, so -ENOENT came back as 0xfffffffe (a positive
 * value): userspace saw success with errno untouched (measured: raw
 * syscall(90,...) = 0xfffffffe, errno 0, while the same denial through the
 * ftrace backend set errno=ENOENT). */
asm(".text                                  \n"
    ".globl nch_skip_enoent                  \n"
    "nch_skip_enoent:                        \n"
    "   movq $-2, %rax   /* -ENOENT */       \n"
    "   retq                                \n"
    ".globl nch_skip_ebadf                   \n"
    "nch_skip_ebadf:                         \n"
    "   movq $-9, %rax   /* -EBADF  */       \n"
    "   retq                                \n"
    ".globl nch_skip_esrch                   \n"
    "nch_skip_esrch:                         \n"
    "   movq $-3, %rax   /* -ESRCH  */       \n"
    "   retq                                \n"
    ".globl nch_skip_zero                    \n"
    "nch_skip_zero:                          \n"
    "   xor %eax, %eax    /* 0 */            \n"
    "   retq                                \n"
    ".globl nch_skip_rax                     \n"
    "nch_skip_rax:                           \n"
    "   retq   /* keep pre_handler's regs->ax */ \n"
    ".globl nch_skip_eaddrinuse              \n"
    "nch_skip_eaddrinuse:                    \n"
    "   movq $-114, %rax  /* -EADDRINUSE */  \n"
    "   retq                                \n");

unsigned long nch_skip_addr(int retval)
{
    switch (retval) {
    case -ENOENT: return (unsigned long)nch_skip_enoent;
    case -EBADF:  return (unsigned long)nch_skip_ebadf;
    case -ESRCH:  return (unsigned long)nch_skip_esrch;
    case 0:       return (unsigned long)nch_skip_zero;
    case NCH_HIDE_ZERO: return (unsigned long)nch_skip_zero;
    case NCH_HIDE_CUSTOM: return (unsigned long)nch_skip_rax;
    case -EADDRINUSE: return (unsigned long)nch_skip_eaddrinuse;
    default:      return 0;   /* unmapped retval — see contract note */
    }
}

/* Hook contract: a blocking hook may return ONLY {0, -ENOENT, -EBADF,
 * -ESRCH, NCH_HIDE_ZERO, NCH_HIDE_CUSTOM, -EADDRINUSE} on the kprobe
 * backend.
 * NCH_HIDE_ZERO skips the original but its CALLER sees 0 (kernel-internal
 * callbacks like filldir where 0 = continue/suppressed). NCH_HIDE_CUSTOM
 * skips the original and returns the pre_handler's regs->ax (fake
 * success with an arbitrary ssize_t). Unmapped values fall through to
 * the original (fail-open) — extend this table before returning
 * anything else from a <4.17 hook. */

/* ------------------------------------------------------------------ */
/* pre_handler trampoline — one per install, bound via container_of. */

struct nch_kp_ctx {
    struct ftrace_hook *hook;
};

/* kprobe has no private field on 3.10/4.4 — bind via a side table. */
#define NCH_MAX_KP 512
static struct nch_kp_ctx nch_ctxs[NCH_MAX_KP];
static int nch_nctx;

static struct nch_kp_ctx *nch_ctx_alloc(struct ftrace_hook *hook)
{
    if (nch_nctx >= NCH_MAX_KP)
        return NULL;
    nch_ctxs[nch_nctx].hook = hook;
    return &nch_ctxs[nch_nctx++];
}
/* Release the slot on unload: without this every load/unload cycle leaks
 * N entries and after a few cycles nch_ctx_alloc returns NULL, so
 * register_kprobe is silently skipped for the later hooks (measured on
 * 4.4: sys_chmod/utime/link never registered after repeated reloads). */
static void nch_ctx_free(struct ftrace_hook *hook)
{
    int i;
    for (i = 0; i < nch_nctx; i++) {
        if (nch_ctxs[i].hook == hook) {
            nch_ctxs[i] = nch_ctxs[--nch_nctx];
            nch_ctxs[nch_nctx].hook = NULL;
            return;
        }
    }
}

static int nch_kp_pre(struct kprobe *p, struct pt_regs *regs)
{
    struct ftrace_hook *hook = NULL;
    int (*fn)(struct pt_regs *);
    int ret, i;

    /* struct kprobe on 3.10/4.4 has no private field — resolve the
     * owning hook by matching the probe's breakpoint address against
     * the installed side table (kp.addr == hook->address). */
    for (i = 0; i < nch_nctx; i++) {
        if (nch_ctxs[i].hook && nch_ctxs[i].hook->address ==
            (unsigned long)p->addr) {
            hook = nch_ctxs[i].hook;
            break;
        }
    }
    if (!hook)
        return 0;                    /* not ours — run original */

    fn = (int (*)(struct pt_regs *))hook->function;

    /* Init-in-progress: our own install path trips these probes
     * (register_kprobe arms immediately on 3.10). Pass through. */
    if (!atomic_read(&nch_kp_init_done))
        return 0;

    /* v8.7: per-hook conversion — <4.17 tables register only
     * int-contract bodies (no orig(regs), no __user access, nothing
     * sleeping; docs/KPROBE_BACKEND.md). Unconverted modules gate
     * their tables to empty on <4.17, so nothing inert reaches here. */

    /* Reentrancy: our own passthrough re-trips INT3. */
    if (!nch_kp_guard_enter()) {
        /* this_cpu_inc_return already bumped the counter: undo it here.
         * Leaking the increment would pin this CPU's guard at >0 forever
         * and turn every hook into a passthrough (observed on 4.4 after
         * the first re-entrant call — the module went opaque to its own
         * hiding hooks). */
        nch_kp_guard_leave();
        return 0;
    }

    ret = fn(regs);

    if (ret == 0) {
        nch_kp_guard_leave();
        return 0;                    /* run original */
    }

    /* Skip the original: point IP at a stub that returns our value.
     * Must undo the int3 trap context (current_kprobe + preempt)
     * before the stub runs, or it leaks into normal flow. */
    {
        unsigned long stub = nch_skip_addr(ret);
        if (stub && nch_can_redirect()) {
            regs->ip = stub;
            /* NCH_HIDE_CUSTOM: the pre_handler already put the caller-
             * visible value (e.g. a fake-success write count) in regs->ax
             * — keep it. Every other retval sets ax here. */
            if (ret != NCH_HIDE_CUSTOM)
                regs->ax = ret;
            nch_reset_current_kprobe();
            nch_kp_guard_leave();      /* per-CPU op before enabling migration */
#if LINUX_VERSION_CODE < KERNEL_VERSION(4,3,0)
            preempt_enable_no_resched();
#else
            preempt_enable();
#endif
            return 1;                 /* skip single-step */
        }
        /* No stub for this retval or resolution failed: fall back to
         * running the original (observe-only) rather than corrupting
         * the trap context. */
        nch_kp_guard_leave();
        return 0;
    }
}


/* ------------------------------------------------------------------ */
/* dummy post_handler — MANDATORY OPTPROBES suppressor (see header). */
static void nch_dummy_post(struct kprobe *p, struct pt_regs *regs,
                           unsigned long flags) { }

/* ------------------------------------------------------------------ */
/* Install / remove — kprobe flavor. */

static int nch_install_pre(struct ftrace_hook *hook)
{
    struct nch_kp_ctx *ctx = nch_ctx_alloc(hook);
    if (!ctx)
        return -ENOMEM;

    memset(&hook->kp, 0, sizeof(hook->kp));
    /* v8.8 (FT-F3): register by address, NOT symbol_name. With symbol_name
     * set, kprobes/list exposes every hooked function name in plaintext.
     * Registering by addr means kprobes/list shows only hex addresses; the
     * kernel resolves those to names via kallsyms for display, but our
     * sd_hooks_core kallsyms filter (clear_taint_dmesg.c) will strip those
     * lines on >=4.17. On <4.17 kprobes/list shows "0xADDR k <sym>" — the
     * symbol name still appears but requires a live kallsyms lookup that
     * our sd kprobe hooks now intercept (SD-3). */
    hook->kp.pre_handler  = nch_kp_pre;
    hook->kp.post_handler = nch_dummy_post;   /* OPTPROBES suppressor */

    hook->kp.addr = (kprobe_opcode_t *)hook->address;
    /* NOTE: nch_kp_pre resolves the hook via nch_ctxs[] side table (by
     * kp pointer match), NOT by symbol_name — so this change is safe. */
    /* Feed the kprobes-list read filter (clear_taint_dmesg.c
     * kprobes_line_has_hook -> sd_is_hooked_symbol): the snaps table is
     * filled by the ftrace installer only, so on the kprobe tier every
     * hooked symbol leaked through /sys/kernel/debug/kprobes/list
     * (battery C31, 3.10/4.4: locks_show). Same name registration the
     * ftrace flavor does in ftrace_helper.c. */
    sd_protect_addr_named((unsigned long)hook->address, hook->name);
    return register_kprobe(&hook->kp);
}

/* 3.10/4.4 struct kretprobe lacks kp.symbol_name in the nested kp on
 * some trees — set kr.kp.symbol_name explicitly. */
static int nch_install_ret(struct ftrace_hook *hook)
{
    /* zero ONLY the embedded struct kprobe — entry_handler/handler/
     * data_size were filled by KHOOK_KRET and must survive. */
    memset(&hook->kr.kp, 0, sizeof(hook->kr.kp));
    /* v8.8 (FT-F3): register kretprobe by address, not symbol_name */
    hook->kr.kp.addr        = (kprobe_opcode_t *)hook->address;
    hook->kr.kp.pre_handler  = NULL;
    hook->kr.kp.post_handler = nch_dummy_post;
    /* entry_handler / handler / data_size were filled by KHOOK_KRET. */
    /* Default maxactive = max(10, 2*ncpu): hot paths (vfs_readlink runs
     * for every /proc/<pid>/fd/cwd/exe scan) exhaust the instance pool
     * and the kernel silently skips the kretprobe (nmissed++) — the
     * filter never runs and the readlink target LEAKS (measured on the
     * 3.10 cell: C13e). Size the pool for the hottest consumer. */
    hook->kr.maxactive = NCH_KRET_MAXACTIVE;
    return register_kretprobe(&hook->kr);
}

static unsigned long nch_resolve_310(struct ftrace_hook *hook)
{
    unsigned long addr = (unsigned long)resolve_sym(hook->name);
    if (addr)
        return addr;
    /* <4.17 fallback: __x64_sys_openat -> sys_openat (no wrappers).
     * Strip the "__x64_" (6 chars), "__ia32_" (7 chars) or
     * "__ia32_compat_" (14 chars) prefix, keep "sys_*".
     * NOTE: the lengths must be exact — "__x64_" is 6, not 7: comparing
     * 7 bytes against the NUL-terminated literal compared 's' against
     * '\0' and never matched, so EVERY __x64_sys_* row skipped with
     * -ENOENT on 3.10/4.4 (observer kallsyms dump, matrix 50557647736:
     * sys_prctl/sys_read/sys_recvmsg all present in kallsyms yet the
     * hook rows could not strip the __x64_ prefix). */
    if (strncmp(hook->name, "__ia32_compat_", 14) == 0)
        addr = (unsigned long)resolve_sym(hook->name + 14);
    else if (strncmp(hook->name, "__x64_", 6) == 0)
        addr = (unsigned long)resolve_sym(hook->name + 6);
    else if (strncmp(hook->name, "__ia32_", 7) == 0)
        addr = (unsigned long)resolve_sym(hook->name + 7);
    if (addr)
        return addr;
    /* Second fallback (matrix 50553210962 cells 6+10): on 3.10/4.4 the
     * "sys_*" name often has NO kallsyms entry of its own — the ELF
     * symbol the compiler kept is the SYSCALL_DEFINEx alias "SyS_*"
     * (sys_read/sys_prctl/sys_stat64 all resolved -ENOENT there while
     * non-syscall hooks installed fine). Try the "SyS_" spelling of
     * whatever "sys_"-prefixed name we ended up with; compat_sys_*
     * keeps its SyS_compat_* alias too. */
    {
        const char *sysname = NULL;
        if (strncmp(hook->name, "sys_", 4) == 0)
            sysname = hook->name;
        else if (strncmp(hook->name, "compat_sys_", 11) == 0)
            sysname = hook->name + 4; /* "compat_..." -> SyS_compat_... */
        if (sysname) {
            char syname[KSYM_NAME_LEN];
            scnprintf(syname, sizeof(syname), "SyS_%s", sysname + 4);
            addr = (unsigned long)resolve_sym(syname);
        }
    }
    /* Last resort: the ia32-only compat syscalls on 3.10/4.4 are named
     * sys32_* (sys32_stat64/sys32_lstat64 — observer kallsyms dump,
     * matrix 50562095176: sys_stat64/SyS_stat64/compat_sys_stat64 all
     * resolve 0, sys32_stat64 resolves). Only tried for plain "sys_*"
     * rows whose every other spelling missed. */
    if (!addr && strncmp(hook->name, "sys_", 4) == 0) {
        char syname[KSYM_NAME_LEN];
        scnprintf(syname, sizeof(syname), "sys32_%s", hook->name + 4);
        addr = (unsigned long)resolve_sym(syname);
        if (addr) {
            static bool nch_sys32_probe_printed;
            if (!READ_ONCE(nch_sys32_probe_printed)) {
                WRITE_ONCE(nch_sys32_probe_printed, true);
                pr_err("nch: sys32 fallback %s -> sys32_%s %lx\n",
                       hook->name, hook->name + 4, addr);
            }
        }
    }
    /* Resolve-miss probe: every sys_* row that falls off the end of
     * every fallback prints once — the next triage sees exactly which
     * spellings the kernel's kallsyms_lookup_name refuses, instead of
     * inferring from 'skipped (err -2)'. */
    if (!addr && strncmp(hook->name, "sys_", 4) == 0) {
        static bool nch_miss_probe_printed;
        if (!READ_ONCE(nch_miss_probe_printed)) {
            WRITE_ONCE(nch_miss_probe_printed, true);
            pr_err("nch: resolve miss %s (all spellings 0)\n",
                   hook->name);
        }
    }
    return addr;
}

int fh_install_hook(struct ftrace_hook *hook)
{
    int err;

    hook->address = nch_resolve_310(hook);
    if (!hook->address)
        return -ENOENT;

    if (hook->kind == NCH_KRET)
        err = nch_install_ret(hook);
    else
        err = nch_install_pre(hook);

    if (err) {
        hook->address = 0;
        return err;
    }
    hook->installed = true;
    return 0;
}

void fh_remove_hook(struct ftrace_hook *hook)
{
    if (!hook->address)
        return;
    if (hook->installed) {
        if (hook->kind == NCH_KRET)
            unregister_kretprobe(&hook->kr);
        else
            unregister_kprobe(&hook->kp);
        hook->installed = false;
    }
    nch_ctx_free(hook);
}

int fh_install_hooks(struct ftrace_hook *hooks, size_t count)
{
    /* v8.6 (<4.17): syscall coverage differs wildly across 3.10/4.4 —
     * openat2, faccessat2, close_range etc. simply don't exist. A
     * missing symbol skips THAT hook (matching >=4.17 behavior where
     * fh_install_hooks_optional is the norm) instead of killing init. */
    size_t i;
    int err, rc = 0;
    for (i = 0; i < count; i++) {
        err = fh_install_hook(&hooks[i]);
        if (err) {
            /* missing syscall on this kernel — expected; skip it and
             * keep the rest. Any other failure must not be masked
             * (fail-open). One line per skip: a silently missing probe
             * leaves the feature fail-open with no trace anywhere —
             * same diagnosis aid as the ftrace backend's wrapper. */
            hooks[i].address = 0;
            hooks[i].installed = false;
            pr_err("nch: hook %s skipped (err %d)\n", hooks[i].name, err);
            if (err != -ENOENT)
                rc = err;
        }
    }
    return rc;
}

int fh_install_hooks_optional(struct ftrace_hook *hooks, size_t count)
{
    size_t i;
    int err, rc = 0;
    for (i = 0; i < count; i++) {
        /* Resolve first so .address is set: the <4.17 SyS_ fallback can
         * land the x64 and ia32 rows of one syscall on the SAME native
         * address (there is only one sys_prctl there). register_kprobe
         * refuses a second probe on the same address (-EINVAL), which
         * would abort the whole init via ret |= — skip the duplicate
         * row instead. */
        if (!hooks[i].address)
            hooks[i].address = nch_resolve_310(&hooks[i]);
        {
            size_t j;
            bool dup = false;

            /* Same KIND only: a kprobe and a kretprobe on one address
             * are distinct probes (kretprobe carries its own instance
             * pool), so a KHOOK_KRET row must not be dropped just
             * because a KHOOK row on the same syscall installed first.
             * That dedup-everything rule silently killed the <4.17
             * O_CREAT inode-tracking kretprobes (sys_open/openat/creat
             * share their address with the deny-side kpre rows), which
             * is why the 3.10 regression-loop9 locks filter saw
             * slot_hit=0 with no 'open kret slot add' line (run
             * 50567496611). x64/ia32 kpre rows collapsing onto one
             * address stay deduped — same kind. */
            for (j = 0; j < i; j++)
                if (hooks[j].installed &&
                    hooks[j].kind == hooks[i].kind &&
                    hooks[j].address == hooks[i].address)
                    dup = true;
            if (dup) {
                hooks[i].address = 0;
                hooks[i].installed = false;
                pr_err("nch: hook %s skipped (dup addr)\n", hooks[i].name);
                continue;
            }
        }
        err = fh_install_hook(&hooks[i]);
        if (err) {
            /* missing syscall on this kernel — expected; skip it and
             * keep the rest. Any other failure must not be masked
             * (fail-open). One line per skip: a silently missing probe
             * leaves the feature fail-open with no trace anywhere —
             * same diagnosis aid as the ftrace backend's wrapper. */
            hooks[i].address = 0;
            hooks[i].installed = false;
            pr_err("nch: hook %s skipped (err %d)\n", hooks[i].name, err);
            if (err != -ENOENT)
                rc = err;
        }
    }
    return rc;
}

void fh_remove_hooks(struct ftrace_hook *hooks, size_t count)
{
    size_t i;
    for (i = 0; i < count; i++)
        fh_remove_hook(&hooks[i]);
}
