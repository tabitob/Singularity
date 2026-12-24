#ifndef KPROBE_HELPER_H
#define KPROBE_HELPER_H
/*
 * kprobe_helper — pre-4.17 syscall hook backend.
 *
 * Kernel 4.17 introduced __x64_sys_* pt_regs wrappers; our ftrace
 * IPMODIFY backend depends on them. On 3.10 (RHEL7) / 4.4 (Photon)
 * syscall functions take DIRECT arguments, so the backend swaps to
 * kprobe pre_handler IP-redirect (blocking hooks) + kretprobe
 * (return-buffer filtering). See docs/KPROBE_BACKEND.md for the
 * technique rationale and mandatory safeguards.
 *
 * API mirrors ftrace_helper so module code stays source-compatible:
 *   fh_install_hook(s) / fh_remove_hook(s) / fh_install_hooks_optional
 *
 * Hook contract on <4.17 (DIFFERENT from ftrace backend):
 *   int hook(struct pt_regs *regs):
 *     return 0            -> run the original (passthrough)
 *     return -ERRNO       -> skip original; syscall returns -ERRNO
 *     return -RETVAL      -> skip original; syscall returns RETVAL
 *     return NCH_HIDE_ZERO-> skip original; caller sees 0 (filldir)
 *     (positive skip values are returned as-is to userspace)
 *
 * NCH_HIDE_ZERO: kernel-internal callbacks where 0 = "done, continue"
 * (filldir: entry suppressed, readdir loop continues). Body-0 is
 * passthrough, so suppression needs this distinct sentinel.
 *   kretprobe hooks (buffer filters) use entry/ret pairs via
 *   KHOOK_KRET declarations instead.
 */


#define NCH_HIDE_ZERO (-100000)   /* outside errno range; maps to nch_skip_zero */
/* NCH_HIDE_CUSTOM: skip the original and hand the CALLER the value the
 * pre_handler already left in regs->ax (fake-success write path: the
 * syscall must report `count`, not a fixed constant). */
#define NCH_HIDE_CUSTOM (-100001) /* outside errno range; maps to nch_skip_rax */
#include <linux/kprobes.h>
#include <linux/version.h>
#include <linux/percpu.h>
#include <asm/current.h>
#include <linux/preempt.h>
#include <linux/sched.h>
#include <linux/uaccess.h>

/* ---------------------------------------------------------------- */
/* Arg access: <4.17 syscall args live directly in regs (C calling
 * convention); >=4.17 wrappers pass an INNER pt_regs pointer. */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(4,17,0)
#define NCH_SYSCALL_ARG1(regs) (((struct pt_regs *)(regs)->di)->di)
#define NCH_SYSCALL_ARG2(regs) (((struct pt_regs *)(regs)->di)->si)
#define NCH_SYSCALL_ARG3(regs) (((struct pt_regs *)(regs)->di)->dx)
#define NCH_SYSCALL_ARG4(regs) (((struct pt_regs *)(regs)->di)->r10)
#else
#define NCH_SYSCALL_ARG1(regs) ((regs)->di)
#define NCH_SYSCALL_ARG2(regs) ((regs)->si)
#define NCH_SYSCALL_ARG3(regs) ((regs)->dx)
#define NCH_SYSCALL_ARG4(regs) ((regs)->r10)
#endif

/* ---------------------------------------------------------------- */
/* Hook descriptor — same shape as struct ftrace_hook so HOOK() and
 * the module hook tables compile unchanged; the kprobe/kretprobe
 * payloads live in the union. */
enum nch_hook_kind { NCH_KPRE = 0, NCH_KRET = 1 };

struct ftrace_hook {          /* name kept for source compat */
    const char *name;
    void *function;           /* pre: int (*)(struct pt_regs *) */
    void *original;           /* pre: unused (no passthrough call);
                                 ret: int (*)(void *data, struct pt_regs *) */
    unsigned long address;
    bool installed;
    enum nch_hook_kind kind;
    struct kprobe kp;
    struct kretprobe kr;
};

/* Kretprobe instance pool: the kernel default (max(10, 2*ncpu)) is too
 * small for hot paths — vfs_readlink runs for every /proc/<pid>/fd,
 * cwd and exe scan and exhausts 10 instances, after which the kernel
 * silently skips the kretprobe (nmissed++) and the filter never runs
 * (C13e leak on the 3.10 cell). 512 covers the hottest bursts. */
#define NCH_KRET_MAXACTIVE 512

/* HOOK() macro from ftrace_helper.h works verbatim: kind defaults to
 * NCH_KPRE (zero-filled). Kretprobe tables use KHOOK_KRET. */
#define KHOOK_KRET(_name, _entry, _ret_handler, _data_size) \
    { .name = (_name), .function = (_entry), .original = (_ret_handler), \
      .kind = NCH_KRET, .kr = { \
          .kp.symbol_name = NULL, .entry_handler = (_entry), \
          .handler = (_ret_handler), .data_size = (_data_size) } }

/* ---------------------------------------------------------------- */
/* Mandatory safeguards (docs/KPROBE_BACKEND.md §Mandatory) */

/* 1. Per-CPU reentrancy guard — our passthrough calls re-trip INT3. */
DECLARE_PER_CPU(int, nch_kp_active);
#define nch_kp_guard_enter()  (this_cpu_inc_return(nch_kp_active) == 1)
#define nch_kp_guard_leave()  this_cpu_dec(nch_kp_active)

/* 2. reset_current_kprobe — not exported on 3.10/4.4; resolved at
 * init from kallsyms (per-cpu offset arithmetic). */
void nch_kprobe_backend_init(void);   /* resolve current_kprobe base */
#include <linux/atomic.h>
extern atomic_t nch_kp_init_done;     /* set by main.c when init completes */
void nch_reset_current_kprobe(void);  /* clear per-CPU current_kprobe */

int  fh_install_hook(struct ftrace_hook *hook);
void fh_remove_hook(struct ftrace_hook *hook);
int  fh_install_hooks(struct ftrace_hook *hooks, size_t count);
int  fh_install_hooks_optional(struct ftrace_hook *hooks, size_t count);
void fh_remove_hooks(struct ftrace_hook *hooks, size_t count);

unsigned long *resolve_sym(const char *symname);  /* provided by
 * ftrace_helper.c on >=5.7 via KPROBE_LOOKUP; on <5.7
 * kallsyms_lookup_name is still exported — kprobe_helper.c supplies
 * its own definition when the ftrace TU is absent. */

#endif /* KPROBE_HELPER_H */
