#ifndef FTRACE_HELPER_H
#define FTRACE_HELPER_H

#include <linux/ftrace.h>
#include <linux/linkage.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <linux/version.h>

#if LINUX_VERSION_CODE >= KERNEL_VERSION(5,7,0)
#define KPROBE_LOOKUP 1
#include <linux/kprobes.h>
extern struct kprobe kp;
#endif

/* ftrace API drift for <5.11 kernels:
 *  - FTRACE_OPS_FL_RECURSION was FTRACE_OPS_FL_RECURSION_SAFE pre-5.11
 *  - struct ftrace_regs / ftrace_get_regs() introduced in 5.9;
 *    before that, callback's 4th arg is struct pt_regs * directly.
 */
#if LINUX_VERSION_CODE < KERNEL_VERSION(5,9,0)
#define ftrace_regs pt_regs
static inline struct pt_regs *ftrace_get_regs(struct pt_regs *regs) { return regs; }
#endif
/* FTRACE_OPS_FL_RECURSION is an enum (not #define), so ifndef always matches.
 * Gate explicitly on version: the rename landed in 5.11. */
#if LINUX_VERSION_CODE < KERNEL_VERSION(5,11,0)
#define FTRACE_OPS_FL_RECURSION FTRACE_OPS_FL_RECURSION_SAFE
#endif

#define HOOK(_name, _hook, _orig) { .name = (_name), .function = (_hook), .original = (_orig), }


/* v7 (6.1 fix): with CONFIG_DYNAMIC_FTRACE_WITH_ARGS (6.1+) the ftrace
 * callback's 4th argument is struct ftrace_regs *, NOT struct pt_regs *.
 * On x86_64 6.1 ftrace_regs = { flags, stack, pt_regs regs } so a blind
 * pt_regs* cast writes 16 bytes off — regs->ip assignments silently
 * landed in the wrong field. Route every IP write through this helper. */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6,2,0)
static __always_inline void nch_set_ip(void *fregs, unsigned long ip)
{
    ftrace_regs_set_instruction_pointer((struct ftrace_regs *)fregs, ip);
}
#elif defined(CONFIG_HAVE_DYNAMIC_FTRACE_WITH_ARGS)
static __always_inline void nch_set_ip(void *fregs, unsigned long ip)
{
    struct pt_regs *r = ftrace_get_regs((struct ftrace_regs *)fregs);
    if (r)
        r->ip = ip;
}
#else
/* Without WITH_ARGS the callback receives real pt_regs — plain cast. */
static __always_inline void nch_set_ip(void *fregs, unsigned long ip)
{
    ((struct pt_regs *)fregs)->ip = ip;
}
#endif

#define USE_FENTRY_OFFSET 0 //Changed to 0 (previously 1) for the simple reason that it caused crashes in kernels 6.12 and others
#if !USE_FENTRY_OFFSET
#pragma GCC optimize("-fno-optimize-sibling-calls")
#endif

struct ftrace_hook {
    const char *name;
    void *function;
    void *original;
    unsigned long address;
    bool installed;
    struct ftrace_ops ops;
};

int  fh_resolve_hook_address(struct ftrace_hook *hook);
void notrace fh_ftrace_thunk(unsigned long ip, unsigned long parent_ip,
                              struct ftrace_ops *ops, struct pt_regs *regs);
int  fh_install_hook(struct ftrace_hook *hook);
void fh_remove_hook(struct ftrace_hook *hook);
int  fh_install_hooks(struct ftrace_hook *hooks, size_t count);
int  fh_install_hooks_optional(struct ftrace_hook *hooks, size_t count);
void fh_remove_hooks(struct ftrace_hook *hooks, size_t count);

unsigned long *resolve_sym(const char *symname);

#endif
