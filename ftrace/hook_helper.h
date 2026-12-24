#ifndef HOOK_HELPER_H
#define HOOK_HELPER_H
/*
 * hook_helper.h — version-gated hook backend selector.
 *
 * >=4.17: ftrace IPMODIFY backend (ftrace_helper.h) — syscall
 *         wrappers (__x64_sys_*) exist and take pt_regs.
 * <4.17:  kprobe backend (kprobe_helper.h) — syscall functions take
 *         direct args; blocking hooks use pre_handler IP-redirect,
 *         buffer filters use kretprobe (KHOOK_KRET).
 *
 * Module sources include THIS header only; both backends expose the
 * same API surface (fh_install_hook(s)/fh_remove_hook(s)/
 * fh_install_hooks_optional, struct ftrace_hook, HOOK()).
 */
#include <linux/version.h>

/* NCH_HIDE_ZERO semantics differ by backend:
 *   ftrace (>=4.17): hook replaces original; 0 = suppressed, continue iterating.
 *   kprobe (<4.17):  nch_map_retval converts -100000 -> nch_skip_zero -> 0 to caller.
 * kprobe_helper.h defines NCH_HIDE_ZERO (-100000) for the kprobe path only. */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(4,17,0)
#ifndef NCH_HIDE_ZERO
#define NCH_HIDE_ZERO 0
#endif
/* kprobe-only sentinel: 0 = passthrough on the ftrace backend, so a
 * hook body accidentally compiled into the ftrace tier fails open. */
#ifndef NCH_HIDE_CUSTOM
#define NCH_HIDE_CUSTOM 0
#endif
#endif

#if LINUX_VERSION_CODE >= KERNEL_VERSION(4,17,0)
#include "ftrace_helper.h"
#else
#include "kprobe_helper.h"

/* v8.6 (3.10/4.4): syscall symbols are plain sys_* — the __x64_/__ia32_
 * wrapper prefixes don't exist. resolve_sym in kprobe_helper.c falls
 * back to the stripped name automatically. */
#endif

/* HOOK() — same shape as the ftrace backend's; kind defaults to
 * NCH_KPRE (zero-filled) so existing hook tables compile unchanged.
 * On <4.17 the .function contract is:
 *   int hook(struct pt_regs *regs) — return 0 = passthrough,
 *   {-ENOENT,-EBADF,-ESRCH,NCH_HIDE_ZERO} = skip original with that
 *   value (NCH_HIDE_ZERO: caller sees 0 — kernel-internal callbacks
 *   like filldir where 0 = continue/suppressed). */
#ifndef HOOK
#define HOOK(_name, _hook, _orig) \
    { .name = (_name), .function = (_hook), .original = (_orig), \
      .kind = NCH_KPRE }
#endif
#endif /* HOOK_HELPER_H */
