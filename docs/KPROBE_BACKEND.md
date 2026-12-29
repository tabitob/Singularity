# Kprobe Hook Backend — Pre-4.17 Kernel Support

## Target Kernels
- 3.10.0-1160.25.1.el7.x86_64 (RHEL/CentOS 7)
- 4.4.228-1.ph1 (Photon OS / vCenter appliance)

## Problem
Kernel 4.17 introduced `__x64_sys_*` syscall wrappers that take `const struct pt_regs *`. Our ftrace IPMODIFY hooks rely on these wrappers. On pre-4.17 kernels:
- `__x64_sys_*` symbols don't exist
- `FTRACE_OPS_FL_IPMODIFY` may not be available (pre-3.19)
- Syscall functions take direct arguments, not pt_regs

## Chosen Technique: kprobe pre_handler IP-redirect + kretprobe

### Rationale (vs alternatives)

| Technique | Stealth | Compat | Chosen? |
|---|---|---|---|
| **kprobe IP-redirect** | A (INT3 not in Volatility check list) | 3.10+, 4.4+ | ✅ |
| sys_call_table patch | D (Volatility linux_check_syscall) | all | ❌ |
| Inline JMP hook | C (Volatility linux_check_inline_kernel: 0xE9) | all | ❌ |
| kpatch/livepatch | C (ftrace JMP detectable) | RHEL7 only | ❌ |
| VFS ops patching | C (pointer validation) | fragile | ❌ |

### Detection Surface
- `sys_call_table` entries: **unchanged** → evades `linux_check_syscall`
- Function prologue bytes: **0xCC (INT3)** → not in `linux_check_inline_kernel` scan list (it checks 0xE9, 0xE8, 0xFF25, 0xFF15)
- `/sys/kernel/debug/kprobes/list`: **visible** → must filter via `clear_taint_dmesg.c` (already done for `copy_mc_to_kernel`)

## Implementation Design

### Architecture
```c
#if LINUX_VERSION_CODE >= KERNEL_VERSION(4,17,0)
  // ftrace IPMODIFY backend (existing)
  #include "ftrace_helper.h"
#else
  // kprobe backend (new)
  #include "kprobe_helper.h"
#endif
```

### Two hook styles

**Style 1: kprobe pre_handler IP-redirect** (for blocking syscalls)
Used when we need to return -ENOENT/-EBADF before the original runs.

```c
static int hook_sys_newstat_pre(struct kprobe *p, struct pt_regs *regs)
{
    if (this_cpu_read(kp_stat_active))
        return 0;  // reentrancy guard
    
    char __user *filename = (char __user *)regs->di;  // direct arg
    if (should_hide_path_user(filename)) {
        regs->ip = (unsigned long)fake_return_enoent;
        my_reset_current_kprobe();
        preempt_enable_no_resched();
        return 1;  // skip single-step
    }
    return 0;
}

static void dummy_post(struct kprobe *p, struct pt_regs *regs,
                       unsigned long flags) {}

static struct kprobe stat_kp = {
    .symbol_name  = "sys_newstat",
    .pre_handler  = hook_sys_newstat_pre,
    .post_handler = dummy_post,  // REQUIRED: suppress OPTPROBES
};
```

**Style 2: kretprobe** (for filtering return buffers)
Used for getdents buffer filtering, read buffer scrubbing.

```c
static int entry_getdents(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct getdents_data *d = (void *)ri->data;
    d->fd = (unsigned int)regs->di;
    d->dirent = (void __user *)regs->si;
    return 0;
}

static int ret_getdents(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    long ret = regs->ax;
    if (ret > 0) {
        ret = filter_dirent_buffer(...);
        regs->ax = ret;  // modification takes effect
    }
    return 0;
}
```

### Mandatory safeguards

1. **`post_handler = dummy_post`** on ALL kprobes — prevents OPTPROBES upgrade (CONFIG_OPTPROBES=y default on RHEL7/Photon). Without this, optimized probe ignores regs->ip changes.

2. **`reset_current_kprobe()`** — must clear the per-CPU `current_kprobe` pointer. Not exported; resolve via kallsyms:
```c
static unsigned long ck_percpu_base;  // kallsyms_lookup_name("current_kprobe")
static void my_reset_current_kprobe(void) {
    struct kprobe **p = (struct kprobe **)(
        ck_percpu_base + __per_cpu_offset[smp_processor_id()]);
    WRITE_ONCE(*p, NULL);
}
```

3. **`preempt_enable_no_resched()`** — balance kprobe_int3_handler's preempt_disable().

4. **Per-CPU reentrancy guard** — when our hook calls the original function (e.g. for passthrough), the INT3 fires again:
```c
static DEFINE_PER_CPU(int, kp_stat_active);
// In pre_handler: if (this_cpu_read(kp_stat_active)) return 0;
// In hook impl: this_cpu_write(kp_stat_active, 1); ... call orig ... this_cpu_write(kp_stat_active, 0);
```

### RHEL7 glibc 2.17 caveat
`readdir()` → `sys_getdents` (syscall 78), NOT `sys_getdents64` (217). Must hook BOTH:
- `sys_getdents` (old 32-bit dirent format)
- `sys_getdents64` (64-bit dirent format, used by newer glibc and static binaries)

### Arg access adapter
```c
// On >=4.17: __x64_sys_stat(const struct pt_regs *regs)
//   regs->di = pointer to INNER pt_regs
//   filename = ((struct pt_regs *)regs->di)->di
// On <4.17: sys_newstat(const char __user *filename, ...)
//   regs->di = filename directly

#if LINUX_VERSION_CODE >= KERNEL_VERSION(4,17,0)
#define NCH_SYSCALL_ARG1(regs) (((struct pt_regs *)(regs)->di)->di)
#define NCH_SYSCALL_ARG2(regs) (((struct pt_regs *)(regs)->di)->si)
#else
#define NCH_SYSCALL_ARG1(regs) ((regs)->di)
#define NCH_SYSCALL_ARG2(regs) ((regs)->si)
#endif
```

5. **`read_trylock` instead of `read_lock` on sleeping/long-held rwlocks** — the pre_handler runs in INT3 with `IF=0` (IRQs disabled). Calling `read_lock(rwlock_t *)` is legal only if the writer side never needs an IPI from this CPU while holding the lock. `tasklist_lock` write-holders (fork, exit, exec) regularly issue TLB-shootdown/smp_call_function IPIs during their critical section. With IF=0, this CPU can never ACK the IPI → cross-CPU deadlock: no Oops, no serial output, entire guest freezes. **Live-verified on 3.10/4.4 (TCG 2-vCPU): kill-59 triggered hide_process_tree → read_lock(tasklist) → guest frozen 3/3 runs.** Fix: use `read_trylock`; on failure, skip the best-effort walk.
```c
#if LINUX_VERSION_CODE < KERNEL_VERSION(4,17,0)
    /* INT3: IF=0 — blocking read_lock can IPI-deadlock cross-CPU. */
    if (sd_tasklist_lock && !read_trylock(sd_tasklist_lock))
        return;   /* best-effort: caller's pid already hidden above */
    // ... walk ...
    if (sd_tasklist_lock) read_unlock(sd_tasklist_lock);
#else
    /* ftrace: IRQs on — blocking read_lock is safe. */
    if (sd_tasklist_lock) read_lock(sd_tasklist_lock);
    // ... walk ...
    if (sd_tasklist_lock) read_unlock(sd_tasklist_lock);
#endif
```

6. **`NCH_HIDE_ZERO` to suppress the original, NOT `return 0`** for ACTION hooks that must silently suppress a syscall — `return 0` from a kprobe pre_handler means *run the original instruction*. Use `NCH_HIDE_ZERO` → trampoline redirects `regs->ip` to `nch_skip_zero`, original skipped, syscall returns 0. *(Note: kill-59 SpawnRoot removed per user request; pattern documented for other ACTION hooks.)*

## References
- Kernel source: `arch/x86/kernel/kprobes/core.c` kprobe_handler() / kprobe_int3_handler()
- Kernel source: `arch/x86/kernel/kprobes/opt.c` optimized_callback() — proves OPTPROBES ignores return value
- Masami Hiramatsu (kprobes maintainer), LKML Oct 2013 — canonical pattern for IP-redirect
- Kernel docs: `Documentation/trace/kprobes.rst` — "if you change the instruction pointer... you must return !0"
- Volatility: `volatility/plugins/linux/check_syscall.py` — reads sys_call_table, checks addr vs System.map
- Volatility: `volatility/plugins/linux/check_inline_kernel.py` — disassembles 4 instructions, flags JMP/CALL/RET (NOT INT3)
- Empirical: kretprobe on sys_getdents64 fires 0 times under `ls` on CentOS 7 (glibc 2.17 uses syscall 78)

---

## P7 Lessons — UMH Exec on <4.17 (ICMP→PTY / C8)

### 7. `lkrg_find_ctrl` module-memory scan when LKRG absent
`hook_call_usermodehelper_exec` calls `lkrg_relax_controls()` → `lkrg_find_ctrl()`. When
`resolve_sym("p_ro")` returns NULL (LKRG not installed), the fallback
`lkrg_scan_module_memory()` iterates every page from `MODULES_VADDR` to `MODULES_END`
(~393K pages) via `probe_kernel_read`. Under TCG this costs **1000-5000 s** — consuming
the entire `srv.settimeout` window before `call_usermodehelper_exec` starts.

**Fix:** `if (!ro) return NULL;` before `lkrg_scan_module_memory()` in `lkrg_find_ctrl()`.
Without LKRG there is nothing to bypass.
```c
    ro = resolve_sym("p_ro");
    if (ro) { /* fast path: p_ro known */ ... return ctrl; }
    if (!ro)                /* ← NEW: LKRG absent, skip 393K-page scan */
        return NULL;
    return lkrg_scan_module_memory();
```

### 8. `is_current_process_hidden` — GP fault from `real_parent` in kprobe context
`hook_audit_log_start_kp` fires on EVERY audit event (insmod, sudo, etc.). Inside
`is_current_process_hidden()` the code accesses `task->real_parent->tgid`. In kprobe
INT3 context on 4.4.302 Photon, `task->real_parent` contains a garbage pointer
(confirmed: `6ee445a2fa0d4a1f`). Accessing `->tgid` produces a **general protection fault**
that crashes nearby processes (audit: `comm="sudo" sig=11`), preventing the C8 loader
from running.

**Fix:** gate the parent-dereference to >=4.17:
```c
#if LINUX_VERSION_CODE >= KERNEL_VERSION(4,17,0)
    /* <4.17 kprobe: task->real_parent may be garbage in kprobe context. */
    if (task->real_parent) {
        ppid = task->real_parent->tgid;
        ...
    }
#endif
```
The pattern applies to any `current->real_parent` dereference inside a kprobe handler.
Only `pid` and `tgid` on `current` itself are safe (kprobe fires in process context;
`current` is the trapped thread's task_struct).

### 9. Static binary for UMH exec under TCG
Dynamic loader exec via `call_usermodehelper_exec` on <4.17 Photon TCG takes >1500 s
(glibc + libutil + libgcc_s = 3 shared libraries, thousands of TLB misses per TCG page
walk). Static binary (single ELF, no dynamic linker) completes exec in <30 s.

**Use `UMH_WAIT_EXEC`** (not `UMH_NO_WAIT`) when exec must start before the kworker
continues: `UMH_NO_WAIT` returns before the new process is scheduled — under heavy TCG
load the process may never get CPU time within any reasonable window.

Build flag: `EXTRA_CFLAGS += -DLOADER_STATIC=1` and in loader's Makefile:
```makefile
$(LOADER): loader.c
    $(CC) -o $@ $< -static -lutil
```
The static binary is embedded as a blob in the KO via `xxd -i` → `loader_blob.h`.
KO size grows from ~200 KB to ~845 KB. Acceptable for lab use.

### 10. `kernel_write` loff_t ABI change (<4.14)
`kernel_write(filp, buf, count, pos)` where `pos` is `loff_t *` on ≥4.14 but
`loff_t` by value on <4.14. Using the pointer form on 3.10/4.4 compiles silently
(pointer truncated to `loff_t`) and produces `EINVAL` or wrong seek at runtime.

**Fix:**
```c
#if LINUX_VERSION_CODE >= KERNEL_VERSION(4,14,0)
    loff_t off = 0;
    kernel_write(f, nch_loader_blob, nch_loader_blob_len, &off);
#else
    kernel_write(f, nch_loader_blob, nch_loader_blob_len, 0);
#endif
```

---

## `hiding_tcp.c` port hiding on <4.17 — tcp/udp seq_show landed; unix/tpacket/netlink still open

**Landed (a246236):** `tcp4_seq_show`, `tcp6_seq_show`, `udp4_seq_show`,
`udp6_seq_show` run `hook_*_seq_show_kp` pre_handlers on <4.17: the
seq_show C-ABI is `(struct seq_file *seq, void *v)` so `regs->si` IS the
`struct sock *`; the handler validates `v` (NULL / SEQ_START_TOKEN /
`1UL` / below PAGE_SIZE are iterator states, not sockets) and returns
`NCH_HIDE_ZERO` when `should_hide_sock()` matches — the caller renders
an empty line instead of the socket row. One hook per symbol covers
both caller ABIs. The F15 D-Bus filter runs as a kretprobe pair
(`dbus_recvmsg_entry`/`dbus_recvmsg_ret`) on `sys_recvmsg`.

**Phase 4 (landed, 7c8be92):** `unix_seq_show` runs
`hook_unix_seq_show_kp` — same shape as the tcp/udp handlers
(`regs->si` IS the `struct sock *`; `NCH_HIDE_ZERO` stops the row
before it renders). Battery C13b/C13c now execute on legacy cells.

**Phase 7 (landed, c8e373e):** `sys_bind` runs `hook_inet_bind_kp`
(`fd=di`, `umymaddr=si`, `addrlen=dx`): the sockaddr is copied under
`pagefault_disable` into a per-CPU buffer (no `GFP_KERNEL` in the
INT3 context), the AF_INET/AF_INET6 + PORT + port-in-use decision
mirrors `nch_inet_bind_common`, and a hit returns `-EADDRINUSE`
through the new `nch_skip_eaddrinuse` gadget so the caller sees the
same errno the >=4.17 backend produces. One hook covers x64 and
int-0x80 callers.

**Phase 8 (landed, 66f85c3):** `tpacket_rcv` runs
`hook_tpacket_rcv_kp` (`skb=di`): the same hidden-IP/port decision as
the ftrace tier, but the header read touches only the linear area
(`skb_headlen`) — no `skb_linearize` in the INT3 context, a nonlinear
or truncated header fails open. A hit sets `regs->ax = NET_RX_DROP`
and returns `NCH_HIDE_CUSTOM`, so the caller sees a dropped packet
without the original running. Battery C13 (pcap tap) now drops on
legacy cells too.

**Phase 9 (landed, b609229):** `ctnetlink_dump_table` runs as a
Kretprobe pair (`ctnetlink_dump_entry` saves the skb from `regs->di`;
`ctnetlink_dump_ret` runs `filter_conntrack_messages` over the
returned length and `skb_trim`s when a C2 IP/port match was removed).
The filter is non-sleeping (`memcmp`/`memmove`), so it is safe in the
kretprobe trampoline context; `regs->ax` keeps the original return
(netlink consumes `skb->len`, which the trim fixed). `conntrack -L`
is now filtered on legacy cells too.

**Phase 10 (landed, 53afc65):** `__x64_sys_read` runs as a Kretprobe
pair (`kret_read_entry` saves `fd/buf/count` from the C-ABI
`di/si/dx`; `kret_read_ret` re-fgets the file and post-filters the
bytes already copied to user space, rewriting `regs->ax` to the
filtered length). The dispatcher mirrors the ftrace tier's vfs_read
post-filters: `/proc/net/nf_conntrack` message filter,
`nf_conntrack_count` reconciliation (subtract `nch_conntrack_hidden_delta`),
cgroup.procs / children / tasks-JSON pid filtering when a hidden PID
exists, `trace_pipe` blanking while fake-disabled, and the whole-file
tainted/kallsyms/kcore denial. Per-CPU scratch under
`pagefault_disable` only; no allocation in the kretprobe context.
This closes the pre-existing gap where <4.17 had no /proc read
filtering at all.

**Nothing left on the P6 port list**: every hook the ftrace tier
installs now has a kprobe-backend equivalent <4.17.

**Battery coverage:** C13 (port hidden) passes trivially on legacy cells because no
active socket exists on the checked port at test time — not because the hook works.
Active connections established after the C8 loader starts WOULD be visible in
`/proc/net/tcp` on 3.10/4.4 — but tcp4/tcp6_seq_show ARE hooked now, so this
paragraph applies to the remaining unported hooks only.

**To convert the rest:** each `seq_show` hook requires a kretprobe that:
1. Captures the `seq_file *` and buffer bounds in `entry_handler`
2. Post-filters the written seq_buf data in `ret_handler` (similar to `filter_dirent_buffer`)

## `hooks_write.c` on <4.17 — phases 1-3 landed (`sys_write`, writev family, zero-copy vectors)

**Phase 1 (landed):** `sys_write` runs on the kprobe backend via
`nch_write_kp` — one hook covers both x64 and int-0x80 callers (the
kernel has already unpacked args into the C ABI on <4.17, so
`regs->di/si/dx` are fd/buf/count for both; see the `nch_ia32_caller`
note in `hiding_stat.c`). The body is INT3-safe: every allocation is
`GFP_ATOMIC`, every user copy is wrapped in `pagefault_disable()`
(a faulting page returns -EFAULT instead of sleeping), and no helper
that kmallocs `GFP_KERNEL` (`hooked_write_ftrace`, the 2MB kvmalloc
buffer) is reached. Filtering runs only for `count <= BUF_SIZE` (4096);
larger writes pass through unfiltered.

Return contract (see `kprobe_helper.h`):
- drop (antiforensic log path by hidden/child pid, hidden-content
  match, cpio-listing full suppression, marker/taint filter produced
  zero lines) → `NCH_HIDE_CUSTOM` with `regs->ax = count`: the caller
  sees a FULL-WRITE success while nothing reaches the file/pipe. The
  new `nch_skip_rax` gadget (`retq` only) preserves the pre_handler's
  `regs->ax`; every other retval still overwrites it in
  `nch_kp_pre`.
- scrub (cpio line filter, marker/taint line filter, fs-tool
  sanitize) → the user buffer is rewritten via `copy_to_user` under
  `pagefault_disable`, `regs->dx` is shrunk to the filtered length,
  and the hook returns 0 so the ORIGINAL write consumes the scrubbed
  buffer (caller sees the filtered byte count, matching real write
  semantics).
- pass → 0 (original runs untouched).

**Phase 2 (landed):** `sys_writev`, `sys_pwritev`, `sys_pwritev2` run
`nch_writev_kp` — a drop-only mirror of the ftrace tier's
`hooked_writev_common`: look the fd up, and if it is a tracing file
(`is_real_ftrace_enabled` / `is_real_tracing_on` /
`is_current_tracer`) fake a full-write success (`regs->ax = vlen`,
`NCH_HIDE_CUSTOM`), else pass. `vlen` is the IOVEC COUNT, not the
byte total — the ftrace tier returns exactly that, and the kprobe tier
mirrors the observable behavior on purpose. No allocations, no user
copies, one hook per symbol covering both caller ABIs. `pwritev`'s
`pos_lo/pos_hi` and `pwritev2`'s flags live beyond `dx` and are
irrelevant to a drop-only hook.

**Phase 3 (landed):** the zero-copy vectors run drop-only kprobe
handlers mirroring `hooked_fd_transfer_common`:
`sys_sendfile`/`sys_sendfile64` → `nch_sendfile_kp`,
`sys_copy_file_range` → `nch_copy_file_range_kp`, `sys_splice` →
`nch_splice_kp`, `sys_vmsplice` → `nch_vmsplice_kp`, `sys_tee` →
`nch_tee_kp`. Contract per call: SOURCE fd a blocked /proc file
(`is_blocked_proc_file`, kcore) → `-ENOENT` (the zero-copy path never
enters `sys_read`, so the read-hook deny cannot see it — the source
check is what closes that gap); DESTINATION fd a live tracing file →
fake a full transfer (`NCH_HIDE_CUSTOM` with the requested length in
`regs->ax`); otherwise pass. C-ABI arg mapping at function entry:
`sendfile` out=`di` in=`si` count=`cx`; `splice` in=`di` out=`dx`
len=`r8`; `vmsplice` fd=`di` nr_segs=`dx`; `tee` in=`di` out=`si`
len=`dx`; `copy_file_range` out=`di` in=`si` len=`r8`. INT3-safe:
`fget`/`fput` only, no allocations, no user copies — a zero-copy
vector has no user buffer to scrub, so drop is the only option.

**Phase 5 (landed, 129e33c):** `show_map_vma` runs
`hook_show_map_vma_kp` (`vma` = `regs->si`): the path goes through
`d_path` into a per-CPU 512-byte buffer (no sleeping `__getname` in
the INT3 context; d_path only reads kernel memory), the decision is
`should_hide_path_kern` on the truncated path, truncation fails open,
and a hit returns `NCH_HIDE_ZERO` so the real show_map_vma never
prints the line. Battery C13d now executes on legacy cells.
`show_numa_map` is covered on <4.17 by a kretprobe on `seq_path`
(restricted to `numa_maps` seq_files) that rewinds the just-rendered
hidden-path line; C13d also checks `/proc/<pid>/numa_maps`.

**Phase 6 (landed, 0a28bc3):** `vfs_readlink` runs as a Kretprobe pair
(`nch_rl_entry` saves buffer+bufsiz from the C-ABI `di/si/dx`;
`nch_rl_ret` copies the filled user target into a per-CPU scratch
under `pagefault_disable` and rewrites the return to `-ENOENT` when
`should_hide_path_kern` matches — the same observable as the ftrace
tier's post-filter; copy failure fails open). Battery C13e now
executes on legacy cells.

**Remaining <4.17 limits** (`write32` is unnecessary — see above;
`io_uring_enter` is >=5.1 only): consequences on 3.10/4.4:

- `sys_pwrite64` now shares `nch_write_kp` (same first three C-ABI
  args as `sys_write`), so taint/marker filtering and anti-forensic
  path drops apply to `pwrite64` too; content still caps at
  `BUF_SIZE` (4096) in INT3 context, and the writev/zero-copy families
  remain target-file-only on every tier.
- `boot_camouflage` hash substitution still runs for `write` only.
- writes to `current_tracer` are now faked as successful without
  changing the tracer (matching the ftrace tier); `ftrace_enabled` /
  `tracing_on` writes still pass through on <4.17 because the
  ftrace-tier readback scrubber (`hooked_write_ftrace`) is not
  INT3-safe.
- `fsnotify` on <5.9 uses the old six-argument signature: ftrace on
  4.17-5.8 (qstr name on 5.4+, unsigned-char name below 5.4) and a
  kprobe pre_handler on 3.10/4.4; the pre-5.9 battery C43 runs the
  same red/blue inotify check on all cells.
- 4.17-5.15 `perf_event_open` uses a direct kprobe on the syscall
  wrapper that rewrites a hidden pid to an unallocated pid, so the
  syscall itself returns `-ESRCH` without needing a skip trampoline.
- selfdefense write-sink redaction now covers multi-page chunks via a
  separate 8-slot x 8-page scratch pool (up to 32 KiB per chunk).

**To convert the rest:** each hook needs a kprobe pre_handler with the
same drop/scrub/pass contract above (`regs->di` = fd directly on
<4.17). The per-CPU reentrancy guard is already handled by
`nch_kp_pre`; hook bodies must NOT touch the preempt count.
