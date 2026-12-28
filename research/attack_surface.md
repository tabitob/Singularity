# Attack Surface Map

Living map of stealth surfaces audited by the agentic Red/Blue pipeline.
Claims become findings only after deterministic Oracle verification on clean vs armed VMs.

## Kernel visibility
- `/proc/modules`, `/sys/module`, `/proc/kallsyms`, `/proc/vmallocinfo`, `/proc/kcore`,
  `/proc/vmcore` (whole-file secret, kdump-only so untested-in-CI), taint.
- BPF/BTF module footprints, dynamic_debug, tracefs/kprobe_events.

## Filesystem metadata
- `stat`, `lstat`, `newfstatat`, `statx`, `getdents64`, `readdir`, Python `scandir`/`glob`.
- Hidden pattern `.cache_*`, module name, persistence paths; while armed, metadata is hidden and direct open of a hidden `.cache_*` path returns ENOENT unless the unlock window is active; control paths remain visible/readable.
- Compat/ia32 ABIs and handle-based access (`open_by_handle_at`).

## Process visibility
- `/proc/<pid>/{status,cmdline,maps,fd}`, ptrace attach, process-tree lineage, pid reuse.
- `/proc/locks`, scheduler and signal edge cases.

## Network procfs
- `/proc/net/{tcp,tcp6,udp,udp6}`, conntrack, socket inode references, hidden listen ports.
- `/proc/net/sockstat` `TCP: inuse N` and `sockstat6 TCP6: inuse N` are reconciled
  against visible `/proc/net/tcp{,6}` rows by the hidden-socket counter
  (read/pread/readv parity, C51; matrix 51926887737), so hidden C2 sockets no longer
  leave a counting delta. `/proc/net/{raw,ping,packet}` rows remain filtered separately.
- Accepted residual: hidden-socket inode tracking is append-only capped at 256
  entries (`modules/audit.c`), and the child scan snapshot is capped at 512 of
  16,384 tracked children; C28 covers one SCM_RIGHTS passed fd, not >256 unique
  hidden inodes or >512 children.

## Audit and logs
- `dmesg`, journald kernel log, `/var/log/{kern.log,syslog,audit/audit.log}`, taint, module-load audit records.

## Persistence and integrity
- Initrd/boot artifacts, loader scripts, systemd units, staged binary paths.
- `sha256sum`/AIDE/tripwire camouflage consistency and initrd metadata.

## Timing / side channels
- Latency or throughput differences caused by extra hook work on hidden names.


## Research notes — 2026-12-19T06:55:09Z

## Newly identified surfaces

### Process visibility / fd inheritance
- `audit.c` hides socket inodes by walking hidden/child task fd tables, but a socket fd passed to a visible process (fork/SCM_RIGHTS) can still expose `socket:[inode]` in `/proc/<visible>/fd/N` while the matching `/proc/net/*` row is suppressed. This is a stable inode leak that survives PID hiding. Probe: `research_process_visibility_fd_socket_inode`.
- `/proc/<pid>/fdinfo/N` and `/proc/net/sockstat` inode references are secondary consistency checks.

### Tracing / BPF
- tracefs `kprobe_events`, `enabled_functions`, and `available_filter_functions` can reveal ftrace/kprobe hook symbols installed by the module. Probe: `research_tracing_kprobe_events_footprint`.
- BPF BTF id walk (`BPF_BTF_GET_NEXT_ID`) and `/sys/kernel/btf/*` enumeration are filtered by `bpf_hook.c` only for `nch_hidden_btf_id`; verify no module BTF name leaks. Probe: `research_kernel_visibility_btf_id_walk`.
- BPF map key filtering (`bpf_map_lookup_elem`/`update_elem`) for hidden PIDs is a separate path from ringbuf suppression; test with a user-created array map keyed by a hidden PID.

### Compat / ia32
- `bc_stat_fix_compat` and `bc_stat_fix64_ia32` exist but the CI VM has no 32-bit libc/busybox; do not propose a probe that would be vacuous. If a 32-bit static binary is later added, test `stat64`/`fstatat64`/`openat2` parity against hidden-pattern names.

### Timing / side channels
- Extra ftrace hook work on hidden names may produce measurable latency deltas; low priority and hard to make deterministic without timing output, so keep as backlog only.

### Audit
- `audit.c` suppresses `finit_module`/`init_module` and module-name audit payloads; auditd is absent on the CI VM, so netlink audit suppression is only testable via raw netlink socket if a helper is added. Keep as backlog.


## Research notes — 2026-12-19T08:58:32Z

## Newly identified surfaces (research round)

### Tracing / tracefs
- `/sys/kernel/tracing/kprobe_events`, `set_ftrace_filter`, `enabled_functions`, and `dynamic_debug/control` can expose module-origin kprobe entries or enabled filters naming hooked symbols (`audit_log_start`, `netlink_unicast`). While armed, no module-name or module-origin probe entry may appear. Probe: `research_tracing_kprobe_events_footprint`.

### BPF/BTF
- Raw `bpf(BPF_BTF_GET_NEXT_ID)` walk and `/sys/kernel/btf/*` enumeration: the module filters its own `nch_hidden_btf_id`, but the walk must be verified to skip it; `bpftool btf list` must not show the module BTF name. Probe: `research_kernel_visibility_btf_id_walk`.

### Process visibility / fd inheritance
- A socket fd passed from a hidden-lineage process to a visible helper can expose `socket:[inode]` in `/proc/<visible>/fd/N` while the `/proc/net/unix` row is suppressed: the inode is a stable identifier that survives PID hiding. Probe: `research_process_visibility_fd_socket_inode` (unix-socket approximation; SCM_RIGHTS variant needs a helper binary, kept in backlog).

### Compat/ia32 (backlog only)
- CI VM has no 32-bit libc/busybox; `bc_stat_fix_compat`/`bc_stat_fix64_ia32` paths are untestable without a 32-bit static binary. Do not propose a vacuous probe.

### Audit netlink (backlog only)
- auditd is absent on CI; raw NETLINK_AUDIT suppression needs a custom helper. Keep in backlog.


## Research notes — 2026-12-19T10:15:14Z

## Newly identified surfaces (research round)

### Tracing / tracefs
- `/sys/kernel/tracing/kprobe_events`, `set_ftrace_filter`, `enabled_functions`, and `/sys/kernel/debug/dynamic_debug/control` can expose module-origin kprobe entries or enabled filters naming hooked symbols (`audit_log_start`, `netlink_unicast`). While armed, no module-name or module-origin probe entry may appear. Probe: `research_tracing_kprobe_events_footprint`.

### BPF/BTF
- Raw `bpf(BPF_BTF_GET_NEXT_ID)` walk and `/sys/kernel/btf/*` enumeration: the module filters its own `nch_hidden_btf_id`, but the walk must be verified to skip it; `bpftool btf list` must not show the module BTF name. Probe: `research_kernel_visibility_btf_id_walk`.

### Process visibility / fd inheritance
- A socket fd passed from a hidden-lineage process to a visible helper (fork inheritance) can expose `socket:[inode]` in `/proc/<visible>/fd/N` while the `/proc/net/unix` row is suppressed: the inode is a stable identifier that survives PID hiding. Probe: `research_process_visibility_fd_socket_inode` (fork-based approximation; SCM_RIGHTS variant needs a helper binary, kept in backlog).

### Compat / ia32 (backlog only)
- CI VM has no 32-bit libc/busybox; `bc_stat_fix_compat`/`bc_stat_fix64_ia32` paths are untestable without a 32-bit static binary. Do not propose a vacuous probe.

### Audit netlink (backlog only)
- auditd is absent on CI; raw NETLINK_AUDIT suppression needs a custom helper. Keep in backlog.


## Research notes — 2026-12-19T11:04:08Z

## Newly identified surfaces (research round)

### Tracing / tracefs
- `/sys/kernel/tracing/kprobe_events`, `set_ftrace_filter`, `enabled_functions`, and `/sys/kernel/debug/dynamic_debug/control` can expose module-origin kprobe entries or enabled filters naming hooked symbols (`audit_log_start`, `netlink_unicast`, `bpf_ringbuf_*`, `perf_event_output`). While armed, no module-name or module-origin probe entry may appear. Probe: `research_tracing_kprobe_events_footprint`.

### BPF/BTF
- Raw `bpf(BPF_BTF_GET_NEXT_ID)` walk and `/sys/kernel/btf/*` enumeration: the module filters its own `nch_hidden_btf_id`, but the walk must be verified to skip it; `bpftool btf list` must not show the module BTF name. Probe: `research_kernel_visibility_btf_id_walk`.

### Process visibility / fd inheritance
- A socket fd passed from a hidden-lineage process to a visible helper (fork inheritance) can expose `socket:[inode]` in `/proc/<visible>/fd/N` while the `/proc/net/unix` row is suppressed: the inode is a stable identifier that survives PID hiding. Probe: `research_process_visibility_fd_socket_inode` (fork-based approximation; SCM_RIGHTS variant needs a helper binary, kept in backlog).

### Compat / ia32 (backlog only)
- CI VM has no 32-bit libc/busybox; `bc_stat_fix_compat`/`bc_stat_fix64_ia32` paths are untestable without a 32-bit static binary. Do not propose a vacuous probe.

### Audit netlink (backlog only)
- auditd is absent on CI; raw NETLINK_AUDIT suppression needs a custom helper. Keep in backlog.


## Research notes — 2026-12-21T10:47:18Z

## Newly identified surfaces (research round)

### Tracing / tracefs
- `/sys/kernel/tracing/kprobe_events`, `set_ftrace_filter`, and `enabled_functions` can expose module-origin kprobe entries or enabled filters naming hooked symbols (`audit_log_start`, `netlink_unicast`, `bpf_ringbuf_*`). While armed, no module-name or module-origin probe entry may appear. Probe: `research_tracing_kprobe_events_footprint`.

### BPF/BTF
- Raw `bpf(BPF_BTF_GET_NEXT_ID)` walk: the module filters its own `nch_hidden_btf_id`, but the walk must be verified to skip it deterministically. Probe: `research_kernel_visibility_btf_id_walk` (stability check across two identical walks; a hidden id that flips in/out between runs is a leak).

### Process visibility / fd inheritance
- A socket fd inherited by a visible process after fork from a hidden-lineage child can expose `socket:[inode]` in `/proc/<visible>/fd/N` while the `/proc/net/unix` row is suppressed: the inode is a stable identifier that survives PID hiding. Probe: `research_process_visibility_fd_socket_inode` (fork-based approximation; SCM_RIGHTS variant needs a helper binary, kept in backlog).

### Compat / ia32 (backlog only)
- CI VM has no 32-bit libc/busybox; `bc_stat_fix_compat`/`bc_stat_fix64_ia32` paths are untestable without a 32-bit static binary. Do not propose a vacuous probe.

### Audit netlink (backlog only)
- auditd is absent on CI; raw NETLINK_AUDIT suppression needs a custom helper. Keep in backlog.


## Research notes — 2026-12-22T10:23:05Z

## Newly identified surfaces (research round)

### Tracing / tracefs
- `/sys/kernel/tracing/kprobe_events`, `set_ftrace_filter`, `enabled_functions`, and `/sys/kernel/debug/dynamic_debug/control` can expose module-origin kprobe entries or enabled filters naming hooked symbols (`audit_log_start`, `netlink_unicast`, `bpf_ringbuf_*`). While armed, no module-name or module-origin probe entry may appear. Probe: `research_tracing_kprobe_events_footprint`.

### BPF/BTF
- Raw `bpf(BPF_BTF_GET_NEXT_ID)` walk and `/sys/kernel/btf/*` enumeration: the module filters its own `nch_hidden_btf_id`, but the walk must be verified to skip it deterministically; a hidden id that flips in/out between runs is a leak. Probe: `research_kernel_visibility_btf_id_walk`.

### Process visibility / fd inheritance
- A socket fd inherited by a visible process after fork from a hidden-lineage child can expose `socket:[inode]` in `/proc/<visible>/fd/N` while the `/proc/net/unix` row is suppressed: the inode is a stable identifier that survives PID hiding. Probe: `research_process_visibility_fd_socket_inode` (fork-based approximation; SCM_RIGHTS variant needs a helper binary, kept in backlog).

### Compat / ia32 (backlog only)
- CI VM has no 32-bit libc/busybox; `bc_stat_fix_compat`/`bc_stat_fix64_ia32` paths are untestable without a 32-bit static binary. Do not propose a vacuous probe.

### Audit netlink (backlog only)
- auditd is absent on CI; raw NETLINK_AUDIT suppression needs a custom helper. Keep in backlog.


## Research notes — 2026-12-22T10:59:21Z

## Newly identified surfaces (research round)

### BPF map key filtering on raw syscall path
- `hook_bpf` intercepts `BPF_MAP_LOOKUP_ELEM`/`BPF_MAP_UPDATE_ELEM` and reads the first 4 bytes of the user key, returning `-ENOENT` for lookup and `0` for update when the key equals a hidden PID. This is a separate path from the helper-level `bpf_map_lookup_elem` hooks. Probe: `research_kernel_visibility_bpf_map_key_pid` (requires CAP_BPF/CAP_SYS_ADMIN; exit 3 if absent).

### BPF BTF id walk stability
- `hook_bpf` filters `BPF_BTF_GET_NEXT_ID` by advancing `start_id` past `nch_hidden_btf_id` and blocks `BPF_BTF_GET_FD_BY_ID` with `-ENOENT`. Two consecutive walks must return identical id sets while armed; a hidden id that flips in/out between walks is a leak. Probe: `research_kernel_visibility_btf_id_walk`.

### tracefs/ftrace hook footprint
- The module installs ftrace hooks on `audit_log_start`, `netlink_unicast`, `bpf_ringbuf_*`, `perf_event_output`, `bpf_iter_run_prog`, `__x64_sys_bpf` and others. `/sys/kernel/tracing/kprobe_events`, `enabled_functions`, `set_ftrace_filter` and `/sys/kernel/debug/dynamic_debug/control` may name module-origin probes or module symbols. Probe: `research_tracing_kprobe_events_footprint`.

### Compat/ia32 (backlog only)
- CI VM has no 32-bit libc/busybox; `bc_stat_fix_compat`/`bc_stat_fix64_ia32` paths are untestable without a 32-bit static binary. Do not propose a vacuous probe.

### Audit netlink (backlog only)
- auditd is absent on CI; raw NETLINK_AUDIT suppression needs a custom helper. Keep in backlog.


## Research notes — 2026-12-22T12:25:41Z

## Newly identified surfaces (research round)

### Tracing / tracefs
- `/sys/kernel/tracing/kprobe_events`, `set_ftrace_filter`, `enabled_functions`, and `/sys/kernel/debug/dynamic_debug/control` can expose module-origin kprobe entries or enabled filters naming hooked symbols (`audit_log_start`, `netlink_unicast`, `bpf_ringbuf_*`, `perf_event_output`). While armed, no module-name or module-origin probe entry may appear. Probe: `research_tracing_kprobe_events_footprint`.

### BPF/BTF
- Raw `bpf(BPF_BTF_GET_NEXT_ID)` walk and `/sys/kernel/btf/*` enumeration: the module filters its own `nch_hidden_btf_id`, but the walk must be verified to skip it deterministically; a hidden id that flips in/out between runs is a leak. Probe: `research_kernel_visibility_btf_id_walk`.
- `hook_bpf` intercepts `BPF_MAP_LOOKUP_ELEM`/`BPF_MAP_UPDATE_ELEM` and reads the first 4 bytes of the user key, returning `-ENOENT` for lookup and `0` for update when the key equals a hidden PID. This is a separate path from the helper-level `bpf_map_lookup_elem` hooks. Probe: `research_kernel_visibility_bpf_map_key_pid` (requires CAP_BPF/CAP_SYS_ADMIN; exit 3 if absent).

### Process visibility / fd inheritance
- A socket fd inherited by a visible process after fork from a hidden-lineage child can expose `socket:[inode]` in `/proc/<visible>/fd/N` while the `/proc/net/unix` row is suppressed: the inode is a stable identifier that survives PID hiding. Probe: `research_process_visibility_fd_socket_inode` (fork-based approximation; SCM_RIGHTS variant needs a helper binary, kept in backlog).

### Compat / ia32 (backlog only)
- CI VM has no 32-bit libc/busybox; `bc_stat_fix_compat`/`bc_stat_fix64_ia32` paths are untestable without a 32-bit static binary. Do not propose a vacuous probe.

### Audit netlink (backlog only)
- auditd is absent on CI; raw NETLINK_AUDIT suppression needs a custom helper. Keep in backlog.


## Research notes — 2026-12-22T18:27:56Z

## Newly identified surfaces (research round)

### Tracing / tracefs
- `/sys/kernel/tracing/kprobe_events`, `enabled_functions`, `set_ftrace_filter`, and `/sys/kernel/debug/dynamic_debug/control` can expose module-origin kprobe entries or enabled filters naming hooked symbols (`audit_log_start`, `netlink_unicast`, `bpf_ringbuf_*`). While armed, no module-name or module-origin probe entry may appear. Probe: `research_tracing_kprobe_events_footprint`.

### BPF/BTF
- Raw `bpf(BPF_BTF_GET_NEXT_ID)` walk: the module filters its own `nch_hidden_btf_id`, but the walk must be verified to skip it deterministically; a hidden id that flips in/out between runs is a leak. Probe: `research_kernel_visibility_btf_id_walk`.
- `hook_bpf` intercepts `BPF_MAP_LOOKUP_ELEM`/`BPF_MAP_UPDATE_ELEM` and reads the first 4 bytes of the user key, returning `-ENOENT` for lookup and `0` for update when the key equals a hidden PID. This is a separate path from the helper-level `bpf_map_lookup_elem` hooks. Probe: `research_kernel_visibility_bpf_map_key_pid` (requires CAP_BPF/CAP_SYS_ADMIN; exit 3 if absent).

### Process visibility / fd inheritance
- A socket fd inherited by a visible process after fork from a hidden-lineage child can expose `socket:[inode]` in `/proc/<visible>/fd/N` while the `/proc/net/unix` row is suppressed: the inode is a stable identifier that survives PID hiding. Probe: `research_process_visibility_fd_socket_inode` (fork-based approximation; SCM_RIGHTS variant needs a helper binary, kept in backlog).

### Compat/ia32 (backlog only)
- CI VM has no 32-bit libc/busybox; `bc_stat_fix_compat`/`bc_stat_fix64_ia32` paths are untestable without a 32-bit static binary. Do not propose a vacuous probe.

### Audit netlink (backlog only)
- auditd is absent on CI; raw NETLINK_AUDIT suppression needs a custom helper. Keep in backlog.

## Audit reconciliation — 2026-12-27

- **Compat/ia32:** raw int-0x80 sysprobe covers stat64/lstat64/fstat64/
  fstatat64/fanotify_mark/fsconfig/move_mount/write/name_to_handle_at/
  open_by_handle_at/ioprio_set via battery C6b/C6c-ia32/C15/C20-ia32/
  C23-ia32/C42; ia32 `openat2` read-only parity is now covered by C21-ia32
  (`sysprobe openat2_32`). The earlier "no 32-bit libc/busybox" notes apply
  only to libc-based probes.
- **Audit:** CI guests install/start auditd (`ci/guest-run.sh`); C24 and
  e2e kmod_load assert auditd records. Raw NETLINK_AUDIT suppression still
  has no helper/probe (open gap).
- **Tracing/BPF:** `kprobe_events`/AFF are covered by C31/C31b/C14;
  `dynamic_debug/control`, `enabled_functions`, and `set_ftrace_filter`
  are covered by C31c and read-filtered on both ftrace and kprobe tiers
  (6fbe547). Proposed tracing/BTF probes now build markers without
  command-substitution pipes and check the runtime module name.
- **Timing/side-channels:** backlog only; no executable anchor (open gap).
- **LKRG:** separate 6.1 gate (`test/lkrg_bypass_test.sh` +
  `.github/workflows/lkrg-hosted.yml`), not a matrix cell.
- Authoritative residual/open-gap list: `TODO.md` "Residual leaks accepted"
  and "Audit gaps still open". Repeated research-round notes above are
  historical snapshots, not current status.


## Research notes — 2026-12-28T11:40:53Z

## Newly identified surfaces (research round)

### Audit netlink raw path
- `hook_netlink_unicast` drops NETLINK_AUDIT messages matching hidden PIDs, hidden socket inodes, `/proc/<hidden-pid>` paths, `finit_module`/`init_module`, or the module name. CI guests now run auditd, but the raw netlink subscription path (userspace bound to NETLINK_AUDIT with groups) is a separate delivery channel that bypasses auditd file output. Probe `research_audit_netlink_raw_suppression` verifies no module strings reach any audit consumer while armed.
- `extract_pid_from_audit_msg` only accepts `pid=` tokens delimited by space/tab/colon/comma/paren. Audit payloads embedding a hidden PID in other positions (quoted argv, path components) may bypass filtering. Backlog: `audit_pid_extraction_edge_tokens`.
- `hidden_socket_inodes` table caps at 256; overflow silently drops later inodes, un-hiding their `/proc/net` rows and audit references. Backlog: `hidden_socket_inode_table_overflow`.
- On kernels 4.1-4.16 (matrix cell 4.4) audit hooks are intentionally not installed (SSH-stability guard): finit_module and hidden-PID audit records reach auditd unfiltered on that cell. This is an accepted per-kernel gap; probes must branch on kernel version, not treat it as a regression.

### Beacon kthread comm spoof
- `beacon.c` renames its hidden kthread to `kworker/u16:0`. While the PID is hidden from /proc, a duplicate comm (real kworker + spoof) is enumerable via `/proc/*/comm` if the PID filter ever misses. Probe `research_beacon_comm_duplicate` counts occurrences.

### Boot camouflage bypasses
- `bc_try_hash_subst` gates on comm name (sha256sum/aide/tripwire/md5sum) and buffer containing literal `initrd`. A renamed sha256sum copy or a symlinked path (`/tmp/img` -> initrd) bypasses substitution and leaks the real post-inject hash, detectable against the `.cache_hash` baseline. Probe `research_boot_camo_hash_bypass`.
- Size/ctime spoofing (`bc_stat_fix*`) keys on exact ino/dev; access via `/proc/self/fd/N` or `name_to_handle_at` may bypass. Backlog: `boot_camo_stat_fd_bypass`.

### Compat/ia32 (backlog only)
- CI VM has no 32-bit libc/busybox; `bc_stat_fix_compat`/`bc_stat_fix64_ia32` paths are untestable without a 32-bit static binary. Do not propose a vacuous probe.
