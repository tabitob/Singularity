# Attack Surface Map

Canonical machine-readable map: `research/surface_map.json`.
`scripts/surface_map.py` (run by `make audit` and the fast CI gate) fails if a
surface lacks an executable red-vs-blue anchor, if a battery case / catalog
probe / regression test / module is unmapped, or if this file drifts from the
canonical ids. Status is one of:

- **proven** — executable red-vs-blue anchors in the battery, catalog probes,
  regression scripts, e2e/update or LKRG cell.
- **lab_limited** — code/hook exists and has a control anchor, but the hosted
  lab cannot exercise the full behavior (reason recorded in JSON).
- **structural** — inherent limit of an in-kernel interception layer (reason
  recorded in JSON); never claimed closed.

## Kernel visibility

| Surface id | Status | Anchors / notes |
|---|---|---|
| `kernel.module_list` | proven | C3, C4, C38, C39, probes kernel_visibility_basic/procfs_visibility_extended |
| `kernel.kallsyms` | proven | C5, probes kernel_visibility_basic/procfs_visibility_extended |
| `kernel.taint` | proven | C11, C18, probes kernel_visibility_basic/log_audit_fingerprint_clean |
| `kernel.vmallocinfo_kcore_vmcore` | proven | C5b, C47, probe memory_forensics_acquisition |
| `kernel.dmesg_syslog` | proven | C5b, probe log_audit_fingerprint_clean |
| `tracing.tracefs_kprobes` | proven | C12, C14, C31, C31b, C31c (kprobes, dynamic_events, dynamic_debug/control, enabled_functions, set_ftrace_filter) |
| `bpf.btf` | proven | C25 raw BTF idr walk + sysfs BTF absence |
| `bpf.map_keys` | proven | C29 raw bpf() map key hidden-PID filter + control key |
| `bpf.ringbuf_perf` | lab_limited | helper hooks present; no adversarial BPF program loader in hosted cells |
| `bpf.map_u64_ia32` | proven | C29 x64/u64/ia32 raw bpf() map key filtering + control keys |
| `bpf.map_batch` | lab_limited | C29 now drives raw BPF_MAP_*_BATCH + GET_NEXT_KEY/delete against a pre-hide hidden key; armed-matrix evidence pending before promotion to proven |
| `bpf.probe_read_helpers` | lab_limited | C54 observer direct calls: hidden task -> -EFAULT/zero, control readable; direct-BTF pointer loads remain outside helper hooks |

## Filesystem metadata

| Surface id | Status | Anchors / notes |
|---|---|---|
| `fs.readdir_getdents` | proven | C6, C6b, probes fs_metadata_api_consistency/metadata_api_consistency_py/diag_pattern_branch |
| `fs.stat_lstat_statx` | proven | C7, C15, C17, metadata probes |
| `fs.path_syscall_oracles` | proven | C6c (26 path-taking syscalls, exact errno) |
| `fs.handles` | proven | C23, C23-ia32 |
| `fs.write_hash_camo` | proven | C15, C50, f4_mmap_writepipe_bypass_regression.sh |
| `fs.statfs_locks_fdinfo` | proven | C30, C37, C46, loop5_f2_statfs_ffree_counter_regression.sh, loop9_f2_locks_show_container_regression.sh, issue9_fdinfo_hidden_socket_dir_regression.sh |
| `fs.rename_unlink_link_dirfd` | proven | C6c, C7, c52_path_variants_regression.sh |
| `fs.chdir_getcwd` | proven | C44 (chdir/fchdir + getcwd inside re-locked hidden cwd) |
| `fs.readlink_maps` | proven | C13d, C13e, C48 |
| `fs.fsnotify` | proven | C43 (7-arg >=5.9 hook; hiding_notify.c also implements the old 6-arg signature for 3.10/4.4/5.4, pending armed confirmation on those cells) |
| `fs.proc_fd_symlink` | proven | C28, C37, probe proc_fd_symlink_consistency |
| `fs.ocreat_existing_content` | proven | probe open_ocreat_existing_content, C6c |
| `fs.hidden_dir_children` | proven | C44, issue9_fdinfo_hidden_socket_dir_regression.sh component-wise hidden-path matching hides children of hidden dirs; control child visible |
| `fs.magic_link_bind_aliases` | lab_limited | symlink + /proc/self/fd magic links canonicalized; bind mount under visible mountpoint is inode-policy residual |
| `fs.io_uring` | proven | C16 |

## Process visibility

| Surface id | Status | Anchors / notes |
|---|---|---|
| `proc.pid_visibility` | proven | C42 (x64+ia32 PID oracle matrix), C24, procfs_visibility_extended |
| `proc.taskstats` | proven | C42 |
| `proc.loadavg_lastpid` | proven | C49 |
| `proc.locks` | proven | C30, loop9_f2_locks_show_container_regression.sh |
| `proc.maps` | proven | C13d |
| `proc.sysrq` | proven | C26 (ftrace >=4.17; legacy kprobe conversion tracked in code) |

## Network procfs

| Surface id | Status | Anchors / notes |
|---|---|---|
| `net.tcp_procfs` | proven | C13, C41, C51, probe network_procfs_hidden_ports |
| `net.udp_raw_ping_packet` | proven | C36, C35, C34, C33, C32, issue9_fdinfo_hidden_socket_dir_regression.sh |
| `net.unix_procfs` | proven | C13b, C13c, probe unix_sock_path_hidden, issue8_unix_socket_tokens_regression.sh |
| `net.sockstat` | proven | C51 (v4+v6 read/pread/readv, >64 sockets; 2026-12-29 adds UDP/UDPLITE/RAW counters, armed confirmation pending) |
| `net.conntrack` | proven | C27, probe network_procfs_hidden_ports |
| `net.sock_diag` | proven | C13, C13b, C13c, C36 (ss/sock_diag) |
| `net.tpacket_raw` | proven | C32 raw AF_PACKET reader: hidden port/IP packets dropped, control delivered |

## Audit and logs

| Surface id | Status | Anchors / notes |
|---|---|---|
| `audit.auditd_lineage` | proven | C24 (auditd control vs hidden-lineage record) |
| `audit.raw_netlink` | proven | C24 raw NETLINK_AUDIT receiver: finit_module payload dropped, control delivered (4.1-4.16 disabled by design) |

## Persistence

| Surface id | Status | Anchors / notes |
|---|---|---|
| `persistence.initrd_boot` | proven | C15, C19, C50, probe persistence_artifacts_hidden |
| `persistence.reboot_survival` | proven | C19, e2e_test.sh, update_e2e.sh |
| `persistence.in_kernel_chainload` | proven | seed_chainload_test.sh: seed -> shmem -> stage-2, module_load suppressed, no module syscall, seed hidden; hosted 5.4-6.12 matrix |
| `persistence.bls_uefi` | lab_limited | BLS initrd paths scanned by C19/uninstall; no UEFI/OVMF cell |
| `persistence.offline_forensics` | structural | no hooks exist offline; cheap initrd/stager hardening only |
| `persistence.live_initrd_direct_read` | structural | live initrd must remain readable for update/uninstall; output filters cover normal tools |

## C2 / selfdefense / memory / LKRG

| Surface id | Status | Anchors / notes |
|---|---|---|
| `c2.icmp_shell` | proven | C8, C40 |
| `c2.active_relay` | proven | C41, C45 |
| `selfdefense.integrity` | proven | C22, C39, C10 |
| `selfdefense.unload_stability` | proven | C38, C39, C10 |
| `memory.forensics` | proven | C47, C22, probe memory_forensics_acquisition |
| `memory.vmcore_kdump` | lab_limited | hosted guests are not kdump kernels; shared whole-file deny |
| `memory.raw_physical_ram` | structural | uninstrumented kernel module can read System RAM directly |
| `fs.selinux_fake_enforce` | lab_limited | CI guests run AppArmor; no SELinux cell |
| `lkrg.bypass` | proven | test/lkrg_bypass_test.sh in dedicated 6.1 cell |

## Timing

| Surface id | Status | Anchors / notes |
|---|---|---|
| `timing.side_channel` | structural | hook work adds latency only on hidden names; no deterministic red-vs-blue absence proof |

## Reconciliation — 2026-12-27

- The old repeated research-round notes were replaced by this canonical map;
  new probes/surfaces must add an entry to `research/surface_map.json` and an
  executable anchor before `scripts/surface_map.py` passes.
- Tracefs `dynamic_debug/control`, `enabled_functions`, `set_ftrace_filter`
  and ia32 `openat2` are **proven** (C31c, C21-ia32), not residuals.
- Hidden-directory descendants, getcwd, raw AF_PACKET drops, raw NETLINK_AUDIT
  suppression, and x64/u64/ia32 BPF map keys are **proven** (C44/C32/C24/C29).
  Only batch BPF commands, ringbuf/perf program loading, bind-mount aliases,
  SELinux breadth, BLS/UEFI boot, and kdump vmcore remain lab-limited/structural.
- Remaining lab-limited and structural limits above are recorded with concrete
  reasons and are never reported as proven.

## Research round notes — 2026-12-28 (historical input)

- Audit raw netlink: C24 now covers raw NETLINK_AUDIT suppression; the earlier
  hidden-socket inode cap (256) was replaced by a 4096-entry open-addressed
  hash in this pass. Kernel 4.1-4.16 audit hooks remain intentionally disabled.
- Beacon kthread comm spoof (`kworker/u16:0`): proposed probe
  `research_beacon_comm_duplicate` counts duplicates.
- Boot camouflage: renamed sha256sum / symlinked initrd path bypass
  (`research_boot_camo_hash_bypass`); `/proc/self/fd/N` and
  `name_to_handle_at` stat spoof bypass remain backlog (`boot_camo_stat_fd_bypass`).
- Compat/ia32 libc probes remain untestable without a 32-bit static binary;
  raw int-0x80 sysprobe coverage is tracked by the canonical map above.


## Research notes — 2026-12-31T01:33:52Z

## Newly identified surfaces (research round)

- **socket inode fd inheritance (process_visibility).** audit.c registers hidden socket inodes from task fd tables at hide time and rescans only on HZ/10 throttle or PID-table generation change. A socket opened after the last scan, or passed to a visible helper via fork/pidfd_getfd, can leave `socket:[inode]` visible in `/proc/<visible>/fd/N` and `/proc/<visible>/fdinfo/N` while the `/proc/net/*` row is suppressed. The inode is a stable identifier. Correlate fd symlink inode with /proc/net and NETLINK_SOCK_DIAG ownership; a split (fd visible, proc row hidden, no visible owner) is a leak.
- **BPF seq_printf/seq_write positional filter (bpf).** hook_bpf_seq_write and hook_bpf_seq_printf scan only the first 16 u32 words for hidden PIDs and return 0. A BPF iterator / seq_printf program emitting a pid after offset 64, or as ASCII text, bypasses the filter. Probe via a minimal BPF_ITER program or by checking output of a synthetic iterator when CAP_BPF is present.
- **Initrd camo stat spoof is inode-keyed (fs_metadata).** boot_camouflage.c applies bc_stat_fix on `(ino,dev)` equality with no mount/path namespacing. Bind mounts, `name_to_handle_at`+`open_by_handle_at`, or inode reuse can make the tuple match a non-initrd file or can be bypassed by a path the aliasing hook does not canonicalize. Assert stat/statx/fstat consistency across path, fd alias, and handle.
- **Residual:** ia32 int-0x80 compat stat/openat2 still needs a static 32-bit binary; report exits 3 with `capability=absent` until one exists.
