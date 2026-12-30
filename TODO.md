# TODO — Singularity RSI loop

Implant `net_core_helper`, repo `/home/user/maldev/singularity`, lab VM 102 only (never VPS host).
This file is the loop's state machine: gates → loop → scoreboard → state → next action.

## Gates (must hold every round, no exceptions)
- A claim is real only with an armed-VM log; no log = hypothesis.
- Six fresh read-only critics: kernel, C2, persistence, tests, hygiene, stealth.
- Ship when every axis ≥9/10 and zero open P0/P1/P2.
- Stability gate green: load/unload cycles, bounded syscall regression, ia32 int-0x80 probes, no dmesg oops/lockdep.
- Evidence attached before commit; tag after evidence.

## Loop
1. **Measure** — rerun the armed battery for the axis under change; record numbers.
2. **Critique** — six fresh critics score the axis and name residual leaks.
3. **Triage** — accept/reject findings; rank P0/P1/P2; only accepted work enters the queue.
4. **Fix** — patch, local checks (`make`, `make audit`, `bash -n`, sysprobe, `git diff --check`).
5. **Stress** — stability gate in a disposable snapshot; roll back on failure.
6. **Score + evidence** — update scoreboard, attach log; if any axis <9/10, back to step 2 with a fresh batch.

## Scoreboard
| Axis | Judges | v9.19 state |
|---|---|---|
| Kernel | hooks, ABI, ia32 parity, oracles | **9/10** round 9: 0 findings. Peer UAF fix confirmed correct and leak-free on both return paths; remaining 5 P3s acknowledged and out of scope (pre-4.17 reachability, cloned-skb bypass) |
| C2 | listener, relay, correctness | **9/10** round 10: 0 P0/P1/P2. Three races fixed and live-tested: `/cache` temp-file name (5/16 FileNotFoundError before, 0/16 after), `get_at_rest_key` O_EXCL-then-link first-writer-wins (16 concurrent creators, 1 key), `/hello` bad-JSON now 400 not a dropped connection. P3 only: non-atomic `meta.json`, argv secret warning |
| Persistence | initrd/boot path, uninstall residue | **9/10** round 7: 0 P0/P1/P2 — cmp-verified restore, fail-closed residue scan, mode handling and trap ordering all confirmed; no path deletes the only bootable image |
| Tests | battery validity, false-pass risk | **9/10** round 12 (T12Tests, independent; the earlier round-7 9/10 was self-assigned and withdrawn). Four rounds of real findings fixed: C6b touch-gated, C14 tee-status + version gate, C17 plain control gating all token legs, C3/C4/C5 positive module-active proof, C1 probe/control instead of taint=0, C9 removed-feature SKIP, six vacuous cells → SKIP counter. P3 only |
| Hygiene | build, docs, evidence chain | **10/10** round 6: 0 findings — audit 0 gaps, every evidence header matches its body, every TODO claim backed |
| Stealth | hiding-decision correctness | **9/10** round 13 (T13Stealth, on the final tree; the earlier round-5 score predated 378 changed lines and was not evidence for it). 0 P0/P1/P2; 1 P3 (unlink_path_is_protected_at hardcodes unlocked=false). Open-family create gate verified consistent across all 8 x64+ia32 variants; hook register positions checked per ABI |

## State — 2026-12-30 (HEAD 6a814af; full-suite 8/8 green; LKRG 8/8 green)
Latest evidence: full-suite **52648987811** (6a814af, suite=all) green on all
8 cells — 3.10 battery 171/0 + armed 166/0; 4.4 172/0 + 167/0;
5.4/5.10/5.15/6.1/6.8/6.12 183/0 + 189/0; E2E 10-11/0; C2 negative ALL_PASS;
update UPDATE_E2E_PASS on every cell. LKRG **52648987849** (6a814af) green on
all 8 cells (red/armed/after). Fixes verified: c940c12 audit residual batch
(BPF batch/next-key/delete keys C29, perf_event_open 4.17-5.15 C42,
old-signature fsnotify C43, UDP/UDPLITE/RAW sockstat counters C51, kprobe
pwrite64/current_tracer/numa_maps, cross-page write-sink 32 KiB C22);
 2c191a7 pre-existing hidden UDP socket seed (so sockstat UDP inuse matches
 filtered rows) and 6a814af 3.10 CentOS hlist_head UDP traversal fix
 (sk_for_each_rcu; avoids init oops). Later fix 62bd8e9: upstream 4.7
 changed udp_hslot.head from hlist_nulls_head to hlist_head (NULL-terminated),
 so seed uses sk_for_each_rcu for 3.10 RH_KABI hlist and >=4.7, and
 sk_nulls_for_each_rcu only for 4.0-4.6 (upstream 3.x) hlist_nulls.
 Final gates at 62bd8e9: ci 52666531529, lkrg 52666531556, full-suite
 52671788226 (8/8), agentic-loop 52666631725 all green. The push matrix
 52666531543 hit a transient C22 observer GPF on 5.15; isolated rerun
 52670109160 and full dispatch 52671788226 both passed 8/8.
Prior Proxmox verification (2026-12-28, no local QEMU): 6.12 test VM
(6.12.121, ftrace tier) battery 179/0; 4.4 test VM (4.4.0-210, kprobe tier)
battery 167/1 (C24 only: auditctl not installed on EOL Ubuntu image; raw
NETLINK_AUDIT leg passed). Logs: `test/matrix/logs/battery-6.12-proxmox-20261228.log`
and `test/matrix/logs/battery-4.4-proxmox-20261228.log`.
LKRG CI prior run **52494587363** at **412a78e** green on all 8 cells.

## Prior state — 2026-12-27 (HEAD 6fbe547; dynamic_debug tracefs leak fixed; C31c/C21-ia32/C50 coverage; issues audited)
Latest evidence: full-suite dispatch **52108430618** (6fbe547, suite=all)
green for 7 cells (3.10, 4.4, 5.4, 5.10, 5.15, 6.1, 6.8); the 6.12 job hung
in that run and was cancelled after ~50m, then passed targeted suite=all
rerun **52115736552** in 9m53s. Push battery **52104942880** (6fbe547) 8/8
green; LKRG gate **52104942859** (6fbe547) green; fast gate ci
**52104942916** (6fbe547) green. Prior full-suite coverage at **a2ddacf**:
matrix **52085415169** green for 7 cells (3.10 hit a guest boot-timeout
flake) + 3.10 rerun **52090110106**; push battery **52082578016**; LKRG
**52085418303**. Prior full matrix **52006220835** (f59923a) and LKRG
**52006224541** (f59923a) green.
The v9.19 queue is DONE (details in HISTORY.md); open audit gaps are listed
under "Residual leaks accepted" below. Open issues: #2/#3/#4 closed as
probe false positives; #1/#6 critic failure notifications handled;
#5 was the auto-managed gh-aw Detection Runs tracker (closed 2026-12-29;
`agentic-critic.md` now sets `safe-outputs.threat-detection.report-as-issue: false`).
The only deferred secrets item is the AGENTIC_GH_TOKEN /
AGENTIC_HELDOUT_TARBALL_B64 pair — it only matters if branch protection is
ever enabled (the workflows already fall back to GITHUB_TOKEN), so it stays
out of the loop until then.

## Research backlog — closed (evidence in HISTORY.md)
- [x] PTY revshell command history (C40): loader env verified
  (HISTFILE=/dev/null, HISTSIZE=0, HISTFILESIZE=0,
  HISTCONTROL=ignoreboth:erasedups, HISTIGNORE=*, SAVEHIST=0,
  INPUTRC/PYTHONSTARTUP/PYTHON_HISTORY/GDBHISTFILE/LESSHISTFILE=/dev/null,
  TERM=dumb, HOME=/root, PS1=#, BASH_ENV=/dev/null); bash --noprofile
  --norc -i (fallback /bin/sh -i). End-to-end cell asserts
  HISTFILE=/dev/null live, unique marker executes, no history file
  contains the command after exit.
- [x] Active-C2 connection stealth (C41): established relay hidden in
  /proc/net/tcp{,6}, /proc/self/net/tcp{,6}, ss -tan, and
  /proc/net/nf_conntrack when present (vacuous ok if no control flow
  captured); visible 9999 control listener guards over-hiding. /proc/net/sockstat
  is closed via the live hidden-socket counter (see the sockstat entry below).
- [x] Polymorphism: randomized builds are now asserted to compile
  (test/polymorphism_build_test.sh, opt-in: needs kernel headers, run in
  the cell suite / a dedicated workflow). The randomizer was rewritten to
  rename only real definitions: token-pasted hook_/orig_/kpf_/kp_ names
  (NCH_DENY_PATH1, DEFINE_PID_HOOK, ...) never enter the mapping, and
  every #define body is preserved verbatim (identifiers used in defines
  are excluded from renaming), so a randomized tree builds 0-error and
  the module .ko is produced. Fast host-only checks (names/tree/fragment
  byte-exactness, --seed determinism) stay in test/polymorphism_test.sh.

## Test-anchor gaps (tracked; must shrink or stay justified)
Modules with no executable test anchor and no honest exemption. Every entry here
must also appear in `scripts/static_ratchet.py` `MODULE_TEST_GAP`, which fails the
CI gate if a module is unanchored and unlisted. Removing an entry means adding a
test, not deleting the gate.
- None. `modules/lkrg_bypass.c` is anchored by `test/lkrg_bypass_test.sh` in the
  dedicated `lkrg` matrix suite (`.github/workflows/lkrg-hosted.yml`) over every
  hosted kernel cell (3.10-6.12): red leg loads LKRG 1.0.1 in default enforce
  mode and proves the hidden probe is visible; armed leg proves the probe
  disappears, the default sysctl view survives via read/pread/readv/preadv/
  preadv2, and a manual trigger does not panic; after leg loads LKRG while
  Singularity is armed.

## Audit follow-ups deferred (2026-12-21)
- LKRG CI + `/proc/sys/lkrg/*` read EOF: **closed** (`.github/workflows/lkrg-hosted.yml`, `test/lkrg_bypass_test.sh`) — all 8 hosted kernel cells (3.10-6.12) build LKRG 1.0.1 in-guest; run **52494587363** @ **412a78e** green; red leg proves LKRG enforce + visible probe, armed leg proves hidden probe + spoofed sysctl + manual trigger survival, after leg covers LKRG loading while Singularity is armed; fixed `lkrg_sysctl_fake_read` f_pos/short-read EOF so `cat` no longer loops, and `lkrg_sysctl_fake_iov` now serves readv/preadv/preadv2 plus ia32 variants with the same offset/EOF/short-read semantics (readv advances `f_pos`; preadv uses syscall offset; ia32 uses 8-byte compat iovec layout).
- `/proc/loadavg` and `/proc/sys/kernel/ns_last_pid` filtering: **closed** (C49, 66cb4d3) — hidden live tasks are subtracted from loadavg total, and hidden PIDs are replaced by the nearest visible PID in both loadavg last_pid and ns_last_pid.
- Path/read/fstat hot-path optimizations: **accepted residual by
  deliberate choice (2026-12-24)**. A naive cached-token skip is unsafe:
  should_hide_path_at() deliberately evaluates BOTH the raw string and
  the canonical target (nch_canon_path) so symlink/`..` aliases that
  resolve into hidden paths still hide; a token-cache that short-circuits
  before canonicalization would leak exactly those aliases. Closing it
  needs a cache keyed on the canonical result, which requires the same
  path walk it is meant to save. The double evaluation stays.
- Write-hook hash substitution on fd>2 for comm-gated hash tools (sha256sum/aide/tripwire/md5sum): **closed** (C50, 97c84dd) — taint/marker content filtering remains stdout/pipes by design.
- `/proc/net/sockstat` IPv6 accounting: **closed on all 8 cells (2026-12-26;
  36cf4b5 + 91e42b1, matrix 51889592298).** sockstat6 TCP6: inuse is
  sock_prot_inuse_get(net, &tcpv6_prot); hiding_tcp.c now tracks AF_INET6
  hidden sockets in a separate table/counter (acquire/release dispatch by
  sk_family; __inet_hash on ftrace tier and __inet6_hash/inet6_hash on the
  <4.17 kprobe tier for 3.10/4.x) and clear_taint_dmesg subtracts the v6 count
  from TCP6: inuse on read/pread/readv/kretprobe paths. C51 runs a hidden ::1
  listener and asserts TCP6 inuse == visible /proc/net/tcp6 rows (red 3 != 2 on
  3.10 before 91e42b1, green on all 8 after). UDP/RAW protocol inuse counters:
  **closed on all 8 cells (2026-12-30; c940c12 + 2c191a7 + 6a814af,
  full-suite 52648987811).** udp_lib_get_port/raw_hash_sk and unhash probes
  feed per-net UDP/UDPLITE/RAW counters; hiding_tcp_init walks the exported
  udp_table once to seed pre-existing hidden UDP/UDPLITE sockets (e.g.
  chronyd 127.0.0.1:323) so the inuse subtraction matches the rows filtered
  from /proc/net/udp. On CentOS 7 3.10 udp_hslot.head is the kABI hlist_head
  variant (NULL-terminated): seed uses sk_for_each_rcu for 3.10 RH_KABI
  hlist and for >=4.7 hlist_head tables, and sk_nulls_for_each_rcu for
  4.0-4.6 (and upstream 3.x) hlist_nulls tables (6a814af fixes the init
  oops from treating NULL as a sock; 4.7 changed upstream to hlist_head).
  C51 asserts strict UDP/UDP6 inuse == visible rows on every cell and phase.
- PID oracle ioprio_set: **closed (2026-12-26; 2dd7061, matrix 51889592298).**
  ioprio_set(IOPRIO_WHO_PROCESS, hidden_pid, ...) returned 0 for a same-uid
  hidden task (C42 red: hidden got=0 want=-3). Hooked __x64_sys_ioprio_set,
  __ia32_sys_ioprio_set and sys_ioprio_set (kprobe tier) with the same
  should_hide_probe gate as ioprio_get; sysprobe gained ioprio_set32 (ia32
  nr 289) and C42 asserts x64+ia32 hidden=-ESRCH / visible=0 (38 probes).
- `/proc/net/sockstat` hidden-socket accounting: **closed on all 8 cells
  (2026-12-26; 036c396 + a38d078, matrix 51925166447).** Implemented as
  the cached-count design: hiding_tcp.c keeps a per-socket count (own
  spinlocked 1024-entry pointer table, NOT sk_mark, which trace.c owns for
  the C2 tag) and clear_taint_dmesg.c subtracts it from sockstat's TCP
  inuse on all three read paths. The 1024-entry table replaced an
  sk_mark-bit tracker that drifted negative because accepted children
  inherit sk_mark from the listener and decremented without an acquire;
  C51 now also creates 70 hidden listeners (>64) to pin the table size.
  Key facts settled by armed diag + source:
  - sockstat `TCP: inuse` is `sock_prot_inuse_get(net, &tcp_prot)`
    (net/ipv4/proc.c) — IPv4 only; IPv6 TCP lives on tcpv6_prot in
    sockstat6. The v4 counter therefore acquires AF_INET sockets only; a
    separate v6 counter/table for AF_INET6 (36cf4b5 + 91e42b1) subtracts
    from sockstat6 TCP6: inuse.
  - ftrace-tier hooks on `__inet_hash(sk, osk)` / `inet_unhash(sk)` must
    use the traced function's own prototype (the thunk redirects IP at
    entry), NOT a pt_regs pointer: reading regs->di from the sock arg was
    garbage, so the counter never fired on >=4.17 (the non-vacuous C51
    fixture exposed it).
  - kprobe tier (<4.17): pre-handlers on `inet_hash`,
    `__inet_hash_nolisten` and `inet_unhash` (3.10's `__inet_hash` is
    static; established sockets enter via `__inet_hash_nolisten` from
    `inet_hash_connect`).
  - pre-arm hidden IPv4 listeners (e.g. CentOS 7 postfix on 127.0.0.1:25,
    hidden because they bind the C2 IP) never pass a post-load hook. On
    <5.0 only, hiding_tcp_init walks listening_hash[INET_LHTABLE_SIZE]
    once with sk_nulls_for_each_rcu (hlist_nulls_head buckets, verified
    in v3.10/v4.4 net/ipv4/inet_hashtables.c), AF_INET only, AFTER the
    hooks are installed. 5.x+ layouts differ (lhash2, union heads, distro
    backports; the earlier all-version walk crashed init on 5.4/5.10 with
    CR2=0x3fffffab) and are deliberately not walked; no >=5.0 cell has a
    pre-arm hidden v4 listener (diag: diff was exactly the post-arm
    fixture on every cell).
  - Battery C51 is strict `inuse == visible v4 tcp rows` on every cell
    and both phases, with a post-arm loopback listener on 127.0.0.1 (the
    C2 IP, hidden regardless of port) as a non-vacuous fixture.
- `/proc/net/sockstat` hidden-socket accounting history: the original
  inet_hashinfo-walk attempt was reverted because an unbounded walk from
  the sockstat read hook hung the armed 3.10 guest; the cached per-socket
  counter above closed the surface without walking hashinfo from a read.
- Remaining path edge-case battery coverage: `O_PATH`, `RENAME_EXCHANGE`,
  `linkat` (incl. `AT_EMPTY_PATH`) and dirfd-relative variants are now
  CI-covered by `test/regression/c52_path_variants_regression.sh` (C52,
  475357b + this commit). Mount family: **closed (2026-12-25)** —
  fsconfig now denies FSCONFIG_SET_PATH (3) and FSCONFIG_SET_PATH_EMPTY
  (4) as well as SET_STRING (1), resolving the path against the aux dirfd
  (178cd9d; the hook previously only checked cmd 1, and fs/fsopen.c puts
  the dirfd in aux for both 3 and 4); move_mount now resolves both
  from_pathname and to_pathname against their own from_dfd/to_dfd instead
  of AT_FDCWD, so a visible-named path that reaches a hidden target
  through the dirfd (../symlink with MOVE_MOUNT_F_SYMLINKS) is denied
  (277d79d). C6c gained four probes (fsconfig_set_path,
  fsconfig_set_path_empty, fsconfig_set_path_empty_dirfd,
  move_mount_dirfd_hidden) plus a visible-target move_mount control; 26
  path-taking syscalls verified with exact errno on >=5.2 cells (3.10/4.4
  correctly report the syscalls absent). open_tree/fspick/mount_setattr
  were already dfd-aware via NCH_DENY_DFD_PATH. ia32 parity is
  behavior-verified too (891af91 + 4cfd53b): sysprobe fsconfig32 (nr 431,
  cmd 3/4) and move_mount32 (nr 429, dirfd + ../symlink +
  MOVE_MOUNT_F_SYMLINKS) return -ENOENT for the hidden target and the
  visible control returns -EINVAL, on every >=4.17 cell (matrix
  51751417574, 8/8).
- D-Bus `systemctl` service-name filtering on `>=4.17`: **closed** (2c0a0db) — a manually registered kretprobe on `__x64_sys_recvmsg` now runs on the ftrace tier, dereferencing `regs->di` as the syscall `pt_regs`; C45 runs on every kernel.
- pidfd-based syscalls (`pidfd_getfd`, `pidfd_send_signal`, `process_mrelease`) take pidfds, not numeric PIDs; no PID-argument oracle hook needed.

## Residual leaks accepted

Fresh audit residuals (2026-12-27; latest full-suite **52648987811** @ 6a814af and
LKRG **52648987849** @ 6a814af; earlier evidence: full-suite 52108430618 +
52115736552 and LKRG 52104942859 @ 6fbe547, 52085415169 + 52090110106 and
52082578016/52085418303 @ a2ddacf):
- `audit.c` hidden-socket tracking: **fixed** — inode table raised to 4096
  entries in an 8192-slot open-addressed hash (O(1) add/lookup under irqsave),
  child scan chunked across all 16384 entries, scan serialized/throttled and
  generation-bumped by hidden/child PID changes and hidden socket creation
  (`sock_alloc_file`); C28 now exercises 300 hidden socket inodes via batched
  SCM_RIGHTS. Verified by the Proxmox 6.12 (179/0) and 4.4 (167/1 env-only)
  battery runs; earlier local 6.1/3.10 runs remain historical evidence only.
- Closed in the 2026-12-28 audit pass: BPF u64/ia32 map keys (C29), hidden
  directory descendants (component-wise matching, C44), `getcwd` inside a
  hidden cwd (C44), raw `NETLINK_AUDIT` suppression (C24), raw `tpacket_rcv`
  drop (C32), legacy SysRq-T task-table hiding (kprobe `show_state_filter`
  hook + loader PR_SET_NAME fallback, C26), kprobe write-filter pipe
  copy-back fix (included in verified builds), battery trigger-retry/liveness harness fixes (C40/C41), and
  procedure gates (surface map + ship gate + CI defaults).
- Closed in the 2026-12-29 code pass and armed-verified on all 8 cells by
  full-suite 52648987811 @6a814af: `perf_event_open` PID oracle on
  4.17-5.15 via direct kprobe argument rewrite (C42); BPF
  `BPF_MAP_*_BATCH` + `GET_NEXT_KEY`/`DELETE`/`LOOKUP_AND_DELETE` hidden-key
  filtering (C29); old-signature `fsnotify` suppression on 3.10/4.4/5.4
  (C43); UDP/UDPLITE/RAW sockstat inuse tracking (C51); kprobe-tier
  `pwrite64` content filtering and `current_tracer` fake-success;
  kprobe-tier `/proc/<pid>/numa_maps` suppression via `seq_path` kretprobe
  (C13d); and cross-page selfdefense write-sink redaction up to 32 KiB
  (C22).
- Remaining accepted residuals: BPF ringbuf/perf program loading (no
  adversarial BPF loader in hosted images); short-read per-chunk filter
  bypass; legacy statfs/wait4/negative-kill/audit args and SysRq keys other
  than -T; proc magic-link/bind-mount aliases; selfdefense BTF slab and
  write-sink chunks >32 KiB or pool exhaustion. (sock_diag UDP ANY is now
  covered by C36.)

- Historical residuals still tracked: SELinux fake-enforce breadth (CI guests run AppArmor; icmp.c hooks probe-verified locally), BLS/systemd-boot persist CI cell (install/uninstall globs fixed and covered by C19/update_e2e; needs UEFI/OVMF on runner), write-hook substitution limited to stdout/pipes, and forged `open_by_handle_at` aliases for pre-arm bind mounts (path-string aliases and hidden-directory descendants now covered by C44 component matching; bind-mount inode policy remains lab-limited). The old "C2 skipped in fresh-insmod cell" note is stale and removed: C8 runs unconditionally in every battery mode.

- Memory forensics: **closed for the known acquisition primitives on all tiers
  (2026-12-25; 4a6a78e + ede76b6, matrices 51766260722 / 51784074910, lkrg green).**
  The earlier "copy_mc_to_kernel is >=4.17 only" claim was wrong twice:
  copy_mc_to_kernel exists only since 5.8, and LiME before 5.8 reads each RAM page
  with `copy_page(vpage, page_address(p))` (LiME src/main.c #ifdef copy_mc_to_kernel
  / #else branch). Both primitives are now intercepted on every tier via kprobes:
  `sd_copy_mc_pre` on copy_mc_to_kernel (>=5.8) and `sd_copy_page_pre` on copy_page
  (<5.8, installed in the <4.17 branch too, which now calls sd_init_mod_pages();
  selfdefense_init previously returned before any LiME hook on the kprobe tier).
  LiME 1.7.5 does not copy at all — it kmaps the page and hands the direct-map
  pointer to `vfs_write` with set_fs(KERNEL_DS) (disk) or `kernel_sendmsg(kvec)`
  (tcp); kprobe pre-handlers on kernel_write, vfs_write (<5.10, only when
  segment_eq(get_fs(), KERNEL_DS)) and kernel_sendmsg (num==1 kvec) redirect
  module-owned buffers to sd_zero_page or a pool page with the registered
  partial ranges zeroed. Self-writes are excluded by the precise predicate
  sd_self_text(): THIS_MODULE->mem[] sections, ignoring init-class sections once
  MODULE_STATE_LIVE (7111d6d). Partial-page redaction uses a 64-page scratch
  pool claimed in the kretprobe entry handler and released in the ret handler
  after the hooked function consumed the buffer (6d7038d), closing the
  concurrent multi-threaded partial-page race; copy_page (<5.8) uses the same
  partial-range redaction as copy_mc_to_kernel (1888a52); dynamic ftrace
  trampolines register as full module pages in sd_mod_phys instead of
  consuming sd_partial slots (932f7cc). Armed probe: observer `lime_scan` walks
  System RAM with the same primitive LiME picks (copy_mc when defined, else
  copy_page), copies every page and compares against a direct memcpy: unarmed
  control zeroed=0/intact>0, armed zeroed=238..542 module pages (and partial
  hidden-task pages) with intact control >127k; the targeted hidden-task
  fixture (16 alternating visible/hidden zombie tasks) asserts copy_mc/copy_page
  partial redaction, write-sink partial redaction, and 2x500 concurrent
  copy_mc reads staying intact on every cell (matrix 51889592298). AVML:
  /proc/kcore is a whole-file secret denied while armed (C5b/C47), /dev/mem
  System RAM reads are blocked by CONFIG_STRICT_DEVMEM (drivers/char/mem.c
  read_mem -> page_is_allowed -> devmem_is_allowed -> -EPERM; C47 asserts dd
  fails with STRICT_DEVMEM=y on all 8 cells), and /dev/crash is absent or
  returns 0 bytes (C47). AVML source (microsoft/avml src/snapshot.rs, enum
  Source + prepare_source) has only four userland memory sources: /dev/crash,
  /dev/mem, /proc/kcore and a raw file — there is no kernel-module/ioremap/
  vmalloc acquisition path. Hooking ioremap/vmap/map_kernel_range/
  apply_to_page_range/set_memory would not close a real AVML/LiME path: ioremap
  maps device/MMIO ranges (arch/x86/mm/ioremap.c ioremap_prot ->
  ioremap_page_range) and does not unmap the direct map; a loaded kernel module
  can read any System RAM page directly through page_address()/__va(PFN_PHYS)
  (include/linux/mm.h, arch/x86/include/asm/page.h) with memcpy or its own loop,
  which has no kernel hook point and cannot be blocked without breaking core
  kernel memory access — that remains the structural residual. Volatility
  linux.hidden_modules in hosted CI: not feasible for all 8 cells — the plugin
  needs a per-kernel ISF/symbol table plus a full memory image, the 3.10/4.4
  guests lack a compatible Python 3.8+ runtime, and no offline ISF exists for
  every target; C22's observer covers the same observable (full 4K module-region
  scan through __module_text_address: our module absent, unrelated observer
  still resolves; mod_tree_hide removes our mod_tree nodes on >=4.4).
  /proc/vmallocinfo, /proc/vmcore
  remain whole-file secrets denied while armed (vmcore is kdump-only, existence-
  gated and untested in CI); /proc/<pid>/pagemap exposes only user VAs (documented
  in ci/probes/memory_forensics_scan.sh); mem_hide's module_address_lookup arm
  stays fail-open as before.
- Live initrd read: `/boot/initrd.img-*` stays stat/open-able while armed because
  `cp`/`mv`/`update-initramfs`/`uninstall.sh` need it. F11 filters the standard
  cpio/lsinitramfs/tar listing stdout and boot_camouflage masks size/ctime/hash,
  but a caller that parses the archive directly still sees member names.
  Accepted: narrowing it would break the boot/update path.
- Zero-on-exit: armed in-place `rmmod` is denied by design (C38; `delete_module` returns ENOENT), and the supported removal is `uninstall.sh` + reboot, which discards RAM — so a `module_exit` scrub is not a production path and is not claimed. Unarmed/debug unload leaves module pages freed unzeroed by `free_module()` (structural residual).
- Offline initrd hardening (cheap, not closure): stager blob key is split into XOR halves (A = key^mask, B = mask, fresh mask per build) and reconstructed into a stack buffer that is zeroed after use; `.cache_helper` comm name is runtime-decoded (XOR 0x5a) instead of a `.rodata` literal; stager is `strip --strip-all`. Initrd member names `.cache_helper`/`.cache_sysdata` remain by design (hidden_pids keys on the `.cache_` prefix). Offline disk forensics stays a structural residual — without the module there are no hooks.

### C52 closed (2026-12-24)

- `linkat(AT_EMPTY_PATH)` on a hidden fd: e620103 resolves the fd inode
  (`fget` + `nch_hidden_ino_hit_verified`) before orig_linkat on x64, ia32
  `linkat32` gained the missing newpath/newdfd checks, and 475357b added
  the kprobe-tier leg (`nch_hidden_ino_fd_hidden`, sleep-free fdtable
  lookup) for 3.10/4.4 where `sys_linkat` is a kprobe.
- 69ead62 + a6ef4a2 close the dirfd-relative leak: a slash-less name is
  treated as the basename in `should_hide_path_kern()` (kprobe tier) and
  `hide_path_str()` (ftrace twin), so `.cache_*` stays hidden when
  addressed via a held directory fd; 131d27a added the dirfd coverage.
- Probe lesson: do the fd leg with a live `O_CREAT|O_WRONLY` fd on a new
  hidden name (create-class allowed while armed), not with an `O_PATH` fd
  captured in the unlock window; the unlock-cache timing made that probe
  unreliable, and a `RENAME_EXCHANGE` on the real hidden path garbles
  which inode the path names afterwards (use a disposable hidden name).

### Audit gaps still open (2026-12-27)

- Timing/side-channel surface: structural limit, mapped in
  `research/surface_map.json` (`timing.side_channel`); no deterministic
  red-vs-blue absence proof.
- Accepted-residual fixtures still missing: SELinux fake-enforce breadth (no
  SELinux CI cell), BLS/systemd-boot persist CI cell, `/proc/vmcore` kdump
  cell, bind-mount alias inode policy, BPF ringbuf/perf program loader.
- Procedure enforcement: **fixed** — `research/surface_map.json` +
  `scripts/surface_map.py` cover every battery case/probe/regression/module;
  `scripts/ship_gate.py` enforces six-axis scoreboard, zero P0-P2 findings,
  evidence references and CI wiring; `make audit` runs both gates as a CI
  blocker; push matrix defaults to `suite=all`; LKRG has a PR trigger.
- Closed since 2026-12-27: tracefs `dynamic_debug/control`,
  `enabled_functions`, and `set_ftrace_filter` now have battery C31c anchors
  and read filtering on both ftrace and kprobe tiers; ia32 `openat2` parity
  is covered by C21-ia32; C50 covers sha256sum/aide/tripwire/md5sum comms;
  raw NETLINK_AUDIT (C24), raw AF_PACKET tpacket drop (C32), hidden-dir
  children and getcwd (C44), BPF x64/u64/ia32 map keys (C29), and >256 hidden
  socket inodes (C28) are now anchored; issues #2/#3/#4 were probe false
  positives (closed with evidence); #1/#6 were gh-aw critic failure
  notifications (failure-issue reporting disabled, critic prompt budget
  tightened); #5 was the auto-managed Detection Runs tracker (closed;
  threat-detection report-as-issue disabled).
- Historical notes in `test/matrix/RESULTS.md` (v8.5 open vectors / v8.6
  limitations) and repeated research notes in `research/attack_surface.md`
  are superseded by this list and the reconciliation note there.
