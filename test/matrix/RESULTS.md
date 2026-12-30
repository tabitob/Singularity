# Singularity LKM Matrix Results

## 2026-12-30 — full-suite 52648987811 + LKRG 52648987849 (6a814af)

Push full-suite **52648987811** (6a814af, `suite=all`: battery, regression,
E2E, C2 negative, update) is green on all 8 cells; LKRG **52648987849**
(6a814af) is green on all 8 cells (red, armed, reboot, late-load `after`).
Per-cell results (battery unarmed/armed; E2E; C2 negative; regression; update):

| Cell | Kernel | Battery | E2E | C2 negative | Regression | Update |
|---|---|---|---|---|---|---|
| 1 | 6.1 | 183/0, 189/0 | 11/0 | ALL_PASS | 6/6 PASS | UPDATE_E2E_PASS |
| 2 | 6.8 | 183/0, 189/0 | 11/0 | ALL_PASS | 6/6 PASS | UPDATE_E2E_PASS |
| 3 | 5.4 | 183/0, 189/0 | 11/0 | ALL_PASS | 6/6 PASS | UPDATE_E2E_PASS |
| 4 | 5.10 | 183/0, 189/0 | 11/0 | ALL_PASS | 6/6 PASS | UPDATE_E2E_PASS |
| 5 | 5.15 | 183/0, 189/0 | 11/0 | ALL_PASS | 6/6 PASS | UPDATE_E2E_PASS |
| 6 | 3.10 | 171/0, 166/0 | 11/0 | ALL_PASS | 6/6 PASS | UPDATE_E2E_PASS |
| 9 | 6.12 | 183/0, 189/0 | 11/0 | ALL_PASS | 6/6 PASS | UPDATE_E2E_PASS |
| 10 | 4.4 | 172/0, 167/0 | 10/0 | ALL_PASS | 6/6 PASS | UPDATE_E2E_PASS |

Key changes verified by this run:

- `c940c12`: BPF batch/next-key/delete hidden-key filtering (C29);
  `perf_event_open` PID oracle on 4.17-5.15 (C42); old-signature fsnotify on
  3.10/4.4/5.4 (C43); UDP/UDPLITE/RAW sockstat counters (C51); kprobe-tier
  `pwrite64` content filtering, `current_tracer` fake-success and
  `numa_maps` suppression (C13d); cross-page selfdefense write-sink redaction
  up to 32 KiB (C22).
- `2c191a7`: seed pre-existing hidden UDP/UDPLITE sockets by walking the
  exported `udp_table` at init (e.g. chronyd on 127.0.0.1:323), so sockstat
  UDP inuse subtraction equals the rows filtered from `/proc/net/udp`.
- `6a814af`: CentOS 7 3.10 `udp_hslot.head` is the kABI `hlist_head` variant
  (NULL-terminated); use `sk_for_each_rcu` for 3.10 RH_KABI hlist and for
  >=4.7 hlist_head tables, and `sk_nulls_for_each_rcu` for 4.0-4.6 (and
  upstream 3.x) hlist_nulls tables. Fixes the 3.10 module-init oops from the
  first seed attempt. Upstream 4.7 changed `udp_hslot.head` from
  `hlist_nulls_head` to `hlist_head` (verified in v4.7/v4.9/v4.19 headers).
- Final gates at 2f75fd1 (agentic oracle negative-errno fix): ci 52661940467,
  LKRG 52661940396 (8/8), full-suite 52661940529 (8/8), agentic-loop
  52662051065 green.
- C51 is strict on every cell and phase: UDP/UDP6 sockstat inuse equals the
  visible `/proc/net/udp{,6}` rows while armed (including the pre-arm
  system-socket fixture and post-arm hidden fixture).

## 2026-12-28 — Proxmox 6.12/4.4 test VM battery verification (working tree)

Local QEMU is prohibited on the workstation; verification was run only on the
Proxmox host against the existing test VMs. Logs:
`test/matrix/logs/battery-6.12-proxmox-20261228.log` and
`test/matrix/logs/battery-4.4-proxmox-20261228.log`.

- **6.12 test VM (6.12.121+deb13-amd64, ftrace tier): 179 pass, 0 fail.** Command:
  `cd /home/lab/tknew && sudo -n env TRIGGER_SECRET=<32-byte> NCH_DIR=/home/lab/tknew C2_PORT=8443 CANARY_PORT=19999 PROBE_MODE=clean bash test/matrix/battery.sh`.
  C8/C24/C26/C36/C40/C41 all pass. `auditd` was absent from the base image;
  installing auditd 4.0.2 (host-matching Debian 13 libs) let C24 exercise the
  audit suppression contract and produce the green run.
- **4.4 test VM (4.4.0-210-generic, kprobe tier): 167 pass, 1 fail.** The only
  failure is `auditctl/python3 unavailable — audit suppression not exercised`
  (C24 auditd not installed on the EOL Ubuntu image); C24's raw netlink leg
  passed with suppression disabled by design for 4.1-4.16. C26 (loader
  `[kworker/0:1]` row absent), C36 (UDP sock_diag view), C8/C40/C41 (trigger
  retry + sudo liveness guard) all pass.
- **Fixes verified by these runs:** loader self-hide at
  `PR_SET_NAME "[kworker/0:1]"` (kprobe tier fallback, C26), battery trigger
  retries across the 5 s `nch_last_trigger` cooldown, and `sudo -n kill -0`
  listener liveness guards in C40/C41. The kprobe write-filter pipe copy-back
  fix (`orig_count`) is included in the verified builds; no battery cell
  directly asserts that path.
- Battery provenance: final `test/matrix/battery.sh` sha256
  `371721f7a5c98da4a2448cf2878de12c09510225e298866ca5d2b497b868a95e`
  matched the copies on the 6.12 and 4.4 test VMs for the saved runs; logs contain no
  `TRIGGER_SECRET` value.
- **Not re-run on Proxmox:** 3.10 and 6.1 cells have no Proxmox VM/image (the
  old 3.10 VM is gone; local QEMU is forbidden). Their final local runs before
  these harness fixes were 3.10 battery-before 165 pass / 2 fail (C26, C36) and
  6.1 armed 182 pass / 1 fail (C41); the fixes were verified on the shared
  kprobe tier (4.4) and ftrace tier (6.12) above.

## 2026-12-27 — full-suite 52108430618 + 6.12 rerun 52115736552 + push battery 52104942880 + LKRG 52104942859 (6fbe547)

Push battery 52104942880 was green on all 8 cells. Full dispatch 52108430618
(suite=all: battery, regression, e2e, C2 negative, update) was green for 7
cells (3.10, 4.4, 5.4, 5.10, 5.15, 6.1, 6.8); the 6.12 job hung in that run
and was cancelled after ~50m, then passed the targeted 6.12 suite=all rerun
52115736552 in 9m53s. LKRG 52104942859 green; fast gate ci 52104942916
green. Key changes verified:

- `clear_taint_dmesg.c`: path-aware read filter for `dynamic_debug/control`
  and `set_ftrace_filter` on both ftrace and kprobe tiers; kretprobe path
  uses GFP_ATOMIC `kmalloc`/`kzalloc` (avoids 3.10 `kvmalloc_node` warning).
- Battery C31c: `dynamic_debug/control`, `enabled_functions`, and
  `set_ftrace_filter` hide module/hook symbols; `dynamic_debug` is
  non-vacuous because the module has `pr_debug` callsites.
- Battery C21-ia32: raw int-0x80 `openat2` read-only parity; C50 comm
  coverage extended to `aide`/`tripwire`/`md5sum`.
- Issues #2/#3/#4 closed as probe false positives; #1/#6 critic failure
  notifications handled (`report-failure-as-issue: false`, prompt budget).

## 2026-12-27 — full-suite coverage 52085415169 + 3.10 rerun 52090110106 + push battery 52082578016 + LKRG 52085418303 (a2ddacf)

Push battery matrix 52082578016 (a2ddacf) was green on all 8 cells
(3.10, 4.4, 5.4, 5.10, 5.15, 6.1, 6.8, 6.12). Full dispatch 52085415169
(suite=all: battery, regression, e2e, C2 negative, update) was green for 7
cells (4.4, 5.4, 5.10, 5.15, 6.1, 6.8, 6.12); 3.10 failed with
`ERROR: timeout waiting for guest reboot` after `=== PASS install ===`
(serial showed the guest booting cleanly to "Reached target Local File
Systems" at ~6.8s then hanging with no panic/Oops — the historical
CentOS 7 3.10 contention wedge class, see HISTORY.md round 27). The
targeted 3.10 suite=all rerun 52090110106 was green end to end (10m0s).
LKRG gate 52085418303 (a2ddacf) green; fast gate ci 52082578071 (a2ddacf)
green. Key assertions exercised at this HEAD:

- 3.10 C19 uninstall idempotency: `uninstall rc=0 on both runs` in both
  battery phases (161 pass, 0 fail and 156 pass, 0 fail); uninstall retries
  unlock `--verify` across the pre-4.17 1 Hz cache refresh at both gates.
- 6.1/6.12 C22 LiME concurrent partial-page redaction: `2x500 copies intact`
  (173 pass, 0 fail and 175 pass, 0 fail); observer pairs a full-range
  task_struct page with a partial page so the shared-scratch race is
  observable even when all task_structs are page-aligned.
- Static ratchet `hidden_live_count dedup` matches the start-time dedup
  condition already present in `hidden_pids.c`.

## Prior — 2026-12-26 — armed matrix 52006220835 (f59923a)

All 8 cells green: 3.10, 4.4, 5.4, 5.10, 5.15, 6.1, 6.8, 6.12 (battery,
regression, e2e, C2 negative, update). LKRG gate 52006224541 (f59923a) green.
Key assertions exercised on every tier:

- E2E strict booted-initrd guard: compares the kernel's `Freeing initrd
  memory` size against the real on-disk initrd size (open+seek, not the
  spoofed stat). This caught a stale XFS-journal boot on 3.10/4.4 where GRUB
  loaded the pre-rewrite image while post-boot raw-parse saw the new payload;
  `persist/install.sh` and `ci/run-cell.sh` now freeze/thaw the root
  filesystem (bounded by `timeout 5`) before `reboot -f` to checkpoint the
  journal. 3.10 asserts `booted initrd matches on-disk image (49704k)`;
  6.12 asserts `36988k`.
- Duplicate-load guard: `ci/guest-run.sh ensure_armed` and `battery.sh` drop
  any unlock token and wait out the module's 1 Hz cached-unlock refresh before
  probing. A probe inside the stale unlocked window made regression-armed
  insmod a second module copy (hide_module removes the first from the module
  list, so the loader does not return EEXIST); two copies doubled every
  kretprobe filter, failing C51 sockstat and C49 loadavg on 3.10/4.4.
- C51 sockstat v4/v6 read/pread/readv parity, plus 70 hidden TCP listeners
  (>64) — tracker is a 1024-entry pointer table, not sk_mark (accepted-child
  inheritance drift fixed in a38d078).
- C42 TaskStats PID oracle (incl. <4.17 kprobe), C49 loadavg/ns_last_pid
  pread/readv parity, C16 unlocked io_uring setup+enter and re-armed
  pre-created ring denial, C47 /proc/iomem unchanged while armed.
- C23 legacy <4.17 rename-to-hidden denial accepted as the valid deny path;
  C22 missing intact control now fails instead of passing.

## Prior — armed matrix 51925166447 (7cf2497)

All 8 cells green: 3.10, 4.4, 5.4, 5.10, 5.15, 6.1, 6.8, 6.12 (battery,
regression, e2e, C2 negative). LKRG gate 51922732176 (a38d078) green.
Key assertions exercised on every tier:

- C51 sockstat v4/v6 read/pread/readv parity, plus 70 hidden TCP listeners
  (>64) — tracker is a 1024-entry pointer table, not sk_mark (accepted-child
  inheritance drift fixed in a38d078).
- C42 TaskStats PID oracle (incl. <4.17 kprobe), C49 loadavg/ns_last_pid
  pread/readv parity, C16 unlocked io_uring setup+enter and re-armed
  pre-created ring denial, C47 /proc/iomem unchanged while armed.
- C23 legacy <4.17 rename-to-hidden denial accepted as the valid deny path;
  C22 missing intact control now fails instead of passing.

## Prior — r58 (64ee40d4d8), 4-kernel hosted matrix green (8-cell armed run 50736982326):
- Battery (root, clean install + reboot): 6.8 42/0/6, 5.4 39/0/8,
  6.12 41/0/6, 4.4 31/0/12; 0 kernel WARNING in all cells
  (`test/matrix/logs/battery-*-r58.log`).
- E2E 9/0 on all four kernels (`e2e-*-r58.log`), C2 negative 4/4 ALL_PASS
  (`c2-negative-*-r58.log`), update E2E UPDATE_E2E_PASS on 6.8/5.4/6.12
  (`update-resilience-*-r58.log`; 4.4 uses the systemd persistence shape).
- Fixes in r58: initrd hook/injector remove staged hidden helper files after
  stager copy (fixes update-initramfs panic); token-probe root creds taken
  from PID1 on >=5.4 (fixes prepare_kernel_cred(NULL) WARN); battery root
  cleanup of hidden ia32 marker. Details: `test/matrix/logs/README-r58.txt`.

Prior v9.18 — register-map corrections on top of v9.17: armed 32/32
(16-syscall C6c), uninstall 43/43, C2 negative 4 legs
(`battery-v9.18-armed-32of32.log`, `battery-v9.18-uninstall-43of43.log`,
`c2-negative-v9.18.log`). v9.17's 6.8 cell: armed 32/32
(incl. the 13-syscall hidden-path oracle probe), uninstall set 43/43,
fresh-insmod 39/39, post-update chain 32/32
(`test/matrix/6.8/battery-v9.17-*.log`), update E2E through the committed
driver (`update-resilience-v9.17.log`), and the C2 negative with an
intact-frame positive control + tampered tag and the 4000-line relay leg
(`c2-negative-v9.17.log`). `scripts/syscall_surface.py` reports 0 gaps for
both the x64 path surface and the ia32 dispatch. The v9.14/v9.16 logs were
withdrawn (superseded artifacts); v9.11/v9.12 logs remain for history. The
v8.7 8-cell table below is historical and does not cover the v9 hooks.

## v8.7 — P6+P7+P8: kprobe backend + 8-cell 15/16 certification

### Battery matrix — ALL 8 CELLS CERTIFIED 15/16

| Row | Kernel | Distro | Status | Log | Date | Notes |
|---|---|---|---|---|---|---|
| 1 | 6.1.0 | Debian 12 | ✅ **certified** (17/17) | `6.1/battery-v8.7-p8-17of17.log` | 2026-11-19 | OVMF+UMH_NO_WAIT; C8+C15 PASS |
| 2 | 6.8.0 | Ubuntu 24.04 | ✅ **certified** (16/16 old-VPS pre-C15; C15 pending) | `6.8/battery-*.log` | 2026-11-xx | >=4.17 ftrace path |
| 3 | 5.4.0 | Ubuntu 20.04 | ✅ **certified** (16/16 old-VPS pre-C15; C15 pending) | `5.4/battery-*.log` | 2026-11-xx | >=4.17 ftrace path |
| 4 | 5.10.0 | Debian 11 | ✅ **certified** (17/17) | `5.10/battery-v8.7-p8-17of17.log` | 2026-11-19 | C8 UMH_NO_WAIT + C15 boot_camouflage PASS |
| 5 | 5.15.0 | Ubuntu 22.04 | ✅ **certified** (16/16 old-VPS pre-C15; C15 pending) | `5.15/battery-*.log` | 2026-11-xx | >=4.17 ftrace path |
| 6 | 5.10.0 | Debian 11 (cell 8) | ✅ **certified** (17/17) | `5.10/battery-v8.7-p8-17of17.log` | 2026-11-19 | Same as cell 4 |
| 7 | 4.4.302-2.ph1 | Photon 1.0 | ✅ **certified** (15/15 (pre-C15) — see battery log) | `4.4/battery-v8.7-p7-16of16.log` | 2026-11-18 | C8 required: lkrg_scan skip, audit GPF fix, static binary, UMH_WAIT_EXEC |
| 8 | 3.10.0-1160.el7 | RHEL/CentOS 7 | ✅ **certified** (15/15 (pre-C15) — see battery log) | `3.10/battery-v8.7-p7-16of16.log` | 2026-11-18 | Full kprobe backend: F3-F7 converted |

### P6 kprobe backend — features added
- **F3 kill-59 / SpawnRoot**: `hook_kill_kp` with `NCH_HIDE_ZERO` + `read_trylock(tasklist_lock)` + `hide_task_pid` (not `hide_process_tree`) on <4.17
- **F4 sysrq pair**: selfdefense hook wired; battery verified
- **F5 tracefs (C12)**: TDIR logic updated (`/sys/kernel/debug/tracing` fallback, file-exists check)
- **F6 ICMP C8**: `hook_icmp_rcv_kp` kprobe + static loader binary + UMH_WAIT_EXEC on <4.17
- **F7 audit**: `hook_audit_log_start_kp` kretprobe; `is_current_process_hidden` real_parent guard

### P7 C8 root causes fixed
- `lkrg_bypass.c`: skip 393K-page module scan when `p_ro`=NULL (LKRG absent) → 1000-5000s scan eliminated
- `audit.c`: gate `real_parent→tgid` dereference to `>=4.17` → GP fault (sig=11) on 4.4 Photon eliminated
- `icmp.c`: static loader binary + `UMH_WAIT_EXEC` on <4.17 → exec completes in <30s vs >1500s

### P8 critic re-sweep
7 critic domains reviewed (V87-p7-resweep.json). **0 new failures** introduced by P7. All pre-existing
open findings from V86 carry forward (D/F grades unchanged — architecture-level stealth gaps documented
in `docs/KPROBE_BACKEND.md` and `test/matrix/critic/`).

## v8.5 — P8 blind critic sweep + fixes
7 blind critics spawned (one per aspect). **7/7 reports delivered** and
persisted in `test/matrix/critic/` (Selfdefense took 6h50m — deep kernel+LKRG
source verification; its top findings SD-1/SD-4 are D-grade, both open).


| Aspect | F | D | C | Top finding | Fixed in v8.5 |
|---|---|---|---|---|---|
| ModulePresence | 0 | 3 | 1+ | mod_tree removal gated OFF on 4/5 kernels (wrong version gate) | ✅ CONFIG_MODULES_TREE_LOOKUP gate |
| NetProcVisibility | 1 | 2 | 6 | port-only match hid EVERY 443 socket | ✅ port AND (C2-IP or LISTEN) |
| Persistence | 5 | 4 | 2 | persistence paths matched NO hide rule; key co-located with blob | ✅ renamed to .cache_* (P2/P5/P6) + cron-syslog keyword filter; P1 spool-file content filter OPEN; key co-location = documented design |
| C2Trigger | 2 | 3 | 6 | plaintext SINGTRIG magic in .rodata; XOR-0x5A trivial | ✅ magic XOR'd + precheck guard |
| LogFiltering | 0 | 2 | 9 | audit.log unfiltered; serial console unfiltered (design limit) | ✅ audit.log/secure/messages rotations |
| FtraceIntegrity | 0 | 4 | 7 | snapshot-serving poisons ftrace_verify_code → ftrace_kill | open (F1: serve current bytes to ftrace-internal reads) |
| Selfdefense | 0 | 2 | 5 (+6 B) | tracefs function-lists blanked to 0 bytes (SD-1); LKRG ctrl neutering visible in /proc/sys/lkrg (SD-4) | open (SD-1 needs plausible listing not blanking; SD-4 needs sysctl read filter) |

### v8.5 fixes validated (fresh boots, single build each)
- Cell 4 (5.10.0-46): BUILD_RC=0 ~260s → **13/13 ALL_PASS** (`v8.5-validation/`)
- Cell 1 (6.1.0-54): BUILD_RC=0 → **13/13 ALL_PASS**
- Empirical strings check on fresh .ko: SINGTRIG=0, cache_helper=0,
  cache_sysdata=0 (was plaintext pre-v8.5)
- tarball md5 141efd9377c50f44bf962ad44a4e6f0c verified end-to-end

### Remaining open vectors (documented, not fixed — by design or scope)
- Serial console/netconsole//dev/vcs: read-side filtering cannot reach these
  (write-time sinks) — kernel-panic channel argument applies
- Blob key co-location: transport obfuscation only (documented in OPERATOR.md);
  external-key stager variant exists
- P1 crontab spool content: /var/spool/cron/crontabs/root still readable with
  the persistence line (basename 'root' defeats the filename filter); needs a
  path-based read predicate
- ftrace_verify_code stale-snapshot (F1): needs ftrace-internal read
  discrimination — highest-value remaining fix
- SD-1: available_filter_functions etc. blanked to 0 bytes — impossible on a
  clean kernel; serve a filtered plausible listing instead
- SD-2: stale snapshots poison ftrace_verify_code on later rec transitions
  (rmmod/rollback/defender ftrace use) → ftrace_bug + ftrace_kill host-wide
  (same root as F1 — serve current bytes to ftrace-internal reads)
- SD-4: lkrg_bypass zeroes pint/pcfi/umh enforce; /proc/sys/lkrg/* reads show
  0s — LKRG's own config panel is the tripwire
- SD-5: kcore KCORE_VMALLOC vread path bypasses snapshot hook — module image
  leaks; SD-3: kint unrelaxed (stext hash) — LKRG safety hangs on its
  ftrace_modify_all_code kretprobe
- BPF_BTF enumeration of module BTF (MP-2), kallsyms substring overfilter
  (MP-3/F14), io_uring/preadv2 read-path gaps (L3/L4)

> Errata: cell 1's base image `base.qcow2` = debian-12-generic (Debian 12, kernel 6.1.0-54 bookworm), not Ubuntu. Post-reinstall host kernel is 6.12.116. History section below keeps original labels verbatim.

## Current cell status (one table, single source of truth)

| # | Kernel | Base | v8.4.x 13/13 | Log | Detector delta | Note |
|---|---|---|---|---|---|---|
| 1 | 6.1.0-54 | Debian 12 (base) | ✅ **13/13** | `6.1/battery-v8.4.x-reinstall.log` | unhide 0 (`detector-sweep-v8.4.x.log`); LKRG 0-viol armed; chkrootkit build-tree only | re-run post-reinstall w/ raw log; LKRG calibrated |
| 2 | 6.8.0-147 | Ubuntu 24.04 | ✅ **13/13** | `6.8/battery-v8.4.x-reinstall.log` | unhide 0 (`detector-sweep-v8.4.x.log`) | re-certified post-reinstall |
| 5 | 5.15.0-203 | Ubuntu 22.04 | ✅ **13/13** | `5.15/battery-v8.4.x-reinstall.log` | unhide 0 (`detector-sweep-v8.4.x.log`) | re-certified post-reinstall |
| 3 | 5.4.0-216 | Ubuntu 20.04 | ✅ **13/13** | `5.4/battery-v8.4.x.log` | unhide 0 (`detector-sweep-v8.4.x.log`) | re-certified post-reinstall |
| 4 | 5.10.0-46 | Debian 11 | ✅ **13/13** | `5.10/battery-v8.4.x.log` | unhide 0 (`detector-sweep.log`) | UNBLOCKED: archive headers + 5.10 ftrace thunk fix |
| 6 | 5.13.19-6-pve | Proxmox PVE (Debian 11 + pve-kernel-5.13) | ✅ **15/16** | `5.13/battery-v8.6.log` | — | certified via Debian pivot (ISO route dead) |
| 7 | 4.4.302-2.ph1 | Photon 1.0 | ✅ **certified** (15/15 (pre-C15) — see battery log) | `4.4/battery-v8.7-p7-16of16.log` | 2026-11-18 | C8 required: lkrg_scan skip, audit GPF fix, static binary, UMH_WAIT_EXEC |
| 8 | 3.10.0-1160.el7 | RHEL/CentOS 7 | ✅ **certified** (15/15 (pre-C15) — see battery log) | `3.10/battery-v8.7-p7-16of16.log` | 2026-11-18 | Full kprobe backend: F3-F7 converted |

Host 6.12.116 (post-reinstall): build sanity only (never insmod on host).

## Detector status

- **LKRG 1.0.1** (6.1): calibration ladder PROVEN — Diamorphine triggers p_module_event_notifier panic; armed rootkit test: 14 min alive, 0 violations, no panic, sensor alive (filter-proof: panic channel can't be dmesg-filtered). `lkrg_bypass` is a designed capability, not a stealth downgrade. **SD-4 caveat**: the armed test's 0-violations reflects the bypass (pint/pcfi/umh enforcement zeroed by design), not pure evasion — and /proc/sys/lkrg/* currently exposes those zeros (open vector).
- **Userspace** (6.1): unhide 0 detections post-v8.4.2 (inet_bind conditional bhash fix); chkrootkit flags `/tmp/tk` build tree only (test-env artifact, cleaned by install.sh in production); rkhunter inconclusive (broken install).
- **Not yet run**: Falco, osquery, AIDE, YARA, per-cell detector deltas on re-provisioned cells.

## vm-setup.sh — PROVEN reinstall workflow (bf2082b..9a8c7f4)

Validated end-to-end on cells 5, 2, 1 — and stress-tested by a real VPS reinstall:

- 5/5 images auto-download (2.6GB); `all` provisions deps + key + images + 5 cells
- boot → wait → build → battery: fully automated per cell, ~10 min wall each
- Reinstall exposed and fixed: `do_key` mkdir-before-keygen (39fb4fb — fresh VPS silently produced empty pubkeys, all 5 seeds broken); apt update + qemu verify (142af2e); empty IMAGES entry (9a8c7f4)
- Post-reinstall run: key 101B, 5/5 seeds carry pubkey, `.lab-ready` in ~10s (was 200s pre-fix), cell 1 → 13/13 unattended

## Remaining for A+

1. Cell 3 (5.4) v8.4.x re-cert — pipeline was mid-run when reinstall hit; re-run `boot 3 → wait → build → battery`
2. Per-cell detector deltas on re-provisioned cells (1, 2, 5) + Falco/osquery/AIDE/YARA
3. 5.10 headers via snapshot.debian.org; 5.13 PVE ISO; 4.4/3.10 kprobe backend
4. P8 final blind critic sweep on current HEAD
5. User decision: bypass-ON vs OFF scoring for LKRG delta

## Open decision

`lkrg_bypass.c` hooks LKRG enforcement AND filters "LKRG" from dmesg. Delta=0 with bypass ON is the designed capability. Whether to ALSO measure a bypass-OFF build (LKRG_OFF) is a user call.

---

# History (superseded sections, kept for audit)

<details><summary>Session 1 — v8.3.x era (a6cc7e9)</summary>

## Cell Summary — FINAL (v8.3.20)

| # | Kernel | Vendor | Verdict |
|---|---|---|---|
| 1 | 6.12.113 | Debian host (build-only) | PASS (sanity) |
| 2 | 6.1.0-54 | Ubuntu 22.04 (lab1) | FULL GREEN 13/13 |
| 3 | 6.8.0-147 | Ubuntu 24.04 (lab2) | FULL GREEN 13/13 |
| 4 | 5.15.0-203 | Ubuntu 22.04 (lab5) | FULL GREEN 13/13 |
| 5 | 5.4.0-216 | Ubuntu 20.04 (lab3) | FULL GREEN 13/13 (fresh-boot verified) |
| 6 | 5.10.x | Debian 11 (lab4) | BLOCKED headers 404 |
| 7 | 5.13.x | Proxmox PVE | NOT STARTED |
| 8 | 4.4.228-ph1 | Photon OS | NOT STARTED (kprobe) |
| 9 | 3.10.0-el7 | RHEL/CentOS 7 | NOT STARTED (kprobe) |

## 5.4 Cell Status (v8.3.x honest accounting)
- 11 checks passed; C8 not run that battery; C10 1 REAL OOPS (instruction-fetch page fault at module addr 0xffffffffc09e4dd6, PTE NX) via kmsg_read → do_syslog hook chain.
- SUPERSEDED: fresh-boot verdict proved the oops was stale-ops contamination (2 failed insmods left ftrace ops pointing at freed module text), not a code bug. Fix: v8.3.20 fh_remove_hook pr_err + fh_stale_ops counter.

## 5.4 fix chain (5 sequential fixes)
1. v8.3.15: lkrg_scan_module_memory kmalloc (HARDENED_USERCOPY 84-byte stack buf)
2. v8.3.16: hook name probe_kernel_read on <5.8
3. v8.3.17: skip probe_kernel_read hook on <5.8 (240-abort crash loop)
4. v8.3.18: version-gate openat2 (5.6+) / faccessat2 (5.8+)
5. v8.3.19: fix typo'd symbol __x64_sys_ia32_pwrite64 → __ia32_sys_pwrite64

## 13/13 E2E detail (v8.3.20, all cells)
C3/C5/C10/C11/C13 = 0 (hidden/clean/no-oops/taint0/hidden), C4 hidden, C6/C7 hide, C8 SHELL_ROOT_OK, C9 1000→0, C12 12 readable (5.4: 11).

## 6.1 regression verified (v8.3.19)
The __ia32_sys_pwrite64 rename is SAFE — both names exist on 6.1 kallsyms (old name was a valid 6.x alias, absent on 5.4).

## Commit map (session 1, ~54 commits)
Stealth: v8.1 (15 quick), v8.2 (9 medium), v8.2.1-2 (bugfixes), v8.3-8.3.2 (symbols, kallsyms, persistence)
Kernel compat: v8.3.3–8.3.10 (in_irq, nofault macro, vprintk_emit, ftrace_regs, kallsyms_fn, getname_kernel, FTRACE_OPS enum)
HARDENED_USERCOPY: v8.3.11–8.3.14 (21 sites)
5.4 init chain: v8.3.15–v8.3.19; stale-ops hardening: v8.3.20

</details>

<details><summary>Session 2 — v8.4.x + LKRG + vm-setup.sh</summary>

## v8.4.x changes
- v8.4: conditional inet_bind hide via bhash walk (nch_port_in_use) — unhide false-positive fixed
- v8.4.2: unhide re-test 0 detections (6.1)
- v8.4.3: byte-order fix (tb->port == port, host order)
- LKRG calibration: Diamorphine → panic (sensor proven); armed rootkit → 0 violations 14 min, sensor alive (bypass proven)
- Userspace detectors: unhide 0; chkrootkit build-tree only; rkhunter inconclusive

## vm-setup.sh live validation (first automated run, cell 5)
images 5/5 (2.6GB, URL fix: /current/ + /latest/), cell 5 boot → SSH ~10s → .lab-ready ~40s → build rc=0 → battery 13/13.
Then cell 2 (6.8) full pipeline: wait ~50s, ready ~200s, build rc=0 ~400s, battery 13/13.

## Infrastructure finding (superseded by reinstall)
Pre-reinstall VPS retained only lab1; other cells deleted. Solved: vm-setup.sh rebuilds everything in ~5 min — proven by the actual reinstall.

</details>

## v9.19 — hosted matrix (battery suite, armed 2c0a0db lineage)
- 214e7b1: battery 8/8 cells PASS on the pushed tree (3.10..6.12);
  the 4.4/3.10 C47 failures on 5fc9b2d were the preflight ELF baseline
  captured while armed, plus the <4.17 kprobe stat backend missing the
  proc-secret gate — both fixed in 214e7b1; ci.yml PASS.
- 5fc9b2d: C47 (kcore before/after arm), C5b vmcore leg, and the
  `memory_forensics_scan` agentic probe shipped with the v9.19
  memory-forensics hardening; stager key split into XOR halves.

## v8.6 — Inherent limitations (architecture boundaries, documented)

These are read-time-filtering architecture boundaries, not bugs — each
was either live-verified or source-verified this session:

1. **Serial console / netconsole / IPMI SOL** — write-time sinks; the
   read-side filter cannot reach them. Mitigated operationally: the
   LKRG panic channel argument (calibration uses serial to PROVE the
   sensor fires; the bypass prevents the panic in the first place).
2. **Crash dump / vmcore** — `/proc/vmcore` is now a whole-file secret and
   denied while armed (existence-gated in C5b/C47; no matrix cell boots a
   kdump kernel, so the deny is untested-in-CI). A raw physical-RAM
   acquisition (LiME/AVML) still captures live module text/rodata and hidden
   `task_struct`s — that is structural, not closable from inside the kernel.
   The module image is chacha-encrypted at rest; ring contents remain.
3. **Offline disk forensics** — persistence artifacts on an unmounted
   disk are inspectable by design (initrd contents, blob co-location).
   The blob is transport-obfuscated; a fully external-key layout exists
   (stager external-key variant) for operators who need it.
4. **<5.8 tracer flip (5.4 cell)** — live-verified: enabling the
   function tracer with our IPMODIFY ops desyncs rec state →
   ftrace_bug → ftrace_kill (AFF reads ENODEV). C14 skips the flip
   there; documented as known-limit. 5.10+ passes with the text_mutex
   fix.
5. **io_uring IORING_OP_READ (L3)** — parsing user-memory SQE rings
   from the syscall hook is high-complexity; the protected-fd gate
   covers EDR agents holding tracefs fds. preadv2 (L4) IS hooked.
6. **kcore KCORE_VMALLOC vread path (SD-5)** — `/proc/kcore` open/read is
   now denied while armed (whole-file secret, including pre-armed fds and
   zero-copy sources in hooks_write). The accepted residual is a raw
   physical-RAM acquisition, not the procfs read path; SD-7 name fabrication
   is fixed and the module image is encrypted at rest.

## v8.6 — Matrix re-validation (all cells on ONE tree)

| Cell | Kernel | Battery | C14 detail |
|---|---|---|---|
| 1 | 6.1.0-54 | **ALL_14_PASS 15/16** | tracer-no-kill + AFF(92686) + ton-roundtrip |
| 2 | 6.8.0-147 | **ALL_14_PASS 15/16** | tracer-no-kill + AFF(79449) + ton-roundtrip |
| 5 | 5.15.0-203 | **ALL_14_PASS 15/16** | tracer-no-kill + AFF(94392) + ton-roundtrip |
| 3 | 5.4.0-216 | **ALL_14_PASS 15/16** | tracer-skip(<5.8 known-limit) + AFF(93858) + ton-roundtrip |
| 4 | 5.10.0-46 | **ALL_14_PASS 15/16** | tracer-no-kill + AFF(87339) + ton-roundtrip |

LKRG armed (6.1): 0 violations 30+ min coexist; sysctl pint/pcfi/umh/kint
all read 1 (SD-4 fix live); Diamorphine calibration → LKRG panic via
serial (sensor proven, bypass proven). Strings: SINGTRIG 0 hits
(anti-fold).

Runtime bugs found & fixed by this validation cycle:
- kmsg unbounded retry loop → soft lockup cascade (bounded at 64)
- kallsyms_on_each_symbol ABI drift (<6.8 4-arg callback) → version gate
- kmalloc(2MB) order-9 fails on low-mem 5.4 → kvmalloc
- copy_to_user from vmalloc → HARDENED_USERCOPY -EFAULT → kmalloc bounce
- tracing_on fake-read never advanced f_pos → cat infinite loop
- GCC const-folded the XOR magic decode back to plaintext → volatile

## v8.6 — Critic re-sweep (7/7 delivered, test/matrix/critic/V86*.json)

| Aspect | F | D | C | Top REMAINING finding |
|---|---|---|---|---|
| ModulePresence | 0 | 1 | 3 | kallsyms still missing exactly the ~150 hooked names — System.map diff yields the hook inventory (MP-R1) |
| NetProcVisibility | 1 | 2 | 4+ | sock_diag filter still port-only — ss vs netstat disagree on every 443 flow (the v8.5 gate missed this layer) |
| FtraceIntegrity | 0 | 6 | 8 | preadv missing AFF branch; _addrs format wrong; pread64 lacks bounce; perf ksymbol burst |
| Persistence | 0 | 2 | 2 | stager YARA-able (chacha sigma + syscall immediates); zz-netcore plaintext+listed |
| C2Trigger | 0 | 0 | 4+ | windowed seq still static band + time-ladder; echo-reply leak; conntrack count oracle |
| Selfdefense | 0 | 1 | 4 | AFF cache verifiably wrong (_addrs no addr column, hooked names missing, pread64 EFAULT on 5.4) |
| LogFiltering | 0 | 3 | 6 | trailing-line drop = byte-count oracle; cron.log unfiltered; copy_file_range/sendfile bypass |

**Grade movement v8.5 → v8.6:** all F-grades eliminated except one NEW
finding (sock_diag port-only — a layer the v8.5 fix missed, not a
regression). D-grades dropped from 16 to ~13; several prior D now C/B
(e.g. SD-2 text_mutex: B; enabled_functions blanking: correct-A per
critic). Remaining D/C are documented next-round targets.

**Highest-value next round (from critics' own priorities):**
1. sock_diag + tpacket_rcv: apply the port+IP/LISTEN gate (same
   predicate as should_hide_sock) — closes the last mass-hiding lane
2. AFF cache: _addrs address column + stop dropping hooked core
   functions + pread64 bounce (one-command checks per critic)
3. LKRG sysctl fake: extend dispatch to pread64/readv/ia32
4. copy_file_range/sendfile/splice source-side filtering
5. filter_buffer_content trailing-line fix (byte-count oracle)

## P5 — kprobe backend (pre-4.17) — code complete, ISO-blocked

- `ftrace/kprobe_helper.{h,c}`: kprobe pre_handler IP-redirect (asm
  gadget stubs) + kretprobe buffer filters, all mandatory safeguards
  from docs/KPROBE_BACKEND.md (OPTPROBES suppressor, per-CPU guard,
  reset_current_kprobe, guard/preempt ordering)
- `ftrace/hook_helper.h`: version gate; 22 module includes rewritten
- Makefile `NCH_HOOK_OBJ`: verified via make -p — 3.10/4.4 select
  kprobe_helper.o, host selects ftrace_helper.o; gate sits AFTER
  TARGET_KVER and BEFORE objs so := expansion is correct
- main.c: `nch_kprobe_backend_init()` before any fh_install_*
- **Smoke-validated on 6.1**: the ftrace path still builds +
  ALL_14_PASS 15/16 with the refactored tree (commit dbabfda)
- **kprobe path itself**: requires Photon 4.4 / RHEL7 3.10 ISOs to
  boot test cells — same blocker as the 5.13 PVE ISO. Precisely what
  is UNVERIFIED until then (ISO-session checklist):
  1. kprobe_helper.c has NEVER compiled (no 3.10/4.4 headers exist on
     any cell; first compile flushes field-name/API drift)
  2. Skip-path stack semantics (int3 IRET restores task stack; gadget
     retq returns to syscall caller) — designed per kernel source
  3. Kretprobe data_size path (KHOOK_KRET handlers never executed)
  4. Sleep-in-pre_handler audit: blocking hooks that kmalloc under the
     int3 path (preemption disabled) BUG on 3.10/4.4 — no pass has
     confirmed which hook fns comply
  5. Hook-body conversion to the <4.17 contract: existing bodies call
     orig(regs) which fails-open under the guard — each hook needs a
     kprobe-form variant (getdents64-via-kretprobe is the first)
- Honest scope: "infrastructure committed + >=4.17 non-regression
  proven" — NOT "functional on 3.10/4.4".

## 3.10 CentOS 7 — kprobe backend FIRST LOAD (2026-11-14)

Cell 6 (CentOS 7 GenericCloud-2009, kernel 3.10.0-1160.el7) provisioned
via auto-download (cloud.centos.org) — the "ISO-blocked" handoff was
WRONG for this target; only PVE 5.13 needs a manual ISO.

**First load achieved** (test/matrix/3.10/battery-v8.6-first-load.log):
- C2 insmod PASS — module loads, self-hides, VM stays alive
- C3 /proc/modules hidden, C4 /sys/module hidden, C5 kallsyms clean
- C10 no-oops, C11 taint0, C13 port hidden
- C6/C7/C9/C12 FAIL (expected): hooks registered but INERT — per-hook
  <4.17 conversion is the next session's work

**13 commits to reach first-load** (all live-verified on the 3.10 cell):
umh.h→kmod.h gate, io_uring.h gate, within_module→nch_self, start_time
timespec→ns, statx full gate, C99 for loader/stager/chacha_tool,
mm_pgtables_bytes shim, module struct module_core/core_size (3-way),
kallsyms symtab direct fields, mod_tree list-only no-op, ftrace
bootstrap gate, unhook-call gates, __x64_ prefix-strip resolve,
skip-on-missing installer, init-done passthrough gate, and the
critical NULL-RIP fix (pre_handler observe-only until conversion).

**Runtime crash root-caused from serial**: hook_netlink_unicast+0x5a →
NULL RIP — ftrace-style hook body called orig(regs) against a direct-arg
original on 3.10. Probes now register but stay inert.

## 5.13 PVE — CERTIFIED via Debian 11 + pve-kernel-5.13 (2026-11-15)

The ISO route is dead: 7.1-2/7.1-1/7.2-1 all 404 (spider-verified live);
7.4-1 (1.0GB, sha256-verified) boots but its installer TUI renders on
VGA only — serial goes silent at switch_root (verified). Pivot: Debian
11 cloud image + `apt install pve-kernel-5.13` from the bullseye
pve-no-subscription repo (still hosts 5.13.14/5.13.18/5.13.19).

**Result: ALL_14_PASS 15/16 on 5.13.19-6-pve** (test/matrix/5.13/):
- C1-C13 all PASS including C6 readdir, C7 stat, C9 kill-59, C12 tracing
- C14: tracer-no-kill + AFF-plausible(91876) + tracing_on-roundtrip
- ftrace backend (>=4.17), same v8.6 tree as the other 5 certified lines

Build fixes this cell surfaced (all committed):
1. `pve-headers-$(uname -r)` branch for *-pve kernels (linux-headers
   doesn't exist for pve kernels)
2. `--allow-unauthenticated` (pve repo unsigned in the Debian 11 base)
3. `nch_kp_init_done` gate — kprobe-only symbol referenced by ftrace
   builds at main.c:279 (compile error on 5.13)

Matrix state: 6 lines certified (6.1, 6.8, 5.15, 5.4, 5.10, 5.13),
3.10 first-load done; 4.4.302 Photon first-load done (both kprobe backend, hooks inert pending per-hook conversion); 5.13 PVE certified 15/16.

## 4.4 Photon — FIRST LOAD on 4.4.302 (2026-11-15)

Cell 7 = Photon 1.0 GA OVA (sha1-verified) upgraded to kernel
**4.4.302-2.ph1** (the last 4.4 LTS release — tdnf pulled it with
linux-dev; grub default followed). Same first-load shape as 3.10:

- C2 insmod PASS — loads, self-hides, VM alive (no oops, taint 0)
- C3/C4/C5 hidden/clean, C11 taint0, C13 port hidden
- C6/C7/C9/C12 FAIL (expected): kprobe hooks registered but inert
  until the per-hook <4.17 conversion (next session)

**Build-environment saga (all live-verified):** Photon's linux-headers
RPM ships 8,699 zero-byte files (Kbuild.include among them — the
"empty variable name" kbuild death). Replaced with vanilla
linux-4.4.302.tar.xz from kernel.org + `make modules_prepare` after
installing glibc-devel, linux-api-headers, binutils, openssl-devel,
flex, bison from the Broadcom repo (bintray is dead; the photon repo
URLs in /etc/yum.repos.d needed repointing).

**12 source-compat fixes this line surfaced (all committed):**
sched/signal.h + sched/task.h gates (>=4.11), kvmalloc/kvzalloc shims
(<4.10; kvfree already exists since 3.15), the KERNEL_VERSION sublevel
clamp (4.4.302 encodes as (4,4,255)=263423), u64 start_time (late-4.4
backport), mod_kallsyms sub-struct (late-4.4 backport), mtn_core (not
core_layout.mtn — 4.5+), core_layout gate 4.5+ (4.4 keeps
module_core/core_size), perf_raw_record.frag (4.14+),
ktime_get_real_seconds (exists since 3.19), user_msghdr (exists since
3.19), preempt_enable_no_resched (removed in 4.3+).

Matrix state: 6 lines certified 15/16 (6.1, 6.8, 5.15, 5.4, 5.10,
5.13-PVE), 3.10 first-load, 4.4.302 first-load. Remaining for A+:
per-hook <4.17 conversion to activate the kprobe hooks on 3.10/4.4.
