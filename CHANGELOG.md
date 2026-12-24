## v9.18 — register-map and coverage corrections (2026-12-06)

- fanotify_mark hooks used the wrong arguments (x64 path is r8/dfd r10;
  ia32 compat path is bp/dfd di): the deny was a silent no-op.
- inotify_add_watch/ia32 and compat execve treated the first argument as a
  dirfd; they now resolve from AT_FDCWD like the x64 execve hook.
- setxattr/lsetxattr/removexattr/lremovexattr are hooked (x64+ia32) instead
  of being exempted with a false reason: they reveal a hidden path through
  EPERM-vs-ENOENT and let root modify it.
- The audit's exemption list drops those entries; `make audit` remains at
  0 gaps. C6c now probes 16 syscalls (adds setxattr/removexattr/fanotify_mark
  and the earlier xattr family).
- Evidence: armed 32/32, uninstall 43/43, C2 negative 4 legs ALL_PASS on
  6.8 (ko cb3a1214 / blob 435f8260). fresh-insmod and update E2E remain
  certified at v9.17 (unchanged persistence paths).

## v9.17 — root-cause pass (2026-12-06)

### Root cause of the loop stagnation, and the fix
- The review loop kept finding "the next member of the same family"
  (link -> statfs -> xattr -> inotify; ia32 wrapper vs real dispatch entry).
  Fixing instances one at a time could not converge. New mechanism:
  `scripts/syscall_surface.py` (wired as `make audit` and into
  release-precheck) enumerates the target kernel's x64 and ia32 syscall
  tables and the module's HOOK() list, and fails on any path-taking syscall
  that is neither hooked nor exempted with a written reason. Both dimensions
  are now at 0 gaps.
- Boot-hang regression (the v9.17 WIP branch hung twice before networking):
  the duplicate `__ia32_sys_utimensat` ftrace hook made a hook install fail
  with a non-ENOENT error; main.c's fail path skips the exit unwinding, so
  registered ftrace ops kept pointing at module text. Duplicate removed; the
  audit's ia32-dispatch dimension prevents the class from returning.
- Data corruption: the write hook's taint/marker line filters mangled
  arbitrary streams that happened to contain the literals (gzip/tar through
  pipes/files returned "Skipping to next header"/CRC errors, reproduced with
  dd vs gzip). Archive/decompress comms are now exempt from the content
  filters.

### Kernel
- Path-oracle closure by class: getxattr/lgetxattr/listxattr/llistxattr,
  utime, fchmodat2, inotify_add_watch, fanotify_mark, chroot, rmdir and the
  ia32 dispatch entries for them (compat statfs/statfs64, chown16,
  utimes/futimesat/utimensat time32, compat truncate, compat execve/at).
- ia32 I/O: the real dispatch entries (`__ia32_sys_ia32_pread64/pwrite64`,
  `__ia32_compat_sys_preadv/pwritev*`) replace the never-dispatched native
  wrapper hooks; ia32 bind mapped onto the shared decision path.
- ICMP payload pointers re-derived after `pskb_may_pull`; execve/execveat
  deny hidden paths; optional installers surface non-ENOENT failures;
  `.cache_hash` parsed into locals and committed only on a release match.

### Userspace / tests
- install.sh exports the config.mk secret (the documented armed redeploy now
  works), uses fd-based sizes, aborts on an unparsable image; inject_initrd
  derives the release from the image and refreshes the live baseline only
  for the running kernel; strip self-check uses the shared artifact list.
- Battery: C6c probes 13 path-taking syscalls (all must deny), C14 verifies
  the tracer write is intercepted (current_tracer stays nop), C19 window
  control, C21 existence control; the C2 tamper leg now uses dir 0 with an
  intact-frame positive control (NCH2 decrypted), counts the 4000 relay
  lines, and fails on skip; committed `test/update_e2e.sh` driver with
  assertions; strict evidence_header (fatal missing inputs, commit checks).

### Evidence (6.8 cell, ko 801c8d4b / blob 8ea2d6cc)
- armed 32/32, uninstall 43/43, fresh-insmod 39/39, update chain 32/32,
  update-resilience E2E with the committed driver (pre/post sha, member
  sizes, no .new, release-keyed baseline), C2 negative 4 legs ALL_PASS.

## v9.16 — round-5 reviewer fixes (2026-12-06)

### Kernel
- 3.10/4.4 builds: `nf_register_net_hook` is 4.13+ (older trees ship the
  global `nf_register_hook`), the `nf_hookfn` signature differs below 4.16,
  and `ktime_get_seconds` is absent from the 3.10 headers — all three are
  now version-gated (the RHEL 3.10 backport carries the state-style hook).
- Loader staging: a pre-created directory at `/dev/shm/.cache_ld` made
  `unlink` fail EISDIR and wedged every trigger; `do_rmdir` now follows.
- ICMP trigger parsing validates `tot_len` before the unsigned subtraction
  and `pskb_may_pull`s the 32-byte payload (short-echo OOB read in softirq).
- `icmp_id_matches` tests the ±1 hour slots explicitly (the wrapped u16 loop
  missed the 0xFFFF->0 boundary once per 65536 hours).
- x64 `getdents(78)` is parsed with `struct linux_dirent` again (v9.14
  applied the compat layout to the 64-bit buffer); the filter now selects
  64-bit dirent64 / x64 legacy / ia32 layouts explicitly.
- ia32 stat: hook `__ia32_compat_sys_newstat/newlstat` (the symbols the 6.8
  compat table actually dispatches; the native stubs were dead), deny-only
  on the old-kernel-stat stubs (32-byte struct, never write compat_stat over
  it), and apply the initrd camo + nlink fixup on stat64/lstat64/fstatat64
  (glibc's 32-bit stat path) using a fixed-width 96-byte struct.
- Hidden-path oracles closed: link/linkat, statfs, chmod/fchmodat,
  chown/lchown/fchownat, utimensat/utimes/futimesat and name_to_handle_at
  now return ENOENT for hidden sources/destinations (x64 and ia32).
- Hook installers are best-effort everywhere (a kernel without
  CONFIG_IA32_EMULATION or an optional symbol no longer aborts the load);
  `fh_install_hooks_optional` is success-by-contract.
- sock_diag/AF_PACKET predicates match `/proc/net/tcp` (port alone is not
  enough: C2 peer, or a LISTEN on ANY), closing the `ss` vs `/proc` diff.
- fsnotify suppression uses the cached unlock state (the probe's file I/O
  deadlocked early boot) and the same case-insensitive artifact predicate.
- BTF purge keeps the btf object alive (no dangling `btf_module` entry /
  UAF) and clears the hidden id.
- The 32-bit write path applies the initrd hash substitution and cpio line
  filter (i386 sha256sum/lsinitramfs no longer bypass C15/C20).
- `/var/lib/.cache_hash` (and the initrd member) carry the kernel release;
  the 1 Hz reload ignores a baseline written for another kernel.

### Persistence
- `install.sh` sources `TRIGGER_SECRET` from `config.mk` before the unlock
  block (the documented `sudo bash persist/install.sh dist` now works on an
  armed box), probes that the loaded module accepted the token, and stages
  and verifies the payload + update hook before touching the initrd.
- systemd path verifies the staged payload and `systemctl is-enabled`
  instead of printing DEPLOYED unconditionally; the unit orders after
  local-fs and RequiresMountsFor the payload dir.
- initrd resolution handles BLS layouts (`/boot/<id>/<ver>/initrd`), the
  kernel-install hook honours BOOT_DIR/INITRD_PATH and logs failures, and
  uninstall falls back to `dracut -f --kver` when update-initramfs is absent.
- The in-place injector fsyncs and reads back the rewrite (verified), takes
  the real size from the open fd (stat is spoofed while armed), and
  strip_initrd does the same for its space check.
- uninstall probes the token's acceptance (a self-consistent file the module
  rejects no longer prints UNINSTALL COMPLETE) and sources the secret from
  the repo config.mk.

### C2
- Listener caps concurrent connections (32) and the auto-cmd accept loop no
  longer blocks on the first session; the relay uses select() between
  frames so a slow frame cannot discard partial bytes (4000-line output is
  complete), with a sustained-idle cutoff.
- Docstring documents the HMAC tag and NCH1/NCH2 confirmation; protocol
  comments match the implemented payload layout.

### Build / tests
- The loader is static below 6.x (a 24.04-built dynamic loader requires
  GLIBC_2.34 and cannot exec on 5.4/5.10 cells).
- `make -j release-artifacts` serializes strip and encrypt (.NOTPARALLEL);
  kernel gates derive from TARGET_KVER; a missing config.mk fails with a
  setup hint instead of make's missing-prerequisite error.
- Battery: self-root NCH_DIR detection, new `test/sysprobe` (int 0x80 ia32
  syscalls + raw getdents) exercising getdents(78), ia32 stat(106) hiding
  and ia32 stat64 camouflage; C19's secret-less negative hides config.mk.
- C2 negative gains a tampered-HMAC leg and a 4000-line relay leg (unique
  per-run temp dir).

### Evidence
- `battery-v9.16-armed-31of31.log`, `battery-v9.16-uninstall-42of42.log`,
  `battery-v9.16-fresh-insmod-38of38.log`,
  `battery-v9.16-update-chain-31of31.log`, `update-resilience-v9.16.log`
  (window update, member scan, no `.new`, release-keyed baseline),
  `c2-negative-v9.16.log` (correct/wrong secret, tampered tag, 4000-line
  relay). v9.14 logs remain in git history.

## v9.15 — round-4 reviewer fixes (2026-12-06)

### Packaging / build
- `release-artifacts` prerequisites are serialized (`.NOTPARALLEL`): under
  `make -j` the encrypt step could run while `release-strip` was still
  rewriting the .ko (a reviewer reproduced the race: 2/6 parallel runs
  produced 12-byte or wrong-length blobs). Serialized: 6/6 runs stable.
- Loader/stager static-linking gates (`_LOADER_STATIC`, `_STAGER_STATIC`) are
  derived from `TARGET_KVER`, not the build host's `uname -r`: a cross-build
  for a <6.x target now gets a static stager as documented.
- `release-precheck` fails fast with a `make setup` hint when `config.mk` is
  absent (fresh clone no longer dies on a confusing secret error).

### Tests / evidence
- `e2e_test.sh` reads `C2_IP` from the repo-root `config.mk` (not the cwd) and
  the remote-C2 skip note no longer calls the undefined `info` helper.
- C2 armed probe requires passwordless `sudo` first: a sudo failure can no
  longer be read as "module armed", which silently skipped the fresh-insmod
  path. C9 accepts SIGKILL (137) as well as 128+59 (187) — both mean the
  caller was killed without privesc.
- The five v9.14 evidence logs are re-headered against `facd7eb`/v9.14 with
  per-log `--what` text and generation times (the shared 28/28+v9.13 block was
  stale); the armed log's bogus "004 bytes read" line is replaced by the
  host-side cross-check note.
- `scripts/evidence_header.py` gains `--commit`, `--tag`, `--note` so headers
  can be regenerated deterministically for the commit that produced the body.

### Docs
- README kernel table and OPERATOR matrix cite the v9.14 evidence.

## v9.14 — round-3 critic fixes (2026-12-06)

### Kernel
- ICMP loader staging: keep the exec-capable /dev/shm path (a /run staging
  dir is noexec on Ubuntu) but create with `O_EXCL|O_NOFOLLOW`, mode 0700,
  and require a root-owned regular file (fstat) before the UMH exec; stale
  entries are unlinked and retried. A pre-created FIFO/dir/symlink can no
  longer leak the loader, corrupt root files, or wedge the channel.
- 32-bit: ia32 `getdents`/`getdents64` now pass the buffer register (cx, not
  bx), parse the compat dirent layout (32-bit fields, d_name at offset 10),
  and validate `d_reclen`/name bounds (no overread, no zero-reclen spin).
- ia32 `stat64`/`lstat64`/`fstatat64` hooks registered; ia32 `getpriority`
  reads its own ABI registers; `unlinkat`/ia32 `renameat2` honour the hidden
  process-tree exemption like the other rename/unlink hooks.
- The unlock worker reloads the `.cache_hash` baseline once per second, so
  initrd camouflage follows an in-place `update-initramfs` without a reboot.

### C2 server
- One thread per connection with a 3 s absolute pre-auth budget: an
  unauthenticated peer can no longer occupy the listener for the whole
  handshake timeout. Partial writes are completed in a loop.

### Persistence
- `uninstall.sh`: the secondary-initrd strip loop no longer aborts on
  `strip`'s rc=4 under `set -e`; a valid unlock token is removed on every
  abort path (`trap`).
- `strip_initrd.sh`: free-space guard, fsync, and a post-write self-check
  that restores the original image if the repack does not parse or still
  contains payload members.
- `install.sh`: in-place rewrite verified by a read-based size (`wc -c`), not
  the spoofed stat; the baseline is not re-recorded over an already-injected
  image; the update hook is mode 0700.

### Build / tests
- `release-precheck` now requires `TRIGGER_SECRET` exactly 32 bytes without
  shell-hostile characters, `TRIGGER_SECRET_LEN=32`, a non-identifying
  `MODULE_NAME`, and a numeric `C2_PORT`.
- `TARGET_KVER` drives the module build (`KDIR` default); the loader/stager
  static gates were still host-keyed until v9.15.
- `setup.sh` gates before cleaning and installs via `release-kver` (stripped,
  scrubbed); `config.mk` is untracked (example tracked); `STAGER_PATH`/
  `BLOB_PATH` dead knobs removed; `e2e_test.sh` skips the relay check for a
  remote C2; `clean` removes the generated loader header; `release-artifacts`
  depends on `release-strip`; the legacy shred/install scripts were removed.
- Battery: C17's relock check re-creates the probe (cannot pass vacuously);
  C21 is version-gated; C2's armed probe is version-agnostic (hidden probe,
  never a duplicate load); C9 accepts only the 128+59 outcome; C19's window
  control verifies every staged artifact and an unparsable initrd fails;
  C15 checks the decompressor rc and fails on a missing digest (fresh-insmod
  cells report n/a); `CHECK_COUNT` is emitted.

### Evidence
- New logs with full host-side digests: `battery-v9.14-armed-28of28.log`,
  `battery-v9.14-uninstall-39of39.log`, `battery-v9.14-fresh-insmod-36of36.log`
  (C2 insmod), `update-resilience-v9.14.log` (window update, member scan, no
  `.new`), `c2-negative-v9.14.log` (correct/wrong secret).
- `scripts/evidence_header.py` generates the provenance block; the v9.13 logs
  were removed — their header digests had been truncated/incorrect.

### Docs
- README drops the removed `kill -59`/`become_root` feature and its command,
  marks cells without a v9 log unverified, documents the persistence step and
  the required non-default config; OPERATOR documents the unlock-window update
  flow, the secret-gated uninstall, seven artifact classes, the 39-check
  battery, and the corrected port/key facts.

## v9.13 — round-2 critic fixes (2026-12-06)

### Kernel
- `openat2`: write-intent gate for the live initrd / zz-netcore (x64); ia32
  `openat2` and `faccessat2` hooks registered.
- `renameat` and `renameat2` hooked on x64 and ia32; bare `unlink`/`rename`
  now return `ENOENT` like their *at variants (was `EPERM`).
- Rename/unlink protection exempts hidden operator pids and the unlock
  window (both the syscall predicates and the atomic kernel-string twin).
- `hidden_pids`: the prune drops zero-start_time entries; the unlock probe is
  refreshed once per hook call instead of twice.

### Userspace
- `scripts/unlock.py`: `--verify` exits 0/1; `--write` removes a stale
  hidden token and retries, so a correct-secret uninstall works from any state.
- `persist/uninstall.sh`: the residue gate covers all seven staged artifact
  classes and re-scans every boot image (decompressor rc checked); initrd
  fallback failures exit non-zero.
- `server/dropper_server.py`: cache-hit checks `orig.ko.enc` (the file the
  cache actually stores), not `blob.bin`.

### Battery / evidence
- C20: sha256 camouflage vs the recorded baseline digest.
- C21: bare `renameat` (264), `openat2` write intent (437) and `faccessat2`
  (439) must return ENOENT.
- C17 and the C19 window control now use a real hidden marker; C19 stages
  the artifact set inside the unlock window, so its "removed" assertions
  cannot pass vacuously.
- 39/39 on 6.8.0-147 (`battery-v9.13-39of39.log`); locked-update E2E with
  pre/post real sha, member scan and `.new` check
  (`update-resilience-v9.13.log`).

### Docs
- README kernel table marks cells without a committed v9 log as unverified;
  the clone step names this fork (upstream predates the v9 gates).
- OPERATOR: derived unlock path; the sha256-substitution claim is scoped to
  what C15/C20 actually assert.

# Changelog.

## [v9.12] - 2026-12-06

**Uninstall fail-closed, injector hardening, release-shape checks**
- uninstall.sh: without a verifiable unlock token it refuses to run (clear
  sudo -E instruction, UNINSTALL_FORCE escape hatch); it verifies baseline,
  update hook and payload-dir removal inside the unlock window and exits
  non-zero on residue instead of printing success.
- initrd_inject.py: idempotent no-op when every member already exists; creates
  local-bottom/ORDER when the scripts image lacks it; rejects mkinitcpio-style
  layouts; refuses an in-place rewrite without free space.
- inject_initrd.sh: a failed baseline refresh now aborts instead of `|| true`.
- battery: stale-token guard before the armed probe; C19 29/29 ALL_PASS on the
  VM (baseline/hook/payload verified gone, all-initrd artifact scan).
- release-precheck validates shapes (secret >=32B, payload 8B, C2_IP non-empty);
  setup.sh honors MODULE_NAME from config.mk and stages dist/c2_session.py;
  dropper paths fixed; server state ignored; README 6.12+ marked unverified;
  RESULTS.md points at the v9.11/v9.12 evidence.

## [v9.11] - 2026-12-06

**Dirfd-aware lookups and a falsifiable battery**
- every *at hook passes its real dirfd to should_hide_path_at/
  unlink_path_is_protected_at (openat/openat2/faccessat(2)/statx/newfstatat/
  unlinkat/renameat2, x64 + ia32); nch_canon_path resolves against that dfd.
  VM probes: openat/stat(dir_fd=/var/lib, ".cache_hash") and
  unlinkat(dir_fd=hookdir, "zz-netcore") -> ENOENT.
- unlink/rename protection returns ENOENT instead of EPERM (no existence
  oracle).
- battery: C16 gains an unarmed control (token on -> io_uring available),
  C15 asserts the real image size differs from the baseline, C19 runs
  uninstall with TRIGGER_SECRET and verifies baseline/hook/payload removal
  inside the unlock window, and scans all cpio_edit artifact names.
- v9.11 battery 24/24 ALL_PASS (log committed).

## [v9.10] - 2026-12-06

**Content protection for the live initrd and the visible update hook**
- open/creat (x64 + ia32 + compat): write-intent opens and creat of a
  protected path (live initrd, zz-netcore, /var/lib/.cache_*) return ENOENT,
  unless the caller is a hidden child (the injector, hidden by
  execve_precheck) or the unlock window is active.
- verified on the armed 6.8 VM: truncate(live initrd) / creat(zz-netcore) /
  open(live initrd, O_WRONLY|O_TRUNC) -> ENOENT; a locked update-initramfs
  still regenerates and the hidden hook re-injects the payload; reboot armed
  and the post-update battery is 23/23
  (test/matrix/6.8/update-resilience-v9.10.log).

## [v9.9] - 2026-12-06

**Raw OR canonical hide decisions**
- should_hide_path and unlink_path_is_protected evaluate the decision on the
  raw path AND the canonical (user_path_at+d_path) path, OR-ing the results:
  a symlink whose name matches a hidden pattern stays hidden, and //, /./,
  /../ or symlinks resolving into a hidden path are hidden too.
- full battery 23/23 ALL_PASS on the 6.8 VM (guest baseline ino 14/dev 66304).

## [v9.8] - 2026-12-06

**Path canonicalization and C15 baseline scope**
- hiding_stat: should_hide_path and unlink_path_is_protected resolve every user
  path (absolute, relative, //, /./, /../ and symlinks) to its canonical form
  via user_path_at + d_path before matching; missing paths keep the raw string
  so creation checks still work.
- battery C15 scans the early+main streams for .cache_hash (the member can
  live outside the compressed main), mirroring C19.
- full battery 23/23 ALL_PASS on the 6.8 VM with a baseline carrying the guest
  tuple (ino 14, dev 66304); log test/matrix/6.8/battery-v9.8-23of23.log.

## [v9.7] - 2026-12-06

**PID start-time leader comparison and ENOSPC model (built; VM battery 21/22
with a baseline-parser artifact)**
- hidden_pids: is_hidden_pid/is_child_pid and both prune helpers now compare
  the task's group_leader start_time (falling back to the task), matching
  how add_hidden_pid/add_child_pid store it; non-leader thread entries are no
  longer wrongly rejected.
- install.sh: the free-space precheck models `cat > file` truncation:
  avail + current_size >= new_size + margin.
- built for 6.8. On the VM the battery reached 21/22; the single failure was
  C15 ("no .cache_hash baseline in /boot/initrd"), because the custom
  injection path used for this redeploy did not leave the .cache_hash member
  where C15's parser looks for it. The v9.5 23/23 battery remains the last
  full pass; these v9.7 changes are not implicated in that C15 failure.

## [v9.6] - 2026-12-06

**creat/truncate hooks and path canonicalization (VM probes pass; post-update
reboot unconfirmed)**
- open.c: creat(2)/truncate(2) (x64 + ia32) are hooked — creat on an
  existing hidden target and truncate of a hidden or live-initrd path return
  ENOENT; new-file creation still works.
- hiding_stat.c: the unlink/rename protection resolves relative paths
  (user_path_at + d_path) before matching, so `cd <dir> && rm zz-netcore`
  hits the same check as the absolute form.
- live probes on the armed 6.8 VM (v40): truncate(hidden) -> ENOENT,
  creat(existing hidden) -> ENOENT, creat(new) -> allowed,
  truncate(live initrd) -> ENOENT, and a relative `rm zz-netcore` -> EPERM.
- locked-state `update-initramfs -u` (unlock.py --verify = no token) rc=0 and
  the regenerated image contains the payload (real bytes, 27226883).
- the post-update reboot was not reachable over SSH for ~2 min; the rootfs
  syslog shows userspace activity from that boot (pollinate at 06:55), so the
  image reached userspace and the failure was a slow/absent network, not a
  proven unbootable image. The VM was nevertheless recovered with the
  known-good v40 image; no post-update battery was recorded for this build.
- the v9.5 armed/update battery remains the last full VM-verified battery.

## [v9.5] - 2026-12-06

**Update-resilience E2E and remaining kernel gates**
- unlink protection now matches only the LIVE initrd (`/boot/initrd.img-<uname
  -r>`, `/boot/initramfs-<ver>.img`): suffixed siblings (.dpkg-bak, .bak) stay
  removable, so update-initramfs backup rotation no longer gets EPERM.
- the post-update hook no longer starts with `[ -f /var/lib/.cache_sys/... ]`
  (that guard failed for the not-yet-hidden run-parts child and silently
  skipped re-injection); the injector's own checks run after execve_precheck
  hides the child.
- uninstall: the strip call is `rc=0; strip || rc=$?` so a no-payload strip
  (rc=4) is not fatal under set -e; C19 idempotency passes.
- open: `O_WRONLY|O_CREAT` is allowed only for a non-existent target; an
  existing hidden file can no longer be truncated/overwritten.
- child_pids: prune dead/PID-reused entries and validate start_time in
  is_child_pid (same policy as the hidden-pid table).
- verified end-to-end on 6.8: with the module armed, `update-initramfs -u`
  regenerated a clean image and the visible hook re-injected
  `.cache_sysdata`/`.cache_helper`/the boot hook; after reboot the module was
  armed again (taint 0, io_uring ENOSYS, kprobes filtered) and the battery
  passed 23/23.

## [v9.4] - 2026-12-06

**Kernel hide-gate completion and update-hook visibility**
- open: only write-only `O_CREAT` is allowed on hidden paths — `O_RDONLY|
  O_CREAT` and `O_RDWR|O_CREAT` now return ENOENT, so no read path bypasses
  hiding (live: O_RDWR blocked, O_WRONLY allowed).
- native open(2) (nr 2) and its ia32/compat wrappers are hooked
  (`__x64_sys_open`, `__ia32_sys_open`, `__ia32_compat_sys_open`); a raw
  `syscall(SYS_open, hidden, O_RDONLY)` now returns ENOENT (live-verified).
- hidden_pids: the table prunes dead/PID-reused entries when full and
  `is_hidden_pid` validates the stored start time, so a reused PID cannot
  inherit hiding and long-lived beacons cannot silently exhaust 128 slots.
- `zz-netcore` (initramfs post-update hook) is no longer hidden from
  stat/readdir: run-parts must discover it while the module is armed, or
  update-initramfs regenerates a clean image and persistence is lost
  (live: `ls`/`stat` succeed; unlink/rename stay denied via the restored
  unlink-protection clause).
- battery 23/23 on this build; raw-syscall/O_RDWR/hook-visibility probes
  verified on the VM.

## [v9.3] - 2026-12-06

**Kernel P2 fixes and persistence safety**
- open: `O_CREAT` no longer bypasses hiding for read-intent opens — a hidden
  path opened with `O_RDONLY|O_CREAT` returns ENOENT; write-intent creation
  (`O_WRONLY/O_RDWR|O_CREAT`, used by tar/cpio extraction) still works.
- getdents: when a whole chunk is hidden, fetch the next chunk (bounded to
  32) instead of returning 0, which userspace reads as EOF; a directory with
  a large hidden prefix no longer truncates the listing.
- hooks_write: the cpio/lsinitramfs line filter is text-gated (NUL-bearing
  buffers are archives, not listings).
- persistence: baseline refresh compares the full tuple (digest, size,
  ctime, ino, dev) and skips already-injected images; install.sh refuses to
  rewrite the live initrd when free space is insufficient.
- verified on the VM: hidden `O_RDONLY|O_CREAT` -> ENOENT, write-create ok;
  2000 hidden-pattern entries followed by a visible name list correctly;
  battery 23/23 on this build.

## [v9.2.1] - 2026-12-06

**Final residuals and tagged evidence**
- server auto-cmd: read timeout set before `sess.send`, send+recv wrapped in
  try/except OSError.
- stager treats finit_module EEXIST as success (already loaded by the initrd
  hook); the checked-in fallback is refreshed to the current build.
- battery C2: below 5.1 skips insmod (no version-agnostic armed probe) so a
  duplicate finit_module cannot deadlock; C19 asserts every /boot initrd.
- `ICMP_MAGIC_SEQ` is legacy (no runtime consumer): its release-precheck
  block was removed.
- evidence: battery and VM negative E2E re-run on this build; logs carry
  SHA256 (initrd/module/stager) and the tree reference; tag v9.2.2 is the
  self-contained evidence snapshot.

## [v9.2] - 2026-12-06

**Persistence and relay hardening**
- dracut pre-pivot hook runs the stager in a subshell (no `exec`): dracut
  cleanup still runs and classic shell-init does not replace PID 1.
- uninstall resolves `/boot/initramfs-$KVER.img` and strips every `/boot`
  initrd, so older kernels cannot re-arm from a still-injected image.
- stager checks `finit_module` and exits non-zero instead of a false success;
  gzip -1 for initrd repack.
- loader: non-blocking connect with a 10s poll(SO_ERROR) cap; TCP keepalive
  (10/5/3, needs <netinet/tcp.h>) so poll(-1) wakes on a silently dead peer.
- server: absolute handshake deadline through the NCH1 frame, keepalive on
  accepted sockets, --auto-cmd frame-cap check (newline included), OSError
  handled in the auto-cmd relay.
- kprobes/list lines for icmp_rcv/netlink_dump/netlink_unicast are filtered
  (verified live: grep of the three names returns 0 while armed).
- docs: 16-byte HMAC, 56-byte payload, one-sided window, embedded loader,
  dist/ paths, config.mk.example, matrix cells cite their v8.9 logs.
- evidence: battery log regenerated on the tagged build with a provenance
  header (23 PASS), plus a VM-only negative E2E (wrong secret aborts).

## [v9.1] - 2026-12-05

- C2 relay frame tag: 16-byte HMAC-SHA256 over dir||ctr||len||ct replaces
  the forgeable XOR-fold tag; constant-time compare on both sides.
- execve pre-hide: global root + init-ns CAP_SYS_ADMIN + /var/lib prefix +
  no ".."; /dev/shm and /run removed.
- release gating: setup.sh and release-artifacts run release-precheck;
  release is sequential and propagates ICMP_MAGIC_SEQ.
- battery: C19 hybrid splitter, C16 n/a below 5.1, C13 control assertion.

## [v9] - 2026-12-05

**Stealth and persistence hardening (6.8 cell: 23/23 PASS)**
- sock_diag: `netlink_dump` kretprobe rewrites an all-hidden dump chunk as
  `NLMSG_DONE` (a blocking reader no longer sleeps forever) and a
  `netlink_unicast` kprobe covers exact (non-dump) requests.
- stat/fstat: fd-path spoof via `__x64_sys_newfstat` (+ ia32/compat); the
  baseline is parsed from the initrd `.cache_hash` with one shared parser.
- initrd: header-walked trailer split, raw-cpio and hybrid (raw+zstd)
  inject/strip, sha256-keyed baseline refresh, post-update hook honours
  run-parts' initramfs argument.
- C2 relay: 16-byte HMAC-SHA256 tag per frame and NCH1/NCH2 key confirmation
  (wrong secret aborts before a PTY exists), loader socket timeouts,
  server accepts sequential sessions, trigger cooldown in the module.
- battery: C2 arming probe (`io_uring` >=5.1), C13 control port, C15 full
  ino/size/ctime-ns/dev tuple + fstat, `pread` taint checks.
- hygiene: `.comment` stripped from `.ko`, loader, stager and chacha_tool;
  provenance scrub; trigger magic read from config.mk; `release-kver` now
  runs `release-precheck`; `dist/loader` untracked (regenerated).

## [v8.9] - 2026-12-03

**Cross-Kernel Persistence (cells 101-104: 17/17 each)**
- `stager.c`: `init_module(ptr,len)` primary path — fixes kprobe registration on 4.4 where `finit_module(memfd)` loads the module but silently skips kprobe hooks
- `persist/install.sh`: detect `usr/lib/dracut` vs `lib/dracut` for CentOS 7 initrd injection
- `persist/install.sh`: `rm -f` masked service symlink before creating (USE_SYSTEMD branch)
- `persist/install.sh`: remove immediate stager call from USE_SYSTEMD branch
- `gzip -1` for dracut initrd repack (`gzip -9` times out in SSH window on 38 MB initrd)

**Bug Fixes**
- `ftrace/hook_helper.h`: `NCH_HIDE_ZERO` version-gated — `0` for >=4.17 (ftrace hook replaces original; 0=continue), `-100000` stays in `kprobe_helper.h` for <4.17 kprobe `nch_map_retval`
- `modules/icmp.c`: missing `(unsigned long)` cast on `resolve_sym()` return (broke 6.8 build)
- `modules/audit.c`: move <4.1 kprobe `hooks[]` outside >=4.17 gate — was dead code (impossible condition), caused `hooks undeclared` on CentOS 7
- `persist/install.sh`: detect `usr/lib/dracut` (CentOS 7+) vs `lib/dracut` (older dracut)
- root `.gitignore`: `blob.bin`, `.blob_key`, `stager`, `chacha_tool`, `loader` are build artifacts

**Battery Results (v8.9 verified)**
- VM 101 Ubuntu 20.04 / 5.4: 17/17, insmod rc=1 (initrd, GCC 9 native)
- VM 102 Ubuntu 24.04 / 6.8: 17/17, insmod rc=1 (initrd)
- VM 103 CentOS 7 / 3.10: 17/17, insmod rc=1 (dracut pre-pivot)
- VM 104 Ubuntu 16.04 / 4.4: 17/17, insmod rc=139 (systemd After=sshd, init_module)

# Changelog.

## [Released] - 2026-09-21

### Added

**`copy_mc_to_kernel` Kprobe for LiME Resistance** (`modules/selfdefense.c` / `include/selfdefense.h`)
- Added kprobe on `copy_mc_to_kernel` as the interception point for LiME memory acquisition; LiME uses this path on modern kernels due to `#define copy_mc_to_kernel copy_mc_to_kernel` in `arch/x86/include/asm/uaccess.h` — ftrace cannot hook it since it is absent from `available_filter_functions`
- Added `sd_zero_page` and `sd_scratch_page` static page-aligned buffers; the pre-handler redirects `regs->si` to `sd_zero_page` for whole-module pages and to `sd_scratch_page` (with the task_struct range zeroed) for partial slab pages
- Added `sd_partial_entry` struct and `sd_partial[]` array to track exact byte ranges of hidden task_structs within their physical pages
- Added `sd_register_phys_range()` and `sd_register_hidden_task()` exported from `selfdefense.h`; `add_hidden_pid()` now calls `sd_register_hidden_task()` with proper `get_task_struct`/`put_task_struct` reference handling
- Removed `copy_page` from `sd_hooks_lime[]`; it is not reached by LiME on kernel >= 5.11

**Thread Group Coverage via `pid_is_thread()`** (`modules/hidden_pids.c` / `include/hidden_pids.h`)
- Added `pid_is_thread()`: resolves a TID to its TGID and returns true when that TGID is in hidden_pids[] or child_pids[]
- Propagated the check across audit, bpf_hook, task, open, hiding_stat, and become_root so thread-group members of hidden processes are covered uniformly

**`wake_up_new_task` Hook** (`modules/trace.c`)
- Added hook on `wake_up_new_task` as a second child-tracking path alongside the existing `sched_process_fork` tracepoint
- Covers fork paths that do not fire the tracepoint on some kernel builds

**`bpf_ringbuf_reserve_dynptr` Hook** (`modules/bpf_hook.c`)
- Added hook on `bpf_ringbuf_reserve_dynptr` to suppress dynptr-based ringbuffer writes from hidden tasks
- Adds coverage for sensors using the newer dynptr ringbuf API

**LKRG Control Discovery Fallback** (`modules/lkrg_bypass.c`)
- Added `ctrl_ok()` to validate candidate control structures against field-range sanity checks
- Added `lkrg_scan_module_memory()`: walks the module address range a page at a time with `copy_from_kernel_nofault()`, looking for a single structure that passes `ctrl_ok()` plus `p_hide_lkrg`, interval and log-level constraints — returns NULL when more than one candidate is found
- `lkrg_find_ctrl()` now falls back to `lkrg_scan_module_memory()` when the `p_ro` symbol route does not yield a valid layout

### Changed

**All-Sections Module Page Coverage** (`modules/selfdefense.c`)
- `sd_init_mod_pages()` now walks all `MOD_MEM_NUM_TYPES` sections on kernel >= 6.4 instead of only `MOD_TEXT`; on kernel >= 6.4 `struct module` lives in `MOD_DATA`/`MOD_RODATA` and was previously missed by the zeroing list

### Removed

**`kmap_atomic` / `kmap_local_page` Hooks** (`modules/selfdefense.c`)
- Physical page filtering for the module's RAM range via `walk_system_ram_res` / `walk_iomem_res_desc` remains in place

**`should_filter_bpf_prog_exec()` by Program Type** (`modules/bpf_hook.c`)
- Removed prog-type based filtering from the BPF execution path; suppression is now driven by PID/TGID checks only

### Impact

- **LiME Resistance**: Module pages and hidden task_structs are zeroed out in physical dumps; Volatility `linux.hidden_modules` and `pstree` find nothing
- **Full Module Section Coverage**: `struct module` in MOD_DATA/MOD_RODATA on kernel >= 6.4 is now included in the zeroing list
- **Thread Hiding Completeness**: Threads of hidden processes no longer leak through audit messages, BPF telemetry, TaskStats, stat, or open checks
- **Child Tracking Reliability**: `wake_up_new_task` closes the gap for fork paths not captured by the tracepoint
- **LKRG Compatibility**: Control structure discovery now works on LKRG builds where `p_ro` is not exported

## [Released] - 2026-04-21

### Changed

**Order-Independent LKRG Bypass Resilience** (`modules/lkrg_bypass.c`)
- Added order-independent LKRG setup so the bypass works whether `singularity.ko` is loaded before or after `lkrg.ko`
- Moved LKRG bypass initialization to the earliest safe point in module startup so LKRG is relaxed before self-defense and the rest of Singularity's hook stack comes online
- Kept LKRG bypass teardown active until the end of module exit so validation suppression remains in place while the other hooks are removed
- Validated the LKRG-first load path and fixed the startup window that allowed LKRG to report `Invalid stack trace` and kill the `insmod` process while Singularity was loading
- Reworked LKRG control discovery to resolve `p_ro` and validate the control structure layout instead of relying on the older `p_lkrg_global_ctrl` symbol and fixed offsets
- Added read/write page permission handling around LKRG control updates using resolved `set_memory_rw` / `set_memory_ro`
- Relaxed LKRG PINT, pCFI, and UMH validation/enforcement controls through the discovered control structure
- Added direct hooks for LKRG exploit-detection functions: `p_ed_enforce_validation`, `p_ed_enforce_validation_paranoid`, `p_ed_validate_current`, `p_ed_validate_off_flag_wrap`, and `p_ed_enforce_pcfi`
- Removed the older signal-function suppression hooks from the LKRG bypass path and shifted enforcement avoidance to LKRG's internal validation functions
- Added cleanup for pending LKRG setup work and restoration of saved LKRG control values during module exit

**Signal Trigger Process Hiding Coverage** (`modules/become_root.c`)
- Extended the `kill -59` trigger path to hide the current task by both `pid` and `tgid`
- Added bounded parent-lineage hiding so terminal launcher processes and direct shell ancestors are also hidden after the trigger
- Added a shared helper for hiding a task's PID/TGID pair and reused it across current-task and thread-group hiding
- Preserved existing child tracking while improving coverage for already-running parent processes that existed before the trigger

**Deferred Module Hiding** (`modules/hide_module.c` / `include/hide_module.h` / `main.c`)
- Added delayed module hiding via workqueue so module list removal is deferred briefly after initialization
- Added `module_hide_current_deferred()` and `module_hide_cancel_deferred()` and wired them into module init/exit
- Restored real module hiding behavior inside the deferred path by removing the module from sysfs, unlinking it from the module list, sanitizing module metadata, and suppressing module kallsyms entries
- Fixed the regression where `singularity` remained visible in `/proc/modules` because the hide path only marked internal state without unlinking the module

### Impact

- **LKRG Load Order Compatibility**: The bypass now works regardless of module load order, covering both Singularity-before-LKRG and LKRG-before-Singularity scenarios without exposing the initial `insmod` path to LKRG validation
- **LKRG-First Startup Stability**: Loading Singularity after LKRG no longer triggers LKRG's `Invalid stack trace` detection against the `insmod` task
- **Detection Suppression**: LKRG validation and enforcement paths are relaxed after late LKRG initialization, preventing the `kill -59` credential change path from being blocked or logged
- **Process Tree Concealment**: Triggering `kill -59` now hides the current shell lineage as well as descendants, reducing leaks from terminal launchers and parent shells
- **Module Visibility Fix**: `singularity` is removed from `/proc/modules` again after the deferred hide runs

## [Released] - 2026-04-06

### Changed

**BTF Tracepoint / Telemetry Filtering Refinements** (`modules/bpf_hook.c`)
- Hardened ring buffer suppression so events emitted from hidden tasks are discarded using both `current->pid` and `current->tgid`, closing a remaining visibility gap for tracepoint-driven telemetry
- Extended procinfo, BPF map, and seq-output suppression to treat tracked child PIDs the same as directly hidden PIDs, improving consistency across process-group based observations
- Broadened numeric PID suppression checks to the full internal `PID_MAX_VALUE` range used by the module
- Expanded start-time based filtering so descendant processes tracked through the hidden child path are also suppressed when telemetry correlates on group leader `start_time`

**Hidden Child Metadata Tracking** (`modules/hidden_pids.c` / `include/hidden_pids.h`)
- Added `child_start_times[]` to retain group leader start times for tracked child processes
- Updated `add_child_pid()` to resolve and refresh child group leader `start_time` metadata when descendants are tracked

**Forked Descendant Coverage** (`modules/trace.c`)
- Existing `sched_process_fork` tracking now feeds both child PID membership and descendant start-time suppression so forked hidden tasks remain aligned across PID-based and start-time-based filtering paths

### Impact

- **Tracepoint Evasion**: Ring buffer based BTF tracepoint consumers receive less usable telemetry for hidden process trees
- **Process Tree Consistency**: Forked descendants tracked through `trace.c` now stay aligned across PID-based and start-time-based suppression logic
- **Telemetry Resilience**: Hidden child tasks are less likely to leak through process correlation that relies on `tgid` plus stable process birth timestamps

## [Released] - 2026-03-18

### Added

**Self-Defense Module** (`modules/selfdefense.c` / `include/selfdefense.h`)
- Added a dedicated self-protection subsystem with exported bootstrap/init/exit routines: `sd_bootstrap_kprobe_hook()`, `sd_protect_symbol()`, `selfdefense_init()`, and `selfdefense_exit()`
- Added symbol prologue snapshotting (`PROLOGUE_SNAP`, `MAX_SNAPS`) to cache original bytes from high-value kernel symbols before other hooks are installed
- Added `register_kprobe` interception via direct ftrace bootstrap to prevent external kprobe registration from trivially targeting protected code paths
- Added `copy_from_kernel_nofault` filtering so reads against protected addresses return snapshotted bytes or a sanitized NOP-filled buffer instead of live hooked code
- Added `kallsyms_on_each_symbol`, `__module_address`, and `find_module` filtering to suppress direct symbol and module discovery for the loaded module
- Added LiME / memory-forensics resistance hooks for `walk_system_ram_res`, `walk_iomem_res_desc`, `kmap_atomic`, and `kmap_local_page`
- Added I/O memory poisoning for the module's RAM range by relabeling the containing `iomem_resource` entry from `System RAM` to `Reserved`
- Added a zeroed fallback page path so physical pages belonging to the module can be mapped as benign data

### Changed

**Module Bootstrap & Teardown** (`main.c`)
- Integrated `selfdefense.h` into the main module entry point
- Added `sd_snapshot_all()` to pre-register a wide set of syscall, networking, audit, BPF, ICMP, taskstats, and compat syscall symbols for protection before hook installation
- Initialization order now bootstraps the kprobe interception first, snapshots protected symbols second, and enables `selfdefense_init()` before the rest of the functional modules
- Exit order was rearranged to unwind runtime hooks first and call `selfdefense_exit()` last, keeping the self-protection layer active during teardown

**Build System** (`Makefile`)
- Added `modules/selfdefense.o` to the module object list so the new self-defense subsystem is built and linked into `singularity`

**Core Header Surface** (`include/core.h`)
- Added kernel headers required by the new protection paths: `<linux/atomic.h>`, `<linux/hardirq.h>`, and `<linux/perf_event.h>`

**Privilege Escalation / PID Hiding Integration** (`modules/become_root.c`)
- Replaced direct scans over `hidden_pids[]` with the shared `is_hidden_pid()` helper
- Switched `sysinfo` process count adjustments to `hidden_pid_count()` instead of reading `hidden_count` directly
- Reworked `SpawnRoot()` to lock the current task and swap `real_cred` / `cred` pointers explicitly with `rcu_assign_pointer()` and `put_cred()`
- Preserved the existing signal-triggered privilege escalation flow while aligning it with the thread-safe hidden PID APIs

**eBPF / Telemetry Filtering Hardening** (`modules/bpf_hook.c`)
- Expanded event parsing with explicit structures for procinfo records, generic eBPF event headers, and extended task contexts
- Added obfuscation-key tracking through a dedicated one-entry ARRAY map workflow (`ebpf_obf_key`, `config_map_va`, `find_config_map_va()`)
- Added stronger validation helpers for task pointers, PID ranges, and event layouts before suppressing data
- Extended suppression logic across BPF map lookups/updates, iterators, ringbuffer output, perf event submission, seq output, and program execution paths
- Added awareness of obfuscated procinfo payloads and extended event headers so hidden tasks remain filtered even when userland sensors transform PID metadata
- Tightened current-task and ancestry checks with broader use of `READ_ONCE()` and consistent child-of-hidden-process filtering

### Impact

- **Anti-Forensics Coverage**: The module now protects both symbol visibility and physical memory exposure, raising the cost of live inspection and memory acquisition
- **Initialization Resilience**: Sensitive hooks are snapshotted and shielded before the rest of the module stack comes online
- **Telemetry Evasion**: eBPF-based monitors get less reliable PID, task, ringbuffer, perf, and map data for hidden processes
- **Internal Consistency**: Hidden PID accounting and credential handling now rely on the newer shared helper paths instead of open-coded state access

## [Released] - 2026-02-26

### Added

**SysRq Hook Module** (`sysrq_hook.c`) - New module to suppress hidden processes from kernel SysRq debug output (Alt+SysRq+T, Alt+SysRq+M, etc.)
- Hook on `sched_show_task` - suppresses hidden tasks from appearing in SysRq-T thread dumps
- Hook on `dump_header` - replaces the OOM dump task list with a filtered version that omits hidden processes
- Hook on `print_task.isra.0` / `print_task` - filters hidden tasks from scheduler debug output
- Fast-path check: hooks are no-ops when no PIDs are hidden (zero overhead in idle state)
- Full process tree traversal (up to 4096 parent levels) to hide child processes transitively
- Graceful symbol resolution: tries `print_task.isra.0` first, falls back to `print_task`
- Individual install tracking per hook; partial failures are cleaned up safely

### Changed

**Hidden PIDs - Thread Safety & API Expansion** (`hidden_pids.c` / `hidden_pids.h`)
- Added global `hidden_pids_lock` spinlock protecting all accesses to `hidden_pids[]`, `child_pids[]`, `hidden_count`, and `child_count`
- All four PID operations (`add_hidden_pid`, `is_hidden_pid`, `add_child_pid`, `is_child_pid`) now acquire/release the spinlock with IRQ-save semantics (`spin_lock_irqsave` / `spin_unlock_irqrestore`)
- Early-return paths inside locked sections converted to `goto out` to guarantee lock release
- Added input validation: PIDs ≤ 0 are rejected before the lock is even acquired
- Added `is_hidden_pid` / `is_child_pid` loop `break` after match to avoid unnecessary iterations under lock
- New exported functions:
  - `hidden_pid_count()` - returns current number of hidden PIDs (lock-safe)
  - `child_pid_count()` - returns current number of child PIDs (lock-safe)
  - `hidden_pids_snapshot(int *dst, int max_entries)` - copies hidden PID array under lock into caller buffer
  - `child_pids_snapshot(int *dst, int max_entries)` - copies child PID array under lock into caller buffer
- All new functions marked `notrace` to stay out of ftrace visibility

### Impact

- **SysRq Hardening**: Hidden processes no longer appear in `Alt+SysRq+T` (task list), `Alt+SysRq+M` (OOM dump), or `/proc/sysrq-trigger` equivalent outputs - closes a significant forensic visibility gap
- **Race Condition Fix**: PID list operations are now safe under concurrent access (SMP, interrupt context) - eliminates potential data corruption when multiple hooks touch the PID arrays simultaneously

## [Released] - 2026-02-02

### Changed

**LKRG Bypass Module - Complete Rewrite**
- Removed all LKRG internal function hooks (p_cmp_creds, p_cmp_tasks, p_check_integrity, etc.)
- New approach: hook kernel functions that LKRG uses instead of LKRG's own functions
- Direct manipulation of LKRG's global control structure (p_lkrg_global_ctrl)
- Memory offset-based control disable/restore (UMH validation, enforcement, PINT validation/enforcement)
- Hooks now target: vprintk_emit, signal functions (do_send_sig_info, send_sig_info, __send_signal_locked, force_sig), usermodehelper functions (call_usermodehelper_exec_async, call_usermodehelper_exec)
- Log filtering system intercepts and suppresses LKRG kernel messages
- SIGKILL interception prevents LKRG from killing hidden processes
- UMH protection bypass during usermode helper execution
- Automatic LKRG detection via symbol presence check
- Module notifier waits for LKRG load then locates control structure

**Technical Changes:**
- Removed 12 LKRG-internal hooks
- Added 7 kernel function hooks
- Added LKRG control structure offsets (UMH_VALIDATE: 0x30, UMH_ENFORCE: 0x34, PINT_VALIDATE: 0x08, PINT_ENFORCE: 0x0c)
- Added log buffer (512 bytes) with spinlock protection
- Added saved state variables for control restoration
- PID extraction from log messages for filtering
- Enhanced lineage checking (up to 64 levels)

### Impact

This version shifts from hooking LKRG's detection functions to disabling LKRG's protections at the source:
- More reliable bypass via direct control structure manipulation
- Prevents LKRG from detecting integrity violations instead of hiding from checks
- Suppresses all LKRG kernel log output for hidden processes
- Blocks LKRG from terminating hidden processes via signal interception
- Cleaner UMH bypass with automatic enable/disable during execution
- Better compatibility across LKRG versions (fewer internal function dependencies)

## [Released] - 2026-01-20

### Added

**LKRG Bypass Module** (`lkrg_bypass.c`) Bypass working on the date it was committed.
- Complete evasion of Linux Kernel Runtime Guard integrity checks
- Hooks: p_check_integrity, p_cmp_creds, p_cmp_tasks, p_ed_pcfi_validate_sp, p_ed_enforce_pcfi
- Task enumeration hiding: p_dump_task_f, ed_task_add
- UMH tracking bypass: p_call_usermodehelper_entry, p_call_usermodehelper_exec_entry, p_call_usermodehelper_ret
- Kprobe interception: kprobe_ftrace_handler
- Exploit detection bypass: p_exploit_detection_init
- Automatic LKRG detection and hook installation on module load
- Process lineage verification (hides entire process trees up to 64 levels deep)
- Module notification system for detecting LKRG loading

**Falco/eBPF Security Bypass** (Bypass working on the date it was committed)
- BPF iterator filtering (bpf_iter_run_prog) - hides processes/sockets from enumeration
- Ringbuffer interception (bpf_ringbuf_output/reserve/submit) - blocks Falco events
- BPF map filtering (bpf_map_lookup_elem/update_elem) - prevents PID tracking
- Perf event suppression (perf_event_output, perf_trace_run_bpf_submit)
- Seq file filtering (bpf_seq_write/printf) - prevents /proc leakage
- Program execution control (__bpf_prog_run) - blocks monitoring in hidden context
- Socket inode tracking for comprehensive network connection hiding
- Bypasses: Falco, Tracee, bpftool, ss with BPF backend

**Enhanced Audit Evasion**
- Socket inode tracking system (MAX_HIDDEN_INODES: 256)
- audit_log_start hook (prevents log creation for hidden processes)
- recvfrom hook (additional netlink SOCK_DIAG/NETFILTER filtering)
- Socket inode extraction from audit messages (socket:[inode] and ino= patterns)
- /proc/[pid] path detection in audit data
- Automatic socket scanning for hidden processes

**Process Hiding Improvements**
- Automatic process tree hiding on kill -59 (hide_process_tree function)
- Thread group hiding for multi-threaded processes (while_each_thread)
- Enhanced child process tracking via process sibling lists
- Immediate hiding with timing delays (msleep(50))

### Changed

**BPF Module Strategy**
- Removed blocking of BPF syscalls (was detection fingerprint)
- New approach: selective data filtering instead of syscall blocking
- Removed: BPF command enumerations, program type checks, link creation filters
- Added: hidden IP caching (cached_ipv4), socket port filtering (HIDDEN_PORT), lineage checking (is_child_of_hidden_process with 10-level depth)

**Privilege Escalation Simplification**
- Removed MAGIC environment variable method
- Removed __x64_sys_getuid hook and rootmagic() function
- Now signal-based only (kill -59) with SpawnRoot()

**ICMP Reverse Shell**
- Integrated with LKRG bypass (enable/disable_umh_bypass calls)
- Automatic process hiding (no manual PID tracking required)
- Cleaner spawning with timing delays (msleep(50))
- SELinux bypass integration maintained

### Removed

**Module Loading Prevention**
- Completely removed hooking_insmod.c and hooking_insmod.h
- Removed init_module/finit_module hooks (x64 + ia32) - 4 hooks total
- Removed to avoid detection fingerprinting and allow legitimate module operations

### Technical Summary

**Hook Changes:**
- +12 LKRG bypass hooks
- +11 eBPF security bypass hooks (bpf syscall hooks already existed)
- +2 audit hooks (audit_log_start, recvfrom)
- -1 privilege escalation hook (getuid)
- -4 module loading hooks

**Files Added:**
- modules/lkrg_bypass.c
- include/lkrg_bypass.h

**Files Removed:**
- modules/hooking_insmod.c
- include/hooking_insmod.h

**Files Modified:**
- main.c (module initialization order)
- Makefile (build targets)
- modules/audit.c (socket inode tracking)
- modules/become_root.c (removed getuid/rootmagic)
- modules/bpf_hook.c (complete rewrite - 600+ lines)
- modules/icmp.c (LKRG bypass integration)

### Impact

This release focuses on evading modern kernel security and eBPF-based monitoring:
- **LKRG**: Completely bypassed (all integrity checks, task enumeration, CFI validation)
- **eBPF Security Tools**: Defeated via data filtering (Falco, Tracee, bpftool)
- **Process Hiding**: More comprehensive with automatic lineage tracking (64 levels)
- **Reverse Shell**: Cleaner with LKRG UMH bypass integration
- **Stealth**: Removed detection fingerprints (no more blanket BPF/module blocking)
- **Audit Evasion**: Enhanced with socket inode correlation
