# Fitur net_core_helper — status verifikasi

Legenda bukti: **B** = sel battery (`test/matrix/battery.sh`), **P** = `test/matrix/6.8/feature-proofs-*.log`, **C** = `feature-coverage-*.log`, **H** = probe manual (dicatat di `HISTORY.md`).

Run terakhir: commit **62bd8e9** — final gates hijau: ci **52666531529**, LKRG **52666531556** (8/8), full-suite **52671788226** (8/8), agentic-loop **52666631725**. Full-suite sebelumnya **52648987811** @6a814af: battery 3.10 171/0 + 166/0, 4.4 172/0 + 167/0, sel lain 183/0 + 189/0; regression 6/6; E2E 10-11/0; C2 negative ALL_PASS; update UPDATE_E2E_PASS; LKRG **52648987849** 8/8. Rincian di `test/matrix/RESULTS.md` dan `TODO.md`.

## 1. Proven — fitur bekerja, ada bukti armed-VM

| Fitur | Modul | Bukti | Catatan |
|---|---|---|---|
| Modul tidak muncul di `/proc/modules` / `lsmod` | hide_module.c | B C3 | digerbang kontrol probe-hidden + control-visible |
| Modul tidak muncul di `/sys/module` | hide_module.c | B C4 | |
| Simbol modul tidak ada di `/proc/kallsyms` (read **dan** pread) | clear_taint_dmesg.c | B C5 | dua jalur baca diuji terpisah |
| Banner/nama modul tidak ada di dmesg | clear_taint_dmesg.c | B `no module banners in dmesg` | sel C5b mengassert shape kernel (`no /proc/kcore`) saat CONFIG_PROC_KCORE=n, bukan skip |
| File/dir berpola tersembunyi dari readdir & getdents(78) | hiding_directory.c | B C6, C6b | kontrol plain tetap terlihat |
| Path tersembunyi → ENOENT di `stat` | hiding_stat.c | B C7 | kontrol tetap OK |
| 26 syscall path-oracle ditolak (`link/statfs/chmod/xattr/rmdir/chroot/inotify_add_watch/fanotify_mark/symlink/mount/open_tree/move_mount/name_to_handle_at/...`) | open.c + hiding_stat.c | B C6c | errno persis; probe ia32 ikut |
| Taint dikembalikan 12288 → 0 setelah insmod | reset_tainted.c | P r40 + B C11 | diukur pada boot yang sama |
| `pread64` `/proc/sys/kernel/tainted` juga menyajikan 0 | clear_taint_dmesg.c | **fix r45** | bug nyata: dulu pread bocor nilai asli |
| Taint tetap 0 setelah fase akhir | reset_tainted.c | B C18 | |
| tracefs tetap plausibel (bukan read-only palsu) | clear_taint_dmesg.c | B C12, C14 | tracer write dicegat, AFF plausible, tracing_on roundtrip |
| `dynamic_debug/control` + `enabled_functions` + `set_ftrace_filter` tidak membocorkan modul/hook | clear_taint_dmesg.c | B C31c | filter path-aware di ftrace dan kprobe tier; dynamic_debug punya callsite pr_debug modul (non-vacuous) |
| ia32 `openat2` read-only parity | open.c | B C21-ia32 | sysprobe openat2_32 int 0x80; `/proc/vmallocinfo` ENOENT, `/proc/version` terbuka |
| `io_uring_setup` → ENOSYS saat armed | open.c | B C16 | kontrol dengan token: tersedia |
| Unlock token membuka artefak; relock menutup lagi | hiding_stat.c + scripts/unlock.py | B C17 | 3 leg: probe hidden, artefak visible, relock |
| Port C2 tak terlihat di `ss -ltn` dan `/proc/net/tcp` | hiding_tcp.c | B C13 | kontrol 9999 terlihat di kedua view |
| Bind baru ke port C2 ditolak saat armed | hiding_tcp.c | B C13 | EACCES |
| Shell root via ICMP trigger + relay ChaCha20 | icmp.c + icmp_chacha.c | B C8 + P r40 | `SHELL_ROOT_OK`; secret salah = tak ada relay |
| `open_by_handle_at` inode tersembunyi ditolak | open.c | B C23 + P r43 | handle diambil sebelum arm |
| Symlink target `/proc/kcore`/`/proc/vmallocinfo`/`/proc/vmcore` → `readlink` ENOENT | hiding_readlink.c | B C48 | control symlink tetap resolve; ftrace + kretprobe <4.17 |
| `/proc/loadavg` + `/proc/sys/kernel/ns_last_pid` menyembunyikan task hidden | clear_taint_dmesg.c | B C49 | red: child visible dihitung; blue: 4 child hidden tidak menambah total/last_pid |
| Hash initrd substitution juga pada fd>2 (bukan hanya stdout/pipes) | boot_camouflage.c + hooks_write.c | B C50 | red: digest palsu di fd3; blue: baseline digest; comm sha256sum/aide/tripwire/md5sum |
| Audit: record dari proses tersembunyi dibuang, proses normal tetap tercatat | audit.c | B C24 + H r45 | kontrak = lineage proses, **bukan** path |
| Audit raw `NETLINK_AUDIT`: payload `finit_module` dibuang, payload kontrol terkirim | audit.c | B C24 | receiver NETLINK_AUDIT mentah; 4.1-4.16 suppression disabled by design |
| `tpacket_rcv`: paket port/IP tersembunyi dibuang dari AF_PACKET, kontrol tetap diterima | hiding_tcp.c | B C32 | red/blue raw AF_PACKET loopback |
| Anak dari direktori tersembunyi ikut ENOENT (komponen path), kontrol terlihat | hiding_stat.c + open.c | B C44 | component-wise matching di ftrace dan kprobe |
| `getcwd` di cwd tersembunyi (setelah re-lock) → ENOENT | hiding_chdir.c | B C44 | unlock window untuk masuk, relock untuk uji |
| BPF map key hidden PID: x64 + u64 + ia32 di-filter, control key round-trip | bpf_hook.c | B C29 | raw `bpf()` dan `sysprobe bpf32` |
| Hidden socket >256 inode & >512 child PID dipindai penuh | audit.c + hidden_pids.c + hiding_tcp.c | B C28, C51 | hash 8192 slot + chunked child scan + scan generation/throttle |
| Selfdefense: modul lain tetap resolve, milik kita tidak | selfdefense.c | B C22 + P r42 | via observer module |
| Latch-tree (`mod_tree`) tidak memuat entri kita | mod_tree_hide.c | B C22 + P r42 | observer scan window modul |
| BTF: id kita hilang dari idr walk & `/sys/kernel/btf/<mod>` | bpf_hook.c + hide_module.c | B C25 + P r43 | A/B bpftool, 50 entri sama armed vs unarmed |
| SysRq-T: row task tersembunyi absen | sysrq_hook.c | B C26 + P r43 | ftrace hook pada >=4.17; kprobe tier memakai hook `show_state_filter` + filtered walk (sched_show_task kprobe sendiri men-truncate loop di 3.10); dmesg kmsg filter tidak lagi berhenti di baris sensitif |
| initrd: stat size/ino/ctime(ns)/dev dipalsukan ke baseline | hiding_stat.c + boot_camouflage.c | B C15 (armed r45) | setelah payload di-inject |
| sha256 initrd = digest baseline (FIM lihat hash lama) | hiding_stat.c | B C15 | |
| ia32 stat64/fstat64 ikut dipalsukan | hiding_stat.c | B C15 | |
| ia32 write hash substitution (sha256sum 32-bit via int 0x80) | boot_camouflage.c + hooks_write.c | B C20-ia32 (P r34) | digest salah → baseline; comm sha256sum + token initrd |
| ia32 `fanotify_mark` deny (dfd=edi, pathname=ebp — SPLIT_ARG64) | open.c | B C6c-ia32 (P r35) | ENOENT path tersembunyi (armed, selalu — battery meng-arming lewat C2); EFAULT/EBADF = mapping salah; sysprobe fanotify32 |
| `renameat`/`openat2` write-gate/`faccessat2` errno konsisten | open.c | B C15 (C21) | 2 / 2 / 2 |
| Hidden PID tak muncul di enumerasi proses | hidden_pids.c | P r40 + C | ps 0 row sementara `/proc` tetap 134–135 pid nyata |
| Beacon kthread hidden + nama tak ada di kallsyms | beacon.c | P r38 | call-home terbukti: `id` → `uid=0` |
| inotify IN_CREATE nama hidden = tak ada event | hiding_notify.c | C r35 | kontrol 32 byte |
| `chdir` ke dir hidden ditolak | hiding_chdir.c | C r35 | kontrol dir plain sukses |
| `readlink` ke target hidden kosong/ditolak | hiding_readlink.c | C r35 | kontrol link plain mengembalikan teks |
| `/proc/kcore` & `/proc/vmallocinfo` ditolak di semua jalur buka | open.c + clear_taint_dmesg.c | P r14, H r22 | 18 call-site open family; disapu 12 syscall |
| Zero-copy read tidak bocor (splice/sendfile/copy_file_range/tee) | open.c | P r33 | fd kcore diambil sebelum arm |
| `truncate` ke file tersembunyi → ENOENT | hooks_write.c | H r22 | disapu manual lewat symlink kcore |
| `setxattr`/`removexattr`/`utime`/`chmod` file tersembunyi ditolak | open.c + hooks_write.c | B C6c | errno persis |
| LKRG coexistence: `kint_validate` 3 → 0, tanpa alert; `/proc/sys/lkrg/*` read/pread/readv/preadv/preadv2 EOF benar | lkrg_bypass.c + clear_taint_dmesg.c | P r36, r40 + CI `lkrg-hosted` 8-cell matrix 52648987849 @6a814af (3.10–6.12) | LKRG 1.0.1 di-build di guest; `test/lkrg_bypass_test.sh` red-vs-blue per sel, termasuk after leg; fix `f_pos`/short-read EOF + vector/ia32 iovec; run sebelumnya 52494587363 @412a78e hijau |
| Persistence: modul dimuat dari initrd tanpa unit/systemd/cmdline | persist/install.sh | P r37 | kcore denied setelah reboot |
| Chainload stage-1 seed -> shmem -> stage-2 (>=4.17): module_load suppressed, no module syscall, seed ikut di-hide, init sinkron + retry 3x (gagal = insmod gagal), seed dmesg/kmsg + uevent bersih | seed/chain_seed.c + modules/hide_module.c + modules/selfdefense.c + modules/hidden_patterns.c | test/seed_chainload_test.sh | hosted 5.4-6.12: seed 53309685555, full-suite 53310319463 @ed8f6b0 (6/6); <4.17 direct blob (n/a) |
| Batch 2026-12-29/30: `perf_event_open` PID oracle 4.17-5.15 (C42), BPF batch/next-key/delete map keys (C29), old-signature fsnotify 3.10/4.4/5.4 (C43), UDP/UDPLITE/RAW sockstat inuse parity termasuk seed socket pre-arm (C51), kprobe `pwrite64`/`current_tracer`/`numa_maps` (C13d), cross-page write-sink 32 KiB (C22) | pid_probes.c, bpf_hook.c, hiding_notify.c, hiding_tcp.c, clear_taint_dmesg.c, hooks_write.c, hiding_maps.c, selfdefense.c | B C42/C29/C43/C51/C13d/C22 + full-suite 52648987811 @6a814af (8/8) | 3.10 seed memakai `sk_for_each_rcu` untuk `hlist_head` kABI; 4.7+ `hlist_head` juga `sk_for_each_rcu`; 4.0-4.6/upstream 3.x `sk_nulls_for_each_rcu`; C51 strict UDP/UDP6 rows == sockstat inuse di semua sel dan fase |
| Boot camouflage: `/var/lib/.cache_hash` dibaca & jadi baseline stat | boot_camouflage.c | B C15 | lewat `bc_stat_hit()` |

| `write()`/`writev()`/`pwrite64` ke fd file tersembunyi | hooks_write.c | **P r46** | fd yang dibuka di unlock window tetap bisa ditulisi (desain); open/truncate baru → ENOENT |
| `taskstats` ghost-PID denial | task.c | **P r46** | child `.cache_*` yang menulis file ber-audit-watch → `/proc` absen + taskstats `ESRCH`; kontrol errno 0 |
| Tracepoint `sched_fork` → `is_child_pid()` | trace.c | **P r46** | A/B: anak parent normal tercatat audit (+1), anak parent hidden tidak (+0) |
| `fanotify_mark` pada path tersembunyi | open.c | **P r46** | `rc=-1 errno=2` (ENOENT), fd dari `fanotify_init` valid |
| Loader portability (r52 fix) | Makefile (`_LOADER_STATIC`) | **P r52** | Loader (embedded, exec'd from memfd on trigger) was dynamic unless the BUILD host kernel <6; building on glibc 2.36 for a glibc 2.31 target -> GLIBC_2.34 miss -> C8 shell dead. Loader is now ALWAYS `-static`. Full battery: 6.8 41/0, 6.12 39/0, 5.4 38/0, C8 green on all three |
| Multi-kernel armed (r51 fix) | ftrace_helper.c, clear_taint_dmesg.c | **B 8-cell + P r51** | 8 sel 3.10–6.12 fully armed (kcore ENOENT, modules 0, sysfs absent, taint 0, inode delta 0, 0 oops); 3.10/4.4 memakai kprobe backend. 5.4 fixed by strict->optional install, ia32 name alias rewrite, per-address duplicate-site registry (128->1024); r51 text retained for history |
| Inode accounting vs `df -i` / `statvfs` (r48 fix) | modules/hidden_inodes.c, open.c | **P r48** | Counter hidden inode per-superblock (xarray key `s_dev`, `xa_mk_value`); `user_statfs`/`fd_statfs` hook menaikkan `f_ffree` setara jumlah hidden inode di sb itu. Tanpa modul: create 6 nama hidden pada ext4 `/root` → delta `f_files-f_ffree` +6. Armed: create 6 → delta **0**, unlink 6 → delta **0**, `f_files` tak berubah. `/proc` dan tmpfs (sb lain) tak tersentuh; `/dev/shm` create tetap delta 0. xarray awal sempat `WARN xarray.c:1543` (integer mentah dianggap internal entry) — diperbaiki dengan `xa_mk_value` |
| Tracepoint `inet_sock_set_state` → `sk_mark` (r47 fix) | modules/trace.c | **P r47** | Signature di 6.8 `TP_PROTO(const struct sock *sk, oldstate, newstate)` hanya 3 argumen; handler lama 10-arg membuat `family` terbaca dari register sampah → handler selalu bail. Setelah fix (baca `inet_daddr`/`inet_dport` langsung dari `struct sock`): SO_MARK = `0xDEADB00F` pada socket terhubung, `ss -ltn` menyembunyikan port 8443 |
| `unix_diag` / `/proc/net/unix` (r47 fix) | hiding_tcp.c | **P r47** | `unix_seq_show` memang ftrace-able (di-block karena modul sendiri filternya di `available_filter_functions`) dan `/proc/net/unix` menyembunyikan socket pattern-name. `ss -x` dulu gagal karena slot inode kosong; ditambah `unix_diag_name_hidden()` yang cocokkan attr `UNIX_DIAG_NAME` di jalur `filter_sock_diag_messages` dan `nch_filter_diag_skb`: 3 listener (kontrol + 2 pola) → control terlihat, 2 pattern-hidden; `ss -xl` dan `ss -xal` sama |
| `mem_hide` (observable proxy) | mem_hide.c | **P r46** | `/proc/kcore` ENOENT saat armed; arm `module_address_lookup` tetap tak terbedakan (proxy saja) |
…
| Boot camouflage vs FIM (sha256) | boot_camouflage.c | **P r46** | raw sha `31c72cb3…`, dibaca `99af8d9e…` = baseline `.cache_hash` |
| Persistence jalur initrd `local-bottom` | persist/install.sh | **P r46** | payload terbukti di dalam initrd: `.cache_sysdata` 583788 B, `.cache_helper` 676192 B, hook 382 B, ORDER, `.cache_hash` |
| Beacon call-home (interval pendek) | beacon.c | **P r46** | build interval 30 s + jitter 5 s, insmod tanpa trigger → sesi diterima t≈6 s |
| Reboot survival penuh | modul + persist | **P r46** | setelah reboot: kcore ENOENT, modules 0, sysfs absen, kallsyms 0, taint read/pread 0, probe INVISIBLE, beacon 0 row |

## 2. Teruji, tapi environment lab tidak mendukung penuh (bukan bug)

| Fitur | Modul | Status | Alasan konkret |
|---|---|---|---|
| SysRq-M / SysRq-W per-task section | sysrq_hook.c | tidak berlaku | kernel ini tak punya section per-task di M/W; hanya SysRq-T punya, dan itu terbukti |

## 3. Belum teruji langsung / residual — alasan konkret, bukan klaim

| Fitur | Modul | Kenapa belum |
|---|---|---|
| Timing/side-channel | lihat `research/surface_map.json` (`timing.side_channel`) | Structural limit: hook work adds latency only on hidden names; no deterministic absence proof |
| Lab-limited/structural residuals: SELinux/BLS cells, `/proc/vmcore` kdump, bind-mount alias, live initrd direct read, raw physical RAM, offline forensics, BPF ringbuf/perf loader | lihat `research/surface_map.json` (`lab_limited`/`structural`) | Each has a concrete reason and is mapped; not a closure claim |

## Ringkasan angka

| Kategori | Jumlah |
|---|---|
| Fitur proven dengan bukti armed-VM | tabel §1 (multi-assertion per fitur) |
| Teruji tapi terhalang environment lab | 1 |
| Belum teruji langsung / residual | lihat tabel §3 dan `TODO.md` "Residual leaks accepted" / "Audit gaps still open" |
| Sel battery | C1–C51 + C52 regression (multi-assertion per sel) |
| Run armed | full-suite 52648987811 8/8 + LKRG 52648987849 8/8 (6a814af): semua sel 3.10–6.12 hijau; sebelumnya 52108430618 (7 sel) + 52115736552 dan LKRG 52104942859 (6fbe547) |
