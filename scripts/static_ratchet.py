#!/usr/bin/env python3
"""Static regression ratchet for audit/critic findings.

Runs in the fast CI gate (`make audit` and ci/hosted-build.sh) before the
kernel build. Each check pins a concrete bug class or test-coverage contract
so a later refactor cannot silently reintroduce an old defect or delete the
tests that guard it. Failures are hard errors: this is a ratchet, not a
report.
"""
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parent.parent
FAILURES = []
SEEN = []

# Keep this manifest in sync with check() calls below. If a check is deleted
# (or a new one is added without updating the manifest) the ratchet fails.
REQUIRED_CHECKS = (
    "shell syntax",
    "python syntax",
    "required files present",
    "Makefile build graph complete",
    "version gates use KERNEL_VERSION",
    "core.h 6.2 ftrace_regs gate",
    "core.h 6.4 mod_mem gate",
    "ftrace_helper 6.2 gate",
    "hide_module typetab 5.3 gate",
    "selfdefense core_layout page walk",
    "mod_tree config guard",
    "mod_tree latch protocol",
    "hiding_directory cached unlock",
    "dirent reclen validated before d_name copy",
    "fdinfo pid_task RCU lifetime",
    "vector helper present",
    "vector hook coverage",
    "dbus iov bounds + nofault",
    "chdir and fchdir hooks present",
    "fsnotify hook present and cached",
    "pid kill oracle + descendant gate",
    "audit pid= boundary",
    "create accounting hidden-only",
    "tainted_mask width",
    "hidden_live_count dedup",
    "hosted-build syntax loops + make audit",
    "hosted-cell uses resilient apt refresh",
    "ci workflow gate cannot be disabled",
    "workflow path filters + push suite default",
    "cells cover supported kernels",
    "guest-run regression does not skip",
    "run-cell battery runs regression",
    "battery harness integrity",
    "battery required cases present",
    "battery C43/C44 version guards",
    "battery expanded coverage anchors",
    "battery C7 unique fixture",
    "battery C19 BLS initrd rescan",
    "uninstall BLS initrd residue scan",
    "trigger config parser",
    "bpf seq filter scans bounded full buffer",
    "obfuscator rewrites MODULE_NAME",
    "module test anchor coverage",
    "lkrg CI suite wired",
    "surface map coverage",
    "ship gate enforced",
    "lkrg PR trigger",
    "FEATURES residual consistency",
)


def text(rel):
    return (ROOT / rel).read_text(encoding="utf-8", errors="replace")


def check(name, ok, detail="", record=True):
    if record:
        SEEN.append(name)
    if ok:
        print(f"[ratchet] PASS {name}")
    else:
        print(f"[ratchet] FAIL {name}: {detail}", file=sys.stderr)
        FAILURES.append(name)


def project_files(suffix):
    """Every tracked/untracked project source with this suffix, excluding
    vendored kernel header trees and build/bytecode dirs. Falls back to a
    repo walk when git is unavailable."""
    try:
        raw = subprocess.check_output(
            ["git", "-C", str(ROOT), "ls-files", "-z", "-co", "--exclude-standard"],
            stderr=subprocess.DEVNULL,
        )
        paths = [ROOT / p for p in raw.decode("utf-8", "replace").split("\0") if p]
    except (OSError, subprocess.CalledProcessError):
        paths = list(ROOT.rglob("*" + suffix))
    out = set()
    for p in paths:
        if not p.is_file() or p.suffix != suffix:
            continue
        rel = p.relative_to(ROOT)
        if rel.parts[:2] == ("server", "cs_work"):
            continue
        if any(part in {".git", "dist", "__pycache__", "node_modules"} for part in rel.parts):
            continue
        out.add(p)
    return sorted(out)


def collect_shell_files():
    return project_files(".sh")


def collect_python_files():
    return project_files(".py")


def makefile_objs(mk):
    lines = mk.splitlines()
    start = None
    for i, line in enumerate(lines):
        if "$(MODULE_NAME)-objs" in line and ":=" in line:
            start = i
            break
    if start is None:
        return None
    chunks = []
    i = start
    while i < len(lines):
        line = lines[i].rstrip()
        if line.endswith("\\"):
            chunks.append(line[:-1])
            i += 1
            continue
        chunks.append(line)
        break
    joined = " ".join(chunks)
    if ":=" not in joined:
        return None
    return joined.split(":=", 1)[1].split()


def main():
    # 1. Syntax check every project shell and Python file. CI also runs its
    #    own loop; doing it inside make audit prevents bypassing the gate.
    shell_fail = []
    for p in collect_shell_files():
        r = subprocess.run(["bash", "-n", str(p)], capture_output=True,
                           text=True)
        if r.returncode != 0:
            shell_fail.append(f"{p.relative_to(ROOT)}: {r.stderr.strip()[:160]}")
    check("shell syntax", not shell_fail, "; ".join(shell_fail[:5]))

    py_fail = []
    for p in collect_python_files():
        try:
            compile(p.read_text(encoding="utf-8", errors="replace"), str(p), "exec")
        except SyntaxError as e:
            py_fail.append(f"{p.relative_to(ROOT)}:{e.lineno}: {e.msg}")
    # Shell heredocs hide Python from py_compile; compile both quoted and
    # unquoted PY* heredocs too so a syntax error inside a battery probe
    # fails fast CI (bash -n does not parse the embedded Python).
    heredoc_patterns = (
        re.compile(r"<<-?\s*['\"]([A-Za-z0-9_]+)['\"][^\n]*\n(.*?)\n\1(?:\n|$)", re.S),
        re.compile(r"<<-?\s*([A-Za-z0-9_]+)[^\n]*\n(.*?)\n\1(?:\n|$)", re.S),
    )
    for p in collect_shell_files():
        src = p.read_text(encoding="utf-8", errors="replace")
        for heredoc_re in heredoc_patterns:
            for m in heredoc_re.finditer(src):
                if not m.group(1).startswith("PY"):
                    continue
                lineno = src[:m.start()].count("\n") + 1
                try:
                    compile(m.group(2), f"{p.relative_to(ROOT)}:{lineno}", "exec")
                except SyntaxError as e:
                    py_fail.append(f"{p.relative_to(ROOT)}:{lineno}: {e.msg}")
    check("python syntax", not py_fail, "; ".join(py_fail[:5]))

    # 2. Required files: tests, runners, audits and build glue must exist and
    #    be non-empty, so an AI cannot silently delete the tests or CI entrypoint.
    required_files = [
        ".github/workflows/ci.yml",
        ".github/workflows/matrix-armed-hosted.yml",
        ".github/workflows/lkrg-hosted.yml",
        "Makefile", "main.c", "include/core.h",
        "ftrace/ftrace_helper.h", "ftrace/ftrace_helper.c",
        "ftrace/kprobe_helper.h", "ftrace/kprobe_helper.c",
        "modules/hiding_directory.c", "modules/hiding_tcp.c",
        "modules/clear_taint_dmesg.c", "modules/pid_probes.c",
        "modules/hiding_chdir.c", "modules/hiding_notify.c", "modules/open.c",
        "ci/hosted-build.sh", "ci/guest-run.sh", "ci/run-cell.sh",
        "ci/run-hosted-cell.sh", "ci/prepare-cell.sh", "ci/prepare-config.sh",
        "ci/apt-update.sh",
        "ci/cells-hosted.txt",
        "test/matrix/battery.sh", "test/sysprobe.c",
        "test/polymorphism_test.sh", "test/e2e_test.sh",
        "test/update_e2e.sh", "test/c2_negative_vm.sh",
        "test/lkrg_bypass_test.sh",
        "test/matrix/6.8/Makefile",
        "test/matrix/6.8/observer.c",
        "test/regression/f4_mmap_writepipe_bypass_regression.sh",
        "test/regression/c52_path_variants_regression.sh",
        "test/regression/loop5_f2_statfs_ffree_counter_regression.sh",
        "test/regression/loop9_f2_locks_show_container_regression.sh",
        "test/regression/antiforensic_logs_regression.sh",
        "scripts/static_ratchet.py", "scripts/syscall_surface.py",
        "scripts/surface_map.py", "scripts/ship_gate.py",
        "research/surface_map.json", "research/attack_surface.md",
        "docs/SHIP_GATE.json",
        "scripts/unlock.py", "scripts/trigger.py",
        "obfuscator/name_randomizer.py", "obfuscator/ko_fragmenter.py",
        "persist/install.sh", "persist/uninstall.sh", "persist/strip_initrd.sh",
        "persist/initrd_inject.py", "persist/cpio_edit.py",
        "docs/ENHANCEMENT_PROCEDURE.md",
    ]
    missing_files = [rel for rel in required_files
                     if not (ROOT / rel).is_file() or (ROOT / rel).stat().st_size == 0]
    check("required files present", not missing_files, ", ".join(missing_files[:8]))

    # 3. Kbuild object list must cover every modules/*.c and reference only
    #    existing sources with no duplicate objects.
    makefile = text("Makefile")
    tokens = makefile_objs(makefile) or []
    literal_objs = [t for t in tokens if not t.startswith("$(")]
    expected_objs = {"main.o"} | {
        f"modules/{p.stem}.o" for p in (ROOT / "modules").glob("*.c")
    }
    missing_objs = sorted(expected_objs - set(literal_objs))
    extra_objs = sorted(set(literal_objs) - expected_objs)
    bad_objs = [o for o in literal_objs if not (ROOT / (o[:-2] + ".c")).is_file()]
    check(
        "Makefile build graph complete",
        tokens
        and not missing_objs and not extra_objs and not bad_objs
        and len(literal_objs) == len(set(literal_objs))
        and tokens.count("$(NCH_HOOK_OBJ)") == 1
        and "ftrace/ftrace_helper.o" in makefile
        and "ftrace/kprobe_helper.o" in makefile
        and (ROOT / "ftrace/ftrace_helper.o").with_suffix(".c").is_file()
        and (ROOT / "ftrace/kprobe_helper.o").with_suffix(".c").is_file(),
        f"missing={missing_objs[:4]} extra={extra_objs[:4]} bad={bad_objs[:4]}",
    )

    # 4. Version gates must use KERNEL_VERSION(), never raw 5+ digit literals.
    raw_gate = re.compile(r"LINUX_VERSION_CODE\s*(?:>=|<=|==|!=|>|<)\s*[0-9]{5,}")
    hits = []
    for ext in ("*.c", "*.h"):
        for p in ROOT.rglob(ext):
            rel = p.relative_to(ROOT)
            if rel.parts and rel.parts[0] in {".git", "dist", "obfuscator"}:
                continue
            for lineno, line in enumerate(
                p.read_text(encoding="utf-8", errors="replace").splitlines(), 1
            ):
                if raw_gate.search(line):
                    hits.append(f"{rel}:{lineno}")
    check("version gates use KERNEL_VERSION", not hits, ", ".join(hits[:8]))

    core = text("include/core.h")
    check("core.h 6.2 ftrace_regs gate", "KERNEL_VERSION(6,2,0)" in core)
    check("core.h 6.4 mod_mem gate", "KERNEL_VERSION(6,4,0)" in core)
    check("ftrace_helper 6.2 gate", "KERNEL_VERSION(6,2,0)" in text("ftrace/ftrace_helper.h"))
    check("hide_module typetab 5.3 gate", "KERNEL_VERSION(5,3,0)" in text("modules/hide_module.c"))

    # 5. selfdefense must populate physical pages for core_layout backports too.
    sd = text("modules/selfdefense.c")
    check(
        "selfdefense core_layout page walk",
        "THIS_MODULE->core_layout.size;\n    for (offset = 0; offset < size && sd_mod_phys_count"
        in sd,
    )

    # 6. mod_tree erase must be compiled only with CONFIG_MODULES_TREE_LOOKUP and
    #    must bump the latch seqcount once per tree before the guarded erase.
    mt = text("modules/mod_tree_hide.c")
    check(
        "mod_tree config guard",
        "!defined(CONFIG_MODULES_TREE_LOOKUP) || LINUX_VERSION_CODE < KERNEL_VERSION(4,4,0)"
        in mt,
    )
    check(
        "mod_tree latch protocol",
        mt.count("raw_write_seqcount_latch(&mod_tree_ptr->seq)") >= 4
        and "raw_write_seqcount_latch(&mod_data_tree_ptr->seq)" in mt
        and mt.count("raw_write_seqcount_latch(&mod_tree_ptr->seq);\n            if (n->__rb_parent_color")
        >= 2
        and "raw_write_seqcount_latch(&mod_data_tree_ptr->seq);\n                if (n->__rb_parent_color"
        in mt,
    )

    # 7. Directory hiding must use the atomic-safe cached unlock state and validate
    #    each dirent's reclen before copying d_name.
    hd = text("modules/hiding_directory.c")
    check("hiding_directory cached unlock", "nch_unlock_query() nch_unlock_cached_state()" in hd
          and "# define nch_unlock_query() nch_unlock_active()" not in hd)
    start = hd.find("static notrace long filter_dirents")
    end = hd.find("if (clear_user(user_dir", start)
    body = hd[start:end] if start >= 0 and end > start else ""
    check(
        "dirent reclen validated before d_name copy",
        body.find("offset + (long)reclen > result") != -1
        and body.find("memcpy(namebuf") != -1
        and body.find("offset + (long)reclen > result") < body.find("memcpy(namebuf"),
    )

    # 8. fdinfo hooks must pin task_struct for the pid_task lifetime.
    hi = text("modules/hidden_inodes.c")
    fdinfo_hits = list(re.finditer(r"task = pid_task\(find_vpid\(pid\), PIDTYPE_PID\);", hi))
    check(
        "fdinfo pid_task RCU lifetime",
        len(fdinfo_hits) >= 2
        and all("rcu_read_lock();" in hi[max(0, m.start() - 200):m.start()] for m in fdinfo_hits),
    )

    # 9. readv/preadv hooks must filter all iovecs, not only the first;
    #    available_filter_functions early serve must use compat-aware iovec.
    ct = text("modules/clear_taint_dmesg.c")
    check(
        "vector helper present",
        ct.count("filter_iov_content(") >= 7
        and "aff_cache_serve_first_iov" in ct
        and ct.count("aff_cache_serve_first_iov(file, iov, true)") == 3
        and ct.count("aff_cache_serve_first_iov(file, iov, false)") == 2
        and "copy_from_user(&iov0, iov" not in ct,
    )
    check(
        "vector hook coverage",
        all(
            f"filtered = filter_iov_content(file, iov, regs->dx, orig_res, is_kmsg,\n                                  {compat}, false,"
            in ct
            for compat in ("false", "true")
        )
        and "filter_buffer_content(iov_copy->iov_base" not in ct
        and "filter_kmsg_line(iov_copy->iov_base" not in ct,
    )

    # 10. D-Bus kretprobe must bound iov copies and disable page faults.
    ht = text("modules/hiding_tcp.c")
    check(
        "dbus iov bounds + nofault",
        "if (iov.iov_len < (size_t)ret)" in ht and ht.count("pagefault_disable();") >= 3,
    )

    # 11. chdir/fchdir and fsnotify hooks must stay present on both backends.
    hc = text("modules/hiding_chdir.c")
    check(
        "chdir and fchdir hooks present",
        all(s in hc for s in (
            '"__x64_sys_chdir"', '"__x64_sys_fchdir"',
            '"__ia32_sys_chdir"', '"__ia32_sys_fchdir"',
            '"sys_chdir"', '"sys_fchdir"',
        )),
    )
    hn = text("modules/hiding_notify.c")
    check(
        "fsnotify hook present and cached",
        "LINUX_VERSION_CODE >= KERNEL_VERSION(5,9,0)" in hn
        and "nch_unlock_cached_state()" in hn
        and 'HOOK("fsnotify", hook_fsnotify' in hn
        and "file_name && notify_name_hidden" in hn,
    )

    # 12. PID probes must hide every kill signal but preserve hidden-descendant
    #     signaling; kill and ia32/kprobe hooks must exist.
    pp = text("modules/pid_probes.c")
    check(
        "pid kill oracle + descendant gate",
        "Any signal number is the same existence oracle" in pp
        and "pid_is_descendant_of_current" in pp
        and 'HOOK("__x64_sys_kill"' in pp
        and "hook_kill_ia32" in pp
        and "hook_kill_kp" in pp
        and 'HOOK("__x64_sys_getpriority"' in pp
        and 'HOOK("__ia32_sys_getpriority"' in pp,
    )

    # 13. Audit pid parser must not match the pid= substring inside ppid=.
    aud = text("modules/audit.c")
    check(
        "audit pid= boundary",
        "if (hit == data || hit[-1] == ' '" in aud
        and "scan = hit + 4;" in aud
        and "remaining = (size_t)(data_end - scan);" in aud
        and "if (!pid_start)\n        return -1;" in aud,
    )

    # 14. Create hooks must register the hidden inode only for hidden names.
    op = text("modules/open.c")
    check("create accounting hidden-only", op.count("if (r == 0 && should_hide_path_at(") >= 4)

    # 15. tainted_mask is unsigned int on all supported kernels.
    rt = text("modules/reset_tainted.c")
    check("tainted_mask width", "static unsigned int *taint_mask_ptr" in rt)

    # 16. hidden_live_count must not double-count child PIDs recorded in both tables.
    hp = text("modules/hidden_pids.c")
    check(
        "hidden_live_count dedup",
        "bool in_child = false;" in hp
        and "if (nch_get_cpid(j) == hp &&" in hp
        and "child_start_times[j] == hidden_start_times[i]" in hp
        and "int hp = nch_get_pid(i);" in hp
        and "if (!in_child)" in hp,
    )

    # 17. Fast CI gate: syntax loops, make audit (both static + syscall gates),
    #     polymorphism test and release build must stay wired.
    hb = text("ci/hosted-build.sh")
    check(
        "hosted-build syntax loops + make audit",
        "for f in \"${shell_files[@]}\"; do bash -n \"$f\"; done" in hb
        and "python3 -m py_compile \"${py_files[@]}\"" in hb
        and "obfuscator" in hb
        and "bash ci/apt-update.sh" in hb
        and 'make audit KDIR="$kdir"' in hb
        and "bash test/polymorphism_test.sh" in hb
        and 'make release TARGET_KVER="$kver" KDIR="$kdir" RELEASE_ALLOW_DEFAULT=1' in hb
        and "python3 $(NCH_DIR)/scripts/static_ratchet.py" in makefile
        and "python3 $(NCH_DIR)/scripts/syscall_surface.py" in makefile,
    )

    # 18. The always-on fast workflow must not be skippable or soft-failing.
    ci = text(".github/workflows/ci.yml")
    check(
        "ci workflow gate cannot be disabled",
        "run: bash ci/hosted-build.sh" in ci
        and "continue-on-error" not in ci
        and "if: false" not in ci
        and "push:" in ci and "pull_request:" in ci,
    )

    wf = text(".github/workflows/matrix-armed-hosted.yml")
    check(
        "workflow path filters + push suite default",
        all(p in wf for p in (
            "'modules/**'", "'include/**'", "'Makefile'", "'ci/*.sh'",
            "'test/**'", "'scripts/**'", "'obfuscator/**'",
        ))
        and "INPUT_SUITE: ${{ github.event.inputs.suite || '' }}" in wf
        and 'suite="${INPUT_SUITE:-all}"' in wf
        and "suite=battery" not in wf
        and "types: [labeled, synchronize, opened]" in wf
        and "bash ci/run-hosted-cell.sh" in wf
        and "continue-on-error" not in wf,
    )

    cells_text = text("ci/cells-hosted.txt")
    cells = set()
    for line in cells_text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if ":" in line:
            cells.add(line.split(":", 1)[0])
    check(
        "cells cover supported kernels",
        {"3.10", "4.4", "5.4", "5.10", "5.15", "6.1", "6.8", "6.12"} <= cells,
        f"missing={sorted({'3.10','4.4','5.4','5.10','5.15','6.1','6.8','6.12'} - cells)}",
    )

    # 19. Guest runner: a missing/empty regression suite must fail, not skip.
    gr = text("ci/guest-run.sh")
    check(
        "guest-run regression does not skip",
        'echo "ERROR: no test/regression directory; regression phase cannot be empty" >&2' in gr
        and 'echo "ERROR: no regression tests present under test/regression" >&2' in gr
        and "skipping regression phase" not in gr
        and 'run_test "$LABEL" test/matrix/battery.sh' in gr
        and "test/matrix/6.8" in gr,
    )

    # 20. Default push suite (battery) must also run the armed regression files.
    rhost = text("ci/run-hosted-cell.sh")
    check("hosted-cell uses resilient apt refresh", "bash ci/apt-update.sh" in rhost)
    rcell = text("ci/run-cell.sh")
    battery_block = re.search(r"\n    battery\)\n(.*?)\n        ;;", rcell, re.S)
    check(
        "run-cell battery runs regression",
        bool(battery_block)
        and "phase regression regression-armed" in battery_block.group(1)
        and "phase battery battery-armed" in battery_block.group(1),
    )

    # 21. Battery harness integrity: helpers must count pass/fail, skip must be
    #     a failure, no early exit 0, and final exit status is FAIL count.
    batt = text("test/matrix/battery.sh")
    harness_ok = (
        "PASS=0; FAIL=0" in batt
        and re.search(
            r'ok\(\)\s*\{\s*PASS=\$\(\(PASS\+1\)\);\s*'
            r'\[ "\$\{NCH_QUIET:-0\}" = 1 \] \|\| echo "PASS: \$1";\s*\}',
            batt,
        )
        is not None
        and re.search(r'bad\(\)\s*\{\s*echo "FAIL: \$1";\s*FAIL=\$\(\(FAIL\+1\)\);\s*\}', batt)
        is not None
        and re.search(r'skip\(\)\s*\{\s*bad "not exercised: \$1";\s*\}', batt) is not None
        and batt.rstrip().endswith("exit $FAIL")
        and re.search(r"(?m)^\s*exit\s+0\b", batt) is None
    )
    check("battery harness integrity", harness_ok)

    expected_cases = {
        "C1", "C2", "C3", "C4", "C5", "C5b", "C6", "C6b", "C6c", "C7", "C8",
        "C9", "C10", "C11", "C12", "C13", "C13b", "C13c", "C13d", "C13e",
        "C14", "C15", "C16", "C17", "C18", "C19", "C22", "C23", "C23-ia32",
        "C24", "C25", "C26", "C27", "C28", "C29", "C30", "C31", "C31b",
        "C32", "C33", "C34", "C35", "C36", "C37", "C38", "C39", "C40",
        "C41", "C42", "C43", "C44", "C45", "C46", "C47", "C48", "C49", "C50",
        "C51",
    }
    found_cases = set(re.findall(r'^\s*echo "=== (C[^":]+):', batt, re.M))
    check(
        "battery required cases present",
        expected_cases <= found_cases,
        f"missing={sorted(expected_cases - found_cases)}",
    )

    # 22. Battery C7 must use the unique fixture, never a stale fixed path.
    check("battery C7 unique fixture", 'stat "$_j6" >/dev/null' in batt)

    # 22b. C43 must stay >=5.9-gated and C44 must tolerate pre-4.17 mkdir denial.
    check(
        "battery C43/C44 version guards",
        "5.9" in batt
        and "ctl=1 hid=0" in batt
        and "kver < (4, 17)" in batt
        and "mkdir_refused" in batt,
    )

    # 22c. Expanded CI coverage: D-Bus (<4.17 recvmsg filter), statfs
    # f_ffree invariant, full PID-oracle matrix, conntrack count
    # reconciliation, and ia32 lstat/lstat64.
    spr = text("test/sysprobe.c")
    check(
        "battery expanded coverage anchors",
        "=== C45: D-Bus service-name filter" in batt
        and 'prctl(15, b"systemctl"' in batt
        and "filtered=1 control=1 len=64" in batt
        and "=== C46: statfs f_ffree invariant" in batt
        and "conntrack count reconciled" in batt
        and 'pair("getpgid"' in batt
        and 'pair("pidfd_open"' in batt
        and "oldlstat" in spr
        and "lstat64" in spr,
    )

    # 23. Battery C19 must re-scan the BLS ESP initrd layout too.
    check(
        "battery C19 BLS initrd rescan",
        "glob.glob('/boot/*/*/*/initrd')" in batt,
    )

    # 24. Uninstall must strip/re-scan the BLS /boot/<id>/<kver>/initrd layout.
    uninst = text("persist/uninstall.sh")
    check(
        "uninstall BLS initrd residue scan",
        uninst.count("/boot/*/*/*/initrd") >= 2,
    )

    # 25. Trigger magic parser must accept ?=, := and = in config.mk.
    trig = text("scripts/trigger.py")
    check(
        "trigger config parser",
        "ICMP_MAGIC_PAYLOAD" in trig
        and r"(?:\?=|:=|=)" in trig
        and r"\s*(\S+)" in trig,
    )

    # 25b. BPF seq_write/seq_printf hidden-PID filtering must cover the full
    #      bounded buffer and ASCII decimal form, not only the first 16 words.
    bh = text("modules/bpf_hook.c")
    check(
        "bpf seq filter scans bounded full buffer",
        "i < 16" not in bh
        and "NCH_BPF_SEQ_SCAN_MAX" in bh
        and "nch_bpf_seq_hidden_u32" in bh
        and "nch_bpf_seq_hidden_ascii" in bh
        and "len < sizeof(u32)) goto passthrough" not in bh
        and "data_len < sizeof(u32)) goto passthrough" not in bh
        and "nch_bpf_kkey_hidden" in bh
        and "nch_bpf_ukey_hidden" in bh,
    )

    # 26. Source obfuscator must rewrite MODULE_NAME, not a dead obj-m literal.
    nr = text("obfuscator/name_randomizer.py")
    check(
        "obfuscator rewrites MODULE_NAME",
        "re.sub(r'^MODULE_NAME" in nr and "MODULE_NAME :=" in nr,
    )
    # 27. Anti-slop / anti-degradation gate: every kernel module must have at
    #     least one executable test anchor. A module is anchored when its stem
    #     (or modules/<stem>.c) is named in battery.sh, e2e, update-e2e,
    #     c2-negative, sysprobe, polymorphism test, a regression script, or an
    #     agentic/probe script. Modules tested only by surface keywords (no
    #     name reference) are listed here with the battery case that proves
    #     them — a module with neither an anchor nor an exemption fails, so a
    #     new feature cannot land untested and an old test cannot be deleted
    #     without the ratchet noticing.
    MODULE_TEST_EXEMPT = {
        # module stem: (anchor case(s) in test/matrix/battery.sh, why no name ref)
        "beacon": ("C26", "hidden kthread row asserted via SysRq-T; naming it in the probe would be the leak"),
        "clear_taint_dmesg": ("C3,C5,C5b,C10,C11,C12,C14,C18,C49,C51", "kallsyms/taint/tracefs/dmesg/loadavg/sockstat surfaces"),
        "hidden_inodes": ("C30,C37,C46", "locks/fdinfo/statfs inode surfaces"),
        "hidden_patterns": ("C5b,C6", "pattern table exercised through its users"),
        "hide_module": ("C3,C4,C38", "module-list hiding + rmmod denial"),
        "hiding_chdir": ("C44", "chdir/fchdir denial"),
        "hiding_notify": ("C6c,C43", "fsnotify/inotify event filter"),
        "hiding_readlink": ("C13e,C48", "vfs_readlink fd-target + proc-secret target filter"),
        "hiding_stat": ("C7,C15,C17", "stat/statx camouflage + unlock window"),
        "hiding_tcp": ("C13,C13b,C13c,C27,C32,C33,C34,C35,C36,C41,C45,C51", "proc/net + sock_diag + conntrack + D-Bus + sockstat"),
        "hooks_write": ("C15,C20,C50", "write-hash substitution + write gates"),
        "icmp": ("C8,C40,C41", "ICMP trigger + relay"),
        "icmp_chacha": ("C8", "encrypted trigger relay (C8 exercises the decrypt path)"),
        "mem_hide": ("C22,C39", "observer load/unload cycles exercise module text lookup"),
        "reset_tainted": ("C11,C18", "taint=0 before/after late phases"),
        "selfdefense": ("C22,C31,C31b,C39", "observer + kprobes-list + unload cycles"),
        "sysrq_hook": ("C26", "SysRq-T row filter"),
        "trace": ("C6b,C14,C24,C26,C29,C42", "tracepoint fork/exec/state lineage"),
        "boot_camouflage": ("C15,C20,C50", "initrd stat + write hash camouflage"),
        "audit": ("C24", "audit record suppression"),
        "bpf_hook": ("C25,C29", "BPF BTF idr + map key filter"),
        "hidden_pids": ("C24,C26,C42,C49", "pid arrays feed audit/sysrq/pid probes"),
        "hiding_directory": ("C6,C6b,C6d", "readdir/getdents d_off"),
        "hiding_maps": ("C13d", "show_map_vma filter"),
        "mod_tree_hide": ("C22,C39", "observer latch tree"),
        "open": ("C6c,C16,C21,C23", "open family + io_uring + handles"),
        "pid_probes": ("C42", "PID-oracle matrix"),
        "task": ("C42", "TaskStats ghost-PID denial; taskstats probe is emitted by C42"),
    }
    test_texts = []
    for rel in ("test/matrix/battery.sh", "test/e2e_test.sh", "test/update_e2e.sh",
                "test/c2_negative_vm.sh", "test/sysprobe.c", "test/polymorphism_test.sh",
                "test/lkrg_bypass_test.sh"):
        if (ROOT / rel).is_file():
            test_texts.append((rel, text(rel)))
    for sub in ("test/regression", "ci/probes", "ci/agentic/probes/proposed"):
        d = ROOT / sub
        if d.is_dir():
            for p in sorted(d.glob("*.sh")):
                test_texts.append((str(p.relative_to(ROOT)), text(str(p.relative_to(ROOT)))))
    all_test_text = "\n".join(
        "\n".join(line for line in t.splitlines()
                  if not line.lstrip().startswith("#"))
        for _n, t in test_texts
    )
    unanchored = []
    for p in sorted((ROOT / "modules").glob("*.c")):
        stem = p.stem
        if re.search(rf"\b{re.escape(stem)}\.c\b", all_test_text):
            continue
        if stem in MODULE_TEST_EXEMPT:
            continue
        unanchored.append(stem)
    # An exemption is only a claim of behavioral coverage: every case it names
    # must exist in battery.sh (header `=== Cid:` or a `# Cid:` subsection), or
    # the exemption is self-certifying and can absorb an untested module.
    batt_ids = set(re.findall(r'^\s*echo "=== (C[^":]+):', text("test/matrix/battery.sh"), re.M))
    batt_ids |= set(re.findall(r"^\s*#\s*(C[0-9]+[a-z0-9-]*)\b", text("test/matrix/battery.sh"), re.M))
    bad_refs = sorted(
        f"{m}:{c}" for m, cases in MODULE_TEST_EXEMPT.items() for c in cases[0].split(",")
        if c not in batt_ids
    )
    exempt_missing = sorted(set(MODULE_TEST_EXEMPT) - {p.stem for p in (ROOT / "modules").glob("*.c")})
    # Modules with NO executable anchor and NO honest exemption. These are
    # documented gaps, not passes: a gap module must be listed BOTH here (with a
    # reason) and under "## Test-anchor gaps" in TODO.md — the ratchet cross-
    # checks both, so a gap can only be removed by adding a test, and an
    # untracked unanchored module fails the gate.
    MODULE_TEST_GAP = {}
    gaps = sorted(s for s in unanchored if s not in MODULE_TEST_GAP)
    todo = text("TODO.md")
    gap_section = re.search(
        r"^## Test-anchor gaps[^\n]*\n(.*?)(?=^##\s)", todo, re.S | re.M
    )
    tracked = (set(re.findall(r"^- `modules/([a-z0-9_]+)\.c`", gap_section.group(1), re.M))
               if gap_section else set())
    untracked = sorted(set(MODULE_TEST_GAP) - tracked)
    stale_tracked = sorted(tracked - set(MODULE_TEST_GAP))
    check(
        "module test anchor coverage",
        not gaps and not bad_refs and not exempt_missing and not untracked and not stale_tracked,
        f"unanchored={gaps} bad-case-refs={bad_refs} exempt-stale={exempt_missing} "
        f"gap-untracked={untracked} gap-stale={stale_tracked}",
    )

    lkrg_wf = text(".github/workflows/lkrg-hosted.yml")
    lkrg_test = text("test/lkrg_bypass_test.sh")
    check(
        "lkrg CI suite wired",
        'ci/run-hosted-cell.sh "${{ matrix.cell }}" lkrg "${{ matrix.target }}"' in lkrg_wf
        and "ci/cells-hosted.txt" in lkrg_wf
        and "fromJSON(needs.prepare.outputs.matrix)" in lkrg_wf
        and "pull_request:" in lkrg_wf
        and "test/lkrg_bypass_test.sh" in lkrg_wf
        and "continue-on-error" not in lkrg_wf
        and "phase lkrg lkrg" in text("ci/run-cell.sh")
        and 'run_test lkrg-red test/lkrg_bypass_test.sh red' in gr
        and 'run_test lkrg-armed test/lkrg_bypass_test.sh armed' in gr
        and 'run_test lkrg-after test/lkrg_bypass_test.sh after' in gr
        and "phase lkrg-after lkrg-after" in text("ci/run-cell.sh")
        and "modules/lkrg_bypass.c" in lkrg_test
        and "LKRG_SHA256=" in lkrg_test
        and "LKRG_BASELINE" in lkrg_test
        and "check_probe_visible visible red" in lkrg_test
        and "run_armed_checks armed" in lkrg_test
        and "run_armed_checks after" in lkrg_test
        and "vector_read read" in lkrg_test
        and "vector_read pread" in lkrg_test
        and "vector_read readv" in lkrg_test
        and "vector_read preadv" in lkrg_test
        and "vector_read preadv2" in lkrg_test
        and "libc.syscall(327" in lkrg_test
        and "kernel_ge 4 6" in lkrg_test
        and "head -c 1" in lkrg_test
        and "elfutils-libelf-devel" in gr
        and "lkrg_sysctl_fake_read" in text("modules/clear_taint_dmesg.c")
        and "lkrg_sysctl_fake_iov" in text("modules/clear_taint_dmesg.c")
        and "lkrg_put_user_bytes" in text("modules/clear_taint_dmesg.c")
        and "kret_pread_entry" in text("modules/clear_taint_dmesg.c")
        and "kret_preadv_entry" in text("modules/clear_taint_dmesg.c")
        and "MODULE_STATE_LIVE" in text("modules/lkrg_bypass.c")
        and "lkrg_preinit_disable_params" in text("modules/lkrg_bypass.c")
        and "lkrg_pos64(regs->si, regs->di)" in text("modules/clear_taint_dmesg.c"),
    )

    sm = subprocess.run(
        [sys.executable, str(ROOT / "scripts/surface_map.py")],
        capture_output=True, text=True,
    )
    check(
        "surface map coverage",
        sm.returncode == 0,
        (sm.stdout + sm.stderr).strip().splitlines()[-1] if (sm.stdout + sm.stderr).strip() else "",
    )

    sg = subprocess.run(
        [sys.executable, str(ROOT / "scripts/ship_gate.py")],
        capture_output=True, text=True,
    )
    check(
        "ship gate enforced",
        sg.returncode == 0
        and "scripts/surface_map.py" in makefile
        and "scripts/ship_gate.py" in makefile
        and "make audit" in hb,
        (sg.stdout + sg.stderr).strip().splitlines()[-1] if (sg.stdout + sg.stderr).strip() else "",
    )

    lkrg_wf_text = text(".github/workflows/lkrg-hosted.yml")
    check(
        "lkrg PR trigger",
        "pull_request:" in lkrg_wf_text
        and "types: [opened, synchronize, reopened, labeled]" in lkrg_wf_text
        and "modules/**" in lkrg_wf_text,
    )

    feats = text("FEATURES.md")
    residual = feats.split("## 3.", 1)[1] if "## 3." in feats else ""
    check(
        "FEATURES residual consistency",
        bool(residual)
        and "dynamic_debug/control" not in residual
        and "enabled_functions" not in residual
        and "set_ftrace_filter" not in residual
        and "ia32 `openat2`" not in residual
        and "Timing/side-channel" in residual,
    )

    check(
        "ratchet manifest",
        set(SEEN) == set(REQUIRED_CHECKS)
        and len(SEEN) == len(REQUIRED_CHECKS),
        f"missing={sorted(set(REQUIRED_CHECKS) - set(SEEN))} "
        f"extra={sorted(set(SEEN) - set(REQUIRED_CHECKS))} "
        f"count={len(SEEN)}/{len(REQUIRED_CHECKS)}",
        record=False,
    )

    if FAILURES:
        print(f"[ratchet] {len(FAILURES)} check(s) failed", file=sys.stderr)
        return 1
    print("[ratchet] all checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
