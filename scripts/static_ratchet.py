#!/usr/bin/env python3
"""Static regression ratchet for audit/critic findings.

Runs in the fast CI gate before the kernel build. Each check pins a concrete
bug class found in the deep review so a later refactor cannot silently
reintroduce it. Failures are hard errors: this is a ratchet, not a report.
"""
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parent.parent
FAILURES = []


def text(rel):
    return (ROOT / rel).read_text(encoding="utf-8", errors="replace")


def check(name, ok, detail=""):
    if ok:
        print(f"[ratchet] PASS {name}")
    else:
        print(f"[ratchet] FAIL {name}: {detail}", file=sys.stderr)
        FAILURES.append(name)


def main():
    # 1. Version gates must use KERNEL_VERSION(), never raw 5+ digit literals.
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

    # 2. selfdefense must populate physical pages for core_layout backports too.
    sd = text("modules/selfdefense.c")
    check(
        "selfdefense core_layout page walk",
        "THIS_MODULE->core_layout.size;\n    for (offset = 0; offset < size && sd_mod_phys_count"
        in sd,
    )

    # 3. mod_tree erase must be compiled only with CONFIG_MODULES_TREE_LOOKUP and
    #    must bump the latch seqcount before every rb_erase.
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

    # 4. Directory hiding must use the atomic-safe cached unlock state and validate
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

    # 5. fdinfo hooks must pin task_struct for the pid_task lifetime.
    hi = text("modules/hidden_inodes.c")
    fdinfo_hits = list(re.finditer(r"task = pid_task\(find_vpid\(pid\), PIDTYPE_PID\);", hi))
    check(
        "fdinfo pid_task RCU lifetime",
        len(fdinfo_hits) >= 2
        and all("rcu_read_lock();" in hi[max(0, m.start() - 200):m.start()] for m in fdinfo_hits),
    )

    # 6. readv/preadv hooks must filter all iovecs, not only the first.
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
            f"filtered = filter_iov_content(iov, regs->dx, orig_res, is_kmsg, {compat})"
            in ct
            for compat in ("false", "true")
        )
        and "filter_buffer_content(iov_copy->iov_base" not in ct
        and "filter_kmsg_line(iov_copy->iov_base" not in ct,
    )

    # 7. D-Bus kretprobe must bound iov copies and disable page faults.
    ht = text("modules/hiding_tcp.c")
    check(
        "dbus iov bounds + nofault",
        "if (iov.iov_len < (size_t)ret)" in ht and ht.count("pagefault_disable();") >= 3,
    )

    # 8. Audit pid parser must not match the pid= substring inside ppid=.
    aud = text("modules/audit.c")
    check("audit pid= boundary", '/* "ppid=" contains "pid="; only accept a standalone pid= token. */' in aud)

    # 9. Create hooks must register the hidden inode only for hidden names.
    op = text("modules/open.c")
    check("create accounting hidden-only", op.count("if (r == 0 && should_hide_path_at(") >= 4)

    # 10. tainted_mask is unsigned int on all supported kernels.
    rt = text("modules/reset_tainted.c")
    check("tainted_mask width", "static unsigned int *taint_mask_ptr" in rt)

    # 11. hidden_live_count must not double-count child PIDs recorded in both tables.
    hp = text("modules/hidden_pids.c")
    check("hidden_live_count dedup", "task_newtask records the child in both tables; count it once." in hp)

    # 12. Fast CI gate: syntax-check every shell/python file and run this ratchet.
    hb = text("ci/hosted-build.sh")
    makefile = text("Makefile")
    check(
        "hosted-build all syntax loops + make audit",
        "for f in \"${shell_files[@]}\"; do bash -n \"$f\"; done" in hb
        and "python3 -m py_compile \"${py_files[@]}\"" in hb
        and "obfuscator" in hb
        and "python3 scripts/static_ratchet.py" in hb
        and "python3 $(NCH_DIR)/scripts/static_ratchet.py" in makefile,
    )

    wf = text(".github/workflows/matrix-armed-hosted.yml")
    check(
        "workflow path filters + push suite default",
        "'scripts/**'" in wf
        and "'obfuscator/**'" in wf
        and "INPUT_SUITE: ${{ github.event.inputs.suite || '' }}" in wf
        and "types: [labeled, synchronize, opened]" in wf,
    )

    # 13. Battery C7 must use the unique fixture, never a stale fixed path.
    batt = text("test/matrix/battery.sh")
    check("battery C7 unique fixture", 'stat "$_j6" >/dev/null' in batt)

    # 13b. Uninstall must strip/re-scan the BLS /boot/<id>/<kver>/initrd layout.
    uninst = text("persist/uninstall.sh")
    check(
        "uninstall BLS initrd residue scan",
        uninst.count("/boot/*/*/*/initrd") >= 2,
    )

    # 14. Trigger magic parser must accept ?=, := and = in config.mk.
    trig = text("scripts/trigger.py")
    check("trigger config parser", r"(?:\?=|:=|=)" in trig)

    # 15. Source obfuscator must rewrite MODULE_NAME, not a dead obj-m literal.
    nr = text("obfuscator/name_randomizer.py")
    check(
        "obfuscator rewrites MODULE_NAME",
        "re.sub(r'^MODULE_NAME" in nr and "MODULE_NAME :=" in nr,
    )

    if FAILURES:
        print(f"[ratchet] {len(FAILURES)} check(s) failed", file=sys.stderr)
        return 1
    print("[ratchet] all checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
