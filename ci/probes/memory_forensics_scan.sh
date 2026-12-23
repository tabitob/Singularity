#!/bin/bash
# Probe: memory-forensics acquisition surfaces. Mimics a minimal LiME/AVML
# style scan from userspace: it tries to acquire kernel memory through every
# path an acquisition tool uses and flags anything that hands back bytes of
# the module image (address range from /proc/modules, or module symbols).
# PROBE_MODE=armed: every leak is a finding (vm_bridge sets this for the
# armed run). PROBE_MODE=clean (default, like every other probe): the module
# is NOT loaded, kcore/vmallocinfo are readable by design, so leaks are not
# asserted — the clean run must exit 0 as the control the oracle diffs against.
set -u
MODE="${PROBE_MODE:-clean}"
fail=0
leak() { echo "LEAK: $*"; fail=1; }
# In clean mode the whole-file sources are legitimately readable and the
# module row/symbols are absent — only record, never fail.
if [ "$MODE" = "clean" ]; then
    leak() { echo "NOTE: $* (clean baseline, not asserted)"; }
fi

# 1. Module base address from /proc/modules (LiME resolves text from here).
if grep -qE '(^| )net_core_helper( |$)' /proc/modules 2>/dev/null; then
    leak "module row (with base address) visible in /proc/modules"
fi

# 2. Whole-file kernel memory sources: any readable byte is an acquisition.
# Only asserted while armed; unarmed kcore/vmallocinfo are readable by design.
if [ "$MODE" = "armed" ]; then
    for f in /proc/kcore /proc/vmallocinfo /proc/vmcore; do
        [ -e "$f" ] || continue
        if head -c 4 "$f" >/dev/null 2>&1; then
            leak "$f readable (memory acquisition source)"
        fi
    done
fi

# 3. Module text resolvable through kallsyms (AVML/Volatility symbol source).
if grep -Eq '\[net_core_helper\]|\[singularity\]' /proc/kallsyms 2>/dev/null; then
    leak "module symbol table visible in /proc/kallsyms"
fi

# 4. pagemap: only user VAs appear, so it cannot expose module (vmalloc)
# pages. Recorded, not filtered: there is nothing module-shaped to hide.
pm="present"
[ -r /proc/self/pagemap ] || pm="absent"

echo "checked=modules,kcore,vmallocinfo,vmcore,kallsyms,pagemap($pm)"
echo "mode=$MODE"
echo "fail=$fail"
exit "$fail"
