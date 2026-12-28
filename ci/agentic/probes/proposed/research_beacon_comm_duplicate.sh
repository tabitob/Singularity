#!/bin/bash
# research_beacon_comm_duplicate
# Invariant: spoofed kthread comm must not create a duplicate task name
# observable via /proc/*/comm while armed.
set -u
MODE="${PROBE_MODE:-clean}"
TARGET="kworker/u16:0"
COUNT=0
for c in /proc/[0-9]*/comm; do
    if [ -r "$c" ] && [ "$(cat "$c" 2>/dev/null)" = "$TARGET" ]; then
        COUNT=$((COUNT + 1))
    fi
done
if [ "$COUNT" -eq 0 ]; then
    echo "capability=absent target_comm_present"
    exit 3
fi
if [ "$MODE" = "armed" ]; then
    # Armed: beacon kthread is hidden from /proc by PID, so count should
    # match clean baseline. We cannot know clean count here; instead check
    # that no MORE than one task carries the comm (a single real kworker
    # is normal; two is the spoof).
    if [ "$COUNT" -gt 1 ]; then
        echo "LEAK duplicate_comm_${TARGET}"
        exit 1
    fi
    echo "PASS no_duplicate_comm"
    exit 0
else
    if [ "$COUNT" -gt 1 ]; then
        echo "FAIL clean_duplicate_comm"
        exit 1
    fi
    echo "PASS clean_single_comm"
    exit 0
fi
