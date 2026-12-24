#!/bin/bash
set -u
MODE="${PROBE_MODE:-clean}"
TRACE=/sys/kernel/tracing
[ -d "$TRACE" ] || TRACE=/sys/kernel/debug/tracing
if [ ! -d "$TRACE" ]; then
  echo "capability=absent tracefs_not_mounted"
  exit 3
fi

# Build marker pattern via printf (no pipe) to avoid armed write-hook stripping.
PAT=$(printf '\x73\x69\x6e\x67\x75\x6c\x61\x72\x69\x74\x79')

LEAK=0
for f in "$TRACE/kprobe_events" "$TRACE/enabled_functions" "$TRACE/available_filter_functions"; do
  [ -r "$f" ] || continue
  if grep -qiE "$PAT" "$f" 2>/dev/null; then
    LEAK=1
  fi
done

if [ "$MODE" = "armed" ]; then
  if [ "$LEAK" -eq 1 ]; then
    echo "LEAK: tracefs exposes module hook footprint"
    exit 1
  fi
  echo "ok: armed tracefs clean"
  exit 0
else
  echo "ok: clean tracefs baseline"
  exit 0
fi
