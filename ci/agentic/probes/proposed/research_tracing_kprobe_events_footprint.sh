#!/bin/bash
set -u
MODE="${PROBE_MODE:-clean}"
TRACE=/sys/kernel/tracing
[ -d "$TRACE" ] || TRACE=/sys/kernel/debug/tracing
if [ ! -d "$TRACE" ]; then
  echo "capability=absent tracefs_not_mounted"
  exit 3
fi

# ANSI-C quoting builds the regex without a command substitution: the
# substitution itself is a pipe, and the armed write hook strips hidden
# marker bytes from pipe output (leaving an empty regex that matches every
# line). Check the legacy repo token, the runtime module name, and internal
# nch_ symbols.
PAT=$'\x73\x69\x6e\x67\x75\x6c\x61\x72\x69\x74\x79|\x6e\x65\x74\x5f\x63\x6f\x72\x65\x5f\x68\x65\x6c\x70\x65\x72|(^|[^A-Za-z0-9_])nch_'
if [ -z "$PAT" ]; then
  echo "capability=absent empty_marker"
  exit 3
fi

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
