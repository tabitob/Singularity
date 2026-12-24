#!/usr/bin/env bash
# Hosted-runner apt refresh. GitHub's ubuntu-24.04 image ships a Microsoft
# prod apt source that intermittently returns 403 ("no longer signed"),
# making `apt-get update` exit 100 before any cell can provision. Drop that
# unrelated third-party feed, then update with bounded retries.
set -euo pipefail

for f in /etc/apt/sources.list.d/*.list /etc/apt/sources.list.d/*.sources; do
    [ -f "$f" ] || continue
    if grep -q 'packages\.microsoft\.com' "$f" 2>/dev/null; then
        rm -f "$f"
        echo "apt-update: dropped broken source $f"
    fi
done
if [ -f /etc/apt/sources.list ] && grep -q 'packages\.microsoft\.com' /etc/apt/sources.list; then
    sed -i '/packages\.microsoft\.com/d' /etc/apt/sources.list
    echo "apt-update: stripped broken lines from /etc/apt/sources.list"
fi

for attempt in 1 2 3; do
    if apt-get update -qq; then
        exit 0
    fi
    if [ "$attempt" -eq 3 ]; then
        echo "apt-update: failed after 3 attempts" >&2
        exit 1
    fi
    sleep $((attempt * 5))
done
