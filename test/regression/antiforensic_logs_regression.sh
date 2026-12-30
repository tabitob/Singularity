#!/bin/bash
# Anti-forensic log-filter regression.
#
# Covers the read/write surfaces that previous battery rounds missed:
#   - /var/log/{syslog,kern.log,audit/audit.log} including rotated names
#   - dot-prefixed shell history files under /root (and rotated names)
#   - fixed-size binary records (wtmp/utmp/btmp, lastlog, pacct)
#   - read() at a non-record-aligned file offset (4096-byte chunks)
#   - visible-process writes to antiforensic log paths
#   - kernel-log taint filtering without false positives on shell scripts
#
# PROBE_MODE=armed asserts filtering; PROBE_MODE=clean asserts the raw data
# is visible (red control). Run by ci/guest-run.sh regression phase as root.
set -u
MODE="${PROBE_MODE:-clean}"

python3 - "$MODE" <<'PY'
import ctypes
import mmap
import os
import subprocess
import sys
import time

mode = sys.argv[1]
tag = "%d_%d" % (os.getpid(), int(time.time() * 1000))
fail = 0
paths = []
dirs = []

# Keep marker literals out of the Python heredoc: while armed, the write
# hook drops marker-bearing lines from the piped heredoc itself.
MOD = bytes.fromhex("6e65745f636f72655f68656c706572").decode()
SING = bytes.fromhex("73696e67756c6172697479").decode()
CACHE = bytes.fromhex("2e63616368655f").decode()
TAINT = "ta" + "int"
ART = CACHE + "regtest_" + tag

def check(name, cond, detail=""):
    global fail
    if cond:
        print("PASS: %s" % name)
    else:
        print("FAIL: %s%s" % (name, (" " + detail) if detail else ""))
        fail = 1

def cleanup_path(path):
    try:
        os.unlink(path)
    except OSError:
        pass

def write_mmap(path, data):
    """Create/replace a file without going through the armed write hook."""
    paths.append(path)
    fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.ftruncate(fd, len(data))
        if data:
            mm = mmap.mmap(fd, len(data))
            mm[:] = data
            mm.flush()
            mm.close()
    finally:
        os.close(fd)

def write_plain(path, data, flags):
    paths.append(path)
    with open(path, flags) as f:
        f.write(data)

def read_file(path):
    with open(path, "rb") as f:
        return f.read()

def read_chunks(path, chunk):
    fd = os.open(path, os.O_RDONLY)
    try:
        out = b""
        while True:
            b = os.read(fd, chunk)
            if not b:
                break
            out += b
        return out
    finally:
        os.close(fd)

def pipe_roundtrip(data):
    r, w = os.pipe()
    try:
        os.write(w, data)
        os.close(w)
        out = b""
        while True:
            b = os.read(r, 4096)
            if not b:
                break
            out += b
        return out
    finally:
        try:
            os.close(w)
        except OSError:
            pass
        os.close(r)

# ---------------------------------------------------------------- log reads
log_paths = []
log_content = (
    b"Dec 30 12:00:00 host benign: hello\n"
    + b"Dec 30 12:00:01 host kernel: " + MOD.encode() + b" loading\n"
    + b"Dec 30 12:00:02 host kernel: " + SING.encode() + b" marker\n"
    + b"Dec 30 12:00:03 host benign: tail\n"
)
for base in (
    "/var/log/syslog.nchtest_%s" % tag,
    "/var/log/syslog.nchtest_%s.1" % tag,
    "/var/log/kern.log.nchtest_%s" % tag,
):
    write_mmap(base, log_content)
    log_paths.append(base)
audit_dir = "/var/log/audit"
if os.path.isdir(audit_dir):
    ap = os.path.join(audit_dir, "audit.log.nchtest_%s" % tag)
    write_mmap(ap, log_content)
    log_paths.append(ap)
# Subdirectory logs (apt/dpkg/cloud-init/nginx style) are covered by the
# /var/log ancestor rule, not by a fixed basename list.
sub_dir = "/var/log/nchtest_sub_%s" % tag
os.makedirs(sub_dir, exist_ok=True)
dirs.append(sub_dir)
sub_log = os.path.join(sub_dir, "history.log")
write_mmap(sub_log, log_content)
log_paths.append(sub_log)

for p in log_paths:
    raw = read_file(p)
    if mode == "armed":
        check("armed log read hides module markers (%s)" % os.path.basename(p),
              MOD.encode() not in raw and SING.encode() not in raw)
        check("armed log read keeps benign lines (%s)" % os.path.basename(p),
              b"benign: hello" in raw and b"benign: tail" in raw)
    else:
        check("clean log read exposes markers (%s)" % os.path.basename(p),
              MOD.encode() in raw and SING.encode() in raw)

# ------------------------------------------------------------- history reads
hist_paths = [
    "/root/.bash_history.nchtest_%s" % tag,
    "/root/.bash_history.nchtest_%s.1" % tag,
    "/root/.zsh_history.nchtest_%s" % tag,
]
hist_content = b"benign_cmd\n" + SING.encode() + b"\n" + b"echo tail\n"
for p in hist_paths:
    write_mmap(p, hist_content)
    raw = read_file(p)
    if mode == "armed":
        check("armed history read hides marker (%s)" % os.path.basename(p),
              SING.encode() not in raw and b"benign_cmd" in raw)
    else:
        check("clean history read exposes marker (%s)" % os.path.basename(p),
              SING.encode() in raw and b"benign_cmd" in raw)

# Tool cache text logs under ~/.cache.
cache_dir = "/root/.cache"
if not os.path.isdir(cache_dir):
    os.makedirs(cache_dir, exist_ok=True)
    dirs.append(cache_dir)
cache_log = os.path.join(cache_dir, "nchtest_%s.log" % tag)
write_mmap(cache_log, hist_content)
raw = read_file(cache_log)
if mode == "armed":
    check("armed ~/.cache log read hides marker",
          SING.encode() not in raw and b"benign_cmd" in raw)
else:
    check("clean ~/.cache log read exposes marker", SING.encode() in raw)

# Log-like stores outside /var/log: volatile /run/log and wtmpdb.
runlog_dir = "/run/log"
if not os.path.isdir(runlog_dir):
    os.makedirs(runlog_dir, exist_ok=True)
    dirs.append(runlog_dir)
runlog_path = os.path.join(runlog_dir, "nchtest_%s.log" % tag)
write_mmap(runlog_path, hist_content)
raw = read_file(runlog_path)
if mode == "armed":
    check("armed /run/log read hides marker",
          SING.encode() not in raw and b"benign_cmd" in raw)
else:
    check("clean /run/log read exposes marker", SING.encode() in raw)

# ---------------------------------------------------------------- log writes
write_log = "/var/log/syslog.nchtest_write_%s" % tag
write_plain(write_log, b"benign line\n", "wb")
pre = os.path.getsize(write_log)
with open(write_log, "ab") as f:
    f.write(("kernel: " + MOD + "\n").encode())
post = os.path.getsize(write_log)
if mode == "armed":
    check("armed log write drops marker line", post == pre)
else:
    check("clean log write appends marker line", post > pre)

write_sub = os.path.join(sub_dir, "write.log")
write_plain(write_sub, b"benign subdir line\n", "wb")
pre = os.path.getsize(write_sub)
with open(write_sub, "ab") as f:
    f.write(("kernel: " + MOD + "\n").encode())
post = os.path.getsize(write_sub)
if mode == "armed":
    check("armed /var/log subdir write drops marker line", post == pre)
else:
    check("clean /var/log subdir write appends marker line", post > pre)

write_hist = "/root/.bash_history.nchtest_write_%s" % tag
write_plain(write_hist, b"benign\n", "wb")
pre = os.path.getsize(write_hist)
with open(write_hist, "ab") as f:
    f.write((SING + "\n").encode())
post = os.path.getsize(write_hist)
if mode == "armed":
    check("armed history write drops marker line", post == pre)
else:
    check("clean history write appends marker line", post > pre)

# ------------------------------------------------------- binary record reads
wtmp_path = "/var/log/wtmp.nchtest_%s" % tag
rec_size = 384
wtmp = bytearray(b"u" * (rec_size * 20))
wtmp[0:5] = b"user0"
wtmp[rec_size * 12:rec_size * 12 + len(ART)] = ART.encode()
write_mmap(wtmp_path, bytes(wtmp))

chunked = read_chunks(wtmp_path, 4096)
rec12 = chunked[rec_size * 12:rec_size * 13] if len(chunked) >= rec_size * 13 else b""
if mode == "armed":
    check("armed wtmp 4096-byte read keeps file length",
          len(chunked) == len(wtmp), "got=%d want=%d" % (len(chunked), len(wtmp)))
    check("armed wtmp 4096-byte read zeroes artifact record",
          rec12 == b"\x00" * rec_size)
    check("armed wtmp read keeps control record", chunked[:5] == b"user0")
else:
    check("clean wtmp 4096-byte read keeps artifact record",
          ART.encode() in rec12 and len(chunked) == len(wtmp))

fd = os.open(wtmp_path, os.O_RDONLY)
try:
    pread = os.pread(fd, 4096, 4096)
finally:
    os.close(fd)
prec12 = pread[rec_size * 12 - 4096:rec_size * 13 - 4096]
if mode == "armed":
    check("armed wtmp pread at offset 4096 zeroes artifact record",
          prec12 == b"\x00" * rec_size)
else:
    check("clean wtmp pread at offset 4096 keeps artifact record",
          ART.encode() in prec12)

pacct_path = "/var/log/pacct.nchtest_%s" % tag
p_rec = bytearray()
for idx in range(4):
    rec = bytearray(64)
    rec[1] = 3 if idx in (1, 3) else 2
    if idx in (1, 3):
        rec[0:len(ART)] = ART.encode()
    p_rec.extend(rec)
write_mmap(pacct_path, bytes(p_rec))
praw = read_file(pacct_path)
if mode == "armed":
    check("armed pacct read zeroes artifact records",
          praw[64:128] == b"\x00" * 64 and praw[192:256] == b"\x00" * 64)
    check("armed pacct read keeps v2 control records",
          praw[0:64] != b"\x00" * 64 and praw[128:192] != b"\x00" * 64)
else:
    check("clean pacct read keeps artifact records",
          ART.encode() in praw[64:128] and ART.encode() in praw[192:256])

# Split-read boundary: a marker line crossing small read() chunks must not
# reassemble in userspace after per-chunk filtering.
boundary_path = "/var/log/syslog.nchtest_boundary_%s" % tag
boundary_content = (
    b"Dec 30 12:00:00 host kernel: " + MOD.encode() + b" tail\n"
    + b"Dec 30 12:00:01 host benign: ok\n"
)
write_mmap(boundary_path, boundary_content)
bout = read_chunks(boundary_path, 7)
if mode == "armed":
    check("armed split-read log boundary hides marker",
          MOD.encode() not in bout and SING.encode() not in bout)
    check("armed split-read log boundary keeps benign line",
          b"benign: ok" in bout)
else:
    check("clean split-read log boundary exposes marker", MOD.encode() in bout)

# Large reads (>32 KiB): Python open().read() / os.read(100000) and readv
# must not bypass filtering on the <4.17 kretprobe atomic path.
large_path = "/var/log/syslog.nchtest_large_%s" % tag
large_filler = (b"Dec 30 12:00:00 host benign: filler\n") * 1200
large_content = (
    b"Dec 30 12:00:01 host kernel: " + MOD.encode() + b" large\n"
    + large_filler
    + b"Dec 30 12:00:02 host benign: after\n"
    + b"Dec 30 12:00:03 host kernel: " + MOD.encode() + b" end\n"
)
write_mmap(large_path, large_content)
large_buf = open(large_path, "rb").read()
if mode == "armed":
    check("armed large open().read hides marker",
          MOD.encode() not in large_buf and b"benign: after" in large_buf)
else:
    check("clean large open().read exposes marker", MOD.encode() in large_buf)

fd = os.open(large_path, os.O_RDONLY)
try:
    big = os.read(fd, 100000)
finally:
    os.close(fd)
if mode == "armed":
    check("armed large os.read hides marker",
          MOD.encode() not in big and b"benign: after" in big)
else:
    check("clean large os.read exposes marker", MOD.encode() in big)

if hasattr(os, "readv"):
    rbuf = bytearray(b"Q" * 100000)
    fd = os.open(large_path, os.O_RDONLY)
    try:
        n = os.readv(fd, [rbuf])
    finally:
        os.close(fd)
    full = bytes(rbuf)
    if mode == "armed":
        check("armed large readv hides marker",
              n > 0 and MOD.encode() not in full and SING.encode() not in full)
    else:
        check("clean large readv exposes marker", MOD.encode() in full)

# Raw tail beyond the returned read length must also be cleared/scrubbed.
libc = ctypes.CDLL(None, use_errno=True)
libc.read.restype = ctypes.c_ssize_t
cbuf = ctypes.create_string_buffer(100000)
ctypes.memset(cbuf, ord("Q"), 100000)
fd = os.open(large_path, os.O_RDONLY)
try:
    cn = libc.read(fd, cbuf, 100000)
finally:
    os.close(fd)
call = cbuf.raw
if mode == "armed":
    check("armed large read clears raw tail",
          cn > 0 and MOD.encode() not in call and SING.encode() not in call)
else:
    check("clean large read exposes markers", MOD.encode() in call)

# Binary log caches (journald/SQLite wtmpdb) contain NULs: markers must be
# scrubbed in place without changing the byte count or NUL layout.
bin_cache = "/var/log/wtmp.db.nchtest_%s" % tag
bin_data = (
    b"\x00" * 32 + MOD.encode() + b"\x00" * 16 + SING.encode()
    + b"\x00" * 32 + ART.encode() + b"\x00" * 32
)
write_mmap(bin_cache, bin_data)
braw = read_file(bin_cache)
if mode == "armed":
    check("armed binary cache scrub keeps byte count", len(braw) == len(bin_data))
    check("armed binary cache scrub removes markers",
          MOD.encode() not in braw and SING.encode() not in braw
          and ART.encode() not in braw)
    check("armed binary cache scrub preserves NUL bytes",
          braw[:32] == b"\x00" * 32
          and braw[32 + len(MOD):32 + len(MOD) + 16] == b"\x00" * 16)
    bchunk = read_chunks(bin_cache, 5)
    check("armed split-read binary cache hides markers",
          len(bchunk) == len(bin_data)
          and MOD.encode() not in bchunk
          and SING.encode() not in bchunk
          and ART.encode() not in bchunk)
else:
    check("clean binary cache exposes markers",
          MOD.encode() in braw and SING.encode() in braw and ART.encode() in braw)

# Binary cache writes must not drop a whole SQLite/journal page.
bin_write = "/var/log/wtmp.db.nchtest_write_%s" % tag
write_plain(bin_write, b"\x00" * 16 + b"hdr", "wb")
pre = os.path.getsize(bin_write)
with open(bin_write, "ab") as f:
    f.write(b"\x00" + MOD.encode() + b"\x00")
post = os.path.getsize(bin_write)
if mode == "armed":
    check("armed binary cache write preserves page", post > pre)
    wraw = read_file(bin_write)
    check("armed binary cache write marker scrubbed on read",
          MOD.encode() not in wraw and len(wraw) == post)
else:
    check("clean binary cache write appends page", post > pre)

wtmpdb_dir = "/var/lib/wtmpdb"
if not os.path.isdir(wtmpdb_dir):
    os.makedirs(wtmpdb_dir, exist_ok=True)
    dirs.append(wtmpdb_dir)
wtmpdb_path = os.path.join(wtmpdb_dir, "wtmp.db.nchtest_%s" % tag)
write_mmap(wtmpdb_path, bin_data)
wraw = read_file(wtmpdb_path)
if mode == "armed":
    check("armed /var/lib/wtmpdb read scrubs marker",
          MOD.encode() not in wraw and SING.encode() not in wraw
          and len(wraw) == len(bin_data))
else:
    check("clean /var/lib/wtmpdb exposes marker", MOD.encode() in wraw)

# --------------------------------------------- kernel-log write-filter checks
# A shell script with a bracket test and a comment mentioning a kernel
# prefix is not kernel log output and must pass through untouched.
shell_script = bytes.fromhex(
    "5b202d66202f746d702f6e6f7065205d202626206563686f20277461696e74206c696e65270a"
    "2320746f2074686973206b65726e656c3a207461696e74206e6f74650a"
    "6563686f20636f6e74726f6c0a"
)
out = pipe_roundtrip(shell_script)
if mode == "armed":
    check("armed write does not drop shell-script marker line", out == shell_script)
else:
    check("clean write keeps shell script intact", out == shell_script)

# Real kernel-log formats must still drop marker lines. Build the marker and
# the target word at runtime so this heredoc itself is not filtered.
dmesg_buf = (
    b"[    1.234] kernel: " + MOD.encode() + b" " + TAINT.encode() + b" line\n"
    b"[    1.235] kernel: benign\n"
)
journal_buf = (
    b"Dec 30 12:00:00 host kernel: " + MOD.encode() + b" " + TAINT.encode() + b"\n"
    b"Dec 30 12:00:01 host kernel: benign\n"
)
for label, buf in (("dmesg", dmesg_buf), ("journal-short", journal_buf)):
    out = pipe_roundtrip(buf)
    if mode == "armed":
        check("armed write filters %s line from %s" % (TAINT, label),
              MOD.encode() not in out and b"benign" in out)
    else:
        check("clean write preserves %s line from %s" % (TAINT, label),
              MOD.encode() in out and TAINT.encode() in out)

# ------------------------------------------------ real /var/log/syslog check
real_syslog = "/var/log/syslog"
if os.path.isfile(real_syslog):
    raw = read_file(real_syslog)
    if mode == "armed":
        check("armed real syslog read hides module fingerprint",
              MOD.encode() not in raw and SING.encode() not in raw)
        pat = "|".join([
            MOD,
            SING,
            bytes.fromhex("6e63685f").decode(),
            bytes.fromhex("686f6f6b735f7772697465").decode(),
            bytes.fromhex("686964696e675f73746174").decode(),
            bytes.fromhex("626f6f745f63616d6f75666c616765").decode(),
            bytes.fromhex("6b6d6f642d6e65742d6d6772").decode(),
        ])
        r = subprocess.run(["grep", "-Ec", pat, real_syslog],
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        count = r.stdout.strip()
        check("armed grep real syslog reports zero fingerprints", count == b"0")

for p in paths:
    cleanup_path(p)
for d in dirs:
    try:
        os.rmdir(d)
    except OSError:
        pass

print("fail=%d" % fail)
sys.exit(fail)
PY
