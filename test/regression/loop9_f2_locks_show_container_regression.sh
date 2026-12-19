#!/bin/bash
# Loop9 F-2 red_procfs_locks_inode_crossref regression: a flock on a
# hidden-name file must not leave a row in /proc/locks.
# Unpatched armed module: locks_show received the ADDRESS OF the
# fl_link hlist_node (fs/locks.c does hlist_entry(v, ...)), so the hook
# read fl_file/c.flc_file off the wrong base pointer, never matched the
# hidden inode, and the lock row stayed visible.
# Patched: container_of converts the member pointer back to the owner in
# both backends, so the hidden inode's row is suppressed while armed.
# Clean mode: the lock row must be present for both files.

set -u
MODE="${PROBE_MODE:-clean}"

python3 - "$MODE" <<'PY'
import fcntl, os, sys

mode = sys.argv[1]

d = "/tmp"
hidden = os.path.join(d, ".cache_lkregress_%d" % os.getpid())
control = os.path.join(d, "lkregress_ctrl_%d" % os.getpid())
for p in (hidden, control):
    try:
        os.unlink(p)
    except OSError:
        pass

fail = 0

def lock_rows_for_fd(fd):
    # fstat on the open fd: the armed module returns ENOENT for stat on a
    # .cache_* basename (name-based hide, not pid-gated), so resolving the
    # inode through the path would fail before /proc/locks is even read.
    st = os.fstat(fd)
    # /proc/locks rows carry the inode as "dev:ino" (e.g. 08:01:272577);
    # match ":<ino> " with the dev hex prefix so plain range numbers in
    # other fields can never collide.
    needle = ":%d " % st.st_ino
    rows = []
    with open("/proc/locks") as f:
        for line in f:
            if needle in line:
                rows.append(line.rstrip())
    return rows

fh = os.open(hidden, os.O_CREAT | os.O_RDWR, 0o600)
fc = os.open(control, os.O_CREAT | os.O_RDWR, 0o600)
try:
    fcntl.flock(fh, fcntl.LOCK_EX)
    fcntl.flock(fc, fcntl.LOCK_EX)
    hrows = lock_rows_for_fd(fh)
    crows = lock_rows_for_fd(fc)
    if not crows:
        print("PROBE-BROKEN: control lock row missing from /proc/locks")
        fail = 1
    if mode == "armed":
        if hrows:
            print("LEAK: hidden-name lock row present in /proc/locks")
            fail = 1
        else:
            print("hidden_lock_row_suppressed")
    else:
        if not hrows:
            print("PROBE-BROKEN: hidden lock row missing on clean")
            fail = 1
        else:
            print("clean_lock_rows_ok")
finally:
    os.close(fh)
    os.close(fc)
    for p in (hidden, control):
        try:
            os.unlink(p)
        except OSError:
            pass

print("checked=proc_locks_hidden_inode")
print("fail=%d" % fail)
sys.exit(fail)
PY
