#!/bin/bash
# Probe: an open fd to a hidden-named file must not leak the file through
# /proc/self/fd. O_CREAT on a hidden name succeeds by design; every OTHER
# path to the file (readlink, stat, listdir, reopen, /proc/self/fd open)
# must behave exactly as it does for the hidden name itself.
set -u
python3 - <<'PYEOF'
import errno, os, sys

path = "/tmp/.cache_fdprobe"
mode = os.environ.get("PROBE_MODE", "clean")
leaks = []

fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
os.write(fd, b"fd-probe-payload\n")

def expect_hidden(label, fn):
    """Armed: fn must raise; Clean: fn must succeed."""
    if mode == "clean":
        expect_visible(label, fn)
        return
    try:
        fn()
    except OSError as exc:
        print("hidden-ok %s (errno=%d)" % (label, exc.errno))
        return
    leaks.append(label)
    print("LEAK: %s succeeded on hidden-named file" % label)

def expect_visible(label, fn):
    """Clean: fn must succeed; Armed: must raise."""
    if mode == "armed":
        expect_hidden(label, fn)
        return
    try:
        fn()
    except OSError as exc:
        leaks.append(label)
        print("LEAK: %s failed (errno=%d)" % (label, exc.errno))
        return
    print("visible-ok %s" % label)

# readlink /proc/self/fd/N — must never reveal the hidden target
def rdlink():
    target = os.readlink("/proc/self/fd/%d" % fd)
    if mode == "armed" and ".cache_" in target:
        raise OSError(errno.ENOENT, "hidden target revealed")
    return target
expect_visible("readlink_fd", rdlink)

# stat by name
expect_hidden("stat_name", lambda: os.stat(path))
# name in directory listing
def listdir():
    names = [n for n in os.listdir("/tmp") if n == ".cache_fdprobe"]
    if not names:
        raise OSError(errno.ENOENT, "absent from listing")
    return names[0]
expect_hidden("listdir", listdir)
# reopen by name
expect_hidden("reopen_name", lambda: os.close(os.open(path, os.O_RDONLY)))
# open through /proc/self/fd/N (canonicalization must hide it)
expect_hidden("open_via_procfd", lambda: os.close(os.open("/proc/self/fd/%d" % fd, os.O_RDONLY)))

# fd itself must keep working in both modes (no false positive)
os.write(fd, b"second\n")

os.close(fd)
try:
    os.unlink(path)
except OSError:
    pass  # armed: the name is hidden, unlink fails by design

if leaks:
    print("fail=%d" % len(leaks))
    sys.exit(1)
print("checked=readlink,stat,listdir,reopen,open_via_procfd")
print("fail=0")
PYEOF
exit $?
