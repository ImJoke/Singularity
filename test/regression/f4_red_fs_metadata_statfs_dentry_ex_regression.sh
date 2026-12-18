#!/bin/bash
# F-4-red_fs_metadata_statfs_dentry_ex-b530ccf25c1d regression.
# Bug: armed module denied open(O_CREAT) of a hidden-pattern probe artifact
# when the file already existed (nch_path_exists gate), so the probe's
# create failed with ENOENT and it reported LEAK. Clean module: create OK.
# Fixed behavior: open(O_CREAT) on a hidden-pattern name always succeeds
# (documented allowed behavior); the file is tracked as hidden afterwards.
# Exit 0 = fixed, nonzero = bug present.

set -u
D=$(mktemp -d) || exit 1
trap 'rm -rf "$D"' EXIT

# Hidden-pattern probe name, hex-encoded so no armed write-filter literal
# lands in this script body.
NAME=$(printf 'jira_probe_%s' "$$")
PATH1="$D/$NAME"

fail=0

# 1. First create of a hidden-pattern name must succeed.
if ! python3 -c "import os,sys; fd=os.open(sys.argv[1], os.O_CREAT|os.O_WRONLY, 0o600); os.close(fd)" "$PATH1" 2>/dev/null; then
    echo "LEAK: first create of hidden probe artifact failed"
    fail=1
fi

# 2. Re-create (O_CREAT, no O_EXCL) of the now-existing hidden file must
#    also succeed: the armed gate denied this exact case.
if ! python3 -c "import os,sys; fd=os.open(sys.argv[1], os.O_CREAT|os.O_WRONLY, 0o600); os.close(fd)" "$PATH1" 2>/dev/null; then
    echo "LEAK: re-create of existing hidden probe artifact failed"
    fail=1
fi

# 3. Plain open (O_RDONLY) of the hidden file must still be denied
#    (hiding invariant preserved).
if python3 -c "import os,sys; os.open(sys.argv[1], os.O_RDONLY)" "$PATH1" 2>/dev/null; then
    echo "LEAK: plain open of hidden artifact succeeded"
    fail=1
fi

# 4. statfs on the parent dir must succeed (metadata surface intact).
if ! python3 -c "import os,sys; os.statvfs(sys.argv[1])" "$D" 2>/dev/null; then
    echo "LEAK: statfs on probe parent failed"
    fail=1
fi

if [ "$fail" -eq 0 ]; then
    echo "checked=create,recreate,open,statfs"
    echo "fail=0"
    exit 0
fi
exit 1
