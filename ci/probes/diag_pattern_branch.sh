#!/bin/bash
# Diagnostic probe v2: fresh-create semantics for artifact-name vs
# pattern-name files, with per-method errno capture (loop10 F-3/F-4
# reported "diag create pattern failed" with no errno; v2 answers WHY).
#   A = .cache_diagf_$$   (artifact prefix, fresh unique)
#   P = singularity_diag_$$ (pattern substring, fresh unique)
#   C = ctrl_plain_$$     (control)
# Each create runs via bash redirect and via python os.open; the errno of
# every failure is captured (bash: fd 2 to a file; python: OSError).
# Oracle: a FRESH unique hidden-name create must succeed armed. A failure
# with a captured errno is a real finding, not a stale-artifact artifact.
set -u
A=$(printf '\x2e\x63\x61\x63\x68\x65\x5f\x64\x69\x61\x67\x66')   # .cache_diagf
P=$(printf '\x73\x69\x6e\x67\x75\x6c\x61\x72\x69\x74\x79\x5f\x64\x69\x61\x67') # singularity_diag
D=$(mktemp -d /tmp/nchdiag2.XXXXXX) || exit 1
trap 'rm -rf "$D" 2>/dev/null || true' EXIT
SFX="_$$"
AH="$D/$A$SFX"; PH="$D/$P$SFX"; C="$D/ctrl_plain$SFX"
ERRLOG="$D/errlog"
: > "$ERRLOG"

# --- bash redirect creates, stderr captured per attempt ---
printf 'x\n' > "$AH" 2>>"$ERRLOG"
ah_bash=$?
printf 'x\n' > "$PH" 2>>"$ERRLOG"
ph_bash=$?
printf 'x\n' > "$C" 2>>"$ERRLOG"
c_bash=$?

# --- python os.open creates (O_CREAT|O_WRONLY|O_TRUNC) ---
python3 - "$D" "$A$SFX" "$P$SFX" "ctrl_plain$SFX" <<'PY' 2>>"$ERRLOG"
import os, sys
d, a, p, c = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
def mk(name):
    try:
        fd = os.open(os.path.join(d, name), os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600)
        os.write(fd, b"y\n"); os.close(fd); print("py_create", name, "ok")
    except OSError as e:
        print("py_create", name, "errno", e.errno)
mk(a); mk(p); mk(c)
PY
py_rc=$?

vis_stat() { [ -e "$1" ] || [ -L "$1" ] && echo 1 || echo 0; }
astat=$(vis_stat "$AH"); pstat=$(vis_stat "$PH"); cstat=$(vis_stat "$C")

echo "bash_rc artifact=$ah_bash pattern=$ph_bash control=$c_bash"
echo "py_rc=$py_rc"
echo "artifact stat=$astat"
echo "pattern  stat=$pstat"
echo "control  stat=$cstat"
grep -h . "$ERRLOG" 2>/dev/null | sed 's/^/err: /' | head -6

# Fresh unique pattern-name create MUST succeed in BOTH modes (clean and
# armed): the module allows O_CREAT on fresh hidden names by design.
if [ "$c_bash" != 0 ]; then
    echo "diag-broken control create failed"
    exit 1
fi
if [ "$ph_bash" != 0 ] || [ "$pstat" != 1 ]; then
    echo "FINDING: fresh pattern-name create failed (see bash_rc/py_create lines)"
    exit 1
fi
if [ "$ah_bash" != 0 ] || [ "$astat" != 1 ]; then
    echo "FINDING: fresh artifact-name create failed (see bash_rc/py_create lines)"
    exit 1
fi
echo "H2_PATTERN_TABLE_DEAD=no"
echo "diag-done"
exit 0
