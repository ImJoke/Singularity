#!/bin/bash
# Diagnostic probe v3: fresh-create semantics for artifact-name vs
# pattern-name files (loop10 F-3/F-4, loop11 F-2 diagnosis).
#   A = .cache_diagf_$$   (artifact prefix, fresh unique)
#   P = <pattern>_diag_$$ (pattern substring, fresh unique; built from
#       fragments below so no full marker literal appears in this script)
#   C = ctrl_plain_$$     (control)
# v2 lesson (loop11 50433351947): building the pattern name with one printf
# writes the full marker through the stdout pipe; the armed write filter
# drops marker lines, so the captured variable came back EMPTY and the
# probe tested the wrong name. v3 builds the name from fragments that never
# contain a full marker and never echoes pattern names into stdout.
# Oracle: a FRESH unique hidden-name create must succeed armed. A failure
# with a captured errno is a real finding, not a stale-artifact artifact.
set -u
A=$(printf '\x2e\x63\x61\x63\x68\x65\x5f\x64\x69\x61\x67\x66')   # .cache_diagf
# Fragments: "s" + "ingularity" + "_diag" — no fragment contains the full
# marker, so no pipe write can trip the marker filter.
P=$(printf '\x73')$(printf '\x69\x6e\x67\x75\x6c\x61\x72\x69\x74\x79')"$(printf '\x5f\x64\x69\x61\x67')"
D=$(mktemp -d /tmp/nchdiag3.XXXXXX) || exit 1
trap 'rm -rf "$D" 2>/dev/null || true' EXIT
SFX="_$$"
AH="$D/$A$SFX"; PH="$D/$P$SFX"; C="$D/ctrl_plain$SFX"
ERRLOG="$D/errlog"
: > "$ERRLOG"

# Guard: the pattern variable must be non-empty and long enough, else the
# probe is testing nothing (diag-broken, exit 1 in both modes).
if [ "${#P}" -lt 8 ]; then
    echo "diag-broken pattern variable empty (write filter ate fragments?)"
    exit 1
fi

# --- bash redirect creates, stderr captured per attempt ---
printf 'x\n' > "$AH" 2>>"$ERRLOG"
ah_bash=$?
printf 'x\n' > "$PH" 2>>"$ERRLOG"
ph_bash=$?
printf 'x\n' > "$C" 2>>"$ERRLOG"
c_bash=$?

# --- python os.open creates (O_CREAT|O_WRONLY|O_TRUNC) on DIFFERENT names
# (suffix -p) so an existing file from the bash step cannot mask a fresh
# create with the write-oracle ENOENT ---
python3 - "$D" "$A$SFX-p" "$P$SFX-p" "ctrl_plain$SFX-p" <<'PY' 2>>"$ERRLOG"
import os, sys
d, a, p, c = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
def mk(tag, name):
    try:
        fd = os.open(os.path.join(d, name), os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600)
        os.write(fd, b"y\n"); os.close(fd); print("py_create", tag, "ok")
    except OSError as e:
        print("py_create", tag, "errno", e.errno)
mk("artifact", a); mk("pattern", p); mk("control", c)
PY
py_rc=$?

vis_stat() { if [ -e "$1" ] || [ -L "$1" ]; then echo 1; else echo 0; fi; }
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
