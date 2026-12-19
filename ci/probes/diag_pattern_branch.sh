#!/bin/bash
# Diagnostic probe: split the two hypotheses behind the loop9 pattern-branch
# leaks (audit getdents name, abstract unix name, symlink lstat name).
#   H1 unlock-window: nch_unlock_query() true at probe time -> pattern names
#      visible AND artifact names visible.
#   H2 pattern table empty/undecoded: pattern names visible while artifact
#      names stay hidden.
# Creates both names, records stat + getdents visibility, then prints a
# compact verdict line per hypothesis. Never prints marker literals: names
# are built from hex bytes and echoed only as branch labels.
set -u
A=$(printf '\x2e\x63\x61\x63\x68\x65\x5f\x64\x69\x61\x67\x66')   # .cache_diagf
P=$(printf '\x73\x69\x6e\x67\x75\x6c\x61\x72\x69\x74\x79\x5f\x64\x69\x61\x67') # singularity_diag
D=$(mktemp -d /tmp/nchdiag.XXXXXX) || exit 1
trap 'rm -rf "$D" 2>/dev/null || true' EXIT
AH="$D/$A"; PH="$D/$P"
C="$D/ctrl_plain"
printf 'x\n' > "$AH" 2>/dev/null || { echo "diag create artifact failed"; exit 1; }
printf 'x\n' > "$PH" 2>/dev/null || { echo "diag create pattern failed"; exit 1; }
printf 'x\n' > "$C" 2>/dev/null || { echo "diag create control failed"; exit 1; }

vis_stat() { [ -e "$1" ] || [ -L "$1" ] && echo 1 || echo 0; }
vis_list() { ls -a "$D" 2>/dev/null | grep -qxF "$(basename "$1")" && echo 1 || echo 0; }

astat=$(vis_stat "$AH"); alist=$(vis_list "$AH")
pstat=$(vis_stat "$PH"); plist=$(vis_list "$PH")
cstat=$(vis_stat "$C")

echo "artifact stat=$astat list=$alist"
echo "pattern  stat=$pstat list=$plist"
echo "control  stat=$cstat"

# H2 (patterns dead) fires when the artifact branch still hides but the
# pattern branch does not, with no unlock token written by this probe.
if [ "$cstat" = 1 ] && [ "$astat" = 0 ] && [ "$pstat" = 1 ]; then
    echo "H2_PATTERN_TABLE_DEAD=yes"
else
    echo "H2_PATTERN_TABLE_DEAD=no"
fi
if [ "$cstat" = 1 ] && [ "$astat" = 1 ] && [ "$pstat" = 1 ]; then
    echo "H1_UNLOCK_WINDOW=yes"
else
    echo "H1_UNLOCK_WINDOW=no"
fi
# Sanity: on a clean guest everything must be visible.
if [ "$cstat" = 0 ]; then
    echo "diag-broken control invisible"
    exit 1
fi
echo "diag-done"
exit 0
