#!/bin/bash
# Negative-path C2 check — runs INSIDE the target VM, never on the C2 host.
# Leg 1: correct secret  -> ICMP trigger -> embedded loader -> relay executes
#        `id -u` in the root PTY; output must be 0.
# Leg 2: wrong secret    -> same trigger; the server must log "handshake
#        failed" and no command may run (no 0/uid output).
set -u
SECRET="${TRIGGER_SECRET:-singtrig-dev-secret-32-bytes-ok!}"
TOOL="${NCH_DIR:-/tmp/tk}"
# Release layout stages the peer at dist/c2_session.py; a dev bundle may also
# keep it at the bundle root.
if [ ! -f "$TOOL/c2_session.py" ] && [ -f "$TOOL/dist/c2_session.py" ]; then
    C2SRV="$TOOL/dist/c2_session.py"
else
    C2SRV="$TOOL/c2_session.py"
fi
TMP=/tmp/c2n
rm -rf "$TMP"; mkdir -p "$TMP"
fail=0

leg() {  # $1=server secret  $2=tag
    sudo -n pkill -f c2_session.py 2>/dev/null; sleep 1
    sudo -n nohup python3 -u "$C2SRV" --listen 8443 \
        --secret "$1" --auto-cmd 'id -u' >"$TMP/$2.out" 2>"$TMP/$2.err" &
    sleep 1
    sudo -n -E TRIGGER_SECRET="$SECRET" \
        python3 "$TOOL/scripts/trigger.py" 127.0.0.1 >/dev/null 2>&1
    sleep 30
    sudo -n pkill -f c2_session.py 2>/dev/null
    sleep 6   # module trigger cooldown between legs
}

leg "$SECRET" ok
if tr -d '\r' < "$TMP/ok.out" | grep -qx '0'; then
    echo "PASS: correct secret -> root shell executed id -u (0)"
else
    echo "FAIL: correct secret: [$(head -c 160 "$TMP/ok.out" 2>/dev/null)]"; fail=1
fi

leg "wrong-secret-32-bytes-padding-xxx" bad
badout=$(tr -d '\r' < "$TMP/bad.out" 2>/dev/null)
if grep -q 'handshake failed' "$TMP/bad.err" 2>/dev/null && \
   ! printf '%s' "$badout" | grep -qx '0' && \
   ! printf '%s' "$badout" | grep -q 'uid='; then
    echo "PASS: wrong secret -> handshake rejected, no command executed"
else
    echo "FAIL: wrong secret: out=[$(printf '%s' "$badout" | head -c 160)] err=$(tail -1 "$TMP/bad.err" 2>/dev/null)"; fail=1
fi

[ "$fail" -eq 0 ] && echo "ALL_PASS" || echo "FAILED"
exit "$fail"
