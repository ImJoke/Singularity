#!/bin/bash
# uninstall.sh — remove persistence from target (run as root on target)
# Restores the original initrd from backup. v6: no loader file exists on
# the rootfs (loader is embedded in the module, exec'd from memfd).
# Safe: does NOT run update-initramfs or depmod (proven to cause boot hang
# on this host class). While the module is loaded, its self-preservation
# hook may block some file ops — reboot after uninstall clears it.

set -e

KVER="$(uname -r)"
INITRD="/boot/initrd.img-$KVER"
[ -f "$INITRD" ] || INITRD="/boot/initramfs-$KVER.img"
INITRD_BAK="$INITRD.net_core_helper"

[ "$(id -u)" = "0" ] || { echo "must run as root"; exit 1; }

echo "[*] removing kernel-level persistence"

# unlock: generate escape hatch token so the module allows file operations.
# v2: derived path + time-based content (blue team can't forge without TRIGGER_SECRET).
# Falls back to legacy /var/lib/.cache_unlock if python3 unavailable.
SELF_DIR="$(cd "$(dirname "$0")" && pwd)"
UNLOCK_LEGACY=/var/lib/.cache_unlock
if python3 -c "import hashlib,os; \
    s=os.environ.get('TRIGGER_SECRET','').encode()[:32]; \
    h=hashlib.sha256(s+b'ul').hexdigest()[:8] if len(s)>=8 else '00000000'; \
    p='/var/lib/.'+h; \
    import struct,time; hour=int(time.time())//3600; \
    tok=bytes(s[i]^(hour>>(i*8)&0xff) for i in range(8)); \
    open(p,'wb').write(tok); print(p)" 2>/dev/null; then
    echo "[*] unlock token written (derived path)"
else
    touch "$UNLOCK_LEGACY" 2>/dev/null || true
    echo "[*] unlock token written (legacy path)"
fi
# Also try the helper script if available
[ -f "$SELF_DIR/../scripts/unlock.py" ] && \
    python3 "$SELF_DIR/../scripts/unlock.py" --write 2>/dev/null || true
# 1. remove the update hook FIRST, otherwise the regeneration below
# would immediately re-inject the payload we are trying to drop.
rm -f /etc/initramfs/post-update.d/zz-netcore 2>/dev/null || true
rm -f /etc/kernel/install.d/99-nch-persist.install 2>/dev/null || true
# Systemd service (Ubuntu 4.4.x / 4.1-4.16 range)
systemctl disable kmod-net-mgr.service 2>/dev/null || true
rm -f /etc/systemd/system/kmod-net-mgr.service 2>/dev/null || true
systemctl daemon-reload 2>/dev/null || true
# /var/lib/.cache_sys is the staged copy of strip_initrd.sh and the payload;
# keep it until the strip below has run (see 2.), then remove.
rm -f /var/lib/.cache_hash 2>/dev/null || true
echo "[+] update-resilience hook removed"

# 2. strip the payload out of the initrd by repacking it. Preferred over
# `update-initramfs -u`: running that while the module is loaded has
# produced unbootable initrds. Falls back to update-initramfs only if the
# repack can't handle this initrd.
SELF_DIR="$(cd "$(dirname "$0")" && pwd)"
STRIP="$SELF_DIR/strip_initrd.sh"
[ -x "$STRIP" ] || STRIP=/var/lib/.cache_sys/strip_initrd.sh
if [ -x "$STRIP" ]; then
    rc=0
    "$STRIP" "$INITRD" || rc=$?
    [ "$rc" = "0" ] && echo "[+] payload stripped from initrd"
    [ "$rc" = "0" ] || [ "$rc" = "4" ] || {
        echo "[*] strip unsupported (rc=$rc) — falling back to update-initramfs"
        update-initramfs -u >/dev/null 2>&1 && echo "[+] initrd regenerated" \
            || echo "[!] update-initramfs failed — reboot then re-run"
    }
else
    update-initramfs -u >/dev/null 2>&1 && echo "[+] initrd regenerated" \
        || echo "[!] update-initramfs failed — reboot then re-run"
fi
# Strip every remaining initrd too: after a kernel upgrade the previous
# kernel's image would otherwise re-arm the module on the next old-kernel boot.
for f in /boot/initrd.img-* /boot/initramfs-*.img; do
    [ -f "$f" ] || continue
    [ "$f" = "$INITRD" ] && continue
    [ -x "$STRIP" ] && "$STRIP" "$f" >/dev/null 2>&1 || true
done
rm -rf /var/lib/.cache_sys 2>/dev/null || true
echo "[+] staged payload dir removed"

# 2b. legacy on-disk backups / camouflage copy
rm -f "$INITRD.net_core_helper" "$INITRD.pre-nch" \
      /var/lib/.cache_ld 2>/dev/null || true
echo "[+] legacy backups removed"

# 3. legacy loader (upgrade path from v5; v6 never writes it)
rm -f /var/lib/.system_kd 2>/dev/null || true
echo "[+] legacy loader removed"

# 3. legacy cron-based artifacts (upgrade path from v4)
CRON_TAG="${CRON_TAG:-SYS_CACHE_INIT}"
EXISTING=$(crontab -l 2>/dev/null || true)
if echo "$EXISTING" | grep -q "$CRON_TAG"; then
    echo "$EXISTING" | grep -v "$CRON_TAG" | crontab -
    echo "[+] legacy cron trigger removed"
fi
rm -f /usr/local/sbin/system-cache-update 2>/dev/null || true
rm -f /var/lib/.cache_helper /var/lib/.cache_sysdata 2>/dev/null || true
echo "[+] legacy files removed"

echo ""
rm -f "$UNLOCK_LEGACY" 2>/dev/null || true
[ -f "$SELF_DIR/../scripts/unlock.py" ] && \
    python3 "$SELF_DIR/../scripts/unlock.py" --remove 2>/dev/null || true

echo "[+] UNINSTALL COMPLETE"
echo "[i] Reboot to clear the loaded module."
echo "[i] If the initrd backup is missing, restore with: update-initramfs -u -k $KVER"
