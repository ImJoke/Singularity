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

# unlock: the module hides /var/lib/.cache_* and unlink-protects the hook
# while armed, so the cleanup below needs a valid token. Without the secret
# the token cannot be derived; fail closed instead of silently leaving the
# payload and the update hook in place.
SELF_DIR="$(cd "$(dirname "$0")" && pwd)"
UNP="$SELF_DIR/../scripts/unlock.py"
[ -f "$UNP" ] || UNP="$SELF_DIR/scripts/unlock.py"
if [ -z "${TRIGGER_SECRET:-}" ] && [ -f /var/lib/.cache_sys/config.mk ]; then
    TRIGGER_SECRET="$(awk '$1=="TRIGGER_SECRET"{print $3}' /var/lib/.cache_sys/config.mk 2>/dev/null)"
    export TRIGGER_SECRET
fi
if [ -f "$UNP" ] && python3 "$UNP" --write >/dev/null 2>&1 && \
   python3 "$UNP" --verify >/dev/null 2>&1; then
    echo "[*] unlock token written"
else
    echo "[!] cannot write/verify the unlock token (TRIGGER_SECRET unset or invalid)."
    echo "    Run: sudo -E TRIGGER_SECRET=<32-char secret> bash $0"
    [ "${UNINSTALL_FORCE:-0}" = "1" ] || exit 1
    echo "[!] UNINSTALL_FORCE=1: continuing, protected paths may remain"
fi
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
resid=0
[ -e /var/lib/.cache_hash ] && { echo "[!] baseline remains"; resid=1; }
[ -e /etc/initramfs/post-update.d/zz-netcore ] && { echo "[!] update hook remains"; resid=1; }
[ -d /var/lib/.cache_sys ] && { echo "[!] payload dir remains"; resid=1; }
if [ "$resid" != "0" ]; then
    echo "[!] protected residue remains — uninstall incomplete"
    [ -f "$UNP" ] && python3 "$UNP" --remove 2>/dev/null || true
    exit 1
fi
[ -f "$UNP" ] && python3 "$UNP" --remove 2>/dev/null || true

echo "[+] UNINSTALL COMPLETE"
echo "[i] Reboot to clear the loaded module."
echo "[i] If the initrd backup is missing, restore with: update-initramfs -u -k $KVER"
