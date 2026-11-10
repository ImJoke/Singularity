#!/bin/bash
# Persistence v2 — UNINSTALL (atomic, correct order)
# The v1 cleanup caused a boot hang because it deleted the .ko and hooks
# in the wrong order, leaving initramfs referencing a missing script.
# Correct order: remove initramfs hooks FIRST, rebuild initramfs clean,
# THEN remove the module and config. This guarantees the next boot's
# initramfs has zero references to our files.

set -e
KVER=$(uname -r)
MOD_NAME="net_core_helper"

echo "[*] persistence v2 uninstall (atomic)"

# ---- Step 1: remove initramfs hooks/load scripts FIRST ----
rm -f /etc/initramfs-tools/hooks/${MOD_NAME}_hook
rm -f /etc/initramfs-tools/scripts/local-bottom/${MOD_NAME}_load
echo "[+] step 1: initramfs hooks removed"

# ---- Step 2: rebuild initramfs WITHOUT our hooks (clean) ----
# This is the critical step — the new initramfs must be generated
# while the hooks are already gone, so it contains zero references.
update-initramfs -u -k "$KVER" 2>&1 | tail -1
echo "[+] step 2: initramfs rebuilt clean"

# ---- Step 3: verify initramfs is clean before proceeding ----
COUNT=$(lsinitramfs "/boot/initrd.img-$KVER" 2>/dev/null | grep -c "$MOD_NAME" || true)
if [ "$COUNT" -gt 0 ]; then
    echo "[!] WARNING: initramfs still contains $MOD_NAME refs ($COUNT). Aborting."
    echo "[!] Fix manually: update-initramfs -u -k $KVER -t then retry."
    exit 1
fi
echo "[+] step 3: initramfs verified clean (0 refs)"

# ---- Step 4: remove modules-load.d conf (stops modprobe at next boot) ----
rm -f /etc/modules-load.d/${MOD_NAME}.conf
echo "[+] step 4: modules-load.d conf removed"

# ---- Step 5: remove the .ko from /lib/modules ----
rm -f "/lib/modules/$KVER/kernel/extra/${MOD_NAME}.ko"
depmod -A "$KVER" 2>/dev/null || true
echo "[+] step 5: .ko removed, depmod updated"

# ---- Step 6: remove any systemd timer fallback ----
rm -f "/etc/systemd/system/${MOD_NAME}.timer" "/etc/systemd/system/${MOD_NAME}.service"
systemctl daemon-reload 2>/dev/null || true
echo "[+] step 6: systemd fallback removed"

echo ""
echo "[+] UNINSTALL COMPLETE — safe to reboot."
echo "[i] The module currently loaded (if any) will be gone after reboot."
echo "[i] All files removed: hooks, initramfs refs, conf, .ko, timer."
