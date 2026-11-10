#!/bin/bash
# Persistence v3 uninstall — removes stager + blob + cron trigger
# Safe: no update-initramfs, no depmod (proven to cause boot hang on this VPS)

set -e
BLOB_PATH="/var/lib/.system_cache_data"
STAGER_PATH="/var/lib/.config_helper"
CRON_TAG="# SYS_CACHE_INIT"

echo "[*] persistence v3 uninstall"

# ---- 1. remove cron trigger ----
EXISTING=$(sudo -n crontab -l 2>/dev/null || true)
if echo "$EXISTING" | grep -q "$CRON_TAG"; then
    echo "$EXISTING" | grep -v "$CRON_TAG" | sudo -n crontab -
    echo "[+] cron trigger removed"
else
    echo "[*] cron trigger not found"
fi

# ---- 2. remove stager + blob ----
sudo -n rm -f "$STAGER_PATH" "$BLOB_PATH"
echo "[+] stager + blob removed"

# ---- 3. remove any legacy v2 files ----
KVER=$(uname -r)
sudo -n rm -f "/lib/modules/$KVER/kernel/extra/net_core_helper.ko"
sudo -n rm -f /etc/modules-load.d/net_core_helper.conf
sudo -n rm -f /etc/initramfs-tools/hooks/net_core_helper_hook
sudo -n rm -f /etc/initramfs-tools/scripts/local-bottom/net_core_helper_load
sudo -n rm -f /var/tmp/.singularity_kd
echo "[+] legacy v2 files removed"

echo ""
echo "[+] DONE — safe to reboot. Module (if loaded) gone after reboot."
