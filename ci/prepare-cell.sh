#!/usr/bin/env bash
# One-time per cell: boot the existing lab cell, install baseline toolchain/headers,
# then stop it and tag the disk as the ci-clean snapshot used by ci/run-cell.sh.
set -euo pipefail

CELL="${1:?usage: prepare-cell.sh CELL}"
REPO_ROOT=$(cd "$(dirname "$0")/.." && pwd)
LAB_SETUP="${LAB_SETUP:-${REPO_ROOT}/lab/vm-setup.sh}"
LABROOT="${LABROOT:-/var/lib/vm-lab}"
KEY="${LABROOT}/id_ed25519"
DIR="${LABROOT}/lab${CELL}"
SNAP="${CI_SNAPSHOT:-ci-clean}"
PORT=$(cat "${DIR}/port")
SSH_OPTS=(-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 -o ServerAliveInterval=15 -o ServerAliveCountMax=60 -i "${KEY}" -p "${PORT}")
SCP_OPTS=(-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -i "${KEY}" -P "${PORT}")

die() { echo "ERROR: $*" >&2; exit 1; }
[ -f "${DIR}/disk.qcow2" ] || die "cell ${CELL} missing; create it first"
vmrun() { ssh "${SSH_OPTS[@]}" lab@127.0.0.1 "$@"; }

export QEMU_ACCEL="${QEMU_ACCEL:-kvm}"

stop_cell() {
    local pid i
    pid=$(cat "${DIR}/qemu.pid" 2>/dev/null || true)
    bash "${LAB_SETUP}" stop "${CELL}" >/dev/null 2>&1 || true
    if [ -n "${pid}" ]; then
        for i in $(seq 1 40); do
            kill -0 "${pid}" 2>/dev/null || return 0
            sleep 0.5
        done
        kill -9 "${pid}" 2>/dev/null || true
    fi
    rm -f "${DIR}/qemu.pid"
}

stop_cell

# Boot and wait for SSH.
bash "${LAB_SETUP}" boot "${CELL}"
ok=0
for i in $(seq 1 45); do
    if vmrun true 2>/dev/null; then ok=1; break; fi
    sleep 2
done
if [ "${ok}" != 1 ]; then
    echo "--- serial tail cell ${CELL} ---" >&2
    tail -80 "${DIR}/serial.log" >&2 || true
    die "ssh timeout for cell ${CELL}"
fi

ok=0
for i in $(seq 1 60); do
    if vmrun 'test -f /var/lib/.lab-ready' 2>/dev/null; then ok=1; break; fi
    sleep 5
done
[ "${ok}" = 1 ] || die "cloud-init did not reach /var/lib/.lab-ready in cell ${CELL}"

TMPD=$(mktemp -d)
trap 'stop_cell; rm -rf "${TMPD}"' EXIT
cp "${REPO_ROOT}/ci/guest-run.sh" "${TMPD}/guest-run.sh"
scp "${SCP_OPTS[@]}" "${TMPD}/guest-run.sh" lab@127.0.0.1:/home/lab/guest-run.sh
vmrun 'chmod +x /home/lab/guest-run.sh && bash /home/lab/guest-run.sh prepare'

vmrun 'sudo -n sync' || true
stop_cell

if [ "${SNAP}" = "none" ]; then
    echo "cell ${CELL}: prepared (snapshot skipped)"
    exit 0
fi
# Replace the baseline snapshot with the freshly prepared disk state.
if qemu-img snapshot -l "${DIR}/disk.qcow2" | grep -qE "[[:space:]]${SNAP}([[:space:]]|$)"; then
    old_id=$(qemu-img snapshot -l "${DIR}/disk.qcow2" | awk -v s="${SNAP}" '$2 == s { print $1; exit }')
    [ -n "${old_id}" ] && qemu-img snapshot -d "${old_id}" "${DIR}/disk.qcow2"
fi
qemu-img snapshot -c "${SNAP}" "${DIR}/disk.qcow2"
echo "cell ${CELL}: snapshot '${SNAP}' ready"
