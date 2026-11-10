#!/bin/bash
# vm_lab.sh — provision disposable KVM guests for kernel-matrix testing.
#
# Runs on a host with /dev/kvm. Guests get their own kernel + headers, are
# never the production host, and are destroyed with --destroy.
#
# Usage:
#   vm_lab.sh create  <name> [--vcpu N] [--mem MB] [--disk GB]
#   vm_lab.sh start   <name>
#   vm_lab.sh stop    <name>
#   vm_lab.sh ssh     <name> [command...]
#   vm_lab.sh destroy <name>
#   vm_lab.sh list
#
# Guest base image: cloud image URL via $VM_IMAGE (default Debian 12
# genericcloud). Ubuntu images work too; set $VM_IMAGE accordingly.
set -euo pipefail

LIB=${VM_LIB:-/var/lib/vm-lab}
PUB=${VM_PUB:-/var/lib/vm-lab/pub}
KEY="$LIB/id_ed25519"
IMAGE_URL=${VM_IMAGE:-https://cloud.debian.org/images/cloud/bookworm/latest/debian-12-genericcloud-amd64.qcow2}
VCPUS=2
MEM=2048
DISK=12

say() { printf "\033[1m[%s]\033[0m %s\n" "$1" "$2" >&2; }
die() { printf '\033[31m[x]\033[0m %s\n' "$1" >&2; exit 1; }

ACCEL="kvm"
CPUOPT="-cpu host"
need_kvm() {
    if [ -w /dev/kvm ] && egrep -q 'vmx|svm' /proc/cpuinfo; then
        ACCEL="kvm"; CPUOPT="-cpu host"
    else
        # no nested virt: fall back to TCG emulation (slow but works)
        ACCEL="tcg"; CPUOPT="-cpu max"
        say warn "no /dev/kvm — using TCG emulation (expect slow boots)"
    fi
}

ensure_dirs() {
    mkdir -p "$LIB/images" "$PUB"
    chmod 755 "$LIB"
    if [ ! -f "$KEY" ]; then
        say init "generating ssh key"
        ssh-keygen -q -t ed25519 -N '' -f "$KEY"
    fi
}

pull_image() {
    local base="$LIB/images/base.qcow2"
    if [ ! -f "$base" ]; then
        say image "downloading base image"
        curl -fsSL "$IMAGE_URL" -o "$base.part"
        mv "$base.part" "$base"
    fi
    echo "$base"
}

cmd_create() {
    local name=${1:?name}; shift
    while [ $# -gt 0 ]; do
        case "$1" in
            --vcpu) VCPUS=$2; shift 2;;
            --mem)  MEM=$2;   shift 2;;
            --disk) DISK=$2;  shift 2;;
            *) die "unknown flag $1";;
        esac
    done
    [[ $name =~ ^[a-z0-9][a-z0-9-]{1,20}$ ]] || die "bad name"

    need_kvm; ensure_dirs
    local base; base=$(pull_image)
    local dir="$LIB/$name"
    mkdir -p "$dir"

    qemu-img create -q -f qcow2 -F qcow2 -b "$base" "$dir/disk.qcow2" "${DISK}G"

    # cloud-init seed: only an ssh key and a hostname, nothing else
    local seed="$dir/seed"
    mkdir -p "$seed"
    cat > "$seed/meta-data" <<EOF
instance-id: $name
local-hostname: $name
EOF
    cat > "$seed/user-data" <<EOF
#cloud-config
users:
  - name: lab
    sudo: ALL=(ALL) NOPASSWD:ALL
    shell: /bin/bash
    ssh_authorized_keys:
      - $(cat "$KEY.pub")
package_update: false
ssh_pwauth: false
EOF
    ( cd "$seed" && genisoimage -quiet -output "$dir/seed.iso" -volid cidata \
        -joliet -rock user-data meta-data ) 2>/dev/null || \
    ( cd "$seed" && cloud-localds "$dir/seed.iso" user-data meta-data )

    say create "$name (${VCPUS}vCPU/${MEM}MB/${DISK}G)"
    cat > "$dir/run.sh" <<EOF
#!/bin/bash
exec qemu-system-x86_64 -accel $ACCEL $CPUOPT -smp $VCPUS -m $MEM \\
  -drive if=virtio,file=$dir/disk.qcow2,format=qcow2 \\
  -drive if=virtio,file=$dir/seed.iso,format=raw,readonly=on \\
  -netdev user,id=n0,hostfwd=tcp:127.0.0.1:$((2200 + RANDOM % 700))-:22 \\
  -device virtio-net-pci,netdev=n0 -display none -daemonize \\
  -pidfile $dir/qemu.pid -serial file:$dir/serial.log
EOF
    chmod +x "$dir/run.sh"

    local port
    port=$(sed -n 's/.*hostfwd=tcp:127.0.0.1:\([0-9]*\)-:22.*/\1/p' "$dir/run.sh")
    echo "$port" > "$dir/port"
    "$dir/run.sh"
    say create "ssh: ssh -p $port -i $KEY lab@127.0.0.1 (booting…)"
}

cmd_start() {
    local name=${1:?name}; local dir="$LIB/$name"
    [ -f "$dir/run.sh" ] || die "no such vm"
    "$dir/run.sh"; say start "$name"
}

cmd_stop() {
    local name=${1:?name}; local dir="$LIB/$name"
    [ -f "$dir/qemu.pid" ] || die "not running"
    kill "$(cat "$dir/qemu.pid")" 2>/dev/null || true
    rm -f "$dir/qemu.pid"; say stop "$name"
}

cmd_ssh() {
    local name=${1:?name}; shift || true
    local dir="$LIB/$name"
    [ -f "$dir/port" ] || die "no such vm"
    ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        -o ConnectTimeout=15 -i "$KEY" -p "$(cat "$dir/port")" \
        lab@127.0.0.1 "$@"
}

cmd_destroy() {
    local name=${1:?name}; local dir="$LIB/$name"
    cmd_stop "$name" 2>/dev/null || true
    rm -rf "$dir"; say destroy "$name"
}

cmd_list() {
    for d in "$LIB"/*/; do
        [ -d "$d" ] || continue
        local n; n=$(basename "$d")
        local st=stopped
        [ -f "$d/qemu.pid" ] && kill -0 "$(cat "$d/qemu.pid")" 2>/dev/null && st=running
        printf '%-22s %s\n' "$n" "$st"
    done
}

case "${1:-list}" in
    create) shift; cmd_create "$@";;
    start) shift; cmd_start "$@";;
    stop) shift; cmd_stop "$@";;
    ssh) shift; cmd_ssh "$@";;
    destroy) shift; cmd_destroy "$@";;
    list) cmd_list;;
    *) die "usage: $0 {create|start|stop|ssh|destroy|list}";;
esac
